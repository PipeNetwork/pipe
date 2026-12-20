//! Path-style S3 transport for Pipe. ETags are opaque content identities, not MD5.

use crate::{
    config::Profile,
    sigv4::{self, sha256_hex},
};
use anyhow::{anyhow, bail, Context, Result};
use bytes::Bytes;
use futures_util::{stream::FuturesUnordered, Stream, StreamExt};
use indicatif::ProgressBar;
use reqwest::{Body, Client, Method, Response, StatusCode, Url};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    path::{Path, PathBuf},
    pin::Pin,
    sync::Arc,
    task::{Context as TaskContext, Poll},
    time::{Duration, Instant},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub const MAX_RANGE_BYTES: u64 = 32 * 1024 * 1024;
pub const MAX_RETRIES: usize = 3;
const MULTIPART_THRESHOLD: u64 = 8 * 1024 * 1024;
const MULTIPART_PART_SIZE: usize = 8 * 1024 * 1024;
const MULTIPART_UPLOAD_CONCURRENCY: usize = 8;
const PARALLEL_DOWNLOAD_THRESHOLD: u64 = 32 * 1024 * 1024;
const PARALLEL_DOWNLOAD_CHUNK_BYTES: u64 = 16 * 1024 * 1024;
const PARALLEL_DOWNLOAD_CONCURRENCY: usize = 6;
const MAX_PARTS: usize = 10_000;
const MAX_CONTROL_BYTES: usize = 4 * 1024 * 1024;
const MAX_ERROR_BYTES: usize = 64 * 1024;
const MAX_LIST_ITEMS: usize = 1_000_000;
const CONTROL_DEADLINE: Duration = Duration::from_secs(30);

#[derive(Clone)]
pub struct S3Client {
    http: Client,
    endpoint: Url,
    region: String,
    access_key_id: String,
    secret_access_key: zeroize::Zeroizing<String>,
    pub if_match: Option<String>,
    pub if_none_match: Option<String>,
    progress: bool,
    state_directory: PathBuf,
}

/// Preserved through anyhow contexts; callers can downcast without parsing text.
#[derive(Debug, thiserror::Error)]
#[error("S3 request failed with {status} ({code}): {message}")]
pub struct S3Error {
    pub status: StatusCode,
    pub code: String,
    pub message: String,
}

impl S3Error {
    pub fn is_retryable(&self) -> bool {
        matches!(self.status.as_u16(), 408 | 429 | 500 | 502 | 503 | 504)
            || (self.status.is_success()
                && matches!(
                    self.code.as_str(),
                    "InternalError" | "ServiceUnavailable" | "SlowDown" | "RequestTimeout"
                ))
    }
}

/// A submitted mutation did not yield a definitive acknowledgment. Retain the
/// underlying typed error and any existing multipart recovery context.
#[derive(Debug, thiserror::Error)]
#[error("S3 mutation outcome is unknown; reconcile the original operation before retrying")]
pub(crate) struct MutationUnknown;

fn mutation_failure(error: anyhow::Error, previously_unknown: &mut bool) -> anyhow::Error {
    *previously_unknown |= error.downcast_ref::<MutationUnknown>().is_some()
        || error.downcast_ref::<S3Error>().is_some_and(|s3| {
            s3.status == StatusCode::REQUEST_TIMEOUT
                || (s3.status.is_server_error() && s3.status != StatusCode::NOT_IMPLEMENTED)
        })
        || error.downcast_ref::<reqwest::Error>().is_some_and(|error| {
            // Builder/connect refusal precedes forwarding. Other send/body
            // failures cannot prove that the server did not apply the request.
            !error.is_builder() && !error.is_connect()
        })
        || error
            .downcast_ref::<tokio::time::error::Elapsed>()
            .is_some();
    if *previously_unknown && error.downcast_ref::<MutationUnknown>().is_none() {
        error.context(MutationUnknown)
    } else {
        error
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ObjectInfo {
    #[serde(rename(deserialize = "Key"))]
    pub key: String,
    #[serde(rename(deserialize = "ETag"), default)]
    pub etag: Option<String>,
    #[serde(rename(deserialize = "Size"), default)]
    pub size: Option<u64>,
    #[serde(default)]
    pub content_type: Option<String>,
    #[serde(rename(deserialize = "LastModified"), default)]
    pub last_modified: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Part {
    pub part_number: u32,
    pub etag: String,
    pub size: Option<u64>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct MultipartUpload {
    #[serde(rename(deserialize = "Key"))]
    pub key: String,
    #[serde(rename(deserialize = "UploadId"))]
    pub upload_id: String,
    #[serde(rename(deserialize = "Initiated"), default)]
    pub initiated: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct ValueList {
    pub upload_ids: Vec<String>,
    pub uploads: Vec<MultipartUpload>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct ObjectPage {
    #[serde(rename = "Contents", default)]
    contents: Vec<ObjectInfo>,
    #[serde(rename = "CommonPrefixes", default)]
    common_prefixes: Vec<CommonPrefix>,
    #[serde(default)]
    is_truncated: bool,
    next_continuation_token: Option<String>,
}

#[derive(Deserialize)]
struct CommonPrefix {
    #[serde(rename = "Prefix")]
    prefix: String,
}

#[derive(Debug, Serialize)]
pub struct ObjectListing {
    pub items: Vec<ObjectInfo>,
    pub common_prefixes: Vec<String>,
    pub next: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct PartXml {
    part_number: u32,
    #[serde(rename = "ETag")]
    etag: String,
    size: Option<u64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct PartPage {
    #[serde(rename = "Part", default)]
    parts: Vec<PartXml>,
    #[serde(default)]
    is_truncated: bool,
    next_part_number_marker: Option<u32>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct UploadPage {
    #[serde(rename = "Upload", default)]
    uploads: Vec<MultipartUpload>,
    #[serde(default)]
    is_truncated: bool,
    next_key_marker: Option<String>,
    next_upload_id_marker: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct ErrorXml {
    code: String,
}

#[derive(Deserialize)]
struct Initiated {
    #[serde(rename = "UploadId")]
    upload_id: String,
}

#[derive(Deserialize)]
struct Completed {
    #[serde(rename = "ETag")]
    etag: String,
}

#[derive(Serialize)]
#[serde(rename = "CompleteMultipartUpload")]
struct Completion<'a> {
    #[serde(rename = "Part")]
    parts: Vec<CompletionPart<'a>>,
}

#[derive(Serialize)]
struct CompletionPart<'a> {
    #[serde(rename = "PartNumber")]
    number: u32,
    #[serde(rename = "ETag")]
    etag: &'a str,
}

/// A resume is bound to content, destination, and completion preconditions.
/// Part ETags are reused only when both this record and the remote list agree.
#[derive(Serialize, Deserialize)]
struct ResumeManifest {
    version: u32,
    identity: String,
    content_hash: String,
    size: u64,
    content_type: Option<String>,
    if_match: Option<String>,
    if_none_match: Option<String>,
    parts: Vec<Part>,
    completing: bool,
}

impl S3Client {
    pub fn new(
        profile: &Profile,
        access_key_id: String,
        secret_access_key: String,
    ) -> Result<Self> {
        profile.validate()?;
        let endpoint = profile.s3_endpoint.as_deref().ok_or_else(|| {
            anyhow!(
                "S3 endpoint is not configured; run 'pipe s3 endpoint' or set it in the profile"
            )
        })?;
        let endpoint = Url::parse(endpoint).context("parse S3 endpoint")?;
        if !matches!(endpoint.scheme(), "http" | "https")
            || endpoint.host_str().is_none()
            || !endpoint.username().is_empty()
            || endpoint.password().is_some()
            || endpoint.query().is_some()
            || endpoint.fragment().is_some()
            || endpoint
                .path()
                .split('/')
                .any(|segment| matches!(segment, "." | ".."))
        {
            bail!("S3 endpoint must be an HTTP(S) URL without credentials, dot segments, query, or fragment");
        }
        pipe_pq::tls::install_default();
        Ok(Self {
            http: Client::builder()
                .user_agent(format!("pipe-cli/{}", env!("CARGO_PKG_VERSION")))
                .redirect(reqwest::redirect::Policy::none())
                .connect_timeout(Duration::from_secs(15))
                .read_timeout(Duration::from_secs(60))
                .build()?,
            endpoint,
            region: profile.region.clone(),
            access_key_id,
            secret_access_key: zeroize::Zeroizing::new(secret_access_key),
            if_match: None,
            if_none_match: None,
            progress: false,
            state_directory: dirs::cache_dir()
                .ok_or_else(|| anyhow!("cannot locate Pipe upload state directory"))?
                .join("pipe")
                .join("uploads"),
        })
    }

    pub fn from_parts(
        profile: &Profile,
        access_key_id: &str,
        secret_access_key: String,
    ) -> Result<Self> {
        Self::new(profile, access_key_id.to_owned(), secret_access_key)
    }

    pub fn with_conditions(
        mut self,
        if_match: Option<String>,
        if_none_match: Option<String>,
    ) -> Result<Self> {
        validate_conditions(if_match.as_deref(), if_none_match.as_deref())?;
        self.if_match = if_match;
        self.if_none_match = if_none_match;
        Ok(self)
    }

    pub fn with_progress(mut self, enabled: bool) -> Self {
        self.progress = enabled;
        self
    }

    pub(crate) fn progress_enabled(&self) -> bool {
        self.progress
    }

    /// Keep resume records outside input trees, including read-only sources.
    pub fn with_state_directory(mut self, directory: PathBuf) -> Self {
        self.state_directory = directory;
        self
    }

    /// Stable scope for local sync state; excludes the secret and object keys.
    pub fn endpoint_identity(&self) -> String {
        let identity = serde_json::to_vec(&(
            self.endpoint.as_str(),
            self.access_key_id.as_str(),
            self.region.as_str(),
        ))
        .expect("serializing an array of strings cannot fail");
        sha256_hex(&identity)
    }

    fn progress(&self, size: u64) -> ProgressBar {
        if self.progress {
            ProgressBar::new(size)
        } else {
            ProgressBar::hidden()
        }
    }

    fn object_headers(
        &self,
        hash: &str,
        if_match: Option<&str>,
        if_none_match: Option<&str>,
    ) -> Result<BTreeMap<String, String>> {
        let if_match = if_match.or(self.if_match.as_deref());
        let if_none_match = if_none_match.or(self.if_none_match.as_deref());
        validate_conditions(if_match, if_none_match)?;
        let mut headers = self.headers(hash);
        if let Some(value) = if_match {
            headers.insert("if-match".into(), value.into());
        }
        if let Some(value) = if_none_match {
            headers.insert("if-none-match".into(), value.into());
        }
        Ok(headers)
    }

    fn headers(&self, hash: &str) -> BTreeMap<String, String> {
        BTreeMap::from([("x-amz-content-sha256".into(), hash.into())])
    }

    fn url(&self, bucket: &str, key: Option<&str>, query: Option<&str>) -> Result<Url> {
        if bucket.is_empty() || bucket.contains('/') || matches!(bucket, "." | "..") {
            bail!("invalid bucket name");
        }
        let mut path = format!("/{bucket}");
        if let Some(key) = key {
            if key.is_empty() {
                bail!("object key cannot be empty");
            }
            // WHATWG URLs normalize dot segments, even when percent encoded.
            // Reject them rather than silently operate on a different object.
            if key.split('/').any(|segment| matches!(segment, "." | "..")) {
                bail!("object keys containing dot path segments cannot be represented by this HTTP client");
            }
            path.push('/');
            path.push_str(key);
        }
        let path = sigv4::encode_path(&path);
        let base_prefix = self.endpoint.path().trim_end_matches('/');
        let expected_path = format!("{base_prefix}{path}");
        let mut url = Url::parse(&format!(
            "{}{}",
            self.endpoint.as_str().trim_end_matches('/'),
            path
        ))?;
        if url.path() != expected_path {
            bail!("HTTP URL normalization would change the object key");
        }
        url.set_query(query);
        Ok(url)
    }

    async fn send(
        &self,
        method: Method,
        url: Url,
        headers: BTreeMap<String, String>,
        body: Option<Body>,
        retry_safe: bool,
    ) -> Result<Response> {
        // Streaming bodies cannot be replayed. Byte bodies use send_replayable.
        let mutation = !matches!(method, Method::GET | Method::HEAD);
        let mut unknown = false;
        let mut body = body;
        let retries = if retry_safe && body.is_none() {
            MAX_RETRIES
        } else {
            0
        };
        for attempt in 0..=retries {
            let hash = headers
                .get("x-amz-content-sha256")
                .cloned()
                .unwrap_or_else(|| sha256_hex(b""));
            let signed = sigv4::sign(
                &method,
                &url,
                &self.region,
                &self.access_key_id,
                &self.secret_access_key,
                headers.clone(),
                &hash,
                chrono::Utc::now(),
            );
            let mut request = self.http.request(method.clone(), url.clone());
            for (name, value) in signed {
                request = request.header(name, value);
            }
            if let Some(body) = body.take() {
                request = request.body(body);
            }
            let result = match request.send().await {
                Ok(response) => self.check_response(response).await,
                Err(error) => Err(error.without_url().into()),
            }
            .map_err(|error| {
                if mutation {
                    mutation_failure(error, &mut unknown)
                } else {
                    error
                }
            });
            match result {
                Err(error) if attempt < retries && retryable(&error) => {
                    tokio::time::sleep(backoff(attempt + 1)).await
                }
                result => return result,
            }
        }
        unreachable!()
    }

    async fn send_replayable(
        &self,
        method: Method,
        url: Url,
        headers: BTreeMap<String, String>,
        body: Bytes,
    ) -> Result<Response> {
        let mut unknown = false;
        for attempt in 0..=MAX_RETRIES {
            match self
                .send(
                    method.clone(),
                    url.clone(),
                    headers.clone(),
                    Some(Body::from(body.clone())),
                    false,
                )
                .await
                .map_err(|error| mutation_failure(error, &mut unknown))
            {
                Err(error) if attempt < MAX_RETRIES && retryable(&error) => {
                    tokio::time::sleep(backoff(attempt + 1)).await
                }
                result => return result,
            }
        }
        unreachable!()
    }

    async fn check_response(&self, response: Response) -> Result<Response> {
        if response.status().is_success() {
            return Ok(response);
        }
        let status = response.status();
        // Keep the HTTP failure typed even if its body is too large or broken.
        let body = bounded_body(response, MAX_ERROR_BYTES).await;
        let code = match body {
            Ok(bytes) => match parse_xml::<ErrorXml>(&bytes, "Error") {
                Ok(error) => error.code,
                Err(_) => "HttpError".into(),
            },
            Err(_) => "HttpError".into(),
        };
        Err(s3_error(status, code).into())
    }

    pub async fn create_bucket(&self, bucket: &str) -> Result<()> {
        self.send(
            Method::PUT,
            self.url(bucket, None, None)?,
            self.headers(&sha256_hex(b"")),
            None,
            true,
        )
        .await
        .map(|_| ())
    }
    pub async fn head_bucket(&self, bucket: &str) -> Result<()> {
        self.send(
            Method::HEAD,
            self.url(bucket, None, None)?,
            self.headers(&sha256_hex(b"")),
            None,
            true,
        )
        .await
        .map(|_| ())
    }
    pub async fn delete_bucket(&self, bucket: &str) -> Result<()> {
        self.send(
            Method::DELETE,
            self.url(bucket, None, None)?,
            self.headers(&sha256_hex(b"")),
            None,
            true,
        )
        .await
        .map(|_| ())
    }

    /// Fetch one page. Use list_all_objects to collect every page.
    pub async fn list_objects(
        &self,
        bucket: &str,
        prefix: Option<&str>,
        continuation: Option<&str>,
    ) -> Result<(Vec<ObjectInfo>, Option<String>)> {
        let page = self
            .list_objects_page(bucket, prefix, continuation, None, None)
            .await?;
        Ok((page.items, page.next))
    }

    /// Fetch a bounded ListObjectsV2 page, optionally grouping keys by delimiter.
    pub async fn list_objects_page(
        &self,
        bucket: &str,
        prefix: Option<&str>,
        continuation: Option<&str>,
        delimiter: Option<&str>,
        page_size: Option<u16>,
    ) -> Result<ObjectListing> {
        let mut query = String::from("list-type=2");
        if let Some(prefix) = prefix {
            query.push_str(&format!("&prefix={}", sigv4::encode_query(prefix)));
        }
        if let Some(token) = continuation {
            query.push_str(&format!(
                "&continuation-token={}",
                sigv4::encode_query(token)
            ));
        }
        if let Some(delimiter) = delimiter {
            query.push_str(&format!("&delimiter={}", sigv4::encode_query(delimiter)));
        }
        if let Some(page_size) = page_size {
            anyhow::ensure!((1..=1000).contains(&page_size), "page size must be 1–1000");
            query.push_str(&format!("&max-keys={page_size}"));
        }
        let response = self
            .send(
                Method::GET,
                self.url(bucket, None, Some(&query))?,
                self.headers(&sha256_hex(b"")),
                None,
                true,
            )
            .await?;
        let page: ObjectPage = read_xml(response, "ListBucketResult").await?;
        let next = if page.is_truncated {
            let token = page
                .next_continuation_token
                .filter(|s| !s.is_empty())
                .ok_or_else(|| anyhow!("truncated object list omitted continuation token"))?;
            if Some(token.as_str()) == continuation {
                bail!("object pagination did not advance");
            }
            Some(token)
        } else {
            None
        };
        Ok(ObjectListing {
            items: page.contents,
            common_prefixes: page.common_prefixes.into_iter().map(|p| p.prefix).collect(),
            next,
        })
    }

    pub async fn list_all_objects(
        &self,
        bucket: &str,
        prefix: Option<&str>,
    ) -> Result<Vec<ObjectInfo>> {
        let mut items = Vec::new();
        let mut continuation = None;
        let mut seen = HashSet::new();
        loop {
            let (page, next) = self
                .list_objects(bucket, prefix, continuation.as_deref())
                .await?;
            if items.len() + page.len() > MAX_LIST_ITEMS {
                bail!("object listing exceeds client item limit; use paginated list_objects");
            }
            items.extend(page);
            match next {
                Some(token) if seen.insert(token.clone()) => continuation = Some(token),
                Some(_) => bail!("object pagination repeated a continuation token"),
                None => return Ok(items),
            }
            if seen.len() > MAX_LIST_ITEMS {
                bail!("object pagination exceeds client page limit");
            }
        }
    }

    pub async fn put_object(
        &self,
        bucket: &str,
        key: &str,
        data: Bytes,
        content_type: Option<&str>,
    ) -> Result<()> {
        self.put_object_conditional(bucket, key, data, content_type, None, None)
            .await
    }

    pub async fn put_object_conditional(
        &self,
        bucket: &str,
        key: &str,
        data: Bytes,
        content_type: Option<&str>,
        if_match: Option<&str>,
        if_none_match: Option<&str>,
    ) -> Result<()> {
        let mut headers = self.object_headers(&sha256_hex(&data), if_match, if_none_match)?;
        if let Some(value) = content_type {
            headers.insert("content-type".into(), value.into());
        }
        // A preexisting object proves nothing about a failed write. In particular
        // never turn a 403/412/5xx into success after an unrelated HEAD succeeds.
        self.send(
            Method::PUT,
            self.url(bucket, Some(key), None)?,
            headers,
            Some(Body::from(data)),
            false,
        )
        .await
        .map(|_| ())
        .context(
            "object PUT failed; an interrupted response may require reconciliation before retrying",
        )
    }

    pub async fn put_file(
        &self,
        bucket: &str,
        key: &str,
        path: &Path,
        content_type: Option<&str>,
    ) -> Result<()> {
        self.put_file_observed(bucket, key, path, content_type)
            .await
            .map(|_| ())
    }

    /// Return the ETag acknowledged by this write, without a follow-up read.
    /// None means a successful single PUT omitted a usable ETag header.
    pub async fn put_file_observed(
        &self,
        bucket: &str,
        key: &str,
        path: &Path,
        content_type: Option<&str>,
    ) -> Result<Option<String>> {
        self.put_file_resumable_observed(bucket, key, path, content_type, None)
            .await
    }

    pub async fn put_file_resumable(
        &self,
        bucket: &str,
        key: &str,
        path: &Path,
        content_type: Option<&str>,
        resume_upload_id: Option<&str>,
    ) -> Result<()> {
        self.put_file_resumable_observed(bucket, key, path, content_type, resume_upload_id)
            .await
            .map(|_| ())
    }

    /// Receipt-preserving variant, including replay of uncertain completion.
    pub async fn put_file_resumable_observed(
        &self,
        bucket: &str,
        key: &str,
        path: &Path,
        content_type: Option<&str>,
        resume_upload_id: Option<&str>,
    ) -> Result<Option<String>> {
        self.url(bucket, Some(key), None)?;
        self.object_headers(&sha256_hex(b""), None, None)?;
        if resume_upload_id == Some("") {
            bail!("upload ID cannot be empty");
        }
        // Open & hash the source directly in `spawn_blocking` (no multi-GiB `/tmp` copy!) while
        // recording per-part SHA-256 digests so any mid-upload mutation is rejected before upload.
        let source = open_upload_source(path).await?;
        let size = source.size;
        let content_hash = source.content_hash;
        if size < MULTIPART_THRESHOLD && resume_upload_id.is_none() {
            let mut headers = self.object_headers(sigv4::STREAMING_PAYLOAD_HASH, None, None)?;
            headers.insert("content-encoding".into(), "aws-chunked".into());
            headers.insert("x-amz-decoded-content-length".into(), size.to_string());
            if let Some(value) = content_type {
                headers.insert("content-type".into(), value.into());
            }
            let inline_bytes = source
                .inline_bytes
                .ok_or_else(|| anyhow!("missing inline snapshot for small upload"))?;
            let progress = self.progress(size);
            let result = self
                .send_streaming_bytes(bucket, key, inline_bytes, headers, progress.clone())
                .await
                .map(|response| {
                    response
                        .headers()
                        .get("etag")
                        .and_then(|value| value.to_str().ok())
                        .filter(|value| !value.trim().is_empty())
                        .map(str::to_owned)
                });
            progress.finish_and_clear();
            return result.context("object PUT failed; an interrupted response may require reconciliation before retrying");
        }
        if size == 0 || size.div_ceil(MULTIPART_PART_SIZE as u64) > MAX_PARTS as u64 {
            bail!("multipart file must contain 1..=10000 parts of at most 8 MiB");
        }
        let upload_id = match resume_upload_id {
            Some(id) => id.to_owned(),
            None => {
                self.create_multipart_upload(bucket, key, content_type)
                    .await?
            }
        };
        let result = self
            .upload_snapshot(
                bucket,
                key,
                source.file,
                size,
                &content_hash,
                &source.part_hashes,
                content_type,
                &upload_id,
                resume_upload_id.is_some(),
            )
            .await;
        result.with_context(|| format!("multipart upload {upload_id} stopped; resume with --upload-id {upload_id} or abort it explicitly"))
    }

    #[allow(clippy::too_many_arguments)]
    async fn upload_snapshot(
        &self,
        bucket: &str,
        key: &str,
        shared_source: Arc<std::fs::File>,
        size: u64,
        content_hash: &str,
        part_hashes: &[String],
        content_type: Option<&str>,
        upload_id: &str,
        resuming: bool,
    ) -> Result<Option<String>> {
        let identity = sha256_hex(&serde_json::to_vec(&(
            self.endpoint.as_str(),
            &self.access_key_id,
            bucket,
            key,
            upload_id,
        ))?);
        tokio::fs::create_dir_all(&self.state_directory)
            .await
            .context("create multipart state directory")?;
        let manifest_path = self
            .state_directory
            .join(format!(".pipe-upload-{identity}.json"));
        let mut manifest = if resuming {
            match tokio::fs::File::open(&manifest_path).await {
                Ok(file) => {
                    let mut bytes = Vec::new();
                    file.take((MAX_CONTROL_BYTES + 1) as u64)
                        .read_to_end(&mut bytes)
                        .await?;
                    if bytes.len() > MAX_CONTROL_BYTES {
                        bail!("resume manifest exceeds size limit");
                    }
                    let record: ResumeManifest = serde_json::from_slice(&bytes).context("invalid resume manifest; abort this upload or remove the manifest to reupload every part")?;
                    if record.version != 1
                        || record.identity != identity
                        || record.content_hash != content_hash
                        || record.size != size
                        || record.content_type.as_deref() != content_type
                        || record.if_match != self.if_match
                        || record.if_none_match != self.if_none_match
                    {
                        bail!("resume manifest differs from file content, destination, content type, or conditions; use the original file and options or start a new upload");
                    }
                    Some(record)
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                Err(error) => return Err(error.into()),
            }
        } else {
            None
        };
        if let Some(record) = &manifest {
            if record.completing {
                // Pipe retains exact completion identity, even after parts are
                // cleaned up. Replay before attempting ListParts/UploadPart.
                let etag = self
                    .complete_multipart_upload_observed(bucket, key, upload_id, &record.parts)
                    .await?;
                tokio::fs::remove_file(&manifest_path)
                    .await
                    .context("upload completed but resume manifest cleanup failed")?;
                return Ok(Some(etag));
            }
        }
        let existing = if resuming {
            self.list_parts(bucket, key, upload_id).await?
        } else {
            Vec::new()
        };
        let trusted = manifest
            .as_ref()
            .map(|m| m.parts.clone())
            .unwrap_or_default();
        let trusted_by_num: HashMap<u32, &Part> =
            trusted.iter().map(|p| (p.part_number, p)).collect();
        let existing_by_num: HashMap<u32, &Part> =
            existing.iter().map(|p| (p.part_number, p)).collect();
        let count = size.div_ceil(MULTIPART_PART_SIZE as u64) as u32;
        let mut reused_parts: Vec<Part> = Vec::new();
        let mut missing_parts: Vec<(u32, u64, usize)> = Vec::new();
        let mut reused_bytes = 0u64;
        for number in 1..=count {
            let offset = (number as u64 - 1) * MULTIPART_PART_SIZE as u64;
            let length = (size - offset).min(MULTIPART_PART_SIZE as u64) as usize;
            let reused = trusted_by_num
                .get(&number)
                .filter(|local| local.size == Some(length as u64))
                .and_then(|local| {
                    existing_by_num
                        .get(&number)
                        .filter(|remote| remote.size == local.size && remote.etag == local.etag)
                });
            if let Some(&part) = reused {
                reused_parts.push(part.clone());
                reused_bytes = reused_bytes.saturating_add(length as u64);
            } else {
                missing_parts.push((number, offset, length));
            }
        }
        let record = manifest.get_or_insert_with(|| ResumeManifest {
            version: 1,
            identity,
            content_hash: content_hash.into(),
            size,
            content_type: content_type.map(str::to_owned),
            if_match: self.if_match.clone(),
            if_none_match: self.if_none_match.clone(),
            parts: Vec::new(),
            completing: false,
        });
        // Persist the verified resumed part set atomically without ever writing an empty
        // `parts` list over a live resume manifest.
        record.parts = reused_parts;
        save_manifest(&manifest_path, record).await?;
        let progress = self.progress(size);
        if reused_bytes > 0 {
            progress.inc(reused_bytes);
        }
        let result = async {
            const MANIFEST_SAVE_EVERY_PARTS: usize = 16;
            const MANIFEST_SAVE_INTERVAL: Duration = Duration::from_secs(2);
            let (abort_tx, abort_rx) = tokio::sync::watch::channel(false);
            let mut pending = missing_parts.into_iter();
            let mut in_flight = FuturesUnordered::new();
            let mut first_err: Option<anyhow::Error> = None;
            let mut dirty_parts = 0usize;
            let mut last_save = Instant::now();
            loop {
                while first_err.is_none() && in_flight.len() < MULTIPART_UPLOAD_CONCURRENCY {
                    let Some((number, offset, length)) = pending.next() else {
                        break;
                    };
                    let snap_file = shared_source.clone();
                    let expected_part_hash = part_hashes
                        .get((number - 1) as usize)
                        .cloned()
                        .ok_or_else(|| anyhow!("missing precomputed hash for part {number}"))?;
                    let mut abort_c = abort_rx.clone();
                    in_flight.push(async move {
                        if *abort_c.borrow() {
                            return Ok(None);
                        }
                        let abort_bg = abort_c.clone();
                        let Some((data, payload_hash)) = tokio::task::spawn_blocking(
                            move || -> Result<Option<(Vec<u8>, String)>> {
                                if *abort_bg.borrow() {
                                    return Ok(None);
                                }
                                let buf = read_exact_at_std(&snap_file, offset, length)
                                    .context("read complete multipart part")?;
                                let hash = sha256_hex(&buf);
                                if hash != expected_part_hash {
                                    bail!("upload source changed during multipart upload");
                                }
                                Ok(Some((buf, hash)))
                            },
                        )
                        .await
                        .map_err(|e| anyhow!("multipart part read task failed: {e}"))??
                        else {
                            return Ok(None);
                        };
                        if *abort_c.borrow() {
                            return Ok(None);
                        }
                        let etag = tokio::select! {
                            biased;
                            _ = abort_c.wait_for(|&stopped| stopped) => return Ok(None),
                            res = self.upload_part_with_hash(
                                bucket,
                                key,
                                upload_id,
                                number,
                                Bytes::from(data),
                                payload_hash,
                            ) => res?,
                        };
                        Ok::<Option<Part>, anyhow::Error>(Some(Part {
                            part_number: number,
                            etag,
                            size: Some(length as u64),
                        }))
                    });
                }
                let Some(part_res) = in_flight.next().await else {
                    break;
                };
                match part_res {
                    Ok(Some(part)) => {
                        let len = part.size.unwrap_or(0);
                        record.parts.push(part);
                        dirty_parts += 1;
                        progress.inc(len);
                        if first_err.is_none()
                            && (dirty_parts >= MANIFEST_SAVE_EVERY_PARTS
                                || last_save.elapsed() >= MANIFEST_SAVE_INTERVAL)
                        {
                            record.parts.sort_by_key(|p| p.part_number);
                            match save_manifest(&manifest_path, record).await {
                                Ok(()) => {
                                    dirty_parts = 0;
                                    last_save = Instant::now();
                                }
                                Err(err) => {
                                    // Cancel in-flight HTTP uploads and drain active
                                    // `spawn_blocking` readers cleanly before returning.
                                    first_err = Some(err);
                                    let _ = abort_tx.send(true);
                                }
                            }
                        }
                    }
                    Ok(None) => {}
                    Err(err) => {
                        if first_err.is_none() {
                            first_err = Some(err);
                            let _ = abort_tx.send(true);
                        }
                    }
                }
            }
            if let Some(err) = first_err {
                if dirty_parts > 0 {
                    record.parts.sort_by_key(|p| p.part_number);
                    // Preserve any already-completed parts without masking the upload failure.
                    let _ = save_manifest(&manifest_path, record).await;
                }
                return Err(err);
            }
            record.parts.sort_by_key(|p| p.part_number);
            record.completing = true;
            save_manifest(&manifest_path, record).await?;
            let etag = self
                .complete_multipart_upload_observed(bucket, key, upload_id, &record.parts)
                .await?;
            tokio::fs::remove_file(&manifest_path)
                .await
                .context("upload completed but resume manifest cleanup failed")?;
            Ok(Some(etag))
        }
        .await;
        drop(shared_source);
        progress.finish_and_clear();
        result
    }

    async fn send_streaming_bytes(
        &self,
        bucket: &str,
        key: &str,
        bytes: Bytes,
        headers: BTreeMap<String, String>,
        progress: ProgressBar,
    ) -> Result<Response> {
        let url = self.url(bucket, Some(key), None)?;
        let signed = sigv4::sign(
            &Method::PUT,
            &url,
            &self.region,
            &self.access_key_id,
            &self.secret_access_key,
            headers,
            sigv4::STREAMING_PAYLOAD_HASH,
            chrono::Utc::now(),
        );
        let seed = signed["authorization"]
            .split("Signature=")
            .nth(1)
            .ok_or_else(|| anyhow!("missing seed signature"))?;
        let timestamp = &signed["x-amz-date"];
        let scope = format!("{}/{}/s3/aws4_request", &timestamp[..8], self.region);
        let signer = sigv4::StreamingSigner::new(&self.secret_access_key, &scope, timestamp, seed)
            .map_err(|error| anyhow!(error))?;
        let total = bytes.len();
        let inner = futures_util::stream::iter((0..total).step_by(64 * 1024).map(move |off| {
            let end = (off + 64 * 1024).min(total);
            Ok::<Bytes, std::io::Error>(bytes.slice(off..end))
        }));
        let stream = AwsChunkedStream {
            inner,
            signer: Some(signer),
            progress,
        };
        let mut request = self.http.request(Method::PUT, url);
        for (name, value) in signed {
            request = request.header(name, value);
        }
        let result = match request.body(Body::wrap_stream(stream)).send().await {
            Ok(response) => self.check_response(response).await,
            Err(error) => Err(error.without_url().into()),
        };
        let mut unknown = false;
        result.map_err(|error| mutation_failure(error, &mut unknown))
    }

    pub async fn get_object(
        &self,
        bucket: &str,
        key: &str,
        range: Option<(u64, u64)>,
    ) -> Result<Response> {
        self.get_object_conditional(bucket, key, range, None, None)
            .await
    }
    pub async fn get_object_conditional(
        &self,
        bucket: &str,
        key: &str,
        range: Option<(u64, u64)>,
        if_match: Option<&str>,
        if_none_match: Option<&str>,
    ) -> Result<Response> {
        let mut headers = self.object_headers(&sha256_hex(b""), if_match, if_none_match)?;
        if let Some((start, end)) = range {
            let size = end
                .checked_sub(start)
                .and_then(|n| n.checked_add(1))
                .ok_or_else(|| anyhow!("invalid range"))?;
            if size > MAX_RANGE_BYTES {
                bail!("explicit ranges are limited to 32 MiB");
            }
            headers.insert("range".into(), format!("bytes={start}-{end}"));
        }
        let response = self
            .send(
                Method::GET,
                self.url(bucket, Some(key), None)?,
                headers,
                None,
                true,
            )
            .await?;
        validate_download(&response, range)?;
        Ok(response)
    }

    async fn get_pinned_range(
        &self,
        bucket: &str,
        key: &str,
        range: (u64, u64),
        pinned_etag: &str,
        expected_total: u64,
        allow_internal_retry: bool,
    ) -> Result<Response> {
        validate_conditions(Some(pinned_etag), None)?;
        let (start, end) = range;
        let size = end
            .checked_sub(start)
            .and_then(|n| n.checked_add(1))
            .ok_or_else(|| anyhow!("invalid range"))?;
        if size > MAX_RANGE_BYTES {
            bail!("explicit ranges are limited to 32 MiB");
        }
        // Build headers directly without `self.if_none_match` so `If-Match`-pinned ranged GETs
        // never conflict with a caller-supplied `If-None-Match` precondition.
        let mut headers = self.headers(&sha256_hex(b""));
        headers.insert("if-match".into(), pinned_etag.to_owned());
        headers.insert("range".into(), format!("bytes={start}-{end}"));
        let response = self
            .send(
                Method::GET,
                self.url(bucket, Some(key), None)?,
                headers,
                None,
                allow_internal_retry,
            )
            .await?;
        validate_download_with_total(&response, Some(range), Some(expected_total))?;
        let resp_etag = response
            .headers()
            .get("etag")
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| anyhow!("range response omitted ETag during parallel download"))?;
        if resp_etag != pinned_etag {
            bail!("object ETag changed during parallel download");
        }
        Ok(response)
    }

    pub async fn get_to_file(
        &self,
        bucket: &str,
        key: &str,
        path: &Path,
        range: Option<(u64, u64)>,
    ) -> Result<u64> {
        let mut response = self.get_object(bucket, key, range).await?;
        let expected = validate_download(&response, range)?;
        let etag = response
            .headers()
            .get("etag")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let ranges_forbidden = response
            .headers()
            .get("accept-ranges")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.eq_ignore_ascii_case("none"));

        if range.is_none() && !ranges_forbidden {
            if let (Some(total_len), Some(pinned_etag)) = (expected, etag.as_deref()) {
                let is_weak_etag = pinned_etag.trim().starts_with("W/");
                if !is_weak_etag
                    && total_len >= PARALLEL_DOWNLOAD_THRESHOLD
                    && total_len <= i64::MAX as u64
                {
                    let probe_start = PARALLEL_DOWNLOAD_CHUNK_BYTES;
                    let probe_end = probe_start
                        .saturating_add(PARALLEL_DOWNLOAD_CHUNK_BYTES - 1)
                        .min(total_len.saturating_sub(1));
                    match self
                        .get_pinned_range(
                            bucket,
                            key,
                            (probe_start, probe_end),
                            pinned_etag,
                            total_len,
                            true,
                        )
                        .await
                    {
                        Ok(probe_resp) => {
                            return self
                                .finish_parallel_download(
                                    bucket,
                                    key,
                                    path,
                                    total_len,
                                    pinned_etag,
                                    response,
                                    (probe_start, probe_end, probe_resp),
                                )
                                .await;
                        }
                        Err(err)
                            if err
                                .downcast_ref::<S3Error>()
                                .is_some_and(|s3| s3.status == StatusCode::PRECONDITION_FAILED) =>
                        {
                            return Err(err);
                        }
                        Err(_) => {
                            // Server declined Range/If-Match or omitted ETag; fall back seamlessly
                            // to the already-open sequential GET stream from byte 0.
                        }
                    }
                }
            }
        }

        let temp =
            tempfile::NamedTempFile::new_in(parent(path)).context("create temporary download")?;
        let mut file = tokio::io::BufWriter::with_capacity(
            256 * 1024,
            tokio::fs::File::from_std(temp.reopen()?),
        );
        let progress = self.progress(expected.unwrap_or(0));
        let result = async {
            let mut count = 0u64;
            let mut hash = blake3::Hasher::new();
            while let Some(chunk) = response.chunk().await? {
                count = count
                    .checked_add(chunk.len() as u64)
                    .ok_or_else(|| anyhow!("download size overflow"))?;
                if expected.is_some_and(|length| count > length) {
                    bail!("download exceeds declared length");
                }
                file.write_all(&chunk).await?;
                hash.update(&chunk);
                progress.inc(chunk.len() as u64);
            }
            if expected.is_some_and(|length| count != length) {
                bail!("download ended before declared length");
            }
            if range.is_none() {
                if let Some(etag) = etag.as_deref().and_then(content_etag) {
                    if !etag.eq_ignore_ascii_case(&hash.finalize().to_hex()) {
                        bail!("download content does not match Pipe BLAKE3 ETag");
                    }
                }
            }
            file.flush().await?;
            file.into_inner().sync_all().await?;
            temp.persist(path)
                .context("atomically replace download destination")?;
            Ok(count)
        }
        .await;
        progress.finish_and_clear();
        result
    }

    #[allow(clippy::too_many_arguments)]
    async fn finish_parallel_download(
        &self,
        bucket: &str,
        key: &str,
        path: &Path,
        total_len: u64,
        pinned_etag: &str,
        mut first_response: Response,
        probe: (u64, u64, Response),
    ) -> Result<u64> {
        let temp =
            tempfile::NamedTempFile::new_in(parent(path)).context("create temporary download")?;
        let shared_file = Arc::new(temp.reopen()?);
        let progress = self.progress(total_len);
        let (abort_tx, abort_rx) = tokio::sync::watch::channel(false);

        let write_slice = |file: Arc<std::fs::File>, offset: u64, data: Vec<u8>| async move {
            tokio::task::spawn_blocking(move || write_all_at_std(&file, &data, offset))
                .await
                .map_err(|e| anyhow!("parallel download write task failed: {e}"))?
        };

        let result = async {
            // Drain chunk 0 (`0..PARALLEL_DOWNLOAD_CHUNK_BYTES`) directly from the already-open
            // initial GET stream while simultaneously draining chunk 1 (`probe`) and fetching all
            // remaining `16 MiB` ranges concurrently pinned by `If-Match: pinned_etag`.
            let chunk0_len = PARALLEL_DOWNLOAD_CHUNK_BYTES.min(total_len) as usize;
            let file_c0 = shared_file.clone();
            let prog_c0 = progress.clone();
            let abort_tx0 = abort_tx.clone();
            let mut abort_rx0 = abort_rx.clone();
            let chunk0_fut = async move {
                let res: Result<()> = async {
                    let mut buf = Vec::with_capacity(chunk0_len);
                    while buf.len() < chunk0_len {
                        let chunk_opt = tokio::select! {
                            biased;
                            _ = abort_rx0.wait_for(|&stopped| stopped) => return Ok(()),
                            r = first_response.chunk() => r?,
                        };
                        let Some(chunk) = chunk_opt else {
                            bail!("download ended before declared length");
                        };
                        let need = chunk0_len - buf.len();
                        let take = chunk.len().min(need);
                        buf.extend_from_slice(&chunk[..take]);
                        prog_c0.inc(take as u64);
                    }
                    drop(first_response);
                    if *abort_rx0.borrow() {
                        return Ok(());
                    }
                    write_slice(file_c0, 0, buf).await
                }
                .await;
                if res.is_err() {
                    let _ = abort_tx0.send(true);
                }
                res
            };

            let (probe_start, probe_end, mut probe_resp) = probe;
            let probe_len = (probe_end - probe_start + 1) as usize;
            let file_c1 = shared_file.clone();
            let prog_c1 = progress.clone();
            let abort_tx1 = abort_tx.clone();
            let mut abort_rx1 = abort_rx.clone();
            let chunk1_fut = async move {
                let res: Result<()> = async {
                    let mut buf = Vec::with_capacity(probe_len);
                    loop {
                        let chunk_opt = tokio::select! {
                            biased;
                            _ = abort_rx1.wait_for(|&stopped| stopped) => return Ok(()),
                            r = probe_resp.chunk() => r?,
                        };
                        let Some(chunk) = chunk_opt else { break };
                        if buf.len().saturating_add(chunk.len()) > probe_len {
                            bail!("download range exceeds declared length");
                        }
                        buf.extend_from_slice(&chunk);
                        prog_c1.inc(chunk.len() as u64);
                    }
                    if buf.len() != probe_len {
                        bail!("download range ended before declared length");
                    }
                    if *abort_rx1.borrow() {
                        return Ok(());
                    }
                    write_slice(file_c1, probe_start, buf).await
                }
                .await;
                if res.is_err() {
                    let _ = abort_tx1.send(true);
                }
                res
            };

            let mut next_start = probe_end.saturating_add(1);
            let mut next_range = || -> Option<(u64, u64)> {
                if next_start >= total_len {
                    return None;
                }
                let start = next_start;
                let end = start
                    .saturating_add(PARALLEL_DOWNLOAD_CHUNK_BYTES - 1)
                    .min(total_len.saturating_sub(1));
                next_start = end.saturating_add(1);
                Some((start, end))
            };

            let mut in_flight = FuturesUnordered::new();
            let prog_rest = progress.clone();
            let abort_tx_rest = abort_tx.clone();
            let abort_rx_rest = abort_rx.clone();
            let rest_fut = async {
                let mut first_err: Option<anyhow::Error> = None;
                loop {
                    while first_err.is_none()
                        && !*abort_rx_rest.borrow()
                        && in_flight.len() < PARALLEL_DOWNLOAD_CONCURRENCY
                    {
                        let Some((start, end)) = next_range() else {
                            break;
                        };
                        let file_c = shared_file.clone();
                        let prog_c = prog_rest.clone();
                        let mut abort_task = abort_rx_rest.clone();
                        let expected_len = (end - start + 1) as usize;
                        in_flight.push(async move {
                            let mut last_err: Option<anyhow::Error> = None;
                            let mut buf_opt: Option<Vec<u8>> = None;
                            for attempt in 0..=MAX_RETRIES {
                                if *abort_task.borrow() {
                                    return Ok(());
                                }
                                let chunk_res: Result<Option<Vec<u8>>> = async {
                                    // Outer loop owns retry + cancellation; pass `false` so
                                    // `self.send` never multiplies retries 4x4 = 16x.
                                    let mut resp = tokio::select! {
                                        biased;
                                        _ = abort_task.wait_for(|&stopped| stopped) => return Ok(None),
                                        r = self.get_pinned_range(
                                            bucket,
                                            key,
                                            (start, end),
                                            pinned_etag,
                                            total_len,
                                            false,
                                        ) => r?,
                                    };
                                    let mut buf = Vec::with_capacity(expected_len);
                                    loop {
                                        let chunk_opt = tokio::select! {
                                            biased;
                                            _ = abort_task.wait_for(|&stopped| stopped) => return Ok(None),
                                            r = resp.chunk() => r?,
                                        };
                                        let Some(chunk) = chunk_opt else { break };
                                        if buf.len().saturating_add(chunk.len()) > expected_len {
                                            bail!("download range exceeds declared length");
                                        }
                                        buf.extend_from_slice(&chunk);
                                    }
                                    if buf.len() != expected_len {
                                        bail!("download range ended before declared length");
                                    }
                                    Ok(Some(buf))
                                }
                                .await;
                                match chunk_res {
                                    Ok(Some(buf)) => {
                                        buf_opt = Some(buf);
                                        break;
                                    }
                                    Ok(None) => return Ok(()),
                                    Err(err) => {
                                        let can_retry = attempt < MAX_RETRIES
                                            && !*abort_task.borrow()
                                            && retryable(&err);
                                        last_err = Some(err);
                                        if can_retry {
                                            tokio::select! {
                                                biased;
                                                _ = abort_task.wait_for(|&stopped| stopped) => return Ok(()),
                                                _ = tokio::time::sleep(backoff(attempt + 1)) => {}
                                            }
                                            continue;
                                        }
                                        break;
                                    }
                                }
                            }
                            let buf = match buf_opt {
                                Some(b) => b,
                                None => {
                                    if *abort_task.borrow() {
                                        return Ok(());
                                    }
                                    return Err(last_err.unwrap_or_else(|| {
                                        anyhow!("parallel download chunk {start}-{end} failed")
                                    }));
                                }
                            };
                            if *abort_task.borrow() {
                                return Ok(());
                            }
                            write_slice(file_c, start, buf).await?;
                            prog_c.inc(expected_len as u64);
                            Ok::<(), anyhow::Error>(())
                        });
                    }
                    let Some(res) = in_flight.next().await else {
                        break;
                    };
                    if let Err(err) = res {
                        if first_err.is_none() {
                            first_err = Some(err);
                            let _ = abort_tx_rest.send(true);
                        }
                    }
                }
                if let Some(err) = first_err {
                    return Err(err);
                }
                Ok::<(), anyhow::Error>(())
            };

            // Join (not try_join!) so all active `spawn_blocking` writes finish before `temp` drops.
            let (r0, r1, r2) = tokio::join!(chunk0_fut, chunk1_fut, rest_fut);
            r0?;
            r1?;
            r2?;
            if *abort_rx.borrow() {
                bail!("parallel download aborted");
            }

            if let Some(expected_b3) = content_etag(pinned_etag).map(str::to_owned) {
                let verify_file = temp.reopen()?;
                let actual = tokio::task::spawn_blocking(move || -> Result<String> {
                    use std::io::Read;
                    let mut f = verify_file;
                    let mut hasher = blake3::Hasher::new();
                    let mut buf = vec![0u8; 1024 * 1024];
                    loop {
                        let n = f.read(&mut buf)?;
                        if n == 0 {
                            break;
                        }
                        hasher.update(&buf[..n]);
                    }
                    Ok(hasher.finalize().to_hex().to_string())
                })
                .await
                .map_err(|e| anyhow!("download BLAKE3 verify task failed: {e}"))??;
                if !expected_b3.eq_ignore_ascii_case(&actual) {
                    bail!("download content does not match Pipe BLAKE3 ETag");
                }
            }

            let sync_file = shared_file.clone();
            tokio::task::spawn_blocking(move || -> Result<()> {
                let actual_len = sync_file.metadata()?.len();
                if actual_len != total_len {
                    bail!(
                        "parallel download size mismatch (expected {total_len}, wrote {actual_len})"
                    );
                }
                sync_file.sync_all()?;
                Ok(())
            })
            .await
            .map_err(|e| anyhow!("download sync task failed: {e}"))??;
            drop(shared_file);
            temp.persist(path)
                .context("atomically replace download destination")?;
            Ok(total_len)
        }
        .await;
        progress.finish_and_clear();
        result
    }

    pub async fn head_object(&self, bucket: &str, key: &str) -> Result<ObjectInfo> {
        self.head_object_conditional(bucket, key, None, None).await
    }
    pub async fn head_object_conditional(
        &self,
        bucket: &str,
        key: &str,
        if_match: Option<&str>,
        if_none_match: Option<&str>,
    ) -> Result<ObjectInfo> {
        let headers = self.object_headers(&sha256_hex(b""), if_match, if_none_match)?;
        let response = self
            .send(
                Method::HEAD,
                self.url(bucket, Some(key), None)?,
                headers,
                None,
                true,
            )
            .await?;
        let header = |name: &str| {
            response
                .headers()
                .get(name)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned)
        };
        Ok(ObjectInfo {
            key: key.into(),
            etag: header("etag"),
            size: header("content-length")
                .map(|v| v.parse())
                .transpose()
                .context("invalid HEAD content length")?,
            content_type: header("content-type"),
            last_modified: header("last-modified"),
        })
    }
    pub async fn delete_object(&self, bucket: &str, key: &str) -> Result<()> {
        self.send(
            Method::DELETE,
            self.url(bucket, Some(key), None)?,
            self.headers(&sha256_hex(b"")),
            None,
            true,
        )
        .await
        .map(|_| ())
    }

    pub async fn create_multipart_upload(
        &self,
        bucket: &str,
        key: &str,
        content_type: Option<&str>,
    ) -> Result<String> {
        let mut headers = self.headers(&sha256_hex(b""));
        if let Some(value) = content_type {
            headers.insert("content-type".into(), value.into());
        }
        let response = self
            .send(
                Method::POST,
                self.url(bucket, Some(key), Some("uploads"))?,
                headers,
                None,
                false,
            )
            .await?;
        let created: Initiated = read_xml(response, "InitiateMultipartUploadResult")
            .await
            .context(MutationUnknown)?;
        if created.upload_id.is_empty() {
            return Err(anyhow!("S3 returned an empty upload ID").context(MutationUnknown));
        }
        Ok(created.upload_id)
    }
    pub async fn upload_part(
        &self,
        bucket: &str,
        key: &str,
        upload_id: &str,
        number: u32,
        data: Bytes,
    ) -> Result<String> {
        let payload_hash = if data.len() >= 256 * 1024 {
            let hash_bytes = data.clone();
            tokio::task::spawn_blocking(move || sha256_hex(&hash_bytes))
                .await
                .map_err(|e| anyhow!("multipart part hash task failed: {e}"))?
        } else {
            sha256_hex(&data)
        };
        self.upload_part_with_hash(bucket, key, upload_id, number, data, payload_hash)
            .await
    }

    async fn upload_part_with_hash(
        &self,
        bucket: &str,
        key: &str,
        upload_id: &str,
        number: u32,
        data: Bytes,
        payload_hash: String,
    ) -> Result<String> {
        if !(1..=MAX_PARTS as u32).contains(&number) {
            bail!("multipart part number must be between 1 and 10000");
        }
        let query = format!("partNumber={number}&{}", upload_query(upload_id)?);
        let response = self
            .send_replayable(
                Method::PUT,
                self.url(bucket, Some(key), Some(&query))?,
                self.headers(&payload_hash),
                data,
            )
            .await?;
        response
            .headers()
            .get("etag")
            .and_then(|v| v.to_str().ok())
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .ok_or_else(|| anyhow!("S3 omitted multipart ETag").context(MutationUnknown))
    }

    pub async fn list_parts(&self, bucket: &str, key: &str, upload_id: &str) -> Result<Vec<Part>> {
        let mut marker = 0;
        let mut parts = Vec::new();
        loop {
            let query = format!("{}&part-number-marker={marker}", upload_query(upload_id)?);
            let response = self
                .send(
                    Method::GET,
                    self.url(bucket, Some(key), Some(&query))?,
                    self.headers(&sha256_hex(b"")),
                    None,
                    true,
                )
                .await?;
            let page: PartPage = read_xml(response, "ListPartsResult").await?;
            let mut last = marker;
            for part in page.parts {
                if part.part_number <= last
                    || part.part_number > MAX_PARTS as u32
                    || part.etag.is_empty()
                {
                    bail!("invalid or unordered multipart part listing");
                }
                last = part.part_number;
                parts.push(Part {
                    part_number: part.part_number,
                    etag: part.etag,
                    size: part.size,
                });
            }
            if parts.len() > MAX_PARTS {
                bail!("multipart part listing exceeds 10000 parts");
            }
            if !page.is_truncated {
                return Ok(parts);
            }
            let next = page
                .next_part_number_marker
                .ok_or_else(|| anyhow!("truncated part listing omitted marker"))?;
            if next != last || next <= marker {
                bail!("multipart part pagination did not advance correctly");
            }
            marker = next;
        }
    }

    pub async fn complete_multipart_upload(
        &self,
        bucket: &str,
        key: &str,
        upload_id: &str,
        parts: &[Part],
    ) -> Result<()> {
        self.complete_multipart_upload_observed(bucket, key, upload_id, parts)
            .await
            .map(|_| ())
    }

    /// Return the final object's ETag from CompleteMultipartUploadResult XML.
    /// Part ETags and later HEAD responses are not receipts for this operation.
    pub async fn complete_multipart_upload_observed(
        &self,
        bucket: &str,
        key: &str,
        upload_id: &str,
        parts: &[Part],
    ) -> Result<String> {
        if parts.is_empty()
            || parts.len() > MAX_PARTS
            || parts.iter().any(|p| {
                p.part_number == 0 || p.part_number > MAX_PARTS as u32 || p.etag.is_empty()
            })
            || parts
                .windows(2)
                .any(|p| p[0].part_number >= p[1].part_number)
        {
            bail!("completion requires 1..=10000 sorted, unique parts with ETags");
        }
        let xml = quick_xml::se::to_string(&Completion {
            parts: parts
                .iter()
                .map(|p| CompletionPart {
                    number: p.part_number,
                    etag: &p.etag,
                })
                .collect(),
        })?;
        if xml.len() > MAX_CONTROL_BYTES {
            bail!("multipart completion XML exceeds size limit");
        }
        let mut headers = self.object_headers(&sha256_hex(xml.as_bytes()), None, None)?;
        headers.insert("content-type".into(), "application/xml".into());
        let url = self.url(bucket, Some(key), Some(&upload_query(upload_id)?))?;
        // Pipe's completion fingerprint includes the ordered parts and conditions.
        // Replay exactly those after transient/ambiguous failures; HEAD is not
        // proof of this completion and must never suppress a precondition error.
        let mut unknown = false;
        for attempt in 0..=MAX_RETRIES {
            let result = async {
                let response = self
                    .send(
                        Method::POST,
                        url.clone(),
                        headers.clone(),
                        Some(Body::from(xml.clone())),
                        false,
                    )
                    .await?;
                let completed: Completed = read_xml(response, "CompleteMultipartUploadResult")
                    .await
                    .context(MutationUnknown)?;
                if completed.etag.is_empty() {
                    return Err(anyhow!("completion omitted ETag").context(MutationUnknown));
                }
                Ok(completed.etag)
            }
            .await
            .map_err(|error| mutation_failure(error, &mut unknown));
            match result {
                Err(error) if attempt < MAX_RETRIES && retryable(&error) => tokio::time::sleep(backoff(attempt + 1)).await,
                result => return result.context("multipart completion was not acknowledged; retry the same part list and conditions"),
            }
        }
        unreachable!()
    }

    pub async fn abort_multipart_upload(
        &self,
        bucket: &str,
        key: &str,
        upload_id: &str,
    ) -> Result<()> {
        self.send(
            Method::DELETE,
            self.url(bucket, Some(key), Some(&upload_query(upload_id)?))?,
            self.headers(&sha256_hex(b"")),
            None,
            true,
        )
        .await
        .map(|_| ())
    }

    pub async fn list_multipart_uploads(&self, bucket: &str) -> Result<ValueList> {
        let mut uploads = Vec::new();
        let mut marker: Option<(String, String)> = None;
        loop {
            let mut query = String::from("uploads");
            if let Some((key, id)) = &marker {
                query.push_str(&format!(
                    "&key-marker={}&upload-id-marker={}",
                    sigv4::encode_query(key),
                    sigv4::encode_query(id)
                ));
            }
            let response = self
                .send(
                    Method::GET,
                    self.url(bucket, None, Some(&query))?,
                    self.headers(&sha256_hex(b"")),
                    None,
                    true,
                )
                .await?;
            let page: UploadPage = read_xml(response, "ListMultipartUploadsResult").await?;
            let mut last = marker.clone();
            for upload in page.uploads {
                let pair = (upload.key.clone(), upload.upload_id.clone());
                if upload.upload_id.is_empty() || last.as_ref().is_some_and(|last| &pair <= last) {
                    bail!("invalid or unordered multipart upload listing");
                }
                last = Some(pair);
                uploads.push(upload);
            }
            if uploads.len() > MAX_LIST_ITEMS {
                bail!("multipart upload listing exceeds client item limit");
            }
            if !page.is_truncated {
                return Ok(ValueList {
                    upload_ids: uploads.iter().map(|u| u.upload_id.clone()).collect(),
                    uploads,
                });
            }
            let next = (
                page.next_key_marker
                    .ok_or_else(|| anyhow!("truncated upload listing omitted key marker"))?,
                page.next_upload_id_marker
                    .ok_or_else(|| anyhow!("truncated upload listing omitted upload ID marker"))?,
            );
            if Some(&next) != last.as_ref()
                || marker.as_ref().is_some_and(|old| &next <= old)
                || next.1.is_empty()
            {
                bail!("multipart upload pagination did not advance correctly");
            }
            marker = Some(next);
        }
    }
}

fn validate_conditions(if_match: Option<&str>, if_none_match: Option<&str>) -> Result<()> {
    for value in [if_match, if_none_match].into_iter().flatten() {
        if value.trim().is_empty() {
            bail!("conditional ETag header cannot be empty");
        }
        reqwest::header::HeaderValue::from_str(value).context("invalid conditional ETag header")?;
    }
    Ok(())
}

fn upload_query(id: &str) -> Result<String> {
    if id.is_empty() {
        bail!("upload ID cannot be empty");
    }
    Ok(format!("uploadId={}", sigv4::encode_query(id)))
}

fn parent(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

struct UploadSource {
    file: Arc<std::fs::File>,
    size: u64,
    content_hash: String,
    part_hashes: Vec<String>,
    /// Immutable in-memory snapshot for `< MULTIPART_THRESHOLD` (< 8 MiB) single-PUT uploads,
    /// avoiding a second disk read and closing the mid-PUT file-mutation TOCTOU window.
    inline_bytes: Option<Bytes>,
}

/// Open and hash an upload source directly in `spawn_blocking` without duplicating multi-GiB
/// files into OS `/tmp`, recording per-part SHA-256 digests so mid-upload source mutations are
/// detected and rejected before any corrupted bytes are uploaded.
async fn open_upload_source(path: &Path) -> Result<UploadSource> {
    let path_owned = path.to_path_buf();
    tokio::task::spawn_blocking(move || -> Result<UploadSource> {
        use sha2::{Digest, Sha256};
        use std::io::Read;
        let mut source = std::fs::File::open(&path_owned)
            .with_context(|| format!("open {}", path_owned.display()))?;
        let initial_meta = source.metadata()?;
        if !initial_meta.is_file() {
            bail!("upload source must be a regular file");
        }
        let max_bytes = MAX_PARTS as u64 * MULTIPART_PART_SIZE as u64;
        if initial_meta.len() > max_bytes {
            bail!("file exceeds client multipart size limit");
        }
        let mut inline_buf = if initial_meta.len() < MULTIPART_THRESHOLD {
            Some(Vec::with_capacity(initial_meta.len() as usize))
        } else {
            None
        };
        let mut hash = blake3::Hasher::new();
        let mut part_hashes = Vec::new();
        let mut part_hasher = Sha256::new();
        let mut part_bytes = 0usize;
        let mut size = 0u64;
        let mut buffer = vec![0u8; 1024 * 1024];
        loop {
            let count = source.read(&mut buffer)?;
            if count == 0 {
                break;
            }
            size = size
                .checked_add(count as u64)
                .ok_or_else(|| anyhow!("file size overflow"))?;
            if size > max_bytes {
                bail!("file exceeds client multipart size limit");
            }
            if let Some(ref mut buf) = inline_buf {
                if size < MULTIPART_THRESHOLD {
                    buf.extend_from_slice(&buffer[..count]);
                } else {
                    inline_buf = None;
                }
            }
            hash.update(&buffer[..count]);
            let mut slice = &buffer[..count];
            while !slice.is_empty() {
                let take = (MULTIPART_PART_SIZE - part_bytes).min(slice.len());
                part_hasher.update(&slice[..take]);
                part_bytes += take;
                slice = &slice[take..];
                if part_bytes == MULTIPART_PART_SIZE {
                    part_hashes.push(hex::encode(part_hasher.finalize_reset()));
                    part_bytes = 0;
                }
            }
        }
        if part_bytes > 0 {
            part_hashes.push(hex::encode(part_hasher.finalize()));
        }
        let final_meta = source.metadata()?;
        if final_meta.len() != size || final_meta.modified().ok() != initial_meta.modified().ok() {
            bail!("upload source changed while hashing");
        }
        Ok(UploadSource {
            file: Arc::new(source),
            size,
            content_hash: hash.finalize().to_hex().to_string(),
            part_hashes,
            inline_bytes: if size < MULTIPART_THRESHOLD {
                inline_buf.map(Bytes::from)
            } else {
                None
            },
        })
    })
    .await
    .map_err(|e| anyhow!("hash upload source task failed: {e}"))?
}

async fn save_manifest(path: &Path, manifest: &ResumeManifest) -> Result<()> {
    let bytes = serde_json::to_vec(manifest)?;
    if bytes.len() > MAX_CONTROL_BYTES {
        bail!("resume manifest exceeds size limit");
    }
    let path_owned = path.to_path_buf();
    tokio::task::spawn_blocking(move || -> Result<()> {
        use std::io::Write;
        let mut temp = tempfile::NamedTempFile::new_in(parent(&path_owned))
            .context("create multipart resume manifest in state directory")?;
        temp.write_all(&bytes)?;
        temp.flush()?;
        temp.as_file().sync_all()?;
        temp.persist(&path_owned)
            .context("atomically save multipart resume manifest")?;
        Ok(())
    })
    .await
    .map_err(|e| anyhow!("save multipart resume manifest task failed: {e}"))?
}

async fn bounded_body(response: Response, limit: usize) -> Result<Vec<u8>> {
    tokio::time::timeout(
        CONTROL_DEADLINE,
        crate::error::bounded_body(response, limit),
    )
    .await
    .context("S3 control response deadline exceeded")?
}

// Validate the document envelope as well as decoding fields. This rejects
// multiple roots, DTDs, and wrong success documents that serde alone may accept.
fn parse_xml<T: DeserializeOwned>(body: &[u8], expected: &str) -> Result<T> {
    let mut reader = quick_xml::Reader::from_reader(body);
    let mut depth = 0usize;
    let mut root = None;
    loop {
        use quick_xml::events::Event;
        match reader
            .read_event()
            .map_err(|_| anyhow!("malformed S3 XML"))?
        {
            Event::Start(event) if depth == 0 => {
                if root.is_some() {
                    bail!("multiple S3 XML roots");
                }
                root = Some(String::from_utf8(event.local_name().as_ref().to_vec())?);
                depth = 1;
            }
            Event::Empty(event) if depth == 0 => {
                if root.is_some() {
                    bail!("multiple S3 XML roots");
                }
                root = Some(String::from_utf8(event.local_name().as_ref().to_vec())?);
            }
            Event::Start(_) => {
                depth += 1;
                if depth > 64 {
                    bail!("S3 XML nesting exceeds limit");
                }
            }
            Event::End(_) => {
                depth = depth
                    .checked_sub(1)
                    .ok_or_else(|| anyhow!("unexpected XML end"))?;
            }
            Event::DocType(_) => bail!("S3 XML DTD is not allowed"),
            Event::Text(text)
                if depth == 0 && !text.as_ref().iter().all(u8::is_ascii_whitespace) =>
            {
                bail!("data outside S3 XML root")
            }
            Event::CData(_) if depth == 0 => bail!("data outside S3 XML root"),
            Event::GeneralRef(_) if depth == 0 => bail!("data outside S3 XML root"),
            Event::Eof => break,
            _ => {}
        }
    }
    if depth != 0 || root.as_deref() != Some(expected) {
        bail!("expected complete {expected} XML document");
    }
    quick_xml::de::from_reader(body).map_err(|_| anyhow!("invalid fields in {expected} XML"))
}

async fn read_xml<T: DeserializeOwned>(response: Response, expected: &str) -> Result<T> {
    let status = response.status();
    let body = bounded_body(response, MAX_CONTROL_BYTES).await?;
    if let Ok(error) = parse_xml::<ErrorXml>(&body, "Error") {
        return Err(s3_error(status, error.code).into());
    }
    parse_xml(&body, expected)
}

fn s3_error(status: StatusCode, code: String) -> S3Error {
    // S3 messages and non-XML bodies can echo submitted credentials or data.
    // Expose recognized protocol codes and locally generated status text only.
    let code = if matches!(
        code.as_str(),
        "AccessDenied"
            | "NoSuchKey"
            | "NoSuchBucket"
            | "NoSuchUpload"
            | "PreconditionFailed"
            | "NotModified"
            | "InvalidRange"
            | "InternalError"
            | "ServiceUnavailable"
            | "SlowDown"
            | "RequestTimeout"
            | "NotImplemented"
            | "InvalidRequest"
            | "MalformedXML"
            | "InvalidPart"
            | "InvalidPartOrder"
            | "EntityTooSmall"
            | "EntityTooLarge"
            | "SignatureDoesNotMatch"
            | "InvalidAccessKeyId"
            | "RequestTimeTooSkewed"
            | "AuthorizationHeaderMalformed"
            | "BucketAlreadyExists"
            | "BucketNotEmpty"
            | "BucketAlreadyOwnedByYou"
            | "OperationAborted"
            | "InvalidArgument"
            | "MissingContentLength"
            | "MethodNotAllowed"
            | "BadDigest"
            | "IncompleteBody"
            | "InvalidBucketName"
            | "InvalidObjectState"
            | "ExpiredToken"
            | "InvalidToken"
    ) {
        code
    } else if status == StatusCode::NOT_IMPLEMENTED {
        "NotImplemented".into()
    } else {
        "HttpError".into()
    };
    let message = if code == "NotImplemented" {
        "S3 operation is not supported by Pipe"
    } else if status.is_success() {
        "S3 operation failed"
    } else {
        status.canonical_reason().unwrap_or("S3 request failed")
    }
    .into();
    S3Error {
        status,
        code,
        message,
    }
}

fn validate_download(response: &Response, range: Option<(u64, u64)>) -> Result<Option<u64>> {
    validate_download_with_total(response, range, None)
}

fn validate_download_with_total(
    response: &Response,
    range: Option<(u64, u64)>,
    expected_total: Option<u64>,
) -> Result<Option<u64>> {
    let length = response
        .headers()
        .get("content-length")
        .map(|v| v.to_str()?.parse::<u64>().map_err(anyhow::Error::from))
        .transpose()?;
    match range {
        None if response.status() != StatusCode::OK => bail!(
            "full object GET returned unexpected status {}",
            response.status()
        ),
        None => Ok(length),
        Some((start, end)) => {
            if response.status() != StatusCode::PARTIAL_CONTENT {
                bail!("server did not honor requested byte range");
            }
            let value = response
                .headers()
                .get("content-range")
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| anyhow!("range response omitted Content-Range"))?;
            let (bounds, total) = value
                .strip_prefix("bytes ")
                .and_then(|s| s.split_once('/'))
                .ok_or_else(|| anyhow!("invalid Content-Range"))?;
            let (first, last) = bounds
                .split_once('-')
                .ok_or_else(|| anyhow!("invalid Content-Range"))?;
            let (first, last, total) = (
                first.parse::<u64>()?,
                last.parse::<u64>()?,
                total.parse::<u64>()?,
            );
            if total == 0
                || expected_total.is_some_and(|exp| total != exp)
                || first != start
                || last != end.min(total - 1)
                || last < first
                || last >= total
            {
                bail!("Content-Range differs from requested range");
            }
            let expected = last - first + 1;
            if length.is_some_and(|length| length != expected) {
                bail!("range response length differs from Content-Range");
            }
            Ok(Some(expected))
        }
    }
}

fn read_exact_at_std(file: &std::fs::File, offset: u64, length: usize) -> Result<Vec<u8>> {
    let mut buf = vec![0u8; length];
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        file.read_exact_at(&mut buf, offset)?;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt;
        let mut dst = buf.as_mut_slice();
        let mut pos = offset;
        while !dst.is_empty() {
            let n = file.seek_read(dst, pos)?;
            if n == 0 {
                bail!("unexpected EOF reading multipart part");
            }
            dst = &mut dst[n..];
            pos += n as u64;
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        use std::io::{Read, Seek, SeekFrom};
        let mut f = file.try_clone()?;
        f.seek(SeekFrom::Start(offset))?;
        f.read_exact(&mut buf)?;
    }
    Ok(buf)
}

fn write_all_at_std(file: &std::fs::File, mut data: &[u8], mut offset: u64) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        let _ = (&mut data, &mut offset);
        file.write_all_at(data, offset)?;
        Ok(())
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt;
        while !data.is_empty() {
            let n = file.seek_write(data, offset)?;
            if n == 0 {
                bail!("short write to parallel download file");
            }
            data = &data[n..];
            offset += n as u64;
        }
        Ok(())
    }
    #[cfg(not(any(unix, windows)))]
    {
        use std::io::{Seek, SeekFrom, Write};
        let mut f = file.try_clone()?;
        f.seek(SeekFrom::Start(offset))?;
        f.write_all(data)?;
        Ok(())
    }
}

fn content_etag(value: &str) -> Option<&str> {
    let value = value
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(value);
    (value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())).then_some(value)
}

fn retryable(error: &anyhow::Error) -> bool {
    if let Some(error) = error.downcast_ref::<S3Error>() {
        return error.is_retryable();
    }
    if error
        .downcast_ref::<tokio::time::error::Elapsed>()
        .is_some()
    {
        return true;
    }
    error
        .downcast_ref::<reqwest::Error>()
        .is_some_and(|e| e.is_connect() || e.is_timeout() || e.is_body() || e.is_request())
}

fn backoff(attempt: usize) -> Duration {
    Duration::from_millis(100 * (1u64 << attempt.min(6)))
}

struct AwsChunkedStream<S> {
    inner: S,
    signer: Option<sigv4::StreamingSigner>,
    progress: ProgressBar,
}

impl<S: Stream<Item = Result<Bytes, std::io::Error>> + Unpin> Stream for AwsChunkedStream<S> {
    type Item = Result<Bytes, std::io::Error>;
    fn poll_next(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<Option<Self::Item>> {
        if self.signer.is_none() {
            return Poll::Ready(None);
        }
        loop {
            match Pin::new(&mut self.inner).poll_next(cx) {
                Poll::Ready(Some(Ok(data))) if data.is_empty() => continue,
                Poll::Ready(Some(Ok(data))) => {
                    self.progress.inc(data.len() as u64);
                    return Poll::Ready(Some(Ok(Bytes::from(
                        self.signer.as_mut().unwrap().chunk(&data),
                    ))));
                }
                Poll::Ready(Some(Err(error))) => {
                    self.signer.take();
                    return Poll::Ready(Some(Err(error)));
                }
                Poll::Ready(None) => {
                    return Poll::Ready(Some(Ok(Bytes::from(
                        self.signer.take().unwrap().final_chunk(),
                    ))))
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

#[cfg(test)]
#[path = "s3_contract_tests.rs"]
mod contract_tests;

#[cfg(test)]
#[path = "s3_error_tests.rs"]
mod error_tests;

#[cfg(test)]
mod receipt_tests {
    use super::*;
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };
    use wiremock::{
        matchers::{method, query_param},
        Mock, MockServer, Request, ResponseTemplate,
    };

    fn client(server: &MockServer) -> S3Client {
        let mut profile = Profile::new("https://control.example");
        profile.s3_endpoint = Some(server.uri());
        S3Client::new(&profile, "AKID".into(), "secret".into()).unwrap()
    }

    #[tokio::test]
    async fn endpoint_identity_scopes_endpoint_account_and_region_only() {
        let server = MockServer::start().await;
        let client = client(&server);
        let identity = client.endpoint_identity();
        assert_eq!(identity.len(), 64);
        assert_eq!(
            identity,
            client
                .clone()
                .with_progress(true)
                .with_conditions(None, Some("*".into()))
                .unwrap()
                .endpoint_identity()
        );
        let mut other = client.clone();
        other.secret_access_key = zeroize::Zeroizing::new("rotated-secret".into());
        assert_eq!(identity, other.endpoint_identity());
        other = client.clone();
        other.region = "us-west-2".into();
        assert_ne!(identity, other.endpoint_identity());
        other = client.clone();
        other.access_key_id = "OTHER".into();
        assert_ne!(identity, other.endpoint_identity());
        other = client.clone();
        other.endpoint = Url::parse("https://another.example").unwrap();
        assert_ne!(identity, other.endpoint_identity());
    }

    #[tokio::test]
    async fn single_put_receipt_is_the_write_header_without_readback() {
        for (status, etag) in [
            (200, Some("\"written-version\"")),
            (200, None),
            (412, Some("\"unrelated-version\"")),
        ] {
            let server = MockServer::start().await;
            let mut response = ResponseTemplate::new(status);
            if let Some(etag) = etag {
                response = response.insert_header("etag", etag);
            }
            Mock::given(method("PUT"))
                .respond_with(response)
                .expect(1)
                .mount(&server)
                .await;
            let dir = tempfile::tempdir().unwrap();
            let input = dir.path().join("input");
            tokio::fs::write(&input, b"contents").await.unwrap();
            let result = client(&server)
                .put_file_observed("bucket", "key", &input, None)
                .await;
            if status == 200 {
                assert_eq!(result.unwrap().as_deref(), etag);
            } else {
                assert_eq!(
                    result
                        .unwrap_err()
                        .downcast_ref::<S3Error>()
                        .unwrap()
                        .status,
                    StatusCode::PRECONDITION_FAILED
                );
            }
            let requests = server.received_requests().await.unwrap();
            assert_eq!(requests.len(), 1);
            assert_eq!(requests[0].method, "PUT");
        }
    }

    #[tokio::test]
    async fn multipart_receipt_comes_from_completion_including_persisted_replay() {
        // Exercise fresh success and an unacknowledged completion resumed later.
        for fail_first_completion in [false, true] {
            let server = MockServer::start().await;
            Mock::given(method("POST")).and(query_param("uploads", ""))
                .respond_with(ResponseTemplate::new(200).set_body_string("<InitiateMultipartUploadResult><UploadId>id</UploadId></InitiateMultipartUploadResult>"))
                .expect(1).mount(&server).await;
            Mock::given(method("PUT"))
                .and(query_param("uploadId", "id"))
                .respond_with(ResponseTemplate::new(200).insert_header("etag", "\"part-version\""))
                .expect(1)
                .mount(&server)
                .await;
            let attempts = Arc::new(AtomicUsize::new(0));
            let count = attempts.clone();
            Mock::given(method("POST")).and(query_param("uploadId", "id"))
                .respond_with(move |_: &Request| {
                    let attempt = count.fetch_add(1, Ordering::SeqCst);
                    if fail_first_completion && attempt <= MAX_RETRIES {
                        ResponseTemplate::new(503).set_body_string("<Error><Code>ServiceUnavailable</Code></Error>")
                    } else {
                        ResponseTemplate::new(200).insert_header("etag", "\"not-the-XML-receipt\"")
                            .set_body_string("<CompleteMultipartUploadResult><ETag>&quot;final&amp;version&quot;</ETag></CompleteMultipartUploadResult>")
                    }
                }).mount(&server).await;
            let dir = tempfile::tempdir().unwrap();
            let input = dir.path().join("input");
            tokio::fs::write(&input, vec![b'x'; MULTIPART_PART_SIZE])
                .await
                .unwrap();
            let client = client(&server).with_state_directory(dir.path().join("state"));
            let mut result = client
                .put_file_observed("bucket", "key", &input, None)
                .await;
            if fail_first_completion {
                assert!(result.is_err());
                result = client
                    .put_file_resumable_observed("bucket", "key", &input, None, Some("id"))
                    .await;
            }
            assert_eq!(result.unwrap().as_deref(), Some("\"final&version\""));
            let requests = server.received_requests().await.unwrap();
            assert!(requests
                .iter()
                .all(|r| r.method == "PUT" || r.method == "POST"));
            assert_eq!(
                attempts.load(Ordering::SeqCst),
                if fail_first_completion {
                    MAX_RETRIES + 2
                } else {
                    1
                }
            );
            assert_eq!(
                std::fs::read_dir(dir.path().join("state")).unwrap().count(),
                0
            );
        }
    }

    #[tokio::test]
    async fn multipart_uploads_parts_concurrently_and_completes_in_part_order() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let active_puts = Arc::new(AtomicUsize::new(0));
        let peak_puts = Arc::new(AtomicUsize::new(0));
        let complete_xml = Arc::new(tokio::sync::Mutex::new(String::new()));
        let active_bg = active_puts.clone();
        let peak_bg = peak_puts.clone();
        let complete_bg = complete_xml.clone();
        let reached_peak = Arc::new(tokio::sync::Notify::new());
        let reached_peak_bg = reached_peak.clone();
        let srv = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let active_c = active_bg.clone();
                let peak_c = peak_bg.clone();
                let complete_c = complete_bg.clone();
                let reached_c = reached_peak_bg.clone();
                tokio::spawn(async move {
                    let mut hdr = Vec::new();
                    let mut b = [0u8; 1];
                    while !hdr.ends_with(b"\r\n\r\n") && hdr.len() < 16384 {
                        if sock.read_exact(&mut b).await.is_err() {
                            return;
                        }
                        hdr.push(b[0]);
                    }
                    let hdr_str = String::from_utf8_lossy(&hdr);
                    let mut req_parts = hdr_str.lines().next().unwrap_or("").split_whitespace();
                    let method_str = req_parts.next().unwrap_or("");
                    let target = req_parts.next().unwrap_or("");
                    let content_len: usize = hdr_str
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    if method_str == "PUT" {
                        let part_num: u32 = target
                            .split('?')
                            .nth(1)
                            .unwrap_or("")
                            .split('&')
                            .find_map(|kv| kv.strip_prefix("partNumber="))
                            .and_then(|v| v.parse().ok())
                            .unwrap_or(0);
                        let cur = active_c.fetch_add(1, Ordering::SeqCst) + 1;
                        let prev_peak = peak_c.fetch_max(cur, Ordering::SeqCst);
                        if cur >= 3 && prev_peak < 3 {
                            reached_c.notify_waiters();
                        }
                        let mut rem = content_len;
                        let mut sink = vec![0u8; 64 * 1024];
                        while rem > 0 {
                            let n = rem.min(sink.len());
                            match sock.read(&mut sink[..n]).await {
                                Ok(0) | Err(_) => break,
                                Ok(r) => rem -= r,
                            }
                        }
                        // Hold PUT handlers open until 3 concurrent PUTs overlap (up to 5s),
                        // eliminating timing flakes on busy CI runners while still failing if
                        // the uploader does not issue >= 3 concurrent part PUTs.
                        if peak_c.load(Ordering::SeqCst) < 3 {
                            let notified = reached_c.notified();
                            if peak_c.load(Ordering::SeqCst) < 3 {
                                let _ =
                                    tokio::time::timeout(Duration::from_secs(5), notified).await;
                            }
                        }
                        active_c.fetch_sub(1, Ordering::SeqCst);
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nETag: \"p-{part_num}\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    } else if method_str == "POST" && target.contains("uploads") {
                        let body = "<InitiateMultipartUploadResult><UploadId>up-1</UploadId></InitiateMultipartUploadResult>";
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    } else if method_str == "POST" && target.contains("uploadId=up-1") {
                        let mut body_bytes = vec![0u8; content_len];
                        let _ = sock.read_exact(&mut body_bytes).await;
                        *complete_c.lock().await =
                            String::from_utf8_lossy(&body_bytes).into_owned();
                        let body = "<CompleteMultipartUploadResult><ETag>\"final-etag\"</ETag></CompleteMultipartUploadResult>";
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    }
                });
            }
        });

        let mut profile = Profile::new("https://control.example");
        profile.s3_endpoint = Some(format!("http://{addr}"));
        let dir = tempfile::tempdir().unwrap();
        let input = dir.path().join("model.bin");
        // 3 * 8 MiB + 1 KiB = 4 multipart parts
        let total = MULTIPART_PART_SIZE * 3 + 1024;
        {
            let f = std::fs::File::create(&input).unwrap();
            f.set_len(total as u64).unwrap();
        }
        let s3 = S3Client::new(&profile, "AKID".into(), "secret".into())
            .unwrap()
            .with_state_directory(dir.path().join("state"));
        let etag = s3
            .put_file_observed("bucket", "model.bin", &input, None)
            .await
            .unwrap();
        srv.abort();
        assert_eq!(etag.as_deref(), Some("\"final-etag\""));
        assert!(
            peak_puts.load(Ordering::SeqCst) >= 3,
            "expected >=3 concurrent S3 multipart PUTs, saw peak {}",
            peak_puts.load(Ordering::SeqCst)
        );
        let xml_body = complete_xml.lock().await;
        let idx1 = xml_body.find("<PartNumber>1</PartNumber>").unwrap();
        let idx2 = xml_body.find("<PartNumber>2</PartNumber>").unwrap();
        let idx3 = xml_body.find("<PartNumber>3</PartNumber>").unwrap();
        let idx4 = xml_body.find("<PartNumber>4</PartNumber>").unwrap();
        assert!(idx1 < idx2 && idx2 < idx3 && idx3 < idx4);
    }

    #[tokio::test]
    async fn large_get_to_file_uses_parallel_ranged_gets_and_verifies_blake3() {
        // 64 MiB payload -> 4 x 16 MiB ranges (chunk 0 via initial GET + chunks 1..=3 via concurrent Range GETs).
        let total_len: usize = 64 * 1024 * 1024;
        let payload = Arc::new(
            (0..total_len)
                .map(|i| ((i.wrapping_mul(31) ^ (i >> 9)) & 0xFF) as u8)
                .collect::<Vec<u8>>(),
        );
        let b3_etag = Arc::new(format!("\"{}\"", blake3::hash(&payload).to_hex()));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let active_ranges = Arc::new(AtomicUsize::new(0));
        let peak_ranges = Arc::new(AtomicUsize::new(0));
        let payload_bg = payload.clone();
        let etag_bg = b3_etag.clone();
        let active_bg = active_ranges.clone();
        let peak_bg = peak_ranges.clone();

        let srv = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let data_c = payload_bg.clone();
                let etag_c = etag_bg.clone();
                let active_c = active_bg.clone();
                let peak_c = peak_bg.clone();
                tokio::spawn(async move {
                    let mut hdr = Vec::new();
                    let mut b = [0u8; 1];
                    while !hdr.ends_with(b"\r\n\r\n") && hdr.len() < 16384 {
                        if sock.read_exact(&mut b).await.is_err() {
                            return;
                        }
                        hdr.push(b[0]);
                    }
                    let hdr_str = String::from_utf8_lossy(&hdr);
                    let range_hdr = hdr_str.lines().find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("range").then(|| v.trim().to_owned())
                    });
                    if let Some(rh) = range_hdr {
                        let bounds = rh.strip_prefix("bytes=").unwrap();
                        let (s, e) = bounds.split_once('-').unwrap();
                        let start: usize = s.parse().unwrap();
                        let end: usize = e.parse().unwrap();
                        let cur = active_c.fetch_add(1, Ordering::SeqCst) + 1;
                        peak_c.fetch_max(cur, Ordering::SeqCst);
                        tokio::time::sleep(Duration::from_millis(60)).await;
                        let slice = &data_c[start..=end];
                        let resp_hdr = format!(
                            "HTTP/1.1 206 Partial Content\r\nETag: {etag_c}\r\nAccept-Ranges: bytes\r\nContent-Range: bytes {start}-{end}/{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            data_c.len(),
                            slice.len()
                        );
                        let _ = sock.write_all(resp_hdr.as_bytes()).await;
                        let _ = sock.write_all(slice).await;
                        active_c.fetch_sub(1, Ordering::SeqCst);
                    } else {
                        let resp_hdr = format!(
                            "HTTP/1.1 200 OK\r\nETag: {etag_c}\r\nAccept-Ranges: bytes\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            data_c.len()
                        );
                        let _ = sock.write_all(resp_hdr.as_bytes()).await;
                        // Write in 256 KiB chunks so client can drop cleanly after chunk 0.
                        for ch in data_c.chunks(256 * 1024) {
                            if sock.write_all(ch).await.is_err() {
                                break;
                            }
                        }
                    }
                });
            }
        });

        let mut profile = Profile::new("https://control.example");
        profile.s3_endpoint = Some(format!("http://{addr}"));
        let dir = tempfile::tempdir().unwrap();
        let out_path = dir.path().join("downloaded.bin");
        let s3 = S3Client::new(&profile, "AKID".into(), "secret".into()).unwrap();
        let n = s3
            .get_to_file("bucket", "model.bin", &out_path, None)
            .await
            .unwrap();
        srv.abort();
        assert_eq!(n, total_len as u64);
        assert!(
            peak_ranges.load(Ordering::SeqCst) >= 2,
            "expected concurrent Range GETs, saw peak {}",
            peak_ranges.load(Ordering::SeqCst)
        );
        assert_eq!(std::fs::read(&out_path).unwrap(), *payload);
    }
}
