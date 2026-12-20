//! Customer model registry: the same private workspace as the Models dashboard.
use crate::{auth::ControlClient, error::ApiError, output};
use anyhow::{anyhow, bail, ensure, Context, Result};
use clap::{Args, Subcommand};
use futures_util::{stream, StreamExt, TryStreamExt};
use reqwest::redirect::Policy;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fs::{self, OpenOptions},
    io::Read,
    path::{Component, Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::Semaphore;
use uuid::Uuid;
use walkdir::WalkDir;

const PART_BYTES: u64 = 32 * 1024 * 1024;
const MAX_FILE_BYTES: u64 = PART_BYTES * 10_000;
const MAX_FILES: usize = 2048;
const MAX_CARD_BYTES: usize = 128 * 1024;
const DEFAULT_UPLOAD_PART_CONCURRENCY: usize = 6;
const MAX_UPLOAD_PART_CONCURRENCY: usize = 16;
const PART_UPLOAD_MAX_ATTEMPTS: usize = 3;

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// List models in the signed-in personal or team workspace.
    List {
        #[arg(long)]
        q: Option<String>,
        #[arg(long)]
        after: Option<Uuid>,
        #[arg(long, default_value_t = 30)]
        limit: u32,
    },
    /// Inspect one workspace model, including unpublished revisions.
    Get {
        model: Uuid,
        #[arg(long)]
        revision: Option<String>,
    },
    /// Upload a model directory into the workspace. It appears under Your models immediately.
    Upload(Box<Upload>),
    /// Pull a public open-weight model over Pipe BitTorrent P2P + WebSeed fallback (no login required).
    Pull(Box<crate::bt::PullArgs>),
    /// Queue verification for a sealed revision.
    Verify { model: Uuid, revision: Uuid },
    /// Point a tag at a verified revision. `latest` becomes the workspace's published revision.
    Publish {
        model: Uuid,
        revision: Uuid,
        #[arg(long, default_value = "latest")]
        tag: String,
    },
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
struct ModelFile {
    path: String,
    size_bytes: u64,
    sha256: String,
}

#[derive(Serialize)]
struct Hardware {
    memory_gib: Option<u32>,
    quantization: Option<String>,
    context_length: Option<u32>,
    concurrency: Option<u32>,
    runtime: Option<String>,
    notes: String,
}

#[derive(Serialize, Deserialize)]
struct Journal {
    model_request_id: Uuid,
    revision_request_id: Uuid,
    fingerprint: String,
    create_fingerprint: String,
}

pub async fn run(client: &ControlClient, command: Commands, json_output: bool) -> Result<()> {
    client.require_login()?;
    match command {
        Commands::List { q, after, limit } => {
            ensure!((1..=100).contains(&limit), "limit must be 1–100");
            output::print(
                &page(client, q.as_deref(), after, limit).await?,
                json_output,
            )
        }
        Commands::Get { model, revision } => {
            let mut path = format!("/v1/customer/models/{model}");
            if let Some(revision) = revision {
                ensure!(
                    revision.len() <= 80
                        && revision
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b)),
                    "revision must be a UUID or tag"
                );
                path.push_str(&format!("?revision={revision}"));
            }
            output::print(&client.get(&path).await?, json_output)
        }
        Commands::Upload(request) => {
            client.authorize_model_writes(false).await?;
            output::print(&upload(client, *request).await?, json_output)
        }
        Commands::Pull(args) => {
            crate::bt::run_pull(
                *args,
                client.profile.control_api_url.clone(),
                None,
                None,
                json_output,
            )
            .await
        }
        Commands::Verify { model, revision } => {
            client.authorize_model_writes(false).await?;
            output::print(&verify(client, model, revision).await?, json_output)
        }
        Commands::Publish {
            model,
            revision,
            tag,
        } => {
            client.authorize_model_writes(false).await?;
            output::print(&publish(client, model, revision, &tag).await?, json_output)
        }
    }
}

#[derive(Args, Debug)]
pub struct Upload {
    /// Model directory, or one `.gguf` file. An MLX directory contains config.json, tokenizer files, and safetensors or .npz/.npy weights.
    path: PathBuf,
    /// Label a safetensors directory as MLX. Inferred for .npz/.npy weights and for MLX quantization in config.json.
    #[arg(long)]
    mlx: bool,
    #[arg(long)]
    namespace: String,
    #[arg(long)]
    name: String,
    #[arg(long)]
    license: String,
    /// Linked infrastructure billing identity from `pipe account identities`.
    /// Required only when this namespace and name do not already exist.
    #[arg(long)]
    wallet: Option<String>,
    #[arg(long)]
    organization: Option<String>,
    #[arg(long, default_value = "")]
    description: String,
    #[arg(long, default_value = "text-generation")]
    task: String,
    #[arg(long, default_value = "")]
    architecture: String,
    #[arg(long)]
    parameters_billions: Option<f64>,
    #[arg(long, default_value = "")]
    quantization: String,
    #[arg(long)]
    runtime: Option<String>,
    #[arg(long)]
    memory_gib: Option<u32>,
    #[arg(long)]
    context_length: Option<u32>,
    #[arg(long)]
    concurrency: Option<u32>,
    #[arg(long, default_value = "")]
    notes: String,
    /// Read the model card from this file (maximum 128 KiB).
    #[arg(long)]
    card: Option<PathBuf>,
    /// Add a revision to this model instead of looking it up by namespace and name.
    #[arg(long)]
    model_id: Option<Uuid>,
    /// Stable create id. Reuse it to retry the same new model after a lost response.
    #[arg(long)]
    request_id: Option<Uuid>,
    /// Stable revision id. Reuse it to resume the same file set.
    #[arg(long)]
    revision_id: Option<Uuid>,
    #[arg(long)]
    base_model: Option<Uuid>,
    #[arg(long, requires = "base_model")]
    base_revision: Option<Uuid>,
    #[arg(long, requires = "base_revision")]
    base_manifest: Option<String>,
    /// Poll until the worker reports the revision verified or failed.
    #[arg(long)]
    wait: bool,
    /// Publish the revision after verification. This waits for verification.
    #[arg(long)]
    publish: bool,
    /// Mark a new model as public open-weight so every published tag automatically joins the Pipe BitTorrent swarm.
    /// Immutable once created; cannot be applied to an existing private model.
    #[arg(long)]
    public: bool,
    #[arg(long, default_value = "latest")]
    tag: String,
    /// Seconds to wait when `--wait` or `--publish` is set.
    #[arg(long, default_value_t = 600)]
    timeout: u64,
    /// Concurrent 32 MiB part uploads (1–16, default 6).
    #[arg(
        long,
        value_parser = clap::value_parser!(u16).range(1..=16)
    )]
    upload_concurrency: Option<u16>,
}

async fn upload(client: &ControlClient, request: Upload) -> Result<Value> {
    validate_slug(&request.namespace, "namespace")?;
    validate_slug(&request.name, "name")?;
    ensure!(
        !["pipe", "pipenetwork", "admin", "api", "models", "swarm"]
            .contains(&request.namespace.as_str()),
        "this namespace is reserved"
    );
    ensure!(
        !request.license.is_empty() && request.license.len() <= 256,
        "a license of at most 256 characters is required"
    );
    ensure!(request.description.len() <= 4096, "description is too long");
    validate_tag(&request.tag)?;
    let hardware = hardware(&request)?;
    let card = match &request.card {
        Some(path) => {
            use std::io::Read;
            let file = fs::File::open(path).with_context(|| format!("read {}", path.display()))?;
            let mut bytes = Vec::new();
            file.take((MAX_CARD_BYTES + 1) as u64)
                .read_to_end(&mut bytes)
                .with_context(|| format!("read {}", path.display()))?;
            ensure!(bytes.len() <= MAX_CARD_BYTES, "model card exceeds 128 KiB");
            String::from_utf8(bytes).context("model card must be UTF-8")?
        }
        None => String::new(),
    };
    let base = match (
        request.base_model,
        request.base_revision,
        request.base_manifest.as_deref(),
    ) {
        (Some(model_id), Some(revision_id), Some(manifest)) => {
            ensure!(
                manifest.len() == 64 && manifest.bytes().all(|b| b.is_ascii_hexdigit()),
                "base manifest must be a SHA-256 hex digest"
            );
            Some(
                json!({"model_id": model_id, "revision_id": revision_id, "manifest_sha256": manifest.to_ascii_lowercase()}),
            )
        }
        (None, None, None) => None,
        _ => bail!("an adapter base needs --base-model, --base-revision, and --base-manifest"),
    };

    let is_single_file = request.path.is_file();
    let (paths, skipped_hidden) = collect(&request.path)?;
    let mlx = request.mlx || mlx_package(&paths);
    let upload_concurrency = request
        .upload_concurrency
        .map(usize::from)
        .unwrap_or(DEFAULT_UPLOAD_PART_CONCURRENCY)
        .clamp(1, MAX_UPLOAD_PART_CONCURRENCY);
    let hash_concurrency = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .clamp(1, 8);
    let progress = client.progress;
    let hashed_files: Vec<HashedFile> = stream::iter(paths.iter().cloned())
        .map(|(path, local, _)| async move {
            if progress {
                eprintln!("Hashing {path}");
            }
            let lp = local.clone();
            let (actual_size, sha256, dev_ino) =
                tokio::task::spawn_blocking(move || hash_file_nofollow(&lp))
                    .await
                    .map_err(|e| anyhow!("hash task failed: {e}"))??;
            if is_single_file {
                ensure!(
                    actual_size > 0 && actual_size <= MAX_FILE_BYTES,
                    "GGUF file is empty or too large"
                );
            }
            Ok::<_, anyhow::Error>((
                ModelFile {
                    path,
                    size_bytes: actual_size,
                    sha256,
                },
                local,
                dev_ino,
            ))
        })
        .buffered(hash_concurrency)
        .try_collect()
        .await?;
    let files: Vec<ModelFile> = hashed_files.iter().map(|(f, _, _)| f.clone()).collect();
    check_package(&files, base.is_some(), mlx)?;
    let formats = formats_of(&files, mlx);
    let runtimes = match &request.runtime {
        Some(runtime) => vec![runtime.clone()],
        None if mlx => vec!["mlx".into()],
        None => Vec::new(),
    };
    let visibility = if request.public { "public" } else { "private" };
    let base_revision_fingerprint = hex::encode(Sha256::digest(serde_json::to_vec(&json!({
        "files": files,
        "card": card,
        "hardware": hardware,
        "base": base,
    }))?));
    let create_fingerprint = hex::encode(Sha256::digest(serde_json::to_vec(&json!({
        "namespace": request.namespace,
        "name": request.name,
        "visibility": visibility,
        "license": request.license,
        "wallet": request.wallet,
        "organization": request.organization,
        "description": request.description,
        "task": request.task,
        "architecture": request.architecture,
        "parameters_billions": request.parameters_billions,
        "formats": formats,
        "quantization": request.quantization,
        "runtimes": runtimes,
    }))?));

    let first = page(
        client,
        Some(&format!("{}/{}", request.namespace, request.name)),
        None,
        100,
    )
    .await?;
    if first["available"] == false {
        bail!("Models are not enabled on this control plane");
    }
    let mut model_id = request
        .model_id
        .or(find_in(&first, &request.namespace, &request.name));
    if model_id.is_none() && !first["next_cursor"].is_null() {
        model_id = find_model(
            client,
            &request.namespace,
            &request.name,
            first["next_cursor"].clone(),
        )
        .await?;
    }
    if request.public {
        if let Some(existing_id) = model_id {
            let existing_vis = if let Some(v) = find_visibility_in(&first, existing_id) {
                v.to_owned()
            } else {
                let model_info = client
                    .get(&format!("/v1/customer/models/{existing_id}"))
                    .await?;
                model_info["visibility"]
                    .as_str()
                    .ok_or_else(|| {
                        anyhow!("model visibility was missing from the registry response")
                    })?
                    .to_owned()
            };
            ensure!(
                existing_vis == "public",
                "cannot pass --public for an existing private model; visibility is set at creation time"
            );
        }
        return upload_public_p2p(
            client,
            &request,
            &formats,
            &runtimes,
            &card,
            &hardware,
            skipped_hidden,
        )
        .await;
    }

    let journal_key = journal_key(
        &request.namespace,
        &request.name,
        &fs::canonicalize(&request.path).unwrap_or_else(|_| request.path.clone()),
    );
    let mut journal = load_journal(client, &journal_key)?;
    let mut creating = model_id.is_none();
    if creating {
        let wallet = request
            .wallet
            .clone()
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                anyhow!(
                    "pass --wallet with a linked infrastructure billing identity (`pipe account identities`) to create {namespace}/{name}",
                    namespace = request.namespace,
                    name = request.name
                )
            })?;
        let request_id = if let Some(id) = request.request_id {
            id
        } else if journal
            .as_ref()
            .is_some_and(|item| item.create_fingerprint == create_fingerprint)
        {
            journal.as_ref().unwrap().model_request_id
        } else {
            Uuid::new_v4()
        };
        let revision_request_id = revision_id_for(&request, &journal, &base_revision_fingerprint);
        journal = Some(Journal {
            model_request_id: request_id,
            revision_request_id,
            fingerprint: base_revision_fingerprint.clone(),
            create_fingerprint: create_fingerprint.clone(),
        });
        save_journal(client, &journal_key, journal.as_ref().unwrap())?;
        match client
            .post(
                "/v1/customer/models",
                json!({
                    "request_id": request_id,
                    "namespace": request.namespace,
                    "name": request.name,
                    "visibility": visibility,
                    "wallet": wallet,
                    "organization_id": request.organization,
                    "description": request.description,
                    "license": request.license,
                    "task": request.task,
                    "architecture": request.architecture,
                    "parameters_billions": request.parameters_billions,
                    "formats": formats,
                    "quantization": request.quantization,
                    "runtimes": runtimes,
                }),
            )
            .await
        {
            Ok(created) => {
                model_id = created["id"]
                    .as_str()
                    .and_then(|value| Uuid::parse_str(value).ok());
            }
            Err(error) if api_code(&error) == Some("model_exists") => {
                creating = false;
                model_id = find_existing(client, &request.namespace, &request.name).await?;
                if model_id.is_none() {
                    return Err(error);
                }
            }
            Err(error) => return Err(error),
        }
    }
    let model_id =
        model_id.ok_or_else(|| anyhow!("the model id was missing from the registry response"))?;
    let effective_visibility = if creating {
        visibility.to_owned()
    } else if let Some(v) = find_visibility_in(&first, model_id) {
        v.to_owned()
    } else {
        // Fetch model directly when `--model-id` was supplied or the model lies beyond page 1.
        // Propagate transient control-plane errors rather than defaulting to "private" and falsely
        // rejecting `--public` uploads.
        let model_info = client
            .get(&format!("/v1/customer/models/{model_id}"))
            .await?;
        model_info["visibility"]
            .as_str()
            .ok_or_else(|| anyhow!("model visibility was missing from the registry response"))?
            .to_owned()
    };
    if !creating && request.public {
        ensure!(
            effective_visibility == "public",
            "cannot pass --public for an existing private model; visibility is set at creation time"
        );
    }
    let fingerprint = hex::encode(Sha256::digest(serde_json::to_vec(&json!({
        "model_id": model_id,
        "files": files,
        "card": card,
        "hardware": hardware,
        "base": base,
    }))?));
    let revision_request_id = revision_id_for(&request, &journal, &fingerprint);
    let stored = Journal {
        model_request_id: journal
            .as_ref()
            .map(|item| item.model_request_id)
            .unwrap_or(model_id),
        revision_request_id,
        fingerprint,
        create_fingerprint,
    };
    save_journal(client, &journal_key, &stored)?;

    let created = client
        .post(
            &format!("/v1/customer/models/{model_id}/revisions"),
            json!({
                "request_id": revision_request_id,
                "files": files,
                "card": card,
                "hardware": hardware,
                "base": base,
            }),
        )
        .await?;
    let revision = created["revision_id"]
        .as_str()
        .and_then(|value| Uuid::parse_str(value).ok())
        .unwrap_or(revision_request_id);
    let allow_loopback = is_loopback_url(&client.profile.control_api_url);
    let transfer = transfer_client(allow_loopback)?;
    let part_sem = Arc::new(Semaphore::new(upload_concurrency));
    stream::iter(hashed_files)
        .map(|(file, local, expected_dev_ino)| {
            let transfer = transfer.clone();
            let part_sem = part_sem.clone();
            async move {
                send_file(
                    client,
                    &transfer,
                    allow_loopback,
                    model_id,
                    revision,
                    &file,
                    &local,
                    expected_dev_ino,
                    part_sem,
                    upload_concurrency,
                )
                .await
            }
        })
        .buffer_unordered(upload_concurrency)
        .try_collect::<Vec<()>>()
        .await?;
    let verified = verify(client, model_id, revision).await?;
    let mut state = verified["state"].as_str().unwrap_or("verifying").to_owned();
    if request.wait || request.publish {
        state = wait_until_verified(
            client,
            model_id,
            revision,
            Duration::from_secs(request.timeout),
        )
        .await?;
    }
    let mut result = json!({
        "id": model_id,
        "namespace": request.namespace,
        "name": request.name,
        "visibility": effective_visibility,
        "revision_id": revision,
        "state": state,
        "files": files.len(),
        "bytes": files.iter().map(|file| file.size_bytes).sum::<u64>(),
        "skipped_hidden": skipped_hidden,
        "created": creating,
        "dashboard_path": format!("/dashboard/models/{model_id}"),
    });
    if request.publish {
        let published = publish(client, model_id, revision, &request.tag).await?;
        result["state"] = published["state"].clone();
        result["tag"] = published
            .get("tag")
            .filter(|v| v.is_string())
            .cloned()
            .unwrap_or_else(|| json!(request.tag.to_ascii_lowercase()));
        result["manifest_sha256"] = published["manifest_sha256"].clone();
    }
    Ok(result)
}

fn revision_id_for(request: &Upload, journal: &Option<Journal>, fingerprint: &str) -> Uuid {
    if let Some(id) = request.revision_id {
        return id;
    }
    if let Some(journal) = journal {
        if journal.fingerprint == fingerprint {
            return journal.revision_request_id;
        }
    }
    Uuid::new_v4()
}

async fn upload_public_p2p(
    client: &ControlClient,
    request: &Upload,
    formats: &[String],
    runtimes: &[String],
    card: &str,
    hardware: &Hardware,
    skipped_hidden: u64,
) -> Result<Value> {
    let source_path = request.path.clone();
    let pack_opts = pipe_bittorrent::pack::PackOptions {
        source: pipe_bittorrent::pack::ArchiveSource::Pipe,
        namespace: request.namespace.clone(),
        name: request.name.clone(),
        tag: request.tag.clone(),
        revision: None,
        trackers: pipe_bittorrent::manifest::DEFAULT_PIPE_TRACKERS
            .iter()
            .map(|s| (*s).to_owned())
            .collect(),
        webseeds: Vec::new(),
        dereference_symlinks: false,
        override_piece_length: None,
        packing_profile: pipe_bittorrent::pack::PackingProfile::StandardV1_1,
        override_torrent_name: None,
        private: false,
    };
    let packed = tokio::task::spawn_blocking(move || {
        pipe_bittorrent::pack::pack_path(&source_path, &pack_opts)
    })
    .await
    .map_err(|e| anyhow!("local P2P packing task failed: {e}"))??;

    let mut payload = json!({
        "namespace": request.namespace,
        "name": request.name,
        "tag": request.tag,
        "license": request.license,
        "description": request.description,
        "task": request.task,
        "architecture": request.architecture,
        "parameters_billions": request.parameters_billions,
        "formats": formats,
        "quantization": request.quantization,
        "runtimes": runtimes,
        "card": card,
        "hardware": hardware,
        "torrent_hex": hex::encode(&packed.torrent_bytes),
        "manifest": packed.manifest,
    });
    if let Some(id) = request.request_id {
        payload["request_id"] = json!(id);
    }
    if let Some(rev) = request.revision_id {
        payload["revision_id"] = json!(rev);
    }
    if let Some(wallet) = request.wallet.as_deref().filter(|w| !w.is_empty()) {
        payload["wallet"] = json!(wallet);
    }
    if let Some(org) = request.organization.as_deref().filter(|o| !o.is_empty()) {
        payload["organization_id"] = json!(org);
    }

    let mut published = client.post("/v1/customer/models/p2p", payload).await?;

    // Attempt zero-copy handoff to a running local `pipe bt seed` daemon so this node
    // starts seeding the newly published model over P2P + WebRTC immediately.
    let raw_source_root = if request.path.is_file() {
        request
            .path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf()
    } else {
        request.path.clone()
    };
    let bt_data_dir = std::env::var_os("PIPE_BT_DATA_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(pipe_bittorrent::config::default_data_dir);
    let handed_off = match fs::canonicalize(&raw_source_root) {
        Ok(seed_root) => pipe_bittorrent::daemon::handoff_archive_to_daemon(
            &bt_data_dir,
            &packed.meta,
            &seed_root,
            Some(&request.namespace),
            Some(&request.name),
            Some(&request.tag),
        )
        .await
        .unwrap_or(false),
        Err(_) => false,
    };

    if let Some(obj) = published.as_object_mut() {
        obj.insert("skipped_hidden".into(), json!(skipped_hidden));
        obj.insert("handed_off_to_daemon".into(), json!(handed_off));
        if !handed_off {
            obj.insert(
                "next_steps".into(),
                json!([
                    format!(
                        "Start a local seeder (`pipe bt seed`) and run `pipe bt share --name {}/{} --tag {} \"{}\"` so peers can download immediately.",
                        request.namespace,
                        request.name,
                        request.tag,
                        request.path.display()
                    ),
                    format!(
                        "pipe models pull {}/{}{}",
                        request.namespace,
                        request.name,
                        if request.tag == "latest" {
                            String::new()
                        } else {
                            format!("@{}", request.tag)
                        }
                    ),
                ]),
            );
        } else {
            obj.insert(
                "next_steps".into(),
                json!([format!(
                    "pipe models pull {}/{}{}",
                    request.namespace,
                    request.name,
                    if request.tag == "latest" {
                        String::new()
                    } else {
                        format!("@{}", request.tag)
                    }
                )]),
            );
        }
    }
    Ok(published)
}

async fn verify(client: &ControlClient, model: Uuid, revision: Uuid) -> Result<Value> {
    client
        .post(
            &format!("/v1/customer/models/{model}/revisions/{revision}/verify"),
            json!({}),
        )
        .await
}

async fn publish(client: &ControlClient, model: Uuid, revision: Uuid, tag: &str) -> Result<Value> {
    validate_tag(tag)?;
    client
        .post(
            &format!("/v1/customer/models/{model}/revisions/{revision}/publish"),
            json!({"tag": tag}),
        )
        .await
}

async fn wait_until_verified(
    client: &ControlClient,
    model: Uuid,
    revision: Uuid,
    timeout: Duration,
) -> Result<String> {
    let started = Instant::now();
    loop {
        let detail = client
            .get(&format!("/v1/customer/models/{model}?revision={revision}"))
            .await?;
        let state = detail["revision"]["state"]
            .as_str()
            .unwrap_or("unknown")
            .to_owned();
        match state.as_str() {
            "verified" | "published" => return Ok(state),
            "failed" => {
                let error = detail["revision"]["error"]
                    .as_str()
                    .unwrap_or("verification failed");
                bail!("{error}");
            }
            _ if started.elapsed() > timeout => {
                bail!(
                    "revision is still {state} after {} seconds",
                    timeout.as_secs()
                )
            }
            _ => tokio::time::sleep(Duration::from_secs(2)).await,
        }
    }
}

fn is_retryable_control_error(error: &anyhow::Error) -> bool {
    match error.downcast_ref::<ApiError>() {
        Some(api) => matches!(api.status.as_u16(), 408 | 429 | 500 | 502 | 503 | 504),
        // Network/timeout errors from reqwest do not downcast to `ApiError`.
        None => true,
    }
}

async fn post_control_retryable(client: &ControlClient, path: &str, body: Value) -> Result<Value> {
    let mut last_err = None;
    for attempt in 0..PART_UPLOAD_MAX_ATTEMPTS {
        match client.post(path, body.clone()).await {
            Ok(v) => return Ok(v),
            Err(e) => {
                let retryable = is_retryable_control_error(&e);
                last_err = Some(e);
                if retryable && attempt + 1 < PART_UPLOAD_MAX_ATTEMPTS {
                    tokio::time::sleep(Duration::from_millis(250 * (1 << attempt))).await;
                    continue;
                }
                break;
            }
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow!("control-plane request failed: {path}")))
}

#[allow(clippy::too_many_arguments)]
async fn send_file(
    client: &ControlClient,
    transfer: &reqwest::Client,
    allow_loopback: bool,
    model: Uuid,
    revision: Uuid,
    file: &ModelFile,
    local: &Path,
    expected_dev_ino: Option<FileInode>,
    part_sem: Arc<Semaphore>,
    part_concurrency: usize,
) -> Result<()> {
    let root = format!("/v1/customer/models/{model}/revisions/{revision}");
    let mut opened = None;
    let mut first_transient_err = None;
    let mut transient_failures = 0usize;
    for _ in 0..5 {
        match client
            .post(&format!("{root}/upload"), json!({"path": file.path}))
            .await
        {
            Ok(value) => {
                opened = Some(value);
                break;
            }
            Err(error) if api_code(&error) == Some("upload_initializing") => {
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
            Err(error)
                if is_retryable_control_error(&error)
                    && transient_failures + 1 < PART_UPLOAD_MAX_ATTEMPTS =>
            {
                if first_transient_err.is_none() {
                    first_transient_err = Some(error);
                }
                transient_failures += 1;
                tokio::time::sleep(Duration::from_millis(250 * (1 << transient_failures))).await;
            }
            Err(error) => return Err(error),
        }
    }
    let opened = match opened {
        Some(value) => value,
        None => {
            if let Some(error) = first_transient_err {
                return Err(error);
            }
            bail!(
                "upload initialization is still in progress for {}",
                file.path
            );
        }
    };
    if opened["complete"] == true {
        return Ok(());
    }
    if file.size_bytes == 0 {
        bail!(
            "storage did not mark zero-byte file {} complete on upload init",
            file.path
        );
    }
    let part_bytes = opened["part_bytes"].as_u64().unwrap_or(0);
    ensure!(
        part_bytes == PART_BYTES,
        "storage returned an unsupported model part size"
    );
    let expected_parts = u32::try_from(file.size_bytes.div_ceil(PART_BYTES))
        .map_err(|_| anyhow!("{} exceeds multipart part limit", file.path))?;
    let mut done_by_num: HashMap<u32, String> = HashMap::new();
    if let Some(parts) = opened["parts"].as_array() {
        for part in parts {
            let Some(num) = part["part_number"]
                .as_u64()
                .and_then(|n| u32::try_from(n).ok())
            else {
                continue;
            };
            let Some(etag) = part["etag"]
                .as_str()
                .filter(|v| !v.is_empty() && v.len() <= 256)
            else {
                continue;
            };
            if (1..=expected_parts).contains(&num) {
                done_by_num.insert(num, etag.to_owned());
            }
        }
    }
    let mut pending_parts: Vec<(u32, u64, u64)> = Vec::new();
    let mut number = 1u32;
    let mut offset = 0u64;
    while offset < file.size_bytes {
        let length = (file.size_bytes - offset).min(PART_BYTES);
        if !done_by_num.contains_key(&number) {
            pending_parts.push((number, offset, length));
        }
        offset += length;
        number += 1;
    }

    if !pending_parts.is_empty() {
        // Open the verified local regular file ONCE with `O_NOFOLLOW` and verify its size/inode
        // matches what was hashed before streaming concurrent parts via `pread`.
        let local_owned = local.to_path_buf();
        let expected_size = file.size_bytes;
        let file_label = file.path.clone();
        let shared_file = tokio::task::spawn_blocking(move || -> Result<Arc<fs::File>> {
            let f = open_regular_nofollow(&local_owned)?;
            let md = f.metadata()?;
            ensure!(
                md.len() == expected_size,
                "{file_label} changed size during upload (expected {expected_size}, got {})",
                md.len()
            );
            #[cfg(unix)]
            if let Some((exp_dev, exp_ino)) = expected_dev_ino {
                use std::os::unix::fs::MetadataExt;
                ensure!(
                    md.dev() == exp_dev && md.ino() == exp_ino,
                    "{file_label} was replaced during upload"
                );
            }
            #[cfg(not(unix))]
            let _ = expected_dev_ino;
            Ok(Arc::new(f))
        })
        .await
        .map_err(|e| anyhow!("file open task failed: {e}"))??;

        let uploaded_parts: Vec<(u32, String)> = stream::iter(pending_parts)
            .map(|(number, offset, length)| {
                let root = root.clone();
                let file_path = file.path.clone();
                let file_size = file.size_bytes;
                let shared_file = shared_file.clone();
                let transfer = transfer.clone();
                let part_sem = part_sem.clone();
                async move {
                    let mut last_err: Option<anyhow::Error> = None;
                    for attempt in 0..PART_UPLOAD_MAX_ATTEMPTS {
                        let permit = part_sem
                            .clone()
                            .acquire_owned()
                            .await
                            .map_err(|_| anyhow!("upload concurrency semaphore closed"))?;
                        if attempt == 0 && client.progress {
                            eprintln!(
                                "Uploading {file_path} · {offset} / {file_size} (part {number})"
                            );
                        }
                        let ticket = match client
                            .post(
                                &format!("{root}/part"),
                                json!({"path": file_path, "part_number": number}),
                            )
                            .await
                        {
                            Ok(t) => t,
                            Err(e) => {
                                drop(permit);
                                let retryable = is_retryable_control_error(&e);
                                last_err = Some(e);
                                if retryable && attempt + 1 < PART_UPLOAD_MAX_ATTEMPTS {
                                    tokio::time::sleep(Duration::from_millis(250 * (1 << attempt)))
                                        .await;
                                    continue;
                                }
                                break;
                            }
                        };
                        let ticket_length = ticket["length"].as_u64().unwrap_or(0);
                        ensure!(
                            ticket_length == length,
                            "upload authorization did not match {file_path}"
                        );
                        let url = ticket["url"].as_str().context("part URL missing")?;
                        check_transfer_url(url, allow_loopback)?;
                        let f_ref = shared_file.clone();
                        let bytes = tokio::task::spawn_blocking(move || {
                            read_range_from_file(&f_ref, offset, length as usize)
                        })
                        .await
                        .map_err(|e| anyhow!("part read task failed: {e}"))??;
                        let put_res = transfer
                            .put(url)
                            .body(bytes)
                            .send()
                            .await
                            .map_err(|error| error.without_url())
                            .with_context(|| format!("upload {file_path}"));
                        drop(permit);
                        match put_res {
                            Ok(response) if response.status().is_success() => {
                                let etag = response
                                    .headers()
                                    .get("etag")
                                    .and_then(|value| value.to_str().ok())
                                    .filter(|value| !value.is_empty() && value.len() <= 256)
                                    .ok_or_else(|| {
                                        anyhow!(
                                            "storage did not confirm part {number} of {file_path}"
                                        )
                                    })?
                                    .to_owned();
                                return Ok((number, etag));
                            }
                            Ok(response) => {
                                let status = response.status();
                                let retryable =
                                    matches!(status.as_u16(), 408 | 429 | 500 | 502 | 503 | 504);
                                let err = anyhow!(
                                    "storage rejected part {number} of {file_path} (HTTP {status})"
                                );
                                if retryable && attempt + 1 < PART_UPLOAD_MAX_ATTEMPTS {
                                    last_err = Some(err);
                                    tokio::time::sleep(Duration::from_millis(250 * (1 << attempt)))
                                        .await;
                                    continue;
                                }
                                return Err(err);
                            }
                            Err(err) => {
                                last_err = Some(err);
                                if attempt + 1 < PART_UPLOAD_MAX_ATTEMPTS {
                                    tokio::time::sleep(Duration::from_millis(250 * (1 << attempt)))
                                        .await;
                                    continue;
                                }
                            }
                        }
                    }
                    Err(last_err.unwrap_or_else(|| {
                        anyhow!("failed uploading part {number} of {file_path}")
                    }))
                }
            })
            .buffer_unordered(part_concurrency.max(1))
            .try_collect()
            .await?;

        for (num, etag) in uploaded_parts {
            done_by_num.insert(num, etag);
        }
    }

    ensure!(
        done_by_num.len() == expected_parts as usize,
        "incomplete part set for {} ({}/{})",
        file.path,
        done_by_num.len(),
        expected_parts
    );
    let mut done: Vec<Value> = Vec::with_capacity(expected_parts as usize);
    for num in 1..=expected_parts {
        let etag = done_by_num
            .remove(&num)
            .ok_or_else(|| anyhow!("missing part {num} of {}", file.path))?;
        done.push(json!({"part_number": num, "etag": etag}));
    }
    post_control_retryable(
        client,
        &format!("{root}/complete"),
        json!({"path": file.path, "parts": done}),
    )
    .await?;
    Ok(())
}

async fn page(
    client: &ControlClient,
    q: Option<&str>,
    after: Option<Uuid>,
    limit: u32,
) -> Result<Value> {
    let mut path = format!("/v1/customer/models?limit={limit}");
    if let Some(q) = q.filter(|value| !value.is_empty()) {
        ensure!(q.len() <= 256, "search text is too long");
        path.push_str(&format!("&q={}", urlencoding(q)));
    }
    if let Some(after) = after {
        path.push_str(&format!("&after={after}"));
    }
    client.get(&path).await
}

async fn find_existing(
    client: &ControlClient,
    namespace: &str,
    name: &str,
) -> Result<Option<Uuid>> {
    let mut cursor = None;
    for _ in 0..100 {
        let body = page(client, Some(&format!("{namespace}/{name}")), cursor, 100).await?;
        if let Some(id) = find_in(&body, namespace, name) {
            return Ok(Some(id));
        }
        match body["next_cursor"]
            .as_str()
            .and_then(|value| Uuid::parse_str(value).ok())
        {
            Some(id) => cursor = Some(id),
            None => return Ok(None),
        }
    }
    Ok(None)
}

async fn find_model(
    client: &ControlClient,
    namespace: &str,
    name: &str,
    mut cursor: Value,
) -> Result<Option<Uuid>> {
    for _ in 0..100 {
        let Some(after) = cursor
            .as_str()
            .and_then(|value| Uuid::parse_str(value).ok())
        else {
            return Ok(None);
        };
        let body = page(
            client,
            Some(&format!("{namespace}/{name}")),
            Some(after),
            100,
        )
        .await?;
        if let Some(id) = find_in(&body, namespace, name) {
            return Ok(Some(id));
        }
        if body["next_cursor"].is_null() {
            return Ok(None);
        }
        cursor = body["next_cursor"].clone();
    }
    Ok(None)
}

fn find_in(page: &Value, namespace: &str, name: &str) -> Option<Uuid> {
    page["items"].as_array()?.iter().find_map(|item| {
        (item["namespace"] == namespace && item["name"] == name)
            .then(|| {
                item["id"]
                    .as_str()
                    .and_then(|value| Uuid::parse_str(value).ok())
            })
            .flatten()
    })
}

fn find_visibility_in(page: &Value, model_id: Uuid) -> Option<&str> {
    let target = model_id.to_string();
    page["items"].as_array()?.iter().find_map(|item| {
        (item["id"].as_str() == Some(target.as_str()))
            .then(|| item["visibility"].as_str())
            .flatten()
    })
}

type CollectedFile = (String, PathBuf, u64);
type FileInode = (u64, u64);
type HashedFile = (ModelFile, PathBuf, Option<FileInode>);

fn collect(path: &Path) -> Result<(Vec<CollectedFile>, u64)> {
    if path.is_file() {
        let name = path
            .file_name()
            .and_then(|value| value.to_str())
            .ok_or_else(|| anyhow!("model file name must be UTF-8"))?;
        ensure!(
            name.ends_with(".gguf") && valid_path(name),
            "a single file upload must be one .gguf file; upload an MLX model as its directory"
        );
        let size = path.metadata()?.len();
        ensure!(
            size > 0 && size <= MAX_FILE_BYTES,
            "GGUF file is empty or too large"
        );
        return Ok((vec![(name.to_owned(), path.to_owned(), size)], 0));
    }
    ensure!(
        path.is_dir(),
        "upload a model directory, an MLX directory, or a .gguf file"
    );
    let root = fs::canonicalize(path)?;
    let mut files = Vec::new();
    let mut skipped_hidden = 0u64;
    for entry in WalkDir::new(&root).follow_links(false) {
        let entry = entry.with_context(|| format!("read {}", path.display()))?;
        if entry.path() == root {
            continue;
        }
        let relative = entry.path().strip_prefix(&root).unwrap();
        let mut parts = Vec::new();
        let mut hidden = false;
        for component in relative.components() {
            let Component::Normal(text) = component else {
                bail!("refusing special path {}", relative.display());
            };
            let text = text
                .to_str()
                .ok_or_else(|| anyhow!("model paths must be UTF-8: {}", relative.display()))?;
            if text.starts_with('.') {
                hidden = true;
                break;
            }
            parts.push(text);
        }
        if hidden {
            if entry.file_type().is_file() {
                skipped_hidden += 1;
            }
            continue;
        }
        if entry.file_type().is_symlink() {
            bail!("refusing symlink {}", relative.display());
        }
        if !entry.file_type().is_file() {
            continue;
        }
        let stored = parts.join("/");
        ensure!(
            valid_path(&stored),
            "invalid model file path {stored}: use letters, digits, '.', '_', '-', '+', and spaces"
        );
        let size = entry.metadata()?.len();
        ensure!(
            size <= MAX_FILE_BYTES,
            "{stored} exceeds the 10000-part upload limit"
        );
        files.push((stored, entry.path().to_owned(), size));
    }
    files.sort_by(|left, right| left.0.cmp(&right.0));
    ensure!(!files.is_empty(), "the directory has no model files");
    ensure!(
        files.len() <= MAX_FILES,
        "a revision accepts at most 2048 files"
    );
    Ok((files, skipped_hidden))
}

fn check_package(files: &[ModelFile], adapter: bool, mlx: bool) -> Result<()> {
    let has = |name: &str| {
        files
            .iter()
            .any(|file| file.path == name && file.size_bytes > 0)
    };
    let weights = |suffix: &str| {
        files
            .iter()
            .any(|file| file.path.ends_with(suffix) && file.size_bytes > 0)
    };
    let tensor = weights(".safetensors") || weights(".bin") || weights(".npz") || weights(".npy");
    if adapter {
        ensure!(
            has("adapter_config.json") && weights(".safetensors"),
            "an adapter needs adapter_config.json, safetensors weights, and a pinned base revision"
        );
    } else if mlx || !weights(".gguf") {
        ensure!(
            tensor,
            "include GGUF, safetensors, PyTorch, or MLX weight files"
        );
        ensure!(
            has("config.json")
                && (has("tokenizer.json")
                    || has("tokenizer.model")
                    || (has("vocab.json") && has("merges.txt"))),
            "a runnable package needs config.json and its tokenizer files in this directory"
        );
    }
    Ok(())
}

fn mlx_package(files: &[CollectedFile]) -> bool {
    let weights = |suffix: &str| {
        files
            .iter()
            .any(|(path, _, size)| path.ends_with(suffix) && *size > 0)
    };
    if weights(".npz") || weights(".npy") {
        return true;
    }
    let Some((_, config, _)) = files
        .iter()
        .find(|(path, _, size)| path == "config.json" && *size > 0 && *size <= 2 * 1024 * 1024)
    else {
        return false;
    };
    let Ok(text) = fs::read_to_string(config) else {
        return false;
    };
    let Ok(value) = serde_json::from_str::<Value>(&text) else {
        return false;
    };
    value
        .get("quantization")
        .and_then(Value::as_object)
        .is_some_and(|quantization| {
            quantization.contains_key("bits")
                || quantization.contains_key("group_size")
                || quantization.contains_key("mode")
        })
}

fn formats_of(files: &[ModelFile], mlx: bool) -> Vec<String> {
    let mut formats = Vec::new();
    if mlx {
        formats.push("mlx".into());
    }
    for file in files {
        if let Some(extension) = file.path.rsplit_once('.').map(|(_, extension)| extension) {
            if matches!(extension, "gguf" | "safetensors")
                && !formats.contains(&extension.to_owned())
            {
                formats.push(extension.to_owned());
            }
        }
    }
    formats
}

fn hardware(request: &Upload) -> Result<Hardware> {
    if request.memory_gib.is_some()
        || request.context_length.is_some()
        || request.concurrency.is_some()
    {
        ensure!(
            request.memory_gib.is_some()
                && request.context_length.is_some()
                && request.concurrency.is_some()
                && request.runtime.is_some()
                && !request.quantization.is_empty(),
            "memory guidance needs --memory-gib, --quantization, --context-length, --concurrency, and --runtime"
        );
    }
    ensure!(request.notes.len() <= 4096, "hardware notes are too long");
    if let Some(memory) = request.memory_gib {
        ensure!(
            (1..=65536).contains(&memory),
            "GPU memory estimate is out of range"
        );
    }
    Ok(Hardware {
        memory_gib: request.memory_gib,
        quantization: (!request.quantization.is_empty()).then(|| request.quantization.clone()),
        context_length: request.context_length,
        concurrency: request.concurrency,
        runtime: request.runtime.clone(),
        notes: if request.memory_gib.is_some() && request.notes.is_empty() {
            "Publisher estimate; actual memory depends on the selected runtime and workload.".into()
        } else {
            request.notes.clone()
        },
    })
}

fn validate_slug(value: &str, label: &str) -> Result<()> {
    ensure!(
        !value.is_empty()
            && value.len() <= 64
            && value.as_bytes()[0].is_ascii_alphanumeric()
            && value
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-' || byte == b'_'),
        "{label} must be 1–64 characters: a lowercase letter or digit, then lowercase letters, digits, '_' or '-'"
    );
    Ok(())
}

fn validate_tag(value: &str) -> Result<()> {
    ensure!(
        !value.is_empty()
            && value.len() <= 64
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte)),
        "use a tag of at most 64 letters, digits, dots, underscores, or hyphens"
    );
    Ok(())
}

fn valid_path(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 512
        && value.split('/').all(|part| {
            !part.is_empty()
                && part != "."
                && part != ".."
                && !part.starts_with('.')
                && !part.ends_with('.')
                && !part.ends_with(' ')
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"._-+ ".contains(&byte))
        })
}

#[cfg(any(
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "ios"
))]
const MODEL_O_NOFOLLOW: i32 = 0x0100;

#[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
const MODEL_O_NOFOLLOW: i32 = 0o0100000;

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "x86", target_arch = "riscv64")
))]
const MODEL_O_NOFOLLOW: i32 = 0o0400000;

fn open_regular_nofollow(path: &Path) -> Result<fs::File> {
    let lmd = fs::symlink_metadata(path).with_context(|| format!("stat {}", path.display()))?;
    ensure!(
        !lmd.file_type().is_symlink() && lmd.is_file(),
        "refusing symlink or non-regular file {}",
        path.display()
    );
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "ios",
        all(
            target_os = "linux",
            any(
                target_arch = "x86_64",
                target_arch = "x86",
                target_arch = "aarch64",
                target_arch = "arm",
                target_arch = "riscv64"
            )
        )
    ))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(MODEL_O_NOFOLLOW);
    }
    let file = opts
        .open(path)
        .with_context(|| format!("open {}", path.display()))?;
    let fmd = file.metadata()?;
    ensure!(
        fmd.is_file(),
        "refusing non-regular file {}",
        path.display()
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        ensure!(
            fmd.dev() == lmd.dev() && fmd.ino() == lmd.ino(),
            "file changed during open (possible symlink race): {}",
            path.display()
        );
    }
    Ok(file)
}

fn hash_file_nofollow(path: &Path) -> Result<(u64, String, Option<FileInode>)> {
    let mut file = open_regular_nofollow(path)?;
    #[cfg(unix)]
    let dev_ino = {
        use std::os::unix::fs::MetadataExt;
        let md = file.metadata()?;
        Some((md.dev(), md.ino()))
    };
    #[cfg(not(unix))]
    let dev_ino = None;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 1024 * 1024];
    let mut total = 0u64;
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        total = total
            .checked_add(read as u64)
            .ok_or_else(|| anyhow!("file size overflow: {}", path.display()))?;
        ensure!(
            total <= MAX_FILE_BYTES,
            "{} exceeds the 10000-part upload limit",
            path.display()
        );
        hasher.update(&buffer[..read]);
    }
    Ok((total, hex::encode(hasher.finalize()), dev_ino))
}

fn read_range_from_file(file: &fs::File, offset: u64, length: usize) -> Result<Vec<u8>> {
    let mut buffer = vec![0u8; length];
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        file.read_exact_at(&mut buffer, offset)?;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt;
        let mut dst = buffer.as_mut_slice();
        let mut pos = offset;
        while !dst.is_empty() {
            let n = file.seek_read(dst, pos)?;
            if n == 0 {
                bail!("unexpected EOF reading model part");
            }
            dst = &mut dst[n..];
            pos += n as u64;
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        use std::io::{Seek, SeekFrom};
        let mut f = file.try_clone()?;
        f.seek(SeekFrom::Start(offset))?;
        f.read_exact(&mut buffer)?;
    }
    Ok(buffer)
}

fn is_loopback_url(value: &str) -> bool {
    reqwest::Url::parse(value)
        .ok()
        .and_then(|u| u.host_str().map(str::to_owned))
        .is_some_and(|h| matches!(h.as_str(), "localhost" | "127.0.0.1" | "::1" | "[::1]"))
}

fn transfer_client(allow_loopback: bool) -> Result<reqwest::Client> {
    pipe_pq::tls::install_default();
    let mut builder = reqwest::Client::builder()
        .redirect(Policy::none())
        .no_proxy()
        .connect_timeout(Duration::from_secs(10))
        .read_timeout(Duration::from_secs(60));
    if allow_loopback {
        builder = builder.dns_resolver(Arc::new(
            pipe_bittorrent::webseed::LoopbackOrPublicDnsResolver,
        ));
    } else {
        builder = builder.dns_resolver(Arc::new(pipe_bittorrent::webseed::PublicDnsResolver));
    }
    Ok(builder.build()?)
}

fn check_transfer_url(value: &str, allow_loopback: bool) -> Result<()> {
    let url = reqwest::Url::parse(value).context("invalid part URL")?;
    ensure!(url.username().is_empty() && url.password().is_none() && url.fragment().is_none());
    // Delegate scheme, internal-hostname, and IP-literal checks (including RFC1918, metadata,
    // CGNAT, and IPv4-mapped IPv6) to `validate_webseed_url` because `hyper-util` skips custom
    // `dns_resolver` hooks for IP literals.
    pipe_bittorrent::webseed::validate_webseed_url(value, allow_loopback)
        .map_err(|e| anyhow!("invalid model part transfer URL: {e}"))?;
    Ok(())
}

fn api_code(error: &anyhow::Error) -> Option<&str> {
    error
        .downcast_ref::<ApiError>()
        .map(|error| error.code.as_str())
}

fn journal_key(namespace: &str, name: &str, path: &Path) -> String {
    hex::encode(Sha256::digest(
        format!("{namespace}\0{name}\0{}", path.display()).into_bytes(),
    ))
}

fn journal_path(client: &ControlClient, key: &str) -> PathBuf {
    client
        .secrets
        .state_directory()
        .join("model-uploads")
        .join(format!("{key}.json"))
}

fn load_journal(client: &ControlClient, key: &str) -> Result<Option<Journal>> {
    let path = journal_path(client, key);
    if !path.exists() {
        return Ok(None);
    }
    let bytes = fs::read(&path).with_context(|| format!("read {}", path.display()))?;
    Ok(Some(serde_json::from_slice(&bytes).context(
        "model upload journal is unreadable; remove it to start a new revision",
    )?))
}

fn save_journal(client: &ControlClient, key: &str, journal: &Journal) -> Result<()> {
    let path = journal_path(client, key);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let temporary = path.with_extension("json.tmp");
    fs::write(&temporary, serde_json::to_vec(journal)?)?;
    fs::rename(temporary, path)?;
    Ok(())
}

fn urlencoding(value: &str) -> String {
    let mut encoded = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || b"-_.~/".contains(&byte) {
            encoded.push(byte as char);
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    encoded
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Profile;
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };
    use wiremock::{
        matchers::{method, path},
        Mock, MockServer, ResponseTemplate,
    };

    fn login(client: &ControlClient) {
        client
            .secrets
            .set(
                "session",
                &json!({
                    "access_token": "legacy-test-token",
                    "refresh_token": "refresh",
                    "owner_wallet": "owner",
                    "session_id": Uuid::nil()
                })
                .to_string(),
            )
            .unwrap();
    }

    fn sample(directory: &Path) {
        fs::write(directory.join("model.gguf"), b"weights").unwrap();
        fs::write(directory.join(".hidden"), b"skip").unwrap();
    }

    #[test]
    fn mlx_weights_are_labeled_and_plain_safetensors_are_not() {
        let mlx = tempfile::tempdir().unwrap();
        fs::write(mlx.path().join("weights.npz"), b"weights").unwrap();
        fs::write(
            mlx.path().join("config.json"),
            br#"{"quantization":{"bits":4,"group_size":64}}"#,
        )
        .unwrap();
        fs::write(mlx.path().join("tokenizer.json"), b"{}").unwrap();
        let (paths, _) = collect(mlx.path()).unwrap();
        assert!(mlx_package(&paths));
        let files = paths
            .iter()
            .map(|(path, _, size)| ModelFile {
                path: path.clone(),
                size_bytes: *size,
                sha256: "ab".repeat(32),
            })
            .collect::<Vec<_>>();
        check_package(&files, false, true).unwrap();
        assert!(formats_of(&files, true).contains(&"mlx".to_string()));

        let plain = tempfile::tempdir().unwrap();
        fs::write(plain.path().join("model.safetensors"), b"weights").unwrap();
        fs::write(
            plain.path().join("config.json"),
            br#"{"model_type":"llama"}"#,
        )
        .unwrap();
        fs::write(plain.path().join("tokenizer.json"), b"{}").unwrap();
        let (paths, _) = collect(plain.path()).unwrap();
        assert!(!mlx_package(&paths));
        let files = paths
            .iter()
            .map(|(path, _, size)| ModelFile {
                path: path.clone(),
                size_bytes: *size,
                sha256: "ab".repeat(32),
            })
            .collect::<Vec<_>>();
        check_package(&files, false, false).unwrap();
        assert!(!formats_of(&files, false).contains(&"mlx".to_string()));
    }

    #[test]
    fn safetensors_without_tokenizer_are_rejected_before_upload() {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("model.safetensors"), b"weights").unwrap();
        let error = collect(root.path()).and_then(|(files, _)| {
            let files = files
                .into_iter()
                .map(|(path, _, size)| ModelFile {
                    path,
                    size_bytes: size,
                    sha256: "ab".repeat(32),
                })
                .collect::<Vec<_>>();
            check_package(&files, false, false)
        });
        assert!(error.unwrap_err().to_string().contains("tokenizer"));
    }

    #[tokio::test]
    async fn upload_creates_a_private_workspace_model_and_resumes_sealed_parts() {
        let server = MockServer::start().await;
        let root = tempfile::tempdir().unwrap();
        let model_dir = tempfile::tempdir().unwrap();
        sample(model_dir.path());
        let client = ControlClient::for_test(Profile::new(server.uri()), root.path()).unwrap();
        login(&client);
        let model = Uuid::new_v4();
        let hits = Arc::new(AtomicUsize::new(0));
        let listed = hits.clone();
        Mock::given(method("GET"))
            .and(path("/v1/customer/models"))
            .respond_with(move |_: &wiremock::Request| {
                let seen = listed.fetch_add(1, Ordering::SeqCst);
                let mut body = json!({"available": true, "items": [], "next_cursor": null});
                if seen > 0 {
                    body["items"] = json!([{"id": model, "namespace": "acme", "name": "coder", "visibility": "private"}]);
                }
                ResponseTemplate::new(200).set_body_json(body)
            })
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v1/customer/models"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"id": model, "namespace": "acme", "name": "coder"})),
            )
            .expect(1)
            .mount(&server)
            .await;
        let revision = Uuid::nil();
        Mock::given(method("POST"))
            .and(path(format!("/v1/customer/models/{model}/revisions")))
            .respond_with(move |request: &wiremock::Request| {
                let body: Value = request.body_json().unwrap();
                assert_eq!(body["files"][0]["path"], "model.gguf");
                assert_eq!(body["files"][0]["size_bytes"], 7);
                ResponseTemplate::new(200).set_body_json(json!({"revision_id": body["request_id"]}))
            })
            .expect(2)
            .mount(&server)
            .await;
        let uploads = Arc::new(AtomicUsize::new(0));
        let upload_hits = uploads.clone();
        Mock::given(method("POST"))
            .and(path(format!("/v1/customer/models/{model}/revisions/{revision}/upload")))
            .respond_with(move |_: &wiremock::Request| {
                let seen = upload_hits.fetch_add(1, Ordering::SeqCst);
                let body = if seen == 0 {
                    json!({"complete": false, "part_bytes": PART_BYTES, "size_bytes": 7, "parts": []})
                } else {
                    json!({"complete": true, "size_bytes": 7})
                };
                ResponseTemplate::new(200).set_body_json(body)
            })
            .expect(2)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path(format!(
                "/v1/customer/models/{model}/revisions/{revision}/part"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(
                json!({"url": format!("{}/part", server.uri()), "length": 7, "expires_at": 1}),
            ))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/part"))
            .respond_with(ResponseTemplate::new(200).insert_header("etag", "\"part-1\""))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path(format!(
                "/v1/customer/models/{model}/revisions/{revision}/complete"
            )))
            .respond_with(|request: &wiremock::Request| {
                let body: Value = request.body_json().unwrap();
                assert_eq!(body["parts"][0]["etag"], "\"part-1\"");
                ResponseTemplate::new(200).set_body_json(json!({"state": "sealed"}))
            })
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path(format!(
                "/v1/customer/models/{model}/revisions/{revision}/verify"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"state": "verifying"})))
            .expect(2)
            .mount(&server)
            .await;

        let request = |revision_id| Upload {
            path: model_dir.path().to_owned(),
            namespace: "acme".into(),
            name: "coder".into(),
            license: "apache-2.0".into(),
            wallet: Some("wallet".into()),
            organization: None,
            description: String::new(),
            task: "text-generation".into(),
            architecture: String::new(),
            parameters_billions: None,
            quantization: String::new(),
            runtime: None,
            memory_gib: None,
            context_length: None,
            concurrency: None,
            mlx: false,
            notes: String::new(),
            card: None,
            model_id: None,
            request_id: None,
            revision_id,
            base_model: None,
            base_revision: None,
            base_manifest: None,
            wait: false,
            publish: false,
            public: false,
            tag: "latest".into(),
            timeout: 5,
            upload_concurrency: None,
        };
        let created = upload(&client, request(Some(revision))).await.unwrap();
        assert_eq!(created["id"], json!(model));
        assert_eq!(created["visibility"], json!("private"));
        assert_eq!(created["state"], "verifying");
        assert_eq!(created["created"], true);
        assert_eq!(created["skipped_hidden"], 1);
        assert_eq!(
            created["dashboard_path"],
            json!(format!("/dashboard/models/{model}"))
        );
        let again = upload(&client, request(Some(revision))).await.unwrap();
        assert_eq!(again["created"], false);
        assert_eq!(again["revision_id"], json!(revision));
        assert!(hits.load(Ordering::SeqCst) >= 2);

        // Attempting --public against an existing private model must fail loudly.
        let mut promote = request(Some(revision));
        promote.public = true;
        let err = upload(&client, promote).await.unwrap_err();
        assert!(err.to_string().contains("existing private model"));
    }

    #[tokio::test]
    async fn upload_parallelizes_multiple_parts_and_orders_completion_deterministically() {
        let server = MockServer::start().await;
        let root = tempfile::tempdir().unwrap();
        let model_dir = tempfile::tempdir().unwrap();
        // 3 * 32 MiB + 16 KiB = 4 multipart parts -> proves parallel part fanout & sorted sealing.
        let total_size = PART_BYTES * 3 + 16 * 1024;
        let gguf_path = model_dir.path().join("big.gguf");
        {
            let f = fs::File::create(&gguf_path).unwrap();
            f.set_len(total_size).unwrap();
        }
        let client = ControlClient::for_test(Profile::new(server.uri()), root.path()).unwrap();
        login(&client);
        let model = Uuid::new_v4();
        let revision = Uuid::new_v4();

        Mock::given(method("GET"))
            .and(path("/v1/customer/models"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "available": true,
                "items": [{"id": model, "namespace": "acme", "name": "fast-llm", "visibility": "private"}],
                "next_cursor": null
            })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path(format!("/v1/customer/models/{model}/revisions")))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"revision_id": revision})),
            )
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path(format!(
                "/v1/customer/models/{model}/revisions/{revision}/upload"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "complete": false,
                "part_bytes": PART_BYTES,
                "size_bytes": total_size,
                "parts": []
            })))
            .mount(&server)
            .await;
        // Use a real concurrent async TCP server for the presigned PUT target so we measure genuine
        // concurrent in-flight HTTP PUTs (wiremock's `respond_with` closure runs synchronously).
        let put_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let put_addr = put_listener.local_addr().unwrap();
        let active_puts = Arc::new(AtomicUsize::new(0));
        let max_concurrent_puts = Arc::new(AtomicUsize::new(0));
        let active_bg = active_puts.clone();
        let peak_bg = max_concurrent_puts.clone();
        let put_srv = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            loop {
                let Ok((mut sock, _)) = put_listener.accept().await else {
                    break;
                };
                let active_c = active_bg.clone();
                let peak_c = peak_bg.clone();
                tokio::spawn(async move {
                    let mut hdr = Vec::new();
                    let mut byte = [0u8; 1];
                    while !hdr.ends_with(b"\r\n\r\n") && hdr.len() < 8192 {
                        if sock.read_exact(&mut byte).await.is_err() {
                            return;
                        }
                        hdr.push(byte[0]);
                    }
                    let hdr_str = String::from_utf8_lossy(&hdr);
                    let first_line = hdr_str.lines().next().unwrap_or("");
                    let part_num: u64 = first_line
                        .split_whitespace()
                        .nth(1)
                        .and_then(|p| p.rsplit('/').next())
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(0);
                    let content_len: usize = hdr_str
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    let cur = active_c.fetch_add(1, Ordering::SeqCst) + 1;
                    peak_c.fetch_max(cur, Ordering::SeqCst);
                    let mut remaining = content_len;
                    let mut sink = vec![0u8; 64 * 1024];
                    while remaining > 0 {
                        let to_read = remaining.min(sink.len());
                        match sock.read(&mut sink[..to_read]).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => remaining -= n,
                        }
                    }
                    tokio::time::sleep(Duration::from_millis(80)).await;
                    active_c.fetch_sub(1, Ordering::SeqCst);
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nETag: \"etag-{part_num}\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let put_base = format!("http://{put_addr}");
        Mock::given(method("POST"))
            .and(path(format!(
                "/v1/customer/models/{model}/revisions/{revision}/part"
            )))
            .respond_with(move |req: &wiremock::Request| {
                let body: Value = req.body_json().unwrap();
                let n = body["part_number"].as_u64().unwrap();
                let len = if n <= 3 { PART_BYTES } else { 16 * 1024 };
                ResponseTemplate::new(200).set_body_json(json!({
                    "url": format!("{put_base}/put-part/{n}"),
                    "length": len,
                    "expires_at": 1
                }))
            })
            .expect(4)
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path(format!(
                "/v1/customer/models/{model}/revisions/{revision}/complete"
            )))
            .respond_with(|req: &wiremock::Request| {
                let body: Value = req.body_json().unwrap();
                let parts = body["parts"].as_array().unwrap();
                assert_eq!(parts.len(), 4);
                for (i, p) in parts.iter().enumerate() {
                    let n = (i + 1) as u64;
                    assert_eq!(p["part_number"].as_u64(), Some(n));
                    assert_eq!(p["etag"].as_str(), Some(format!("\"etag-{n}\"").as_str()));
                }
                ResponseTemplate::new(200).set_body_json(json!({"state": "sealed"}))
            })
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path(format!(
                "/v1/customer/models/{model}/revisions/{revision}/verify"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"state": "verifying"})))
            .mount(&server)
            .await;

        let res = upload(
            &client,
            Upload {
                path: model_dir.path().to_owned(),
                namespace: "acme".into(),
                name: "fast-llm".into(),
                license: "apache-2.0".into(),
                wallet: None,
                organization: None,
                description: String::new(),
                task: "text-generation".into(),
                architecture: String::new(),
                parameters_billions: None,
                quantization: String::new(),
                runtime: None,
                memory_gib: None,
                context_length: None,
                concurrency: None,
                mlx: false,
                notes: String::new(),
                card: None,
                model_id: Some(model),
                request_id: None,
                revision_id: Some(revision),
                base_model: None,
                base_revision: None,
                base_manifest: None,
                wait: false,
                publish: false,
                public: false,
                tag: "latest".into(),
                timeout: 5,
                upload_concurrency: Some(4),
            },
        )
        .await
        .unwrap();
        put_srv.abort();
        assert_eq!(res["bytes"], json!(total_size));
        assert!(
            max_concurrent_puts.load(Ordering::SeqCst) >= 3,
            "expected >=3 concurrent part PUTs, saw peak {}",
            max_concurrent_puts.load(Ordering::SeqCst)
        );
    }

    #[test]
    fn check_transfer_url_gates_loopback_and_accepts_ipv6_loopback() {
        assert!(check_transfer_url("https://storage.pipe.network/part", false).is_ok());
        assert!(check_transfer_url("http://storage.pipe.network/part", false).is_err());
        assert!(check_transfer_url("http://127.0.0.1:9000/part", false).is_err());
        assert!(check_transfer_url("http://[::1]:9000/part", false).is_err());
        assert!(check_transfer_url("https://169.254.169.254/latest/meta-data/", false).is_err());
        assert!(check_transfer_url("https://10.0.0.1/part", false).is_err());
        assert!(check_transfer_url("https://127.0.0.2/part", false).is_err());
        assert!(check_transfer_url("https://[::ffff:127.0.0.1]/part", false).is_err());
        assert!(check_transfer_url("https://169.254.169.254/latest/meta-data/", true).is_err());
        assert!(check_transfer_url("https://10.0.0.1/part", true).is_err());
        assert!(check_transfer_url("http://127.0.0.1:9000/part", true).is_ok());
        assert!(check_transfer_url("http://[::1]:9000/part", true).is_ok());
        assert!(is_loopback_url("http://[::1]:8080"));
        assert!(!is_loopback_url("https://api.pipe.network"));
    }

    #[tokio::test]
    async fn upload_public_p2p_publishes_without_s3_or_wallet() {
        let server = MockServer::start().await;
        let root = tempfile::tempdir().unwrap();
        let model_dir = tempfile::tempdir().unwrap();
        fs::write(
            model_dir.path().join("model.gguf"),
            b"GGUF\x03\x00\x00\x00public-p2p-zero-s3-test-bytes",
        )
        .unwrap();
        let client = ControlClient::for_test(Profile::new(server.uri()), root.path()).unwrap();
        login(&client);
        let model = Uuid::new_v4();
        let revision = Uuid::new_v4();

        Mock::given(method("GET"))
            .and(path("/v1/customer/models"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "available": true,
                "items": [],
                "next_cursor": null
            })))
            .mount(&server)
            .await;

        let seen = Arc::new(AtomicUsize::new(0));
        let seen_clone = seen.clone();
        Mock::given(method("POST"))
            .and(path("/v1/customer/models/p2p"))
            .respond_with(move |req: &wiremock::Request| {
                let body: Value = serde_json::from_slice(&req.body).unwrap();
                assert_eq!(body["namespace"], json!("acme"));
                assert_eq!(body["name"], json!("p2p-only"));
                assert_eq!(body["license"], json!("MIT"));
                assert!(body["torrent_hex"].as_str().is_some_and(|s| s.len() > 20));
                assert_eq!(body["manifest"]["files"][0]["path"], json!("model.gguf"));
                seen_clone.fetch_add(1, Ordering::SeqCst);
                ResponseTemplate::new(200).set_body_json(json!({
                    "id": model,
                    "model_id": model,
                    "revision_id": revision,
                    "namespace": "acme",
                    "name": "p2p-only",
                    "tag": "latest",
                    "visibility": "public",
                    "state": "published",
                    "p2p_only": true,
                    "infohash_v2": body["manifest"]["infohash_v2"],
                }))
            })
            .mount(&server)
            .await;

        let res = upload(
            &client,
            Upload {
                path: model_dir.path().to_path_buf(),
                mlx: false,
                namespace: "acme".into(),
                name: "p2p-only".into(),
                license: "MIT".into(),
                wallet: None,
                organization: None,
                description: "Zero-S3 P2P model".into(),
                task: "text-generation".into(),
                architecture: "llama".into(),
                parameters_billions: None,
                quantization: "Q4_K_M".into(),
                runtime: None,
                memory_gib: None,
                context_length: None,
                concurrency: None,
                notes: String::new(),
                card: None,
                model_id: None,
                request_id: None,
                revision_id: None,
                base_model: None,
                base_revision: None,
                base_manifest: None,
                wait: false,
                publish: true,
                public: true,
                tag: "latest".into(),
                timeout: 5,
                upload_concurrency: None,
            },
        )
        .await
        .unwrap();

        assert_eq!(seen.load(Ordering::SeqCst), 1);
        assert_eq!(res["p2p_only"], json!(true));
        assert_eq!(res["state"], json!("published"));
        assert_eq!(res["visibility"], json!("public"));
    }
}
