//! Cross-platform local control IPC for the foreground `pipe bt seed` daemon:
//! - Unix (Linux/macOS): `0600` Unix domain socket at `<data_dir>/pipe-bt.sock`
//! - Windows: named pipe `\\.\pipe\pipe-bt-<hash>` (zero TCP ports used)

use crate::error::{BtError, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::Path;
#[cfg(unix)]
use std::path::PathBuf;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::sync::{mpsc, oneshot, Semaphore};

const MAX_IPC_LINE_BYTES: usize = 1024 * 1024;
const MAX_CONCURRENT_IPC_CONNS: usize = 16;
const IPC_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
const IPC_WRITE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
const IPC_DRAIN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(1);
const IPC_CLIENT_FAST_REPLY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
const IPC_CLIENT_LONG_REPLY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(180);

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "method", rename_all = "snake_case")]
pub enum IpcRequest {
    Status,
    Pin {
        target: String,
    },
    ImportCrossSeed {
        infohash_v2: String,
        staging_dir: String,
        torrent_path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        namespace: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tag: Option<String>,
    },
    Unpin {
        id: String,
    },
    Prune {
        delisted_only: bool,
    },
    /// Hash an archive's files again now (or every archive's, without `id`).
    Scrub {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        id: Option<String>,
    },
    Stop,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum IpcResponse {
    Ok { data: Value },
    Err { message: String },
}

pub struct IncomingIpcCommand {
    pub request: IpcRequest,
    pub respond: oneshot::Sender<IpcResponse>,
}

/// Path to the Unix socket (or synthetic pipe identifier on Windows).
pub fn ipc_endpoint_display(data_dir: &Path) -> String {
    #[cfg(unix)]
    {
        unix_socket_path(data_dir).display().to_string()
    }
    #[cfg(windows)]
    {
        let sid = win_sec::current_user_sid_string().unwrap_or_else(|_| "unknown".to_owned());
        windows_pipe_name(data_dir, &sid)
    }
}

#[cfg(unix)]
fn unix_socket_path(data_dir: &Path) -> PathBuf {
    data_dir.join("pipe-bt.sock")
}

#[cfg(windows)]
fn windows_pipe_name(data_dir: &Path, user_sid: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(user_sid.as_bytes());
    h.update(b"\0");
    h.update(data_dir.to_string_lossy().as_bytes());
    let hash = hex::encode(h.finalize());
    format!(r"\\.\pipe\pipe-bt-{}", &hash[..32])
}

#[cfg(windows)]
mod win_sec {
    use crate::error::{BtError, Result};
    use std::ffi::c_void;
    use std::ptr;

    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_USER_CLASS: u32 = 1;
    const SDDL_REVISION_1: u32 = 1;
    const SE_KERNEL_OBJECT: u32 = 6;
    const OWNER_SECURITY_INFORMATION: u32 = 0x0000_0001;
    /// `SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS` prevents a squatting named-pipe server from
    /// impersonating the connecting CLI user via `ImpersonateNamedPipeClient`.
    pub const CLIENT_SQOS_ANONYMOUS: u32 = 0x0010_0000;

    #[repr(C)]
    struct SecurityAttributes {
        n_length: u32,
        lp_security_descriptor: *mut c_void,
        b_inherit_handle: i32,
    }

    #[repr(C)]
    struct SidAndAttributes {
        sid: *mut c_void,
        attributes: u32,
    }

    #[repr(C)]
    struct TokenUser {
        user: SidAndAttributes,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> isize;
        fn CloseHandle(h_object: isize) -> i32;
        fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn OpenProcessToken(
            process_handle: isize,
            desired_access: u32,
            token_handle: *mut isize,
        ) -> i32;
        fn GetTokenInformation(
            token_handle: isize,
            token_information_class: u32,
            token_information: *mut c_void,
            token_information_length: u32,
            return_length: *mut u32,
        ) -> i32;
        fn ConvertSidToStringSidW(sid: *const c_void, string_sid: *mut *mut u16) -> i32;
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            string_security_descriptor: *const u16,
            string_sd_revision: u32,
            security_descriptor: *mut *mut c_void,
            security_descriptor_size: *mut u32,
        ) -> i32;
        fn GetSecurityInfo(
            handle: *mut c_void,
            object_type: u32,
            security_info: u32,
            ppsid_owner: *mut *mut c_void,
            ppsid_group: *mut *mut c_void,
            ppdacl: *mut *mut c_void,
            ppsacl: *mut *mut c_void,
            ppsecurity_descriptor: *mut *mut c_void,
        ) -> u32;
    }

    struct HandleGuard(isize);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if self.0 != 0 {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    struct LocalMemGuard(*mut c_void);
    impl Drop for LocalMemGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    LocalFree(self.0);
                }
            }
        }
    }

    /// Owner-only Windows security descriptor (`D:P(A;;GA;;;<USER_SID>)(A;;GA;;;SY)`),
    /// preventing other local users on a shared Windows host from connecting to the IPC pipe.
    pub struct OwnerOnlyPipeSecurity {
        sd: *mut c_void,
    }

    unsafe impl Send for OwnerOnlyPipeSecurity {}
    unsafe impl Sync for OwnerOnlyPipeSecurity {}

    impl Drop for OwnerOnlyPipeSecurity {
        fn drop(&mut self) {
            if !self.sd.is_null() {
                unsafe {
                    LocalFree(self.sd);
                }
                self.sd = ptr::null_mut();
            }
        }
    }

    unsafe fn sid_to_string(sid: *const c_void) -> Result<String> {
        if sid.is_null() {
            return Err(BtError::Ipc("null Windows SID pointer".into()));
        }
        let mut sid_wstr: *mut u16 = ptr::null_mut();
        if ConvertSidToStringSidW(sid, &mut sid_wstr) == 0 || sid_wstr.is_null() {
            return Err(BtError::Ipc(format!(
                "ConvertSidToStringSidW failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        let _sid_guard = LocalMemGuard(sid_wstr as *mut c_void);
        let mut sid_len = 0usize;
        while *sid_wstr.add(sid_len) != 0 {
            sid_len += 1;
        }
        Ok(String::from_utf16_lossy(std::slice::from_raw_parts(
            sid_wstr, sid_len,
        )))
    }

    pub fn current_user_sid_string() -> Result<String> {
        unsafe {
            let mut token: isize = 0;
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return Err(BtError::Ipc(format!(
                    "OpenProcessToken failed: {}",
                    std::io::Error::last_os_error()
                )));
            }
            let _token_guard = HandleGuard(token);

            let mut needed: u32 = 0;
            let _ = GetTokenInformation(token, TOKEN_USER_CLASS, ptr::null_mut(), 0, &mut needed);
            if (needed as usize) < std::mem::size_of::<TokenUser>() {
                return Err(BtError::Ipc(format!(
                    "GetTokenInformation size query failed: {}",
                    std::io::Error::last_os_error()
                )));
            }
            // Pointer-aligned allocation so casting to `*const TokenUser` is sound.
            let words = (needed as usize).div_ceil(std::mem::size_of::<usize>());
            let mut buf = vec![0usize; words];
            let cap_bytes = (words * std::mem::size_of::<usize>()) as u32;
            let mut returned: u32 = 0;
            if GetTokenInformation(
                token,
                TOKEN_USER_CLASS,
                buf.as_mut_ptr() as *mut c_void,
                cap_bytes,
                &mut returned,
            ) == 0
                || (returned as usize) < std::mem::size_of::<TokenUser>()
            {
                return Err(BtError::Ipc(format!(
                    "GetTokenInformation failed: {}",
                    std::io::Error::last_os_error()
                )));
            }
            let token_user = &*(buf.as_ptr() as *const TokenUser);
            sid_to_string(token_user.user.sid)
        }
    }

    pub fn verify_handle_owner_sid(handle: *mut c_void, expected_sid: &str) -> Result<()> {
        unsafe {
            let mut owner_sid: *mut c_void = ptr::null_mut();
            let mut sd: *mut c_void = ptr::null_mut();
            let status = GetSecurityInfo(
                handle,
                SE_KERNEL_OBJECT,
                OWNER_SECURITY_INFORMATION,
                &mut owner_sid,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                &mut sd,
            );
            let _sd_guard = LocalMemGuard(sd);
            if status != 0 {
                return Err(BtError::Ipc(format!(
                    "GetSecurityInfo failed on named pipe handle (win32 error {status})"
                )));
            }
            let actual_sid = sid_to_string(owner_sid)?;
            if !actual_sid.eq_ignore_ascii_case(expected_sid) {
                return Err(BtError::Ipc(format!(
                    "refusing IPC named pipe owned by foreign SID '{actual_sid}'"
                )));
            }
            Ok(())
        }
    }

    impl OwnerOnlyPipeSecurity {
        pub fn for_user_sid(user_sid: &str) -> Result<Self> {
            unsafe {
                // Explicitly pin the pipe owner (`O:{user_sid}`) in addition to the protected DACL:
                // on elevated Windows Administrator tokens, omitting `O:` causes Windows to assign
                // `BUILTIN\Administrators` (`S-1-5-32-544`) as owner, which fails `verify_handle_owner_sid`.
                let sddl = format!("O:{user_sid}D:P(A;;GA;;;{user_sid})(A;;GA;;;SY)\0");
                let sddl_w: Vec<u16> = sddl.encode_utf16().collect();
                let mut sd: *mut c_void = ptr::null_mut();
                if ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl_w.as_ptr(),
                    SDDL_REVISION_1,
                    &mut sd,
                    ptr::null_mut(),
                ) == 0
                    || sd.is_null()
                {
                    return Err(BtError::Ipc(format!(
                        "ConvertStringSecurityDescriptorToSecurityDescriptorW failed: {}",
                        std::io::Error::last_os_error()
                    )));
                }
                Ok(Self { sd })
            }
        }

        pub fn create_pipe(
            &self,
            opts: &tokio::net::windows::named_pipe::ServerOptions,
            pipe_name: &str,
        ) -> std::io::Result<tokio::net::windows::named_pipe::NamedPipeServer> {
            let mut sa = SecurityAttributes {
                n_length: std::mem::size_of::<SecurityAttributes>() as u32,
                lp_security_descriptor: self.sd,
                b_inherit_handle: 0,
            };
            unsafe {
                opts.create_with_security_attributes_raw(
                    pipe_name,
                    &mut sa as *mut SecurityAttributes as *mut c_void,
                )
            }
        }
    }
}

pub struct IpcServer {
    #[cfg(unix)]
    socket_path: PathBuf,
    task: tokio::task::JoinHandle<()>,
    conn_sem: Arc<Semaphore>,
    shutdown_called: bool,
}

impl IpcServer {
    /// Start the local IPC listener and forward decoded commands to `cmd_tx`.
    /// Enforces `0o700` on `data_dir` BEFORE binding the Unix socket (eliminating any
    /// `bind()` -> `chmod(0o600)` TOCTOU race), caps concurrent IPC sessions, and blocks
    /// remote SMB clients on Windows named pipes.
    pub async fn bind(data_dir: &Path, cmd_tx: mpsc::Sender<IncomingIpcCommand>) -> Result<Self> {
        crate::config::create_private_dir_all(data_dir)?;
        let conn_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_IPC_CONNS));
        let sessions = conn_sem.clone();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let sock_path = unix_socket_path(data_dir);
            if let Ok(md) = std::fs::symlink_metadata(&sock_path) {
                if md.file_type().is_symlink() {
                    return Err(BtError::Ipc(format!(
                        "refusing symlinked IPC socket path {}",
                        sock_path.display()
                    )));
                }
                if tokio::net::UnixStream::connect(&sock_path).await.is_ok() {
                    return Err(BtError::Ipc(format!(
                        "another pipe bt seed instance is already running at {}",
                        sock_path.display()
                    )));
                }
                let _ = std::fs::remove_file(&sock_path);
            }
            let listener = tokio::net::UnixListener::bind(&sock_path)
                .map_err(|e| BtError::Ipc(format!("bind {}: {e}", sock_path.display())))?;
            std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600))?;

            let task = tokio::spawn(async move {
                loop {
                    let (stream, _) = match listener.accept().await {
                        Ok(pair) => pair,
                        Err(_) => {
                            // Never kill the daemon IPC listener on a transient accept error (e.g. EMFILE/ECONNABORTED).
                            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
                            continue;
                        }
                    };
                    let Ok(permit) = conn_sem.clone().try_acquire_owned() else {
                        drop(stream);
                        continue;
                    };
                    let tx = cmd_tx.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        let _ = serve_stream(stream, tx).await;
                    });
                }
            });
            Ok(Self {
                socket_path: sock_path,
                task,
                conn_sem: sessions,
                shutdown_called: false,
            })
        }

        #[cfg(windows)]
        {
            use tokio::net::windows::named_pipe::ServerOptions;
            let user_sid = win_sec::current_user_sid_string()?;
            let pipe_name = windows_pipe_name(data_dir, &user_sid);
            let pipe_sec = win_sec::OwnerOnlyPipeSecurity::for_user_sid(&user_sid)?;
            let mut first_opts = ServerOptions::new();
            first_opts
                .first_pipe_instance(true)
                .reject_remote_clients(true);
            let mut server = pipe_sec
                .create_pipe(&first_opts, &pipe_name)
                .map_err(|e| BtError::Ipc(format!("create named pipe {pipe_name}: {e}")))?;

            let task = tokio::spawn(async move {
                loop {
                    let connect_ok = server.connect().await.is_ok();
                    let connected = server;
                    if connect_ok {
                        if let Ok(permit) = conn_sem.clone().try_acquire_owned() {
                            let tx = cmd_tx.clone();
                            tokio::spawn(async move {
                                let _permit = permit;
                                let _ = serve_stream(connected, tx).await;
                            });
                        } else {
                            drop(connected);
                        }
                    } else {
                        drop(connected);
                        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
                    }
                    let mut next_opts = ServerOptions::new();
                    next_opts.reject_remote_clients(true);
                    loop {
                        match pipe_sec.create_pipe(&next_opts, &pipe_name) {
                            Ok(next) => {
                                server = next;
                                break;
                            }
                            Err(_) => {
                                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                            }
                        }
                    }
                }
            });
            Ok(Self {
                task,
                conn_sem: sessions,
                shutdown_called: false,
            })
        }
    }

    fn shutdown_inner(&mut self) {
        if self.shutdown_called {
            return;
        }
        self.shutdown_called = true;
        self.task.abort();
        #[cfg(unix)]
        {
            let _ = std::fs::remove_file(&self.socket_path);
        }
    }

    pub fn shutdown(mut self) {
        self.shutdown_inner();
    }

    /// As [`Self::shutdown`], but first lets the open sessions finish: each reply is written by its
    /// own task, so a daemon that exits right after answering `stop` could end before the answer
    /// left, and `pipe bt stop` then reported an error for a stop that worked. Bounded, so a client
    /// that never sends its request cannot hold the exit up.
    pub async fn shutdown_after_replies(mut self) {
        self.shutdown_inner();
        let all = self.conn_sem.acquire_many(MAX_CONCURRENT_IPC_CONNS as u32);
        let _ = tokio::time::timeout(IPC_DRAIN_TIMEOUT, all).await;
    }
}

impl Drop for IpcServer {
    fn drop(&mut self) {
        self.shutdown_inner();
    }
}

async fn serve_stream<S>(stream: S, cmd_tx: mpsc::Sender<IncomingIpcCommand>) -> Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let (read_half, mut write_half) = tokio::io::split(stream);
    let reader = BufReader::new(read_half);
    let mut line = String::new();
    let n = tokio::time::timeout(
        IPC_READ_TIMEOUT,
        reader
            .take((MAX_IPC_LINE_BYTES + 1) as u64)
            .read_line(&mut line),
    )
    .await
    .map_err(|_| BtError::Ipc("IPC request read timed out".into()))??;
    if n == 0 || n > MAX_IPC_LINE_BYTES {
        return Ok(());
    }
    let response = match serde_json::from_str::<IpcRequest>(line.trim()) {
        Ok(request) => {
            let reply_timeout = match &request {
                IpcRequest::Pin { .. }
                | IpcRequest::ImportCrossSeed { .. }
                | IpcRequest::Prune { .. } => IPC_CLIENT_LONG_REPLY_TIMEOUT,
                IpcRequest::Status
                | IpcRequest::Unpin { .. }
                | IpcRequest::Scrub { .. }
                | IpcRequest::Stop => IPC_CLIENT_FAST_REPLY_TIMEOUT,
            };
            let (resp_tx, resp_rx) = oneshot::channel();
            match cmd_tx
                .send_timeout(
                    IncomingIpcCommand {
                        request,
                        respond: resp_tx,
                    },
                    reply_timeout,
                )
                .await
            {
                Err(tokio::sync::mpsc::error::SendTimeoutError::Closed(_)) => IpcResponse::Err {
                    message: "daemon is shutting down".into(),
                },
                Err(tokio::sync::mpsc::error::SendTimeoutError::Timeout(_)) => IpcResponse::Err {
                    message: "daemon IPC queue saturated; retry shortly".into(),
                },
                Ok(()) => {
                    // Bound server-side wait to match the client's reply timeout (without aborting
                    // on read-side EOF so half-closed `SHUT_WR` callers like `nc -U`/`socat` still
                    // receive their reply). Dropping `resp_rx` on timeout releases `conn_sem` and
                    // causes the daemon to skip stale timed-out deferred commands via `is_closed()`.
                    match tokio::time::timeout(reply_timeout, resp_rx).await {
                        Ok(Ok(resp)) => resp,
                        Ok(Err(_)) => IpcResponse::Err {
                            message: "daemon closed before replying".into(),
                        },
                        Err(_) => return Ok(()),
                    }
                }
            }
        }
        Err(e) => IpcResponse::Err {
            message: format!("invalid IPC request: {e}"),
        },
    };
    let mut out = serde_json::to_vec(&response)?;
    out.push(b'\n');
    tokio::time::timeout(IPC_WRITE_TIMEOUT, async {
        write_half.write_all(&out).await?;
        write_half.flush().await
    })
    .await
    .map_err(|_| BtError::Ipc("IPC reply write timed out".into()))??;
    Ok(())
}

/// Send one IPC request to a running local `pipe bt seed` daemon and return its JSON response.
pub async fn send_ipc_request(data_dir: &Path, request: &IpcRequest) -> Result<IpcResponse> {
    #[cfg(unix)]
    {
        let sock_path = unix_socket_path(data_dir);
        let stream = tokio::net::UnixStream::connect(&sock_path)
            .await
            .map_err(|e| {
                BtError::Ipc(format!(
                    "could not connect to running pipe bt daemon at {}: {e}",
                    sock_path.display()
                ))
            })?;
        roundtrip_client(stream, request).await
    }

    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        use tokio::net::windows::named_pipe::ClientOptions;
        let user_sid = win_sec::current_user_sid_string()?;
        let pipe_name = windows_pipe_name(data_dir, &user_sid);
        let stream = ClientOptions::new()
            .security_qos_flags(win_sec::CLIENT_SQOS_ANONYMOUS)
            .open(&pipe_name)
            .map_err(|e| {
                BtError::Ipc(format!(
                    "could not connect to running pipe bt daemon at {pipe_name}: {e}"
                ))
            })?;
        win_sec::verify_handle_owner_sid(stream.as_raw_handle(), &user_sid)?;
        roundtrip_client(stream, request).await
    }
}

async fn roundtrip_client<S>(stream: S, request: &IpcRequest) -> Result<IpcResponse>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let (read_half, mut write_half) = tokio::io::split(stream);
    let mut encoded = serde_json::to_vec(request)?;
    encoded.push(b'\n');
    tokio::time::timeout(IPC_WRITE_TIMEOUT, async {
        write_half.write_all(&encoded).await?;
        write_half.flush().await
    })
    .await
    .map_err(|_| BtError::Ipc("IPC request write timed out".into()))??;

    let reply_timeout = match request {
        IpcRequest::Pin { .. } | IpcRequest::ImportCrossSeed { .. } | IpcRequest::Prune { .. } => {
            IPC_CLIENT_LONG_REPLY_TIMEOUT
        }
        IpcRequest::Status
        | IpcRequest::Unpin { .. }
        | IpcRequest::Scrub { .. }
        | IpcRequest::Stop => IPC_CLIENT_FAST_REPLY_TIMEOUT,
    };
    let reader = BufReader::new(read_half);
    let mut line = String::new();
    let n = tokio::time::timeout(
        reply_timeout,
        reader
            .take((MAX_IPC_LINE_BYTES + 1) as u64)
            .read_line(&mut line),
    )
    .await
    .map_err(|_| BtError::Ipc("daemon IPC reply timed out".into()))??;
    if n == 0 {
        return Err(BtError::Ipc(
            "daemon closed IPC stream without reply".into(),
        ));
    }
    if n > MAX_IPC_LINE_BYTES {
        return Err(BtError::Ipc("daemon IPC reply exceeded size limit".into()));
    }
    Ok(serde_json::from_str(line.trim())?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn ipc_roundtrip_serves_status_over_local_socket() {
        let dir = tempfile::tempdir().unwrap();
        let (tx, mut rx) = mpsc::channel(8);
        let server = IpcServer::bind(dir.path(), tx).await.unwrap();

        let responder = tokio::spawn(async move {
            let cmd = rx.recv().await.unwrap();
            assert!(matches!(cmd.request, IpcRequest::Status));
            let _ = cmd.respond.send(IpcResponse::Ok {
                data: serde_json::json!({"running": true, "swarms": 2}),
            });
        });

        let resp = send_ipc_request(dir.path(), &IpcRequest::Status)
            .await
            .unwrap();
        match resp {
            IpcResponse::Ok { data } => {
                assert_eq!(data["running"], true);
                assert_eq!(data["swarms"], 2);
            }
            IpcResponse::Err { message } => panic!("unexpected error: {message}"),
        }
        responder.await.unwrap();
        server.shutdown();
    }

    /// The daemon answers `stop` and exits at once: the answer must still arrive.
    #[cfg(unix)]
    #[test]
    fn stop_reply_arrives_although_the_daemon_exits_right_after_it() {
        use std::io::{Read, Write};
        let dir = tempfile::tempdir().unwrap();
        // One thread: the task that writes the reply runs only if the shutdown waits for it.
        let daemon = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let (tx, mut rx) = mpsc::channel(8);
        let server = daemon.block_on(IpcServer::bind(dir.path(), tx)).unwrap();
        let mut client =
            std::os::unix::net::UnixStream::connect(unix_socket_path(dir.path())).unwrap();
        let mut request = serde_json::to_vec(&IpcRequest::Stop).unwrap();
        request.push(b'\n');
        client.write_all(&request).unwrap();
        daemon.block_on(async {
            let cmd = rx.recv().await.unwrap();
            let _ = cmd.respond.send(IpcResponse::Ok {
                data: serde_json::json!({"stopping": true}),
            });
            server.shutdown_after_replies().await;
        });
        drop(daemon);
        let mut reply = String::new();
        client.read_to_string(&mut reply).unwrap();
        assert!(reply.contains("stopping"), "no reply: {reply:?}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn ipc_enforces_private_permissions_and_rejects_symlink_socket() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("private-bt");
        let (tx, _rx) = mpsc::channel(4);
        let server = IpcServer::bind(&data_dir, tx).await.unwrap();

        let dir_mode = std::fs::metadata(&data_dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700, "data_dir must be 0o700 before socket bind");
        let sock_mode = std::fs::metadata(unix_socket_path(&data_dir))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(sock_mode, 0o600, "IPC Unix socket must be 0o600");
        server.shutdown();

        // Symlinked socket path must be rejected before binding or removing
        let sym_dir = dir.path().join("sym-bt");
        std::fs::create_dir_all(&sym_dir).unwrap();
        let decoy = dir.path().join("decoy");
        std::fs::write(&decoy, b"keep").unwrap();
        symlink(&decoy, unix_socket_path(&sym_dir)).unwrap();
        let (tx2, _rx2) = mpsc::channel(4);
        assert!(IpcServer::bind(&sym_dir, tx2).await.is_err());
        assert_eq!(std::fs::read(&decoy).unwrap(), b"keep");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn ipc_serves_reply_when_unix_client_half_closes_write_side() {
        use std::time::Duration;
        use tokio::net::UnixStream;

        let dir = tempfile::tempdir().unwrap();
        let (tx, mut rx) = mpsc::channel(8);
        let server = IpcServer::bind(dir.path(), tx).await.unwrap();

        let responder = tokio::spawn(async move {
            let cmd = rx.recv().await.unwrap();
            assert!(matches!(cmd.request, IpcRequest::Status));
            // Simulate daemon work happening after the client sends SHUT_WR.
            tokio::time::sleep(Duration::from_millis(50)).await;
            let _ = cmd.respond.send(IpcResponse::Ok {
                data: serde_json::json!({"half_close_ok": true}),
            });
        });

        let stream = UnixStream::connect(unix_socket_path(dir.path()))
            .await
            .unwrap();
        let (read_half, mut write_half) = tokio::io::split(stream);
        let mut req = serde_json::to_vec(&IpcRequest::Status).unwrap();
        req.push(b'\n');
        write_half.write_all(&req).await.unwrap();
        write_half.flush().await.unwrap();
        // Half-close write side (SHUT_WR), as `nc -U` / `socat` clients do.
        write_half.shutdown().await.unwrap();

        let mut reader = BufReader::new(read_half);
        let mut line = String::new();
        let n = tokio::time::timeout(Duration::from_secs(3), reader.read_line(&mut line))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0, "server must reply despite client SHUT_WR half-close");
        let resp: IpcResponse = serde_json::from_str(line.trim()).unwrap();
        match resp {
            IpcResponse::Ok { data } => assert_eq!(data["half_close_ok"], true),
            IpcResponse::Err { message } => panic!("unexpected error: {message}"),
        }
        responder.await.unwrap();
        server.shutdown();
    }

    #[test]
    fn import_cross_seed_ipc_request_preserves_optional_metadata_and_defaults() {
        let legacy_json = r#"{"method":"import_cross_seed","infohash_v2":"aa","staging_dir":"/tmp/w","torrent_path":"/tmp/t"}"#;
        let parsed_legacy: IpcRequest = serde_json::from_str(legacy_json).unwrap();
        match parsed_legacy {
            IpcRequest::ImportCrossSeed {
                namespace,
                name,
                tag,
                ..
            } => {
                assert!(namespace.is_none());
                assert!(name.is_none());
                assert!(tag.is_none());
            }
            other => panic!("unexpected variant: {other:?}"),
        }

        let full_req = IpcRequest::ImportCrossSeed {
            infohash_v2: "bb".into(),
            staging_dir: "/tmp/s/weights".into(),
            torrent_path: "/tmp/s/bb.torrent".into(),
            namespace: Some("acme".into()),
            name: Some("coder".into()),
            tag: Some("latest".into()),
        };
        let roundtrip: IpcRequest =
            serde_json::from_str(&serde_json::to_string(&full_req).unwrap()).unwrap();
        match roundtrip {
            IpcRequest::ImportCrossSeed {
                namespace,
                name,
                tag,
                ..
            } => {
                assert_eq!(namespace.as_deref(), Some("acme"));
                assert_eq!(name.as_deref(), Some("coder"));
                assert_eq!(tag.as_deref(), Some("latest"));
            }
            other => panic!("unexpected variant: {other:?}"),
        }
    }
}
