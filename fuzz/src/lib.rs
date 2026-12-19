//! Helpers shared by the fuzz targets in `fuzz_targets/`.

use std::future::Future;
use std::sync::OnceLock;
use std::task::{Context, Poll, Waker};

/// Drive a future that only does in-memory I/O (tokio's `AsyncRead for &[u8]`,
/// `AsyncWrite for Vec<u8>`) to completion without a runtime. Such futures never return
/// `Pending`; if one does, the harness fails loudly instead of spinning.
pub fn block_on_ready<F: Future>(fut: F) -> F::Output {
    let mut fut = std::pin::pin!(fut);
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..1024 {
        if let Poll::Ready(v) = fut.as_mut().poll(&mut cx) {
            return v;
        }
    }
    panic!("in-memory future returned Pending repeatedly");
}

/// Process-wide single-threaded tokio runtime for targets that need sockets or spawned tasks.
pub fn runtime() -> &'static tokio::runtime::Runtime {
    static RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("build tokio runtime")
    })
}

/// Fixed Ed25519 witness key (seed `[7; 32]`) used as the "trusted" key when a target calls a
/// verifier. Fuzz inputs can never forge its signatures; the point is to run every parsing and
/// bounds check that precedes signature verification.
pub fn trusted_witness_key() -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(&[7u8; 32])
}

pub fn trusted_witness_pubkey_hex() -> String {
    hex::encode(trusted_witness_key().verifying_key().to_bytes())
}
