//! Private storage v1. The only allowed control records are in the wire crate.
//! Chunk bytes and proofs have separate peer-only codecs.
//!
//! Build a [Control] using the reviewed [wire::Policy] and implement
//! [Account] with an existing customer session. Persist [Credentials] only
//! through [Credentials::protect]. Call [Client::with_checkpoints] for every
//! persistent profile. Failures can be inspected as [TransferError] or
//! [ControlError]. The application owns cancellation and its local journal.
//!
//! ```no_run
//! use pipe_private::{Client, Journal, Transfer, wire::Phase};
//! use std::{fs::File, path::PathBuf, time::Duration};
//!
//! async fn copy(client: &Client, profile: PathBuf, input: File,
//!               output: tokio::fs::File) -> anyhow::Result<()> {
//!     let tx = Transfer::new(|p| eprintln!("{:?} {}/{}", p.stage, p.bytes, p.total));
//!     // A clone can call pause() from the application's cancellation handler.
//!     let size = input.metadata()?.len();
//!     let journal = client.prepare(input, size, "/videos/demo.mp4".to_owned(),
//!                                  profile.clone(), tx.clone()).await?;
//!     let id = journal.version().id;
//!     // Store the transfer id locally before attempting network work.
//!     // To resume, reopen Journal::open(&profile, id, client.device()) and
//!     // pass Arc::new(reopened) with a new Transfer to upload().
//!     let result = client.upload(journal, &tx, Duration::from_secs(3600)).await?;
//!     anyhow::ensure!(result.phase == Phase::Published && result.copies == 3);
//!     std::fs::remove_file(Journal::location(&profile, id))?;
//!     let entry = client.manifest(id).await?;
//!     client.download(&entry, 0..size, output, &tx).await
//! }
//! ```
//!
//! The download range is half-open. Use a new, private temporary output
//! and sync it before exposing the completed file to other applications.
#![forbid(unsafe_code)]
pub use pipe_storage_wire as wire;
mod disk;
pub mod local;
pub use disk::{Stats, Store};

use anyhow::{ensure, Result};
use wire::*;

/// The data-plane body contains one bounded path and exactly one encrypted
/// chunk. It has no JSON representation or control endpoint.
#[derive(Clone)]
pub struct Chunk {
    pub path: Vec<Hash>,
    pub bytes: Vec<u8>,
}
impl Chunk {
    pub fn check(&self, version: &Version, index: u64) -> Result<()> {
        ensure!(
            self.bytes.len() as u64 == version.length(index)?,
            "wrong chunk length"
        );
        verify_path(version, index, Hash::digest(&self.bytes), &self.path)
    }
}

mod peer;
mod rendezvous;
mod transport;
pub use peer::Service;
pub use transport::{cert_pin, Link};

mod agent;
mod control;
pub use control::{Account, Control, ControlError};

#[cfg(test)]
mod scenarios;

mod keys;
pub use keys::{valid_path, Credentials, EnrollMode, Kit, PairFile, Pairing, MAX_PAIR_FILE};

mod spool;
pub use spool::{Journal, LocalUploads, PendingHeader, PendingUpload};
mod checkpoint;
mod sdk;
pub use sdk::{Client, FileInfo, Import, Progress, Stage, Transfer, TransferError};
mod rtc;
