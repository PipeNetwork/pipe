#![no_main]

use libfuzzer_sys::fuzz_target;
use pipe_privacy_ring::{
    encryption::{trial_decrypt_note, EncryptedNotePayload},
    field::Fr,
    store::decrypt_pipeenc2,
};

fuzz_target!(|data: &[u8]| {
    if let Some(note) = EncryptedNotePayload::from_bytes(data) {
        let _ = note.commit_to_fr();
        let sk = [0x11u8; 32];
        let prog = [0x50u8; 32];
        let _ = trial_decrypt_note(&sk, &prog, &note, Fr::ZERO);
    }
    // Never panic on truncated, version-1, or corrupted PIPEENC2 streams.
    // Guard KDF cost check happens inside decrypt_pipeenc2 before Argon2 runs.
    let _ = decrypt_pipeenc2(data, "fuzz-passphrase");
});
