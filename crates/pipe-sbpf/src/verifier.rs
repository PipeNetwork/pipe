use crate::error::{Result, SbpfError};
use crate::limits::MAX_ELF_BYTES;
use crate::syscalls::{allowed_syscall_hashes, build_loader};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use solana_sbpf::{
    ebpf::{self, CALL_IMM},
    elf::Executable,
    verifier::RequisiteVerifier,
};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedElfInfo {
    pub sha256: String,
    pub size_bytes: usize,
    pub sbpf_version: String,
    pub text_bytes: usize,
    pub insn_count: usize,
    pub entry_pc: usize,
}

/// Statically verify an sBPF ELF binary against `pipe-sbpf-v1` limits and syscall allowlist.
pub fn verify_sbpf_elf(elf: &[u8], max_bytes: usize) -> Result<VerifiedElfInfo> {
    let limit = max_bytes.min(MAX_ELF_BYTES);
    if elf.is_empty() {
        return Err(SbpfError::InvalidElf("empty ELF binary".into()));
    }
    if elf.len() > limit {
        return Err(SbpfError::ElfTooLarge {
            actual: elf.len(),
            max: limit,
        });
    }
    let loader =
        build_loader().map_err(|e| SbpfError::VerificationFailed(format!("init loader: {e}")))?;
    let executable =
        Executable::load(elf, loader).map_err(|e| SbpfError::InvalidElf(format!("{e}")))?;
    executable
        .verify::<RequisiteVerifier>()
        .map_err(|e| SbpfError::VerificationFailed(format!("{e}")))?;

    let (_, text) = executable.get_text_bytes();
    let ver = executable.get_sbpf_version();
    // Double-check every static syscall instruction targets our strict allowlist.
    if ver.static_syscalls() {
        let allowed = allowed_syscall_hashes();
        let insn_count = text.len() / ebpf::INSN_SIZE;
        let mut pc = 0usize;
        while pc < insn_count {
            let insn = ebpf::get_insn(text, pc);
            if insn.opc == CALL_IMM && insn.src == 0 {
                let id = insn.imm as u32;
                if !allowed.contains(&id) {
                    return Err(SbpfError::VerificationFailed(format!(
                        "disallowed syscall hash {id:#010x} at insn #{pc}"
                    )));
                }
            }
            if insn.opc == ebpf::LD_DW_IMM {
                pc += 2;
            } else {
                pc += 1;
            }
        }
    }

    let sha256 = hex::encode(Sha256::digest(elf));
    Ok(VerifiedElfInfo {
        sha256,
        size_bytes: elf.len(),
        sbpf_version: format!("{ver:?}"),
        text_bytes: text.len(),
        insn_count: text.len() / ebpf::INSN_SIZE,
        entry_pc: executable.get_entrypoint_instruction_offset(),
    })
}
