//! Typed DTOs for paid customer sBPF edge programs (`/v1/solana/programs`).
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const MAX_PROGRAM_ELF_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_PROGRAM_CONFIG_BYTES: usize = 8 * 1024;
pub const MAX_PROGRAM_LEAN_SOURCE_BYTES: usize = 256 * 1024;
pub const PROGRAM_ABI_VERSION: &str = "pipe-sbpf-v1";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProgramTriggerKind {
    Http,
    Stream,
}

impl ProgramTriggerKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Stream => "stream",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "http" => Some(Self::Http),
            "stream" => Some(Self::Stream),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProgramSourceKind {
    Elf,
    Lean4,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProgramStatus {
    Compiling,
    Active,
    CompileFailed,
    Disabled,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProgramTierQuotas {
    pub plan: String,
    pub max_programs: u32,
    pub max_map_bytes: usize,
    pub max_http_cu: u64,
    pub max_stream_cu: u64,
    pub max_invocations_per_day: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeanAttestation {
    pub schema: String,
    pub lean_toolchain: String,
    pub compiler_version: String,
    pub source_sha256: String,
    pub elf_sha256: String,
    #[serde(default)]
    pub theorems: Vec<String>,
    #[serde(default)]
    pub axioms: Vec<String>,
    #[serde(default)]
    pub syscalls: Vec<String>,
    #[serde(default)]
    pub static_cu_bound: u64,
    #[serde(default)]
    pub insn_count: u64,
    #[serde(default)]
    pub elf_bytes: u64,
    pub verified: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProgramCompileJobSummary {
    pub id: Uuid,
    pub status: String,
    pub source_sha256: String,
    pub elf_sha256: Option<String>,
    pub attestation: Option<LeanAttestation>,
    pub compiler_log: Option<String>,
    pub error_message: Option<String>,
    pub created_at: String,
    pub finished_at: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProgramSummary {
    pub id: Uuid,
    pub name: String,
    pub trigger_kind: ProgramTriggerKind,
    pub source_kind: ProgramSourceKind,
    pub status: ProgramStatus,
    pub elf_sha256: Option<String>,
    pub elf_size_bytes: Option<i32>,
    pub abi_version: String,
    pub config_bytes_len: usize,
    pub lean_verified: bool,
    pub lean_attestation: Option<LeanAttestation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lean_source: Option<String>,
    pub error_message: Option<String>,
    pub max_cu_override: Option<i32>,
    pub max_map_bytes_override: Option<i32>,
    pub created_at: String,
    pub updated_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latest_compile_job: Option<ProgramCompileJobSummary>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProgramListResponse {
    pub entitlement: Option<ProgramTierQuotas>,
    pub programs: Vec<ProgramSummary>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProgramMetricsBucket {
    pub hour: String,
    pub invocations: i64,
    pub errors: i64,
    pub cu_used: i64,
    pub frames_passed: i64,
    pub frames_dropped: i64,
    pub frames_emitted: i64,
    pub bytes_in: i64,
    pub bytes_out: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProgramMetricsTotals {
    pub invocations: i64,
    pub errors: i64,
    pub cu_used: i64,
    pub frames_passed: i64,
    pub frames_dropped: i64,
    pub frames_emitted: i64,
    pub bytes_in: i64,
    pub bytes_out: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProgramMetricsResponse {
    pub program_id: Uuid,
    pub from: String,
    pub to: String,
    pub totals: ProgramMetricsTotals,
    pub buckets: Vec<ProgramMetricsBucket>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CreateProgramRequest {
    pub name: String,
    pub trigger_kind: ProgramTriggerKind,
    pub source_kind: ProgramSourceKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub elf_base64: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lean_source: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub config_base64: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_cu_override: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_map_bytes_override: Option<u32>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct UpdateProgramRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_kind: Option<ProgramSourceKind>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub elf_base64: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lean_source: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub config_base64: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_cu_override: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_map_bytes_override: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
}
