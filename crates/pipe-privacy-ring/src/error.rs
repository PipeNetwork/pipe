//! Hardened error codes for the Anonymous Solana Privacy Ring SVM / sBPF verifier.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum RingError {
    /// A public input scalar was `>= p` (BN254 scalar field modulus).
    NonCanonicalFieldElement = 6000,
    /// A Groth16 proof G1/G2 coordinate was `>= q` (BN254 base field modulus).
    NonCanonicalProofPoint = 6001,
    /// Current Solana `Clock::slot` exceeded `expiry_slot`.
    ProofExpired = 6002,
    /// `is_shield` flag was not strictly `0` or `1`.
    InvalidDirectionFlag = 6003,
    /// On-chain reconstructed `tx_binding_hash` did not match the proof's bound hash.
    TxBindingMismatch = 6004,
    /// Submitted Merkle root is not present in the 1024-entry historical ring buffer.
    UnknownMerkleRoot = 6005,
    /// Proof's `ring_program_id` does not match this deployed program ID.
    ProgramIdMismatch = 6006,
    /// Two input slots in the same transaction presented the same nullifier hash.
    DuplicateNullifier = 6007,
    /// Nullifier PDA already exists (double-spend / replay attempt).
    NullifierAlreadySpent = 6008,
    /// Nullifier PDA account is not cleanly uninitialized (non-zero lamports/data/wrong owner).
    NullifierAccountNotUninitialized = 6009,
    /// Groth16 pairing equation failed on `alt_bn128`.
    InvalidGroth16Proof = 6010,
    /// Mint carries a forbidden Token-2022 extension (TransferHook, PermanentDelegate, etc.).
    UnsupportedToken2022Extension = 6011,
    /// Post-transfer vault token balance delta did not equal exact expected `public_delta_amount`.
    VaultBalanceDeltaMismatch = 6012,
    /// Shielded accounting invariant violated or arithmetic overflow/underflow.
    VaultInvariantViolation = 6013,
    /// Shield/unshield amount violates the pool's denomination bucket policy.
    DenominationBucketViolation = 6014,
    /// CPI reentrancy guard is already engaged.
    ReentrancyDetected = 6015,
    /// Unexpected CPI target program (not allowlisted SPL Token / System program).
    InvalidCpiProgram = 6016,
    /// The depth-26 Merkle tree is full (`2^26` leaves), or so nearly full that only withdrawals
    /// are accepted.
    MerkleTreeFull = 6017,
    /// Malformed instruction payload or account slice length.
    InvalidInstructionData = 6018,
    /// Derived PDA address did not match the passed account key.
    PdaMismatch = 6019,
    /// Unauthorized admin/init operation or already-initialized ring state.
    AlreadyInitialized = 6020,
    /// Ring state account has not been initialized yet.
    Uninitialized = 6021,
    /// Invalid verifying key size or malformed IC table.
    InvalidVerifyingKey = 6022,
    /// Classical BN254 Groth16 verification has been irreversibly sunset in favor of PQ v2.
    ClassicalVerifierSunset = 6023,
    /// Invalid verifier migration or sunset state transition.
    InvalidVerifierUpgrade = 6024,
    /// Malformed epoch or Merkle non-membership proof.
    InvalidMerkleProof = 6025,
    /// Signer does not match the configured governance upgrade authority.
    UnauthorizedAuthority = 6026,
    /// Classical sunset attempted before the dual-migration grace period elapsed.
    MigrationGracePeriodActive = 6027,
    /// Post-quantum verifier is not registered and active yet.
    PqVerifierNotActive = 6028,
    /// Emergency BN254 break tripwire witness did not match the challenge point.
    InvalidTripwireWitness = 6029,
    /// Chunked PQ proof buffer is malformed, incomplete, or digest-mismatched.
    InvalidProofBuffer = 6030,
    /// Deposits into this vault are paused. Withdrawals keep working.
    DepositsPaused = 6031,
    /// Deposit is above the vault's per-deposit or total limit.
    DepositLimitExceeded = 6032,
}

impl RingError {
    /// Deterministic compact sBPF verifier return code matching `AnonRing.SbpfBridge`.
    pub const fn sbpf_code(self) -> u64 {
        match self {
            RingError::NonCanonicalFieldElement => 1,
            RingError::NonCanonicalProofPoint => 2,
            RingError::ProofExpired => 3,
            RingError::UnknownMerkleRoot => 4,
            RingError::DuplicateNullifier | RingError::NullifierAlreadySpent => 5,
            RingError::TxBindingMismatch => 6,
            RingError::InvalidGroth16Proof => 7,
            RingError::ClassicalVerifierSunset => 9,
            _ => 8,
        }
    }
}

impl core::fmt::Display for RingError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{self:?} ({})", *self as u32)
    }
}

#[cfg(feature = "std")]
impl std::error::Error for RingError {}
