#!/usr/bin/env bash
set -euo pipefail

export PATH="$HOME/.cargo/bin:$PATH"
export CARGO_INCREMENTAL=0
export CARGO_BUILD_JOBS=2

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

BACKUP="$(mktemp -d)"
cleanup() {
  for f in \
    crates/pipe-privacy-ring/src/field.rs \
    crates/pipe-privacy-ring-program/src/processor.rs \
    crates/pipe-privacy-ring-program/src/sbf_runtime.rs \
    crates/pipe-privacy-ring/src/epoch_nullifier.rs \
    crates/pipe-privacy-ring/src/encryption.rs \
    crates/pipe-privacy-ring/src/state.rs \
    crates/pipe-privacy-ring/src/prover.rs \
    crates/pipe-edge/src/privacy_l1.rs; do
    if [ -f "$BACKUP/$f" ]; then
      cp "$BACKUP/$f" "$f"
    fi
  done
  rm -rf "$BACKUP"
}
trap cleanup EXIT

for f in \
  crates/pipe-privacy-ring/src/field.rs \
  crates/pipe-privacy-ring-program/src/processor.rs \
  crates/pipe-privacy-ring-program/src/sbf_runtime.rs \
  crates/pipe-privacy-ring/src/epoch_nullifier.rs \
  crates/pipe-privacy-ring/src/encryption.rs \
  crates/pipe-privacy-ring/src/state.rs \
  crates/pipe-privacy-ring/src/prover.rs \
  crates/pipe-edge/src/privacy_l1.rs; do
  mkdir -p "$BACKUP/$(dirname "$f")"
  cp "$f" "$BACKUP/$f"
done

run_mutant() {
  local name="$1"
  local file="$2"
  local target="$3"
  local repl="$4"
  shift 4
  echo "=== Mutant: $name ==="
  python3 - "$file" "$target" "$repl" <<'PY'
import sys
path, target, repl = sys.argv[1], sys.argv[2], sys.argv[3]
src = open(path, "r", encoding="utf-8").read()
assert src.count(target) == 1, f"target not unique in {path}: count={src.count(target)}"
open(path, "w", encoding="utf-8").write(src.replace(target, repl, 1))
PY
  if "$@" >/dev/null 2>&1; then
    echo "FAIL: mutant '$name' SURVIVED!"
    exit 1
  fi
  cp "$BACKUP/$file" "$file"
  echo "OK: mutant '$name' KILLED"
}

run_mutant \
  "drop_canonical_fr_check" \
  "crates/pipe-privacy-ring/src/field.rs" \
  "pub fn is_canonical_fr_be(bytes: &[u8; 32]) -> bool {
    lt_be_32(bytes, &FR_MODULUS_BE)
}" \
  "pub fn is_canonical_fr_be(_bytes: &[u8; 32]) -> bool {
    true
}" \
  cargo test --locked -p pipe-privacy-ring --test security_suite -j 2 -- test_17_constant_time_and_side_channel_regression

run_mutant \
  "ignore_classical_sunset" \
  "crates/pipe-privacy-ring-program/src/processor.rs" \
  "if ring.classical_sunset != 0 || ring.verifier_mode == VERIFIER_MODE_V2_PQ_ONLY {
        return Err(RingError::ClassicalVerifierSunset);
    }" \
  "if false {
        return Err(RingError::ClassicalVerifierSunset);
    }" \
  cargo test --locked -p pipe-privacy-ring-program --test svm_processor_e2e -j 2

run_mutant \
  "skip_prev_epoch_nf_check" \
  "crates/pipe-privacy-ring/src/epoch_nullifier.rs" \
  "let Some(pnf) = prev_epoch_nf else {
                return Err(RingError::InvalidInstructionData);
            };" \
  "let Some(pnf) = prev_epoch_nf else {
                return Ok(());
            };" \
  cargo test --locked -p pipe-privacy-ring --test security_suite -j 2 -- test_20_pq_sponge_epoch_nullifier_pruning_and_classical_sunset

run_mutant \
  "drop_xwing_mlkem_pk_binding" \
  "crates/pipe-privacy-ring/src/encryption.rs" \
  "fn mlkem_pk_hash(pk: &[u8]) -> [u8; 32] {
    Sha256::digest(pk).into()
}" \
  "fn mlkem_pk_hash(_pk: &[u8]) -> [u8; 32] {
    [0u8; 32]
}" \
  cargo test --locked -p pipe-privacy-ring --lib -j 2 -- xwing_mlkem_pk_binding_end_to_end

run_mutant \
  "bypass_pq_upgrade_activation_timelock" \
  "crates/pipe-privacy-ring/src/state.rs" \
  "let earliest = self
            .pq_proposal_slot
            .saturating_add(self.min_migration_slots);
        if current_slot < earliest {
            return Err(RingError::MigrationGracePeriodActive);
        }" \
  "let _earliest = self
            .pq_proposal_slot
            .saturating_add(self.min_migration_slots);
        if false {
            return Err(RingError::MigrationGracePeriodActive);
        }" \
  cargo test --locked -p pipe-privacy-ring --test security_suite -j 2 -- test_20_pq_sponge_epoch_nullifier_pruning_and_classical_sunset

run_mutant \
  "drop_ivk_owner_check" \
  "crates/pipe-privacy-ring/src/prover.rs" \
  "pub fn owns_owner_pk_hash(&self, owner_be: &[u8; 32]) -> bool {
        self.owner_pk_hash == *owner_be
            || self
                .diversified_owner_pk_hashes
                .iter()
                .any(|h| h == owner_be)
    }" \
  "pub fn owns_owner_pk_hash(&self, _owner_be: &[u8; 32]) -> bool {
        true
    }" \
  cargo test --locked -p pipe-privacy-ring --test security_suite -j 2 -- test_21_p0_p1_xwing_ivk_diversified_and_mainnet_vk_guard

run_mutant \
  "drop_vault_asset_binding" \
  "crates/pipe-privacy-ring-program/src/processor.rs" \
  "if vault.asset_id_fp != *public_delta_asset {
        return Err(RingError::VaultInvariantViolation);
    }" \
  "if false {
        return Err(RingError::VaultInvariantViolation);
    }" \
  cargo test --locked -p pipe-privacy-ring-program --test svm_processor_e2e -j 2 -- svm_processor_real_groth16_shield_and_security_rejections

run_mutant \
  "overwrite_pruned_epoch_root" \
  "crates/pipe-privacy-ring/src/epoch_nullifier.rs" \
  "if let Some(&existing) = self.pruned_roots.get(&epoch)" \
  "if let Some(&existing) = Option::<&[u8; 32]>::None" \
  cargo test --locked -p pipe-privacy-ring --test security_suite -j 2 -- test_20_pq_sponge_epoch_nullifier_pruning_and_classical_sunset

run_mutant \
  "drop_token2022_unknown_tlv_reject" \
  "crates/pipe-privacy-ring-program/src/sbf_runtime.rs" \
  "_ => return Err(RingError::UnsupportedToken2022Extension)," \
  "_ => continue," \
  cargo test --locked -p pipe-privacy-ring-program --test svm_processor_e2e -j 2 -- live_sbf_entrypoint_wire_tx_spl_cpi_and_security_rejections

run_mutant \
  "drop_geyser_root_pda_check" \
  "crates/pipe-edge/src/privacy_l1.rs" \
  "if acct_arr != expected_root_pda {
            return None;
        }" \
  "if false {
            return None;
        }" \
  cargo test --locked -p pipe-edge --test privacy_edge_e2e -j 2 -- privacy_edge_capability_auth_isolation_and_h2c_grpc

echo "=== ALL 10 PRIVACY MUTANTS KILLED ==="
