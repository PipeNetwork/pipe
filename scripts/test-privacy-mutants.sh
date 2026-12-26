#!/usr/bin/env bash
# Break security checks one at a time and require the test meant for each to notice.
#
# Works on a copy of the source, so an interrupted run cannot leave a broken check behind. A mutant
# only counts as killed if it compiles and the test, which passes without it, then fails.
#
#   scripts/test-privacy-mutants.sh             all
#   scripts/test-privacy-mutants.sh NAME...     only these
set -euo pipefail

cd "$(dirname "$0")/.."
ROOT=$PWD
export CARGO_INCREMENTAL=${CARGO_INCREMENTAL:-1}
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-$ROOT/target/privacy-mutants}
LOG=$(mktemp -d)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK" "$LOG"' EXIT
git ls-files -z --cached --others --exclude-standard \
  | while IFS= read -r -d '' f; do [ -e "$f" ] && printf '%s\0' "$f"; done \
  | tar --null -T - -cf - | tar -xmf - -C "$WORK" # -m: or cargo takes an older build for current
cd "$WORK"

ONLY=("$@")
KILLED=0
declare -A BASELINE=()

fail() {
  echo "FAIL: $1"
  tail -n 40 "$LOG/out" || true
  exit 1
}

# run_mutant NAME FILE ORIGINAL REPLACEMENT PACKAGE TARGET-ARGS TEST
run_mutant() {
  local name=$1 file=$2 original=$3 replacement=$4 package=$5 target=$6 test=$7
  if [ ${#ONLY[@]} -gt 0 ] && [[ " ${ONLY[*]} " != *" $name "* ]]; then return; fi
  echo "=== Mutant: $name ==="
  # shellcheck disable=SC2206
  local cargo=(cargo test --locked -p "$package" $target ${CARGO_BUILD_ARGS:-})
  if [ -z "${BASELINE[$package $target $test]:-}" ]; then
    "${cargo[@]}" -- --exact "$test" >"$LOG/out" 2>&1 || fail "'$test' fails without any mutant"
    grep -q "test result: ok. 1 passed" "$LOG/out" || fail "there is no test '$test'"
    BASELINE[$package $target $test]=1
  fi
  cp "$file" "$LOG/original"
  python3 -I - "$file" "$original" "$replacement" <<'PY'
import sys
path, target, repl = sys.argv[1:]
src = open(path, encoding="utf-8").read()
if src.count(target) != 1:
    sys.exit(f"mutation target found {src.count(target)} times in {path}")
open(path, "w", encoding="utf-8").write(src.replace(target, repl))
PY
  "${cargo[@]}" --no-run >"$LOG/out" 2>&1 || fail "mutant '$name' does not compile"
  if "${cargo[@]}" -- --exact "$test" >"$LOG/out" 2>&1; then
    fail "mutant '$name' SURVIVED '$test'"
  fi
  grep -q "test result: FAILED. 0 passed; 1 failed" "$LOG/out" || fail "'$name': test did not run"
  cp "$LOG/original" "$file"
  touch "$file"
  KILLED=$((KILLED + 1))
  echo "OK: killed"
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
  pipe-privacy-ring "--test security_suite" test_17_constant_time_and_side_channel_regression

run_mutant \
  "ignore_classical_sunset" \
  "crates/pipe-privacy-ring-program/src/processor.rs" \
  "if ring.classical_sunset != 0 || ring.verifier_mode == VERIFIER_MODE_V2_PQ_ONLY {
        return Err(RingError::ClassicalVerifierSunset);
    }" \
  "if false {
        return Err(RingError::ClassicalVerifierSunset);
    }" \
  pipe-privacy-ring-program "--test svm_processor_e2e" svm_processor_real_groth16_shield_and_security_rejections

run_mutant \
  "skip_prev_epoch_nf_check" \
  "crates/pipe-privacy-ring/src/epoch_nullifier.rs" \
  "let Some(pnf) = prev_epoch_nf else {
                return Err(RingError::InvalidInstructionData);
            };" \
  "let Some(pnf) = prev_epoch_nf else {
                return Ok(());
            };" \
  pipe-privacy-ring "--test security_suite" test_20_pq_sponge_epoch_nullifier_pruning_and_classical_sunset

run_mutant \
  "drop_xwing_mlkem_pk_binding" \
  "crates/pipe-privacy-ring/src/encryption.rs" \
  "fn mlkem_pk_hash(pk: &[u8]) -> [u8; 32] {
    Sha256::digest(pk).into()
}" \
  "fn mlkem_pk_hash(_pk: &[u8]) -> [u8; 32] {
    [0u8; 32]
}" \
  pipe-privacy-ring "--lib" encryption::tests::xwing_mlkem_pk_binding_end_to_end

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
  pipe-privacy-ring "--test security_suite" test_20_pq_sponge_epoch_nullifier_pruning_and_classical_sunset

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
  pipe-privacy-ring "--test security_suite" test_21_p0_p1_xwing_ivk_diversified_and_mainnet_vk_guard

run_mutant \
  "drop_vault_asset_binding" \
  "crates/pipe-privacy-ring-program/src/processor.rs" \
  "if vault.asset_id_fp != *public_delta_asset {
        return Err(RingError::VaultInvariantViolation);
    }" \
  "if false {
        return Err(RingError::VaultInvariantViolation);
    }" \
  pipe-privacy-ring-program "--test svm_processor_e2e" svm_processor_real_groth16_shield_and_security_rejections

run_mutant \
  "overwrite_pruned_epoch_root" \
  "crates/pipe-privacy-ring/src/epoch_nullifier.rs" \
  "if let Some(&existing) = self.pruned_roots.get(&epoch)" \
  "if let Some(&existing) = Option::<&[u8; 32]>::None" \
  pipe-privacy-ring "--test security_suite" test_20_pq_sponge_epoch_nullifier_pruning_and_classical_sunset

run_mutant \
  "drop_token2022_unknown_tlv_reject" \
  "crates/pipe-privacy-ring-program/src/sbf_runtime.rs" \
  "_ => return Err(RingError::UnsupportedToken2022Extension)," \
  "_ => continue," \
  pipe-privacy-ring-program "--test svm_processor_e2e" live_sbf_entrypoint_wire_tx_spl_cpi_and_security_rejections

run_mutant \
  "drop_geyser_root_pda_check" \
  "crates/pipe-edge/src/privacy_l1.rs" \
  "if acct_arr != expected_root_pda {
            return None;
        }" \
  "if false {
            return None;
        }" \
  pipe-edge "--test privacy_edge_e2e" privacy_edge_capability_auth_isolation_and_h2c_grpc

run_mutant \
  "drop_deposit_pause" \
  "crates/pipe-privacy-ring/src/state.rs" \
  "if self.deposits_paused != 0 {" \
  "if false {" \
  pipe-privacy-ring "--test security_suite" test_08b_deposit_limits_pause_and_authority

run_mutant \
  "guardian_may_resume_deposits" \
  "crates/pipe-privacy-ring/src/state.rs" \
  "(is_guardian && paused)" \
  "is_guardian" \
  pipe-privacy-ring "--test security_suite" test_08b_deposit_limits_pause_and_authority

run_mutant \
  "accept_authority_from_anyone" \
  "crates/pipe-privacy-ring/src/state.rs" \
  "if self.pending_authority == [0u8; 32] || *signer != self.pending_authority {" \
  "if self.pending_authority == [0u8; 32] {" \
  pipe-privacy-ring "--test security_suite" test_08b_deposit_limits_pause_and_authority

run_mutant \
  "drop_total_deposit_cap" \
  "crates/pipe-privacy-ring/src/state.rs" \
  "|| public_delta_amount > self.max_total.saturating_sub(self.tracked_balance)" \
  "" \
  pipe-privacy-ring "--test security_suite" test_08b_deposit_limits_pause_and_authority

run_mutant \
  "ignore_missing_transfers" \
  "crates/pipe-edge/src/privacy.rs" \
  "if n > leaves || !root_known {" \
  "if false {" \
  pipe-edge "--lib" privacy::settlement_tests::spam_is_not_fetched_and_a_short_history_is_noticed

run_mutant \
  "let_a_front_runner_replace_notes" \
  "crates/pipe-edge/src/privacy.rs" \
  "let ours = tx.ours;" \
  "let ours = false;" \
  pipe-edge "--lib" privacy::settlement_tests::a_front_runner_cannot_replace_the_genuine_notes

run_mutant \
  "forget_broadcasts_on_restart" \
  "crates/pipe-edge/src/privacy.rs" \
  "let sent_here = just_sent || self.broadcast.contains_key(&key);" \
  "let sent_here = just_sent;" \
  pipe-edge "--lib" privacy::settlement_tests::own_notes_are_trusted_after_a_restart_and_a_rebuild

run_mutant \
  "fetch_all_spam" \
  "crates/pipe-edge/src/privacy.rs" \
  "if leaves == c.leaves {" \
  "if false {" \
  pipe-edge "--lib" privacy::settlement_tests::spam_costs_time_only_around_a_transfer

run_mutant \
  "vouch_for_garbage" \
  "crates/pipe-edge/src/privacy.rs" \
  "self.notes[first_leaf..].iter().all(|n| n.submitted_here);" \
  "self.notes[first_leaf..].iter().all(|n| !n.is_unknown());" \
  pipe-edge "--lib" privacy::settlement_tests::garbage_never_becomes_the_pops_own

run_mutant \
  "believe_an_edge_that_a_payment_failed" \
  "src/privacy.rs" \
  "wallet.reconcile_pending_spends(0);" \
  "wallet.reconcile_pending_spends(head_slot);" \
  pipe "--test privacy_chain_recovery" a_lying_edge_cannot_make_anybody_pay_twice

run_mutant \
  "ignore_what_the_second_node_knows" \
  "src/privacy/chain.rs" \
  "wallet.covers(at)?," \
  "wallet.covers(at)? || true," \
  pipe "--test privacy_chain_recovery" a_second_solana_node_notices_what_the_first_one_hides

run_mutant \
  "settle_by_the_first_node_alone" \
  "src/privacy/chain.rs" \
  "if main.leaves > check.leaves {" \
  "if main.leaves > 0 {" \
  pipe "--test privacy_chain_recovery" a_second_solana_node_notices_what_the_first_one_hides

run_mutant \
  "believe_older_roots_unchecked" \
  "src/privacy.rs" \
  "roots.retain(|r| on_chain.contains(&r.to_ascii_lowercase()));" \
  "let _ = on_chain;" \
  pipe "--test privacy_chain_recovery" a_lying_edge_cannot_make_anybody_pay_twice

run_mutant \
  "skip_nullifiers_the_edge_leaves_out" \
  "src/privacy.rs" \
  "let nf = nf.ok_or_else(|| {" \
  "let nf = nf.or(Some([0; 32])).ok_or_else(|| {" \
  pipe "--test privacy_chain_recovery" a_lying_edge_cannot_make_anybody_pay_twice

run_mutant \
  "trust_any_first_edge" \
  "src/privacy.rs" \
  "|| wallet.is_blank()" \
  "|| wallet.edges.is_empty()" \
  pipe "--test privacy_chain_recovery" a_lying_edge_cannot_make_anybody_pay_twice

run_mutant \
  "circuit_free_equality" \
  "crates/pipe-privacy-ring/src/groth16.rs" \
  "    // (a - b) * eq == 0
    cs.enforce_r1cs_constraint(
        || lc_sub(a.lc(), b.lc())," \
  "    // (a - b) * eq == 0
    cs.enforce_r1cs_constraint(
        LinearCombination::new," \
  pipe-privacy-ring "--test circuit_soundness" every_wire_follows_from_the_private_inputs

run_mutant \
  "circuit_free_sbox" \
  "crates/pipe-privacy-ring/src/groth16.rs" \
  "cs.enforce_r1cs_constraint(|| t2.lc(), || t2.lc(), || t4.lc())?;" \
  "" \
  pipe-privacy-ring "--test circuit_soundness" every_wire_follows_from_the_private_inputs

run_mutant \
  "circuit_free_materialized_lane" \
  "crates/pipe-privacy-ring/src/groth16.rs" \
  "enforce_zero(cs, lc_sub(s2.lc(), state[2].clone()))?;" \
  "" \
  pipe-privacy-ring "--test circuit_soundness" every_wire_follows_from_the_private_inputs

run_mutant \
  "circuit_any_dummy_flag" \
  "crates/pipe-privacy-ring/src/groth16.rs" \
  "enforce_bool(&cs, is_dummy)?;" \
  "" \
  pipe-privacy-ring "--test circuit_soundness" the_circuit_accepts_exactly_the_allowed_transfers

run_mutant \
  "circuit_any_shield_flag" \
  "crates/pipe-privacy-ring/src/groth16.rs" \
  "enforce_bool(&cs, ish)?;" \
  "" \
  pipe-privacy-ring "--test circuit_soundness" the_circuit_accepts_exactly_the_allowed_transfers

run_mutant \
  "circuit_dummy_with_money" \
  "crates/pipe-privacy-ring/src/groth16.rs" \
  "            cs.enforce_r1cs_constraint(
                || is_dummy.lc(),
                || amount_var.lc()," \
  "            cs.enforce_r1cs_constraint(
                LinearCombination::new,
                || amount_var.lc()," \
  pipe-privacy-ring "--test circuit_soundness" the_circuit_accepts_exactly_the_allowed_transfers

run_mutant \
  "circuit_unbounded_output" \
  "crates/pipe-privacy-ring/src/groth16.rs" \
  "            let _ = enforce_range_bits::<64>(&cs, amount_var)?;
            enforce_eq(&cs, prog_var, pub_prog_id)?;
            let cm" \
  "            enforce_eq(&cs, prog_var, pub_prog_id)?;
            let cm" \
  pipe-privacy-ring "--test circuit_soundness" the_circuit_accepts_exactly_the_allowed_transfers

run_mutant \
  "circuit_unbounded_fee" \
  "crates/pipe-privacy-ring/src/groth16.rs" \
  "let _ = enforce_range_bits::<64>(&cs, fee)?;" \
  "" \
  pipe-privacy-ring "--test circuit_soundness" the_circuit_accepts_exactly_the_allowed_transfers

run_mutant \
  "circuit_no_membership" \
  "crates/pipe-privacy-ring/src/groth16.rs" \
  "|| lc_sub(cur.lc(), pub_root.lc())," \
  "LinearCombination::new," \
  pipe-privacy-ring "--test circuit_soundness" the_circuit_accepts_exactly_the_allowed_transfers

run_mutant \
  "circuit_no_ownership" \
  "crates/pipe-privacy-ring/src/groth16.rs" \
  "enforce_eq(&cs, derived_owner, owner_var)?;" \
  "let _ = (derived_owner, owner_var);" \
  pipe-privacy-ring "--test circuit_soundness" the_circuit_accepts_exactly_the_allowed_transfers

run_mutant \
  "ceremony_key_from_another_phase1" \
  "crates/pipe-privacy-ring/src/ceremony.rs" \
  "if !same {" \
  "if !same && num_constraints == 0 {" \
  pipe-privacy-ring "--test security_suite" test_23_phase1_ptau_to_phase2_real_groth16_production_ceremony

run_mutant \
  "ceremony_h_and_l_unchecked" \
  "crates/pipe-privacy-ring/src/ceremony.rs" \
  "let pairs = [now.into_affine(), (-before).into_affine()];" \
  "let pairs = [G1Affine::zero(); 2];" \
  pipe-privacy-ring "--test security_suite" test_23_phase1_ptau_to_phase2_real_groth16_production_ceremony

run_mutant \
  "wallet_accepts_notes_beyond_the_tree" \
  "src/privacy.rs" \
  "(first..total_leaves).zip(items)" \
  "(first..).zip(items)" \
  pipe "--lib" privacy::tests::an_edge_cannot_place_a_note_where_none_is

run_mutant \
  "edge_chooses_the_expiry" \
  "src/privacy.rs" \
  "let now = self.l1_slot.unwrap_or(self.head_slot);" \
  "let now = self.head_slot;" \
  pipe "--lib" privacy::tests::an_edge_does_not_choose_when_a_payment_expires

run_mutant \
  "wallet_believes_one_node_about_the_time" \
  "src/privacy/chain.rs" \
  "let slot = check.as_ref().map_or(slot, |at| slot.min(at.slot));" \
  "" \
  pipe "--test privacy_chain_recovery" a_second_solana_node_notices_what_the_first_one_hides

run_mutant \
  "edge_queues_what_it_never_sends" \
  "crates/pipe-edge/src/privacy.rs" \
  "if settles_here || !l1_final {" \
  "if settles_here || l1_final || !l1_final {" \
  pipe-edge "--test privacy_edge_e2e" privacy_edge_three_hop_real_groth16_cover_and_l1_sync_submit

[ "$KILLED" -gt 0 ] || { echo "no such mutant"; exit 1; }
echo "=== $KILLED PRIVACY MUTANTS KILLED ==="
