import AnonRing.Field
import AnonRing.Poseidon

/-!
# AnonRing.Utxo — Shielded State, Nullifiers, Merkle Proofs & Anti-Malleability Context

Defines the high-level protocol data types and transition specification:
* Constant-shape parameters: `MERKLE_DEPTH = 26`, `DEFAULT_N_IN = 4`, `DEFAULT_N_OUT = 4`,
  `MAX_N_IN = 40`, `MAX_N_OUT = 40`, `ROOT_HISTORY_SIZE = 1024`.
* `Utxo`: shielded note committing to `owner_pk_hash`, `asset`, `amount`, `blinding`,
  `ring_program_id`, ephemeral ECDHE public key `(epk_x, epk_y)`, and `ciphertext_hash`.
* `computeNullifier`: domain-separated nullifier using `DOMAIN_NULLIFIER = 2` for real inputs
  and `DOMAIN_DUMMY_NULLIFIER = 5` for dummy inputs inside the exact same constant-shape gate.
* `TxContext`: anti-malleability Solana transaction binding context.
* `ValidAnonymousTransition`: high-level semantic validity predicate.
-/

namespace AnonRing

/-- Merkle tree depth: supports `2^26 = 67,108,864` shielded commitments. -/
def MERKLE_DEPTH : Nat := 26

/-- Default constant-shape fan-in / fan-out. -/
def DEFAULT_N_IN : Nat := 4
def DEFAULT_N_OUT : Nat := 4

/-- Maximum batch circuit fan-in / fan-out proven overflow-free over `ℕ`. -/
def MAX_N_IN : Nat := 40
def MAX_N_OUT : Nat := 40

/-- On-chain circular buffer capacity for historical Merkle roots. -/
def ROOT_HISTORY_SIZE : Nat := 1024

/-- Shielded UTXO note committed on-chain via Poseidon. -/
structure Utxo where
  owner_pk_hash : Fp
  asset : Fp
  amount : Fp
  blinding : Fp
  ring_program_id : Fp
  epk_x : Fp
  epk_y : Fp
  ciphertext_hash : Fp
deriving DecidableEq, Repr

/-- Note commitment: `Poseidon(DOMAIN_UTXO, [owner_pk_hash, asset, amount, blinding, ring_program_id, epk_x, epk_y, ciphertext_hash])`. -/
def utxoHash (params : PoseidonParams) (u : Utxo) : Fp :=
  poseidonSponge params DOMAIN_UTXO
    [u.owner_pk_hash, u.asset, u.amount, u.blinding,
     u.ring_program_id, u.epk_x, u.epk_y, u.ciphertext_hash]

/-- Owner public-key hash derived from secret spending/nullifier key `sk` and diversifier `div`. -/
def ownerPkHash (params : PoseidonParams) (sk div : Fp) : Fp :=
  poseidonSponge params DOMAIN_OWNER_PK [sk, div]

/-- Linear selector for nullifier domain separation: `2` when `is_dummy = 0`, `5` when `is_dummy = 1`. -/
def nullifierDomain (is_dummy : Fp) : Fp :=
  DOMAIN_NULLIFIER + is_dummy * (DOMAIN_DUMMY_NULLIFIER - DOMAIN_NULLIFIER)

@[simp] theorem nullifierDomain_real : nullifierDomain 0 = DOMAIN_NULLIFIER := by
  simp [nullifierDomain, Fp.zero_mul, Fp.add_zero]

@[simp] theorem nullifierDomain_dummy : nullifierDomain 1 = DOMAIN_DUMMY_NULLIFIER := by
  simp [nullifierDomain, Fp.one_mul]
  rw [Fp.add_comm, Fp.sub_add_cancel]

/-- Unified constant-shape nullifier derivation (identical R1CS shape for real & dummy notes). -/
def computeNullifier (params : PoseidonParams) (is_dummy nullifier_sk utxo_hash leaf_index : Fp) : Fp :=
  poseidonSponge params (nullifierDomain is_dummy) [nullifier_sk, utxo_hash, leaf_index]

/-- Real UTXO nullifier (`DOMAIN_NULLIFIER = 2`). -/
def realNullifier (params : PoseidonParams) (nullifier_sk utxo_hash leaf_index : Fp) : Fp :=
  poseidonSponge params DOMAIN_NULLIFIER [nullifier_sk, utxo_hash, leaf_index]

/-- Dummy UTXO nullifier (`DOMAIN_DUMMY_NULLIFIER = 5`). -/
def dummyNullifier (params : PoseidonParams) (nullifier_sk utxo_hash leaf_index : Fp) : Fp :=
  poseidonSponge params DOMAIN_DUMMY_NULLIFIER [nullifier_sk, utxo_hash, leaf_index]

theorem computeNullifier_real (params : PoseidonParams) (sk h idx : Fp) :
    computeNullifier params 0 sk h idx = realNullifier params sk h idx := by
  simp [computeNullifier, realNullifier]

theorem computeNullifier_dummy (params : PoseidonParams) (sk h idx : Fp) :
    computeNullifier params 1 sk h idx = dummyNullifier params sk h idx := by
  simp [computeNullifier, dummyNullifier]

/-- Merkle authentication path of depth `D = 26`. -/
structure MerklePath where
  siblings : Fin MERKLE_DEPTH → Fp

/-- Recursive Merkle root computation up to `level` using explicit boolean direction bits. -/
def merkleFoldBits (params : PoseidonParams) (leaf : Fp)
    (idxBits : Fin MERKLE_DEPTH → Fp) (path : MerklePath) :
    (k : Nat) → k ≤ MERKLE_DEPTH → Fp
  | 0, _ => leaf
  | k + 1, hk =>
      let cur := merkleFoldBits params leaf idxBits path k (Nat.le_of_succ_le hk)
      let bit := idxBits ⟨k, hk⟩
      let sib := path.siblings ⟨k, hk⟩
      let left := cur + bit * (sib - cur)
      let right := sib + bit * (cur - sib)
      poseidonSponge params DOMAIN_MERKLE [left, right]

/-- Merkle root from explicit direction bits (`D = 26`). -/
def merkleRootFromBits (params : PoseidonParams) (leaf : Fp)
    (idxBits : Fin MERKLE_DEPTH → Fp) (path : MerklePath) : Fp :=
  merkleFoldBits params leaf idxBits path MERKLE_DEPTH (Nat.le_refl _)

/-- Merkle root from a canonical field leaf index (`leaf_index.val < 2^26`). -/
def merkleRootFromIndex (params : PoseidonParams) (leaf leaf_index : Fp) (path : MerklePath) : Fp :=
  merkleRootFromBits params leaf (natToBits MERKLE_DEPTH leaf_index.val) path

/-- Anti-malleability Solana transaction binding context. -/
structure TxContext where
  relayer_pk_hash : Fp
  relayer_fee : Fp
  unshield_recipient_hash : Fp
  public_delta_amount : Fp
  public_delta_asset : Fp
  expiry_slot : Fp
  /-- Boolean flag: `1` = shield (public → ring), `0` = unshield/transfer (ring → public/ring). -/
  is_shield : Fp
deriving DecidableEq, Repr

/-- Effective public inflow into the shielded pool. -/
def publicInflow (ctx : TxContext) : Fp :=
  ctx.is_shield * ctx.public_delta_amount

/-- Effective public outflow from the shielded pool. -/
def publicOutflow (ctx : TxContext) : Fp :=
  (1 - ctx.is_shield) * ctx.public_delta_amount

/-- Chain of pair hashes over `xs 0, …, xs (n-1)`, starting from `tag`. -/
def hashChain (params : PoseidonParams) (tag : Fp) (xs : Nat → Fp) : Nat → Fp
  | 0 => tag
  | k + 1 => poseidonSponge params DOMAIN_MERKLE [hashChain params tag xs k, xs k]

/-- The `TxContext` fields in the order they are hashed. -/
def bindingField (ctx : TxContext) : Nat → Fp
  | 0 => ctx.relayer_pk_hash
  | 1 => ctx.relayer_fee
  | 2 => ctx.public_delta_amount
  | 3 => ctx.public_delta_asset
  | 4 => ctx.unshield_recipient_hash
  | 5 => ctx.expiry_slot
  | 6 => ctx.is_shield
  | _ => 0

/-- Anti-malleability hash binding the ZK proof to the exact Solana transaction parameters.
    A chain of pair hashes, because the program recomputes it with `sol_poseidon`. -/
def txBindingHash (params : PoseidonParams) (ctx : TxContext) : Fp :=
  hashChain params DOMAIN_BINDING (bindingField ctx) 7

/-- Private witness for one input slot (either real or dummy). -/
structure InputWitness where
  is_dummy : Fp
  utxo : Utxo
  nullifier_sk : Fp
  owner_diversifier : Fp := 0
  leaf_index : Fp
  path : MerklePath

/-- Complete private witness for an `(N_in, N_out)` constant-shape transaction. -/
structure TransitionWitness (N_in N_out : Nat) where
  inputs : Fin N_in → InputWitness
  outputs : Fin N_out → Utxo
  tx_ctx : TxContext

/-- Public inputs verified on-chain by the Solana `alt_bn128` Groth16 verifier. -/
structure PublicInputs (N_in N_out : Nat) where
  merkle_root : Fp
  ring_program_id : Fp
  tx_binding_hash : Fp
  nullifiers : Fin N_in → Fp
  out_commitments : Fin N_out → Fp

/-! ## Multi-Asset Balance Aggregation (Over `Fp` and Over `ℕ`) -/

/-- Amount contribution of a single value `amt` tagged with `asset` to queried asset `a` (in `Fp`). -/
def assetTermFp (asset amt a : Fp) : Fp :=
  if asset = a then amt else 0

/-- Amount contribution of a single value `amt` tagged with `asset` to queried asset `a` (in `ℕ`). -/
def assetTermNat (asset : Fp) (amt : Nat) (a : Fp) : Nat :=
  if asset = a then amt else 0

def sumInAsset {N_in N_out : Nat} (wit : TransitionWitness N_in N_out) (a : Fp) : Fp :=
  sumFin (fun i => assetTermFp (wit.inputs i).utxo.asset (wit.inputs i).utxo.amount a)

def sumOutAsset {N_in N_out : Nat} (wit : TransitionWitness N_in N_out) (a : Fp) : Fp :=
  sumFin (fun j => assetTermFp (wit.outputs j).asset (wit.outputs j).amount a)

def pubInflowAsset (ctx : TxContext) (a : Fp) : Fp :=
  assetTermFp ctx.public_delta_asset (publicInflow ctx) a

def pubOutflowAsset (ctx : TxContext) (a : Fp) : Fp :=
  assetTermFp ctx.public_delta_asset (publicOutflow ctx) a

def relayerFeeAsset (ctx : TxContext) (a : Fp) : Fp :=
  assetTermFp ctx.public_delta_asset ctx.relayer_fee a

def sumInAssetNat {N_in N_out : Nat} (wit : TransitionWitness N_in N_out) (a : Fp) : Nat :=
  sumFinNat (fun i => assetTermNat (wit.inputs i).utxo.asset (wit.inputs i).utxo.amount.val a)

def sumOutAssetNat {N_in N_out : Nat} (wit : TransitionWitness N_in N_out) (a : Fp) : Nat :=
  sumFinNat (fun j => assetTermNat (wit.outputs j).asset (wit.outputs j).amount.val a)

def pubInflowAssetNat (ctx : TxContext) (a : Fp) : Nat :=
  assetTermNat ctx.public_delta_asset (publicInflow ctx).val a

def pubOutflowAssetNat (ctx : TxContext) (a : Fp) : Nat :=
  assetTermNat ctx.public_delta_asset (publicOutflow ctx).val a

def feeAssetNat (ctx : TxContext) (a : Fp) : Nat :=
  assetTermNat ctx.public_delta_asset ctx.relayer_fee.val a

theorem assetTermFp_val (asset amt a : Fp) :
    (assetTermFp asset amt a).val = assetTermNat asset amt.val a := by
  unfold assetTermFp assetTermNat
  by_cases h : asset = a <;> simp [h]

theorem assetTermNat_le (asset : Fp) (amt : Nat) (a : Fp) :
    assetTermNat asset amt a ≤ amt := by
  unfold assetTermNat
  by_cases h : asset = a <;> simp [h]

theorem publicInflow_val_le {ctx : TxContext} (hb : IsBool ctx.is_shield) :
    (publicInflow ctx).val ≤ ctx.public_delta_amount.val := by
  unfold publicInflow
  rcases isBool_iff.mp hb with h0 | h1
  · rw [h0, Fp.zero_mul, Fp.zero_val]; exact Nat.zero_le _
  · rw [h1, Fp.one_mul]; exact Nat.le_refl _

theorem publicOutflow_val_le {ctx : TxContext} (hb : IsBool ctx.is_shield) :
    (publicOutflow ctx).val ≤ ctx.public_delta_amount.val := by
  unfold publicOutflow
  rcases isBool_iff.mp hb with h0 | h1
  · rw [h0, Fp.sub_zero, Fp.one_mul]; exact Nat.le_refl _
  · rw [h1, Fp.sub_self, Fp.zero_mul, Fp.zero_val]; exact Nat.zero_le _

/-- High-level validity specification for an `(N_in, N_out)` anonymous ring transition. -/
structure ValidAnonymousTransition (params : PoseidonParams) {N_in N_out : Nat}
    (pub : PublicInputs N_in N_out) (wit : TransitionWitness N_in N_out) : Prop where
  /-- Input slot constraints (constant shape for real & dummy notes). -/
  inputs_valid : ∀ i : Fin N_in,
    let inp := wit.inputs i
    IsBool inp.is_dummy ∧
    (inp.is_dummy = 1 → inp.utxo.amount = 0) ∧
    inp.utxo.amount.val < 2 ^ 64 ∧
    inp.leaf_index.val < 2 ^ MERKLE_DEPTH ∧
    inp.utxo.ring_program_id = pub.ring_program_id ∧
    inp.utxo.owner_pk_hash = ownerPkHash params inp.nullifier_sk inp.owner_diversifier ∧
    (inp.is_dummy = 0 →
      merkleRootFromIndex params (utxoHash params inp.utxo) inp.leaf_index inp.path = pub.merkle_root) ∧
    pub.nullifiers i = computeNullifier params inp.is_dummy inp.nullifier_sk (utxoHash params inp.utxo) inp.leaf_index
  /-- Output slot constraints. -/
  outputs_valid : ∀ j : Fin N_out,
    let out := wit.outputs j
    out.amount.val < 2 ^ 64 ∧
    out.ring_program_id = pub.ring_program_id ∧
    pub.out_commitments j = utxoHash params out
  /-- Anti-malleability transaction context validity. -/
  ctx_is_shield_bool : IsBool wit.tx_ctx.is_shield
  ctx_fee_lt : wit.tx_ctx.relayer_fee.val < 2 ^ 64
  ctx_delta_lt : wit.tx_ctx.public_delta_amount.val < 2 ^ 64
  ctx_expiry_lt : wit.tx_ctx.expiry_slot.val < 2 ^ 64
  ctx_binding_valid : pub.tx_binding_hash = txBindingHash params wit.tx_ctx
  /-- Multi-asset balance conservation in `Fp` across every possible asset identifier `a : Fp`. -/
  conservation_fp : ∀ a : Fp,
    sumInAsset wit a + pubInflowAsset wit.tx_ctx a =
    sumOutAsset wit a + pubOutflowAsset wit.tx_ctx a + relayerFeeAsset wit.tx_ctx a

/-- Helper: natural-number sum of asset contributions over real inputs (`is_dummy = 0`) only. -/
def sumRealInAssetNat {N_in N_out : Nat} (wit : TransitionWitness N_in N_out) (a : Fp) : Nat :=
  sumFinNat (fun i =>
    if (wit.inputs i).is_dummy = 0
    then assetTermNat (wit.inputs i).utxo.asset (wit.inputs i).utxo.amount.val a
    else 0)

/-- Helper: `Fp` sum of asset contributions over real inputs (`is_dummy = 0`) only. -/
def sumRealInAssetFp {N_in N_out : Nat} (wit : TransitionWitness N_in N_out) (a : Fp) : Fp :=
  sumFin (fun i =>
    if (wit.inputs i).is_dummy = 0
    then assetTermFp (wit.inputs i).utxo.asset (wit.inputs i).utxo.amount a
    else 0)

end AnonRing
