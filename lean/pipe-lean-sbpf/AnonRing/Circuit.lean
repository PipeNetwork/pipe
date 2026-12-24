import AnonRing.Field
import AnonRing.Poseidon
import AnonRing.Utxo

/-!
# AnonRing.Circuit — Explicit R1CS Constraint System for the Anonymous Privacy Ring

Encodes every protocol gate explicitly as rank-1 quadratic constraints `A · B = C`:
* Boolean constraints (`b * (b - 1) = 0`)
* 64-bit & 26-bit bit-decomposition range checks
* Exact equality selector gadget (`IsEqual`) for multi-asset aggregation
* Complete BN254 Poseidon permutation (`x^5` S-box + `3×3` Cauchy MDS) & rate-2 sponge
* Conditional 26-level Merkle inclusion proof gated by `1 - is_dummy`
* Unified constant-shape real/dummy nullifier derivation (`DOMAIN_NULLIFIER + 3 * is_dummy`)
* Multi-asset conservation over all tracked assets (bridged to all `a : Fp`)
* Anti-malleability `tx_binding_hash` verification
-/

namespace AnonRing

private theorem add_sub_cancel_left (a b : Fp) : (a + b) - a = b := by
  rw [Fp.add_comm, Fp.add_sub_cancel]

private theorem ite_eq_mul (a b x : Fp) :
    (if a = b then (1 : Fp) else 0) * x = if a = b then x else 0 := by
  by_cases h : a = b <;> simp [h, Fp.one_mul, Fp.zero_mul]

private theorem list_ofFn_1 {α : Type} (f : Fin 1 → α) :
    List.ofFn f = [f ⟨0, by decide⟩] := rfl
private theorem list_ofFn_2 {α : Type} (f : Fin 2 → α) :
    List.ofFn f = [f ⟨0, by decide⟩, f ⟨1, by decide⟩] := rfl
private theorem list_ofFn_3 {α : Type} (f : Fin 3 → α) :
    List.ofFn f = [f ⟨0, by decide⟩, f ⟨1, by decide⟩, f ⟨2, by decide⟩] := rfl
private theorem list_ofFn_8 {α : Type} (f : Fin 8 → α) :
    List.ofFn f = [f ⟨0, by decide⟩, f ⟨1, by decide⟩, f ⟨2, by decide⟩, f ⟨3, by decide⟩,
                   f ⟨4, by decide⟩, f ⟨5, by decide⟩, f ⟨6, by decide⟩, f ⟨7, by decide⟩] := rfl

/-! ## Generic R1CS Core Infrastructure -/

/-- Linear combination `const + Σ (c_i * w(v_i))` over variables `Var`. -/
structure LinComb (Var : Type) where
  const : Fp
  terms : List (Fp × Var)

/-- Evaluate a list of linear terms under wire assignment `w`. -/
def termsEval {Var : Type} (w : Var → Fp) : List (Fp × Var) → Fp
  | [] => 0
  | (c, v) :: rest => c * w v + termsEval w rest

/-- Evaluate a linear combination under wire assignment `w`. -/
def LinComb.eval {Var : Type} (lc : LinComb Var) (w : Var → Fp) : Fp :=
  lc.const + termsEval w lc.terms

/-- Rename variables inside a linear combination. -/
def LinComb.mapVar {V1 V2 : Type} (f : V1 → V2) (lc : LinComb V1) : LinComb V2 :=
  ⟨lc.const, lc.terms.map (fun (c, v) => (c, f v))⟩

theorem termsEval_append {Var : Type} (w : Var → Fp) (l1 l2 : List (Fp × Var)) :
    termsEval w (l1 ++ l2) = termsEval w l1 + termsEval w l2 := by
  induction l1 with
  | nil => simp [termsEval, Fp.zero_add]
  | cons hd tl ih =>
    simp only [List.cons_append, termsEval]
    rw [ih, Fp.add_assoc]

theorem termsEval_map {V1 V2 : Type} (f : V1 → V2) (w : V2 → Fp) (l : List (Fp × V1)) :
    termsEval w (l.map (fun (c, v) => (c, f v))) = termsEval (w ∘ f) l := by
  induction l with
  | nil => rfl
  | cons hd tl ih =>
    simp only [List.map_cons, termsEval, Function.comp]
    rw [ih]

@[simp] theorem LinComb.eval_mapVar {V1 V2 : Type} (f : V1 → V2) (lc : LinComb V1) (w : V2 → Fp) :
    (lc.mapVar f).eval w = lc.eval (w ∘ f) := by
  simp only [LinComb.mapVar, LinComb.eval, termsEval_map]

namespace LinComb

def ofConst {Var : Type} (c : Fp) : LinComb Var := ⟨c, []⟩
def ofVar {Var : Type} (v : Var) : LinComb Var := ⟨0, [(1, v)]⟩
def scale {Var : Type} (s : Fp) (lc : LinComb Var) : LinComb Var :=
  ⟨s * lc.const, lc.terms.map (fun (c, v) => (s * c, v))⟩
def add {Var : Type} (l1 l2 : LinComb Var) : LinComb Var :=
  ⟨l1.const + l2.const, l1.terms ++ l2.terms⟩
def neg {Var : Type} (lc : LinComb Var) : LinComb Var :=
  ⟨-lc.const, lc.terms.map (fun (c, v) => (-c, v))⟩
def sub {Var : Type} (l1 l2 : LinComb Var) : LinComb Var :=
  l1.add l2.neg

/-- Finite sum of linear combinations over `Fin n`. -/
def sumFin {Var : Type} : {n : Nat} → (Fin n → LinComb Var) → LinComb Var
  | 0, _ => ofConst 0
  | _ + 1, f => (sumFin (fun i => f i.castSucc)).add (f ⟨_, Nat.lt_succ_self _⟩)

@[simp] theorem eval_ofConst {Var : Type} (c : Fp) (w : Var → Fp) :
    (ofConst c).eval w = c := by
  simp [ofConst, LinComb.eval, termsEval, Fp.add_zero]

@[simp] theorem eval_ofVar {Var : Type} (v : Var) (w : Var → Fp) :
    (ofVar v).eval w = w v := by
  simp [ofVar, LinComb.eval, termsEval, Fp.zero_add, Fp.add_zero, Fp.one_mul]

theorem termsEval_scale {Var : Type} (s : Fp) (w : Var → Fp) (l : List (Fp × Var)) :
    termsEval w (l.map (fun (c, v) => (s * c, v))) = s * termsEval w l := by
  induction l with
  | nil => simp [termsEval, Fp.mul_zero]
  | cons hd tl ih =>
    simp only [List.map_cons, termsEval]
    rw [ih, Fp.left_distrib, Fp.mul_assoc]

@[simp] theorem eval_scale {Var : Type} (s : Fp) (lc : LinComb Var) (w : Var → Fp) :
    (lc.scale s).eval w = s * lc.eval w := by
  simp only [scale, LinComb.eval, termsEval_scale, Fp.left_distrib]

@[simp] theorem eval_add {Var : Type} (l1 l2 : LinComb Var) (w : Var → Fp) :
    (l1.add l2).eval w = l1.eval w + l2.eval w := by
  simp only [add, LinComb.eval, termsEval_append]
  rw [Fp.add_assoc, Fp.add_assoc]
  congr 1
  rw [← Fp.add_assoc l2.const, Fp.add_comm l2.const, Fp.add_assoc]

theorem neg_add_distrib (a b : Fp) : -(a + b) = -a + -b := by
  symm
  apply Fp.neg_eq_of_add_eq_zero
  rw [Fp.add_assoc a b, ← Fp.add_assoc b (-a), Fp.add_comm b (-a),
      Fp.add_assoc (-a) b (-b), Fp.add_neg_cancel b, Fp.add_zero, Fp.add_neg_cancel a]

theorem termsEval_neg {Var : Type} (w : Var → Fp) (l : List (Fp × Var)) :
    termsEval w (l.map (fun (c, v) => (-c, v))) = -termsEval w l := by
  induction l with
  | nil => simp [termsEval, Fp.neg_zero]
  | cons hd tl ih =>
    simp only [List.map_cons, termsEval]
    rw [ih, Fp.neg_mul, neg_add_distrib]

@[simp] theorem eval_neg {Var : Type} (lc : LinComb Var) (w : Var → Fp) :
    (lc.neg).eval w = -lc.eval w := by
  simp only [neg, LinComb.eval, termsEval_neg, neg_add_distrib]

@[simp] theorem eval_sub {Var : Type} (l1 l2 : LinComb Var) (w : Var → Fp) :
    (l1.sub l2).eval w = l1.eval w - l2.eval w := by
  simp only [sub, eval_add, eval_neg, Fp.sub_eq_add_neg]

@[simp] theorem eval_sumFin {Var : Type} {n : Nat} (f : Fin n → LinComb Var) (w : Var → Fp) :
    (sumFin f).eval w = AnonRing.sumFin (fun i => (f i).eval w) := by
  induction n with
  | zero => simp [sumFin, AnonRing.sumFin]
  | succ n ih =>
    simp only [sumFin, AnonRing.sumFin, eval_add]
    rw [ih]

end LinComb

/-- A single R1CS rank-1 constraint: `⟨a, w⟩ * ⟨b, w⟩ = ⟨c, w⟩`. -/
structure R1CSConstraint (Var : Type) where
  a : LinComb Var
  b : LinComb Var
  c : LinComb Var

def R1CSConstraint.satisfied {Var : Type} (con : R1CSConstraint Var) (w : Var → Fp) : Prop :=
  con.a.eval w * con.b.eval w = con.c.eval w

def R1CSConstraint.mapVar {V1 V2 : Type} (f : V1 → V2) (con : R1CSConstraint V1) :
    R1CSConstraint V2 :=
  ⟨con.a.mapVar f, con.b.mapVar f, con.c.mapVar f⟩

@[simp] theorem R1CSConstraint.satisfied_mapVar {V1 V2 : Type} (f : V1 → V2)
    (con : R1CSConstraint V1) (w : V2 → Fp) :
    (con.mapVar f).satisfied w ↔ con.satisfied (w ∘ f) := by
  simp [R1CSConstraint.mapVar, R1CSConstraint.satisfied]

/-- An R1CS constraint system is a finite list of rank-1 constraints. -/
abbrev R1CSSystem (Var : Type) := List (R1CSConstraint Var)

def R1CSSystem.satisfied {Var : Type} (sys : R1CSSystem Var) (w : Var → Fp) : Prop :=
  ∀ con ∈ sys, con.satisfied w

def R1CSSystem.mapVar {V1 V2 : Type} (f : V1 → V2) (sys : R1CSSystem V1) : R1CSSystem V2 :=
  sys.map (R1CSConstraint.mapVar f)

theorem R1CSSystem.satisfied_nil {Var : Type} (w : Var → Fp) :
    R1CSSystem.satisfied ([] : R1CSSystem Var) w := by
  intro con h; cases h

theorem R1CSSystem.satisfied_nil_iff {Var : Type} (w : Var → Fp) :
    R1CSSystem.satisfied ([] : R1CSSystem Var) w ↔ True :=
  ⟨fun _ => trivial, fun _ => R1CSSystem.satisfied_nil w⟩

theorem R1CSSystem.satisfied_cons {Var : Type} (c : R1CSConstraint Var)
    (cs : R1CSSystem Var) (w : Var → Fp) :
    R1CSSystem.satisfied (c :: cs) w ↔ c.satisfied w ∧ R1CSSystem.satisfied cs w := by
  constructor
  · intro h
    exact ⟨h c (List.Mem.head cs), fun c' hc' => h c' (List.Mem.tail c hc')⟩
  · rintro ⟨hc, hcs⟩ c' hc'
    cases hc' with
    | head => exact hc
    | tail _ h => exact hcs c' h

theorem R1CSSystem.satisfied_append {Var : Type} (s1 s2 : R1CSSystem Var) (w : Var → Fp) :
    R1CSSystem.satisfied (s1 ++ s2) w ↔ R1CSSystem.satisfied s1 w ∧ R1CSSystem.satisfied s2 w := by
  induction s1 with
  | nil =>
    exact ⟨fun h => ⟨R1CSSystem.satisfied_nil w, h⟩, fun h => h.2⟩
  | cons hd tl ih =>
    simp only [List.cons_append, R1CSSystem.satisfied_cons, ih]
    constructor
    · rintro ⟨h1, h2, h3⟩; exact ⟨⟨h1, h2⟩, h3⟩
    · rintro ⟨⟨h1, h2⟩, h3⟩; exact ⟨h1, h2, h3⟩

theorem R1CSSystem.satisfied_mapVar {V1 V2 : Type} (f : V1 → V2)
    (sys : R1CSSystem V1) (w : V2 → Fp) :
    R1CSSystem.satisfied (sys.mapVar f) w ↔ R1CSSystem.satisfied sys (w ∘ f) := by
  induction sys with
  | nil =>
    exact ⟨fun _ => R1CSSystem.satisfied_nil _, fun _ => R1CSSystem.satisfied_nil _⟩
  | cons hd tl ih =>
    simp only [R1CSSystem.mapVar, List.map_cons, R1CSSystem.satisfied_cons,
               R1CSConstraint.satisfied_mapVar] at *
    exact ⟨fun ⟨h1, h2⟩ => ⟨h1, ih.mp h2⟩, fun ⟨h1, h2⟩ => ⟨h1, ih.mpr h2⟩⟩

theorem R1CSSystem.satisfied_flatMap {Var α : Type} (xs : List α)
    (g : α → R1CSSystem Var) (w : Var → Fp) :
    R1CSSystem.satisfied (xs.flatMap g) w ↔ ∀ x ∈ xs, R1CSSystem.satisfied (g x) w := by
  induction xs with
  | nil =>
    exact ⟨(fun _ _ h => nomatch h), (fun _ => R1CSSystem.satisfied_nil _)⟩
  | cons hd tl ih =>
    simp only [List.flatMap_cons, R1CSSystem.satisfied_append, ih]
    constructor
    · rintro ⟨h1, h2⟩ x hx
      cases hx with
      | head => exact h1
      | tail _ ht => exact h2 x ht
    · intro h
      exact ⟨h hd (List.Mem.head tl), fun x hx => h x (List.Mem.tail hd hx)⟩

private theorem mem_ofFn_local {n : Nat} {α : Type} (f : Fin n → α) (i : Fin n) :
    f i ∈ List.ofFn f := by
  induction n with
  | zero => exact Fin.elim0 i
  | succ n ih =>
    simp only [List.ofFn_succ]
    cases i using Fin.cases with
    | zero => exact List.Mem.head _
    | succ j => exact List.Mem.tail _ (ih (fun k => f k.succ) j)

private theorem mem_finRange_local {n : Nat} (i : Fin n) : i ∈ List.finRange n := by
  unfold List.finRange
  exact mem_ofFn_local (fun j : Fin n => j) i

private theorem map_ofFn_local {n : Nat} {α β : Type} (f : Fin n → α) (g : α → β) :
    (List.ofFn f).map g = List.ofFn (fun i => g (f i)) := by
  induction n with
  | zero => rfl
  | succ n ih =>
    simp only [List.ofFn_succ, List.map_cons]
    congr 1
    exact ih (fun k => f k.succ)

private theorem ofFn_eq_map_finRange {n : Nat} {α : Type} (f : Fin n → α) :
    List.ofFn f = (List.finRange n).map f := by
  unfold List.finRange
  rw [map_ofFn_local]

/-! ## Primitive R1CS Gates -/

/-- Linear equality gate `a = b`, encoded as `a * 1 = b`. -/
def eqConstraint {Var : Type} (a b : LinComb Var) : R1CSConstraint Var :=
  ⟨a, LinComb.ofConst 1, b⟩

@[simp] theorem eqConstraint_satisfied {Var : Type} (a b : LinComb Var) (w : Var → Fp) :
    (eqConstraint a b).satisfied w ↔ a.eval w = b.eval w := by
  simp [eqConstraint, R1CSConstraint.satisfied, Fp.mul_one]

/-- Boolean gate `x * (x - 1) = 0`. -/
def boolConstraint {Var : Type} (x : LinComb Var) : R1CSConstraint Var :=
  ⟨x, x.sub (LinComb.ofConst 1), LinComb.ofConst 0⟩

@[simp] theorem boolConstraint_satisfied {Var : Type} (x : LinComb Var) (w : Var → Fp) :
    (boolConstraint x).satisfied w ↔ IsBool (x.eval w) := by
  simp [boolConstraint, R1CSConstraint.satisfied, IsBool]

/-- Multiplication gate `x * y = z`. -/
def mulConstraint {Var : Type} (x y z : LinComb Var) : R1CSConstraint Var :=
  ⟨x, y, z⟩

@[simp] theorem mulConstraint_satisfied {Var : Type} (x y z : LinComb Var) (w : Var → Fp) :
    (mulConstraint x y z).satisfied w ↔ x.eval w * y.eval w = z.eval w := by
  rfl

/-! ## Range Check Sub-Gadget (`k`-bit decomposition) -/

inductive RangeVar (k : Nat) : Type
  | val
  | bit (i : Fin k)

def rangeCheckR1CS (k : Nat) : R1CSSystem (RangeVar k) :=
  ((List.finRange k).map (fun i => boolConstraint (LinComb.ofVar (.bit i)))) ++
  [eqConstraint (LinComb.ofVar .val)
    (LinComb.sumFin (fun i : Fin k => (LinComb.ofVar (.bit i)).scale (Fp.ofNat (2 ^ i.val))))]

theorem rangeCheckR1CS_satisfied_iff (k : Nat) (w : RangeVar k → Fp) :
    (rangeCheckR1CS k).satisfied w ↔
      (∀ i : Fin k, IsBool (w (.bit i))) ∧ w .val = bitsToFp (fun i => w (.bit i)) := by
  unfold rangeCheckR1CS
  rw [R1CSSystem.satisfied_append, R1CSSystem.satisfied_cons, R1CSSystem.satisfied_nil_iff]
  constructor
  · rintro ⟨hbits, heq, _⟩
    refine ⟨?_, ?_⟩
    · intro i
      have hmem : boolConstraint (LinComb.ofVar (RangeVar.bit i)) ∈
          (List.finRange k).map (fun j : Fin k => boolConstraint (LinComb.ofVar (RangeVar.bit j))) :=
        List.mem_map.mpr ⟨i, mem_finRange_local i, rfl⟩
      have h := (boolConstraint_satisfied _ _).mp (hbits _ hmem)
      simpa only [LinComb.eval_ofVar] using h
    · have h := (eqConstraint_satisfied _ _ _).mp heq
      simp only [LinComb.eval_ofVar, LinComb.eval_sumFin, LinComb.eval_scale] at h
      rw [h]
      unfold bitsToFp
      apply sumFin_congr
      intro i
      exact Fp.mul_comm _ _
  · rintro ⟨hbits, heq⟩
    refine ⟨?_, ?_, trivial⟩
    · intro con hcon
      obtain ⟨i, _, rfl⟩ := List.mem_map.mp hcon
      apply (boolConstraint_satisfied _ _).mpr
      simpa only [LinComb.eval_ofVar] using hbits i
    · apply (eqConstraint_satisfied _ _ _).mpr
      simp only [LinComb.eval_ofVar, LinComb.eval_sumFin, LinComb.eval_scale]
      rw [heq]
      unfold bitsToFp
      apply sumFin_congr
      intro i
      exact Fp.mul_comm _ _

def populateRangeVar (k : Nat) (val : Fp) : RangeVar k → Fp
  | .val => val
  | .bit i => natToBits k val.val i

/-! ## Exact Field Equality Selector Sub-Gadget (`IsEqual`) -/

inductive IsEqualVar : Type
  | lhs | rhs | inv | eq

/-- Two R1CS gates forcing `eq = (if lhs = rhs then 1 else 0)`. -/
def isEqualR1CS : R1CSSystem IsEqualVar :=
  let diff := (LinComb.ofVar .lhs).sub (LinComb.ofVar .rhs)
  [ mulConstraint diff (LinComb.ofVar .inv) ((LinComb.ofConst 1).sub (LinComb.ofVar .eq)),
    mulConstraint diff (LinComb.ofVar .eq) (LinComb.ofConst 0) ]

theorem isEqualR1CS_sound {w : IsEqualVar → Fp} (h : isEqualR1CS.satisfied w) :
    w .eq = if w .lhs = w .rhs then 1 else 0 := by
  unfold isEqualR1CS at h
  rw [R1CSSystem.satisfied_cons, R1CSSystem.satisfied_cons, R1CSSystem.satisfied_nil_iff] at h
  obtain ⟨h1, h2, _⟩ := h
  simp only [mulConstraint_satisfied, LinComb.eval_sub, LinComb.eval_ofVar, LinComb.eval_ofConst] at h1 h2
  by_cases heq : w .lhs = w .rhs
  · simp only [heq, ↓reduceIte, Fp.sub_self, Fp.zero_mul] at h1 ⊢
    exact (Fp.sub_eq_zero.mp h1.symm).symm
  · simp only [heq, ↓reduceIte]
    have hdiff_ne : w .lhs - w .rhs ≠ 0 := fun hz => heq (Fp.sub_eq_zero.mp hz)
    rcases Fp.mul_eq_zero h2 with hd | he
    · exact absurd hd hdiff_ne
    · exact he

def populateIsEqual (lhs rhs : Fp) : IsEqualVar → Fp
  | .lhs => lhs
  | .rhs => rhs
  | .inv => (lhs - rhs).inv
  | .eq => if lhs = rhs then 1 else 0

theorem isEqualR1CS_complete (lhs rhs : Fp) :
    isEqualR1CS.satisfied (populateIsEqual lhs rhs) := by
  unfold isEqualR1CS
  rw [R1CSSystem.satisfied_cons, R1CSSystem.satisfied_cons, R1CSSystem.satisfied_nil_iff]
  refine ⟨?_, ?_, trivial⟩
  · simp only [mulConstraint_satisfied, LinComb.eval_sub, LinComb.eval_ofVar, LinComb.eval_ofConst,
               populateIsEqual]
    by_cases h : lhs = rhs
    · simp [h, Fp.sub_self, Fp.zero_mul]
    · simp only [h, ↓reduceIte, Fp.sub_zero]
      exact Fp.mul_inv_cancel (fun hz => h (Fp.sub_eq_zero.mp hz))
  · simp only [mulConstraint_satisfied, LinComb.eval_sub, LinComb.eval_ofVar, LinComb.eval_ofConst,
               populateIsEqual]
    by_cases h : lhs = rhs
    · simp [h, Fp.sub_self, Fp.zero_mul]
    · simp [h, Fp.mul_zero]

/-! ## Poseidon S-Box, Permutation & Sponge R1CS Gadgets -/

inductive SboxVar : Type
  | x | x2 | x4 | y

/-- Three R1CS gates encoding `y = x^5`. -/
def sbox5R1CS : R1CSSystem SboxVar :=
  [ mulConstraint (LinComb.ofVar .x) (LinComb.ofVar .x) (LinComb.ofVar .x2),
    mulConstraint (LinComb.ofVar .x2) (LinComb.ofVar .x2) (LinComb.ofVar .x4),
    mulConstraint (LinComb.ofVar .x4) (LinComb.ofVar .x) (LinComb.ofVar .y) ]

theorem sbox5R1CS_sound {w : SboxVar → Fp} (h : sbox5R1CS.satisfied w) :
    w .y = sbox5 (w .x) := by
  unfold sbox5R1CS at h
  rw [R1CSSystem.satisfied_cons, R1CSSystem.satisfied_cons, R1CSSystem.satisfied_cons,
      R1CSSystem.satisfied_nil_iff] at h
  obtain ⟨h1, h2, h3, _⟩ := h
  simp only [mulConstraint_satisfied, LinComb.eval_ofVar] at h1 h2 h3
  rw [← h3, ← h2, ← h1]
  exact sbox5_eq_chain (w .x)

def populateSbox5 (x : Fp) : SboxVar → Fp
  | .x => x
  | .x2 => x * x
  | .x4 => (x * x) * (x * x)
  | .y => sbox5 x

theorem sbox5R1CS_complete (x : Fp) : sbox5R1CS.satisfied (populateSbox5 x) := by
  unfold sbox5R1CS
  rw [R1CSSystem.satisfied_cons, R1CSSystem.satisfied_cons, R1CSSystem.satisfied_cons,
      R1CSSystem.satisfied_nil_iff]
  refine ⟨?_, ?_, ?_, trivial⟩
  · simp only [mulConstraint_satisfied, LinComb.eval_ofVar, populateSbox5]
  · simp only [mulConstraint_satisfied, LinComb.eval_ofVar, populateSbox5]
  · simp only [mulConstraint_satisfied, LinComb.eval_ofVar, populateSbox5]
    exact sbox5_eq_chain x

/-- Variables for a Poseidon permutation indexed by round step number. -/
inductive PermVar : Type
  | preState (r : Nat) (lane : Fin 3)
  | preSbox (r : Nat) (lane : Fin 3) (v : SboxVar)
  | partState (r : Nat) (lane : Fin 3)
  | partSbox (r : Nat) (v : SboxVar)
  | postState (r : Nat) (lane : Fin 3)
  | postSbox (r : Nat) (lane : Fin 3) (v : SboxVar)

private def fin0 : Fin 3 := ⟨0, by decide⟩
private def fin1 : Fin 3 := ⟨1, by decide⟩
private def fin2 : Fin 3 := ⟨2, by decide⟩

private def mdsEqConstraints {Var : Type} (mds : Fin 3 → Fin 3 → Fp)
    (postIn outLane : Fin 3 → LinComb Var) : R1CSSystem Var :=
  (List.finRange 3).map (fun i =>
    eqConstraint (outLane i)
      (((postIn fin0).scale (mds i fin0)).add
        (((postIn fin1).scale (mds i fin1)).add
          ((postIn fin2).scale (mds i fin2)))))

private theorem mdsEqConstraints_satisfied_iff {Var : Type} (mds : Fin 3 → Fin 3 → Fp)
    (postIn outLane : Fin 3 → LinComb Var) (w : Var → Fp) :
    (mdsEqConstraints mds postIn outLane).satisfied w ↔
      (fun i => (outLane i).eval w) = mdsMul mds (fun i => (postIn i).eval w) := by
  unfold mdsEqConstraints mdsMul
  constructor
  · intro h
    funext i
    have hi := (eqConstraint_satisfied _ _ _).mp
      (h _ (List.mem_map.mpr ⟨i, mem_finRange_local i, rfl⟩))
    simp only [LinComb.eval_add, LinComb.eval_scale] at hi
    rw [hi, ← Fp.add_assoc]
    rfl
  · intro h con hcon
    obtain ⟨i, _, rfl⟩ := List.mem_map.mp hcon
    apply (eqConstraint_satisfied _ _ _).mpr
    simp only [LinComb.eval_add, LinComb.eval_scale]
    have hi := congrFun h i
    rw [hi, Fp.add_assoc]
    rfl

private def fullRoundAt (mds : Fin 3 → Fin 3 → Fp) (rc : State3)
    (stateVar : Nat → Fin 3 → PermVar) (sboxVar : Nat → Fin 3 → SboxVar → PermVar)
    (r : Nat) : R1CSSystem PermVar :=
  ((List.finRange 3).flatMap (fun i =>
    [eqConstraint (LinComb.ofVar (sboxVar r i .x)) ((LinComb.ofVar (stateVar r i)).add (LinComb.ofConst (rc i)))] ++
    sbox5R1CS.mapVar (sboxVar r i))) ++
  mdsEqConstraints mds (fun i => LinComb.ofVar (sboxVar r i .y)) (fun i => LinComb.ofVar (stateVar (r + 1) i))

private theorem fullRoundAt_sound (mds : Fin 3 → Fin 3 → Fp) (rc : State3)
    (stateVar : Nat → Fin 3 → PermVar) (sboxVar : Nat → Fin 3 → SboxVar → PermVar)
    (r : Nat) {w : PermVar → Fp}
    (h : (fullRoundAt mds rc stateVar sboxVar r).satisfied w) :
    (fun i => w (stateVar (r + 1) i)) = fullRound mds rc (fun i => w (stateVar r i)) := by
  unfold fullRoundAt at h
  rw [R1CSSystem.satisfied_append, R1CSSystem.satisfied_flatMap,
      mdsEqConstraints_satisfied_iff] at h
  obtain ⟨hsb, hmds⟩ := h
  have hsx : ∀ i : Fin 3, w (sboxVar r i .y) = sbox5 (w (stateVar r i) + rc i) := by
    intro i
    have hi := hsb i (mem_finRange_local i)
    rw [R1CSSystem.satisfied_append, R1CSSystem.satisfied_cons, R1CSSystem.satisfied_nil_iff,
        R1CSSystem.satisfied_mapVar] at hi
    obtain ⟨⟨heq, _⟩, hs⟩ := hi
    simp only [eqConstraint_satisfied, LinComb.eval_ofVar, LinComb.eval_add, LinComb.eval_ofConst] at heq
    have hs_y := sbox5R1CS_sound hs
    simp only [Function.comp] at hs_y
    rw [hs_y]
    exact congrArg sbox5 heq
  simp only [LinComb.eval_ofVar] at hmds
  rw [hmds]
  unfold fullRound
  apply congrArg (mdsMul mds)
  funext i
  exact hsx i

private def fullRoundsAt (mds : Fin 3 → Fin 3 → Fp)
    (stateVar : Nat → Fin 3 → PermVar) (sboxVar : Nat → Fin 3 → SboxVar → PermVar) :
    List State3 → Nat → R1CSSystem PermVar
  | [], _ => []
  | rc :: rest, r => fullRoundAt mds rc stateVar sboxVar r ++ fullRoundsAt mds stateVar sboxVar rest (r + 1)

private theorem fullRoundsAt_sound (mds : Fin 3 → Fin 3 → Fp)
    (stateVar : Nat → Fin 3 → PermVar) (sboxVar : Nat → Fin 3 → SboxVar → PermVar)
    (rcs : List State3) (r : Nat) {w : PermVar → Fp}
    (h : (fullRoundsAt mds stateVar sboxVar rcs r).satisfied w) :
    (fun i => w (stateVar (r + rcs.length) i)) =
      applyFullRounds mds rcs (fun i => w (stateVar r i)) := by
  induction rcs generalizing r with
  | nil => simp [applyFullRounds]
  | cons rc rest ih =>
    simp only [fullRoundsAt, R1CSSystem.satisfied_append] at h
    have hstep := fullRoundAt_sound mds rc stateVar sboxVar r h.1
    have hrest := ih (r + 1) h.2
    simp only [List.length_cons, applyFullRounds]
    have hidx : r + (rest.length + 1) = (r + 1) + rest.length := by omega
    rw [hidx, hrest, hstep]

private def partialRoundAt (mds : Fin 3 → Fin 3 → Fp) (rc : State3) (r : Nat) :
    R1CSSystem PermVar :=
  [eqConstraint (LinComb.ofVar (.partSbox r .x)) ((LinComb.ofVar (.partState r fin0)).add (LinComb.ofConst (rc fin0)))] ++
  sbox5R1CS.mapVar (.partSbox r) ++
  mdsEqConstraints mds
    (fun i => if i.val = 0 then LinComb.ofVar (.partSbox r .y)
              else (LinComb.ofVar (.partState r i)).add (LinComb.ofConst (rc i)))
    (fun i => LinComb.ofVar (.partState (r + 1) i))

private theorem partialRoundAt_sound (mds : Fin 3 → Fin 3 → Fp) (rc : State3) (r : Nat)
    {w : PermVar → Fp} (h : (partialRoundAt mds rc r).satisfied w) :
    (fun i => w (.partState (r + 1) i)) = partialRound mds rc (fun i => w (.partState r i)) := by
  unfold partialRoundAt at h
  rw [R1CSSystem.satisfied_append, R1CSSystem.satisfied_append,
      R1CSSystem.satisfied_cons, R1CSSystem.satisfied_nil_iff,
      R1CSSystem.satisfied_mapVar, mdsEqConstraints_satisfied_iff] at h
  obtain ⟨⟨⟨heq, _⟩, hs⟩, hmds⟩ := h
  simp only [eqConstraint_satisfied, LinComb.eval_ofVar, LinComb.eval_add, LinComb.eval_ofConst] at heq
  have hy : w (.partSbox r .y) = sbox5 (w (.partState r fin0) + rc fin0) := by
    have hs_y := sbox5R1CS_sound hs
    simp only [Function.comp] at hs_y
    rw [hs_y]
    exact congrArg sbox5 heq
  simp only [LinComb.eval_ofVar] at hmds
  rw [hmds]
  unfold partialRound
  apply congrArg (mdsMul mds)
  funext i
  by_cases hi0 : i.val = 0
  · simp only [hi0, ↓reduceIte, LinComb.eval_ofVar]
    have hfin : i = fin0 := Fin.ext hi0
    subst hfin
    exact hy
  · simp only [hi0, ↓reduceIte, LinComb.eval_add, LinComb.eval_ofVar, LinComb.eval_ofConst]

private def partialRoundsAt (mds : Fin 3 → Fin 3 → Fp) :
    List State3 → Nat → R1CSSystem PermVar
  | [], _ => []
  | rc :: rest, r => partialRoundAt mds rc r ++ partialRoundsAt mds rest (r + 1)

private theorem partialRoundsAt_sound (mds : Fin 3 → Fin 3 → Fp)
    (rcs : List State3) (r : Nat) {w : PermVar → Fp}
    (h : (partialRoundsAt mds rcs r).satisfied w) :
    (fun i => w (.partState (r + rcs.length) i)) =
      applyPartialRounds mds rcs (fun i => w (.partState r i)) := by
  induction rcs generalizing r with
  | nil => simp [applyPartialRounds]
  | cons rc rest ih =>
    simp only [partialRoundsAt, R1CSSystem.satisfied_append] at h
    have hstep := partialRoundAt_sound mds rc r h.1
    have hrest := ih (r + 1) h.2
    simp only [List.length_cons, applyPartialRounds]
    have hidx : r + (rest.length + 1) = (r + 1) + rest.length := by omega
    rw [hidx, hrest, hstep]

private def linkStates (s1 s2 : Fin 3 → PermVar) : R1CSSystem PermVar :=
  (List.finRange 3).map (fun i => eqConstraint (LinComb.ofVar (s1 i)) (LinComb.ofVar (s2 i)))

private theorem linkStates_satisfied_iff (s1 s2 : Fin 3 → PermVar) (w : PermVar → Fp) :
    (linkStates s1 s2).satisfied w ↔ (fun i => w (s1 i)) = (fun i => w (s2 i)) := by
  unfold linkStates
  constructor
  · intro h
    funext i
    have h' := (eqConstraint_satisfied _ _ _).mp
      (h _ (List.mem_map.mpr ⟨i, mem_finRange_local i, rfl⟩))
    simpa only [LinComb.eval_ofVar] using h'
  · intro h con hcon
    obtain ⟨i, _, rfl⟩ := List.mem_map.mp hcon
    simp only [eqConstraint_satisfied, LinComb.eval_ofVar]
    exact congrFun h i

/-- Complete R1CS constraint system for a width-3 Poseidon permutation. -/
def poseidonPermR1CS (params : PoseidonParams) : R1CSSystem PermVar :=
  fullRoundsAt params.mds PermVar.preState PermVar.preSbox params.fullRoundsPre 0 ++
  linkStates (PermVar.preState params.fullRoundsPre.length) (PermVar.partState 0) ++
  partialRoundsAt params.mds params.partialRounds 0 ++
  linkStates (PermVar.partState params.partialRounds.length) (PermVar.postState 0) ++
  fullRoundsAt params.mds PermVar.postState PermVar.postSbox params.fullRoundsPost 0

theorem poseidonPermR1CS_sound (params : PoseidonParams) {w : PermVar → Fp}
    (h : (poseidonPermR1CS params).satisfied w) :
    (fun i => w (.postState params.fullRoundsPost.length i)) =
      poseidonPerm params (fun i => w (.preState 0 i)) := by
  unfold poseidonPermR1CS at h
  simp only [R1CSSystem.satisfied_append] at h
  obtain ⟨⟨⟨⟨hpre, hlink1⟩, hpart⟩, hlink2⟩, hpost⟩ := h
  have h1 := fullRoundsAt_sound params.mds PermVar.preState PermVar.preSbox params.fullRoundsPre 0 hpre
  have hl1 := (linkStates_satisfied_iff _ _ _).mp hlink1
  have h2 := partialRoundsAt_sound params.mds params.partialRounds 0 hpart
  have hl2 := (linkStates_satisfied_iff _ _ _).mp hlink2
  have h3 := fullRoundsAt_sound params.mds PermVar.postState PermVar.postSbox params.fullRoundsPost 0 hpost
  simp only [Nat.zero_add] at h1 h2 h3
  unfold poseidonPerm
  rw [h3, ← hl2, h2, ← hl1, h1]

/-- Helper: state after applying the first `r` full rounds. -/
private def fullStateAt (mds : Fin 3 → Fin 3 → Fp) (rcs : List State3) (init : State3) (r : Nat) : State3 :=
  applyFullRounds mds (rcs.take r) init

/-- Helper: state after applying the first `r` partial rounds. -/
private def partStateAt (mds : Fin 3 → Fin 3 → Fp) (rcs : List State3) (init : State3) (r : Nat) : State3 :=
  applyPartialRounds mds (rcs.take r) init

private theorem take_succ_local {α : Type} {l : List α} {r : Nat} (hr : r < l.length) :
    l.take (r + 1) = l.take r ++ [l[r]] := by
  induction l generalizing r with
  | nil => simp at hr
  | cons hd tl ih =>
    cases r with
    | zero => simp
    | succ r' =>
      simp only [List.take_succ_cons, List.cons_append, List.getElem_cons_succ]
      congr 1
      exact ih (by simp at hr; omega)

private theorem fullStateAt_succ (mds : Fin 3 → Fin 3 → Fp) (rcs : List State3) (init : State3)
    (r : Nat) (rc : State3) (hr : rcs[r]? = some rc) :
    fullStateAt mds rcs init (r + 1) = fullRound mds rc (fullStateAt mds rcs init r) := by
  unfold fullStateAt
  have hlen : r < rcs.length := by
    by_cases h : r < rcs.length
    · exact h
    · rw [List.getElem?_eq_none (by omega)] at hr; cases hr
  have htake : rcs.take (r + 1) = rcs.take r ++ [rc] := by
    have hget : rcs[r] = rc := by simpa [List.getElem?_eq_getElem hlen] using hr
    rw [← hget]
    exact take_succ_local hlen
  have happend : ∀ l1 l2 s, applyFullRounds mds (l1 ++ l2) s = applyFullRounds mds l2 (applyFullRounds mds l1 s) := by
    intro l1
    induction l1 with
    | nil => intro l2 s; rfl
    | cons hd tl ih => intro l2 s; exact ih l2 (fullRound mds hd s)
  rw [htake, happend]
  rfl

private theorem partStateAt_succ (mds : Fin 3 → Fin 3 → Fp) (rcs : List State3) (init : State3)
    (r : Nat) (rc : State3) (hr : rcs[r]? = some rc) :
    partStateAt mds rcs init (r + 1) = partialRound mds rc (partStateAt mds rcs init r) := by
  unfold partStateAt
  have hlen : r < rcs.length := by
    by_cases h : r < rcs.length
    · exact h
    · rw [List.getElem?_eq_none (by omega)] at hr; cases hr
  have htake : rcs.take (r + 1) = rcs.take r ++ [rc] := by
    have hget : rcs[r] = rc := by simpa [List.getElem?_eq_getElem hlen] using hr
    rw [← hget]
    exact take_succ_local hlen
  have happend : ∀ l1 l2 s, applyPartialRounds mds (l1 ++ l2) s = applyPartialRounds mds l2 (applyPartialRounds mds l1 s) := by
    intro l1
    induction l1 with
    | nil => intro l2 s; rfl
    | cons hd tl ih => intro l2 s; exact ih l2 (partialRound mds hd s)
  rw [htake, happend]
  rfl

/-- Honest witness generator for a Poseidon permutation. -/
def populatePermVar (params : PoseidonParams) (init : State3) : PermVar → Fp :=
  let s1 := applyFullRounds params.mds params.fullRoundsPre init
  let s2 := applyPartialRounds params.mds params.partialRounds s1
  fun v => match v with
    | .preState r lane => fullStateAt params.mds params.fullRoundsPre init r lane
    | .preSbox r lane sv =>
        let rc := params.fullRoundsPre.getD r (fun _ => 0)
        populateSbox5 (fullStateAt params.mds params.fullRoundsPre init r lane + rc lane) sv
    | .partState r lane => partStateAt params.mds params.partialRounds s1 r lane
    | .partSbox r sv =>
        let rc := params.partialRounds.getD r (fun _ => 0)
        populateSbox5 (partStateAt params.mds params.partialRounds s1 r fin0 + rc fin0) sv
    | .postState r lane => fullStateAt params.mds params.fullRoundsPost s2 r lane
    | .postSbox r lane sv =>
        let rc := params.fullRoundsPost.getD r (fun _ => 0)
        populateSbox5 (fullStateAt params.mds params.fullRoundsPost s2 r lane + rc lane) sv

private theorem fullRoundsAt_complete (mds : Fin 3 → Fin 3 → Fp) (allRcs : List State3)
    (stateVar : Nat → Fin 3 → PermVar) (sboxVar : Nat → Fin 3 → SboxVar → PermVar)
    (init : State3) (w : PermVar → Fp)
    (hw_state : ∀ r lane, w (stateVar r lane) = fullStateAt mds allRcs init r lane)
    (hw_sbox : ∀ r lane sv, w (sboxVar r lane sv) =
      populateSbox5 (fullStateAt mds allRcs init r lane + (allRcs.getD r (fun _ => 0)) lane) sv)
    (rest : List State3) (r : Nat) (hdrop : allRcs.drop r = rest) :
    (fullRoundsAt mds stateVar sboxVar rest r).satisfied w := by
  induction rest generalizing r with
  | nil => exact R1CSSystem.satisfied_nil w
  | cons rc tl ih =>
    have hr : allRcs[r]? = some rc := by
      have hlen : r < allRcs.length := by
        apply Classical.byContradiction
        intro hge
        have : allRcs.drop r = [] := List.drop_eq_nil_of_le (by omega)
        rw [this] at hdrop; cases hdrop
      have hcons := List.drop_eq_getElem_cons hlen
      rw [hdrop] at hcons
      rw [List.getElem?_eq_getElem hlen]
      cases hcons; rfl
    have hgetD : allRcs.getD r (fun _ => 0) = rc := by
      simp [List.getD, hr]
    simp only [fullRoundsAt, R1CSSystem.satisfied_append]
    refine ⟨?_, ?_⟩
    · unfold fullRoundAt
      rw [R1CSSystem.satisfied_append, R1CSSystem.satisfied_flatMap,
          mdsEqConstraints_satisfied_iff]
      refine ⟨?_, ?_⟩
      · intro i _
        rw [R1CSSystem.satisfied_append, R1CSSystem.satisfied_cons, R1CSSystem.satisfied_nil_iff,
            R1CSSystem.satisfied_mapVar]
        refine ⟨⟨?_, trivial⟩, ?_⟩
        · simp only [eqConstraint_satisfied, LinComb.eval_ofVar, LinComb.eval_add, LinComb.eval_ofConst,
                     hw_sbox, hw_state, hgetD, populateSbox5]
        · have heq : w ∘ sboxVar r i =
              populateSbox5 (fullStateAt mds allRcs init r i + rc i) := by
            funext sv; simp only [Function.comp, hw_sbox, hgetD]
          rw [heq]; exact sbox5R1CS_complete _
      · funext i
        simp only [LinComb.eval_ofVar, hw_state, hw_sbox, hgetD, populateSbox5]
        exact congrFun (fullStateAt_succ mds allRcs init r rc hr) i
    · have hdrop' : allRcs.drop (r + 1) = tl := by
        have hlen : r < allRcs.length := by
          by_cases h : r < allRcs.length
          · exact h
          · rw [List.getElem?_eq_none (by omega)] at hr; cases hr
        have hcons := List.drop_eq_getElem_cons hlen
        rw [hdrop] at hcons
        cases hcons
        rfl
      exact ih (r + 1) hdrop'

private theorem partialRoundsAt_complete (mds : Fin 3 → Fin 3 → Fp) (allRcs : List State3)
    (init : State3) (w : PermVar → Fp)
    (hw_state : ∀ r lane, w (.partState r lane) = partStateAt mds allRcs init r lane)
    (hw_sbox : ∀ r sv, w (.partSbox r sv) =
      populateSbox5 (partStateAt mds allRcs init r fin0 + (allRcs.getD r (fun _ => 0)) fin0) sv)
    (rest : List State3) (r : Nat) (hdrop : allRcs.drop r = rest) :
    (partialRoundsAt mds rest r).satisfied w := by
  induction rest generalizing r with
  | nil => exact R1CSSystem.satisfied_nil w
  | cons rc tl ih =>
    have hr : allRcs[r]? = some rc := by
      have hlen : r < allRcs.length := by
        apply Classical.byContradiction
        intro hge
        have : allRcs.drop r = [] := List.drop_eq_nil_of_le (by omega)
        rw [this] at hdrop; cases hdrop
      have hcons := List.drop_eq_getElem_cons hlen
      rw [hdrop] at hcons
      rw [List.getElem?_eq_getElem hlen]
      cases hcons; rfl
    have hgetD : allRcs.getD r (fun _ => 0) = rc := by
      simp [List.getD, hr]
    simp only [partialRoundsAt, R1CSSystem.satisfied_append]
    refine ⟨?_, ?_⟩
    · unfold partialRoundAt
      rw [R1CSSystem.satisfied_append, R1CSSystem.satisfied_append,
          R1CSSystem.satisfied_cons, R1CSSystem.satisfied_nil_iff,
          R1CSSystem.satisfied_mapVar, mdsEqConstraints_satisfied_iff]
      refine ⟨⟨⟨?_, trivial⟩, ?_⟩, ?_⟩
      · simp only [eqConstraint_satisfied, LinComb.eval_ofVar, LinComb.eval_add, LinComb.eval_ofConst,
                   hw_sbox, hw_state, hgetD, populateSbox5]
      · have heq : w ∘ .partSbox r =
            populateSbox5 (partStateAt mds allRcs init r fin0 + rc fin0) := by
          funext sv; simp only [Function.comp, hw_sbox, hgetD]
        rw [heq]; exact sbox5R1CS_complete _
      · funext i
        have hstep := congrFun (partStateAt_succ mds allRcs init r rc hr) i
        simp only [LinComb.eval_ofVar, hw_state]
        rw [hstep]
        unfold partialRound
        congr 1
        funext j
        by_cases hj0 : j.val = 0
        · simp only [hj0, ↓reduceIte, LinComb.eval_ofVar, hw_sbox, hgetD, populateSbox5]
          have hfin : j = fin0 := Fin.ext hj0
          subst hfin; rfl
        · simp only [hj0, ↓reduceIte, LinComb.eval_add, LinComb.eval_ofVar, LinComb.eval_ofConst, hw_state]
    · have hdrop' : allRcs.drop (r + 1) = tl := by
        have hlen : r < allRcs.length := by
          by_cases h : r < allRcs.length
          · exact h
          · rw [List.getElem?_eq_none (by omega)] at hr; cases hr
        have hcons := List.drop_eq_getElem_cons hlen
        rw [hdrop] at hcons
        cases hcons
        rfl
      exact ih (r + 1) hdrop'

theorem poseidonPermR1CS_complete (params : PoseidonParams) (init : State3) :
    (poseidonPermR1CS params).satisfied (populatePermVar params init) := by
  unfold poseidonPermR1CS
  simp only [R1CSSystem.satisfied_append]
  refine ⟨⟨⟨⟨?_, ?_⟩, ?_⟩, ?_⟩, ?_⟩
  · exact fullRoundsAt_complete params.mds params.fullRoundsPre PermVar.preState PermVar.preSbox
      init (populatePermVar params init) (fun _ _ => rfl) (fun _ _ _ => rfl) _ 0 rfl
  · rw [linkStates_satisfied_iff]; funext i
    simp [populatePermVar, fullStateAt, partStateAt, applyPartialRounds, applyFullRounds]
  · exact partialRoundsAt_complete params.mds params.partialRounds
      (applyFullRounds params.mds params.fullRoundsPre init) (populatePermVar params init)
      (fun _ _ => rfl) (fun _ _ => rfl) _ 0 rfl
  · rw [linkStates_satisfied_iff]; funext i
    simp [populatePermVar, fullStateAt, partStateAt, applyPartialRounds, applyFullRounds]
  · exact fullRoundsAt_complete params.mds params.fullRoundsPost PermVar.postState PermVar.postSbox
      (applyPartialRounds params.mds params.partialRounds
        (applyFullRounds params.mds params.fullRoundsPre init))
      (populatePermVar params init) (fun _ _ => rfl) (fun _ _ _ => rfl) _ 0 rfl

/-! ## Rate-2 Domain-Separated Poseidon Sponge R1CS Gadget -/

/-- Variables for a fixed-arity `n` Poseidon sponge invocation. -/
inductive SpongeVar (n : Nat) : Type
  | domain
  | input (i : Fin n)
  | output
  | perm (step : Nat) (v : PermVar)

private def absorbStepR1CS {n : Nat} (params : PoseidonParams) (step : Nat)
    (in1 in2 : LinComb (SpongeVar n)) (prev : Nat → Fin 3 → LinComb (SpongeVar n)) :
    R1CSSystem (SpongeVar n) :=
  [ eqConstraint (LinComb.ofVar (.perm step (.preState 0 fin0))) (prev step fin0),
    eqConstraint (LinComb.ofVar (.perm step (.preState 0 fin1))) ((prev step fin1).add in1),
    eqConstraint (LinComb.ofVar (.perm step (.preState 0 fin2))) ((prev step fin2).add in2) ] ++
  (poseidonPermR1CS params).mapVar (.perm step)

private def spongePrev {n : Nat} (params : PoseidonParams) (step : Nat) :
    Fin 3 → LinComb (SpongeVar n) :=
  if step = 0 then
    fun i =>
      if i.val = 0 then (LinComb.ofVar .domain).add (LinComb.ofConst (Fp.ofNat (n * 2 ^ 64)))
      else LinComb.ofConst 0
  else
    fun i => LinComb.ofVar (.perm (step - 1) (.postState params.fullRoundsPost.length i))

private def spongeAbsorbR1CS {n : Nat} (params : PoseidonParams) :
    Nat → List (Fin n) → R1CSSystem (SpongeVar n)
  | _, [] => []
  | step, [i] =>
      absorbStepR1CS params step (LinComb.ofVar (.input i)) (LinComb.ofConst 0) (spongePrev params)
  | step, i :: j :: rest =>
      absorbStepR1CS params step (LinComb.ofVar (.input i)) (LinComb.ofVar (.input j)) (spongePrev params) ++
      spongeAbsorbR1CS params (step + 1) rest

/-- Number of permutation invocations for arity `n`. -/
def spongeSteps (n : Nat) : Nat :=
  if n = 0 then 1 else (n + 1) / 2

/-- Full R1CS gadget for `poseidonSponge params domain (inputs : Fin n → Fp)`. -/
def poseidonSpongeR1CS (params : PoseidonParams) (n : Nat) : R1CSSystem (SpongeVar n) :=
  let body :=
    if n = 0 then
      absorbStepR1CS params 0 (LinComb.ofConst 0) (LinComb.ofConst 0) (spongePrev params)
    else
      spongeAbsorbR1CS params 0 (List.finRange n)
  body ++
  [eqConstraint (LinComb.ofVar .output)
    (LinComb.ofVar (.perm (spongeSteps n - 1) (.postState params.fullRoundsPost.length fin0)))]

private theorem absorbStepR1CS_sound {n : Nat} (params : PoseidonParams) (step : Nat)
    (in1 in2 : LinComb (SpongeVar n)) (prev : Nat → Fin 3 → LinComb (SpongeVar n))
    {w : SpongeVar n → Fp}
    (h : (absorbStepR1CS params step in1 in2 prev).satisfied w) :
    (fun i => w (.perm step (.postState params.fullRoundsPost.length i))) =
      poseidonPerm params (mkState3 ((prev step fin0).eval w)
                                    ((prev step fin1).eval w + in1.eval w)
                                    ((prev step fin2).eval w + in2.eval w)) := by
  unfold absorbStepR1CS at h
  rw [R1CSSystem.satisfied_append, R1CSSystem.satisfied_cons, R1CSSystem.satisfied_cons,
      R1CSSystem.satisfied_cons, R1CSSystem.satisfied_nil_iff, R1CSSystem.satisfied_mapVar] at h
  obtain ⟨⟨h0, h1, h2, _⟩, hp⟩ := h
  simp only [eqConstraint_satisfied, LinComb.eval_ofVar, LinComb.eval_add] at h0 h1 h2
  have hperm := poseidonPermR1CS_sound params hp
  simp only [Function.comp] at hperm
  rw [hperm]
  apply congrArg (poseidonPerm params)
  funext i
  match i with
  | ⟨0, _⟩ => exact h0
  | ⟨1, _⟩ => exact h1
  | ⟨2, _⟩ => exact h2

private def spongeAbsorbSteps (len : Nat) : Nat :=
  match len with
  | 0 => 0
  | 1 => 1
  | n + 2 => 1 + spongeAbsorbSteps n

private theorem spongeAbsorbSteps_eq (len : Nat) (hpos : 0 < len) :
    spongeAbsorbSteps len = (len + 1) / 2 := by
  induction len using Nat.strongRecOn with
  | ind len ih =>
    match len with
    | 0 => omega
    | 1 => rfl
    | 2 => rfl
    | n + 3 =>
      change 1 + spongeAbsorbSteps (n + 1) = (n + 4) / 2
      rw [ih (n + 1) (by omega) (by omega)]
      omega

/-- Clean strong-induction soundness proof for `spongeAbsorbR1CS`. -/
private theorem spongeAbsorbR1CS_sound_gen {n : Nat} (params : PoseidonParams) :
    ∀ (k : Nat) (idxs : List (Fin n)), idxs.length ≤ k → ∀ (step : Nat), 0 < idxs.length →
      ∀ {w : SpongeVar n → Fp}, (spongeAbsorbR1CS params step idxs).satisfied w →
      (fun i => w (.perm (step + spongeAbsorbSteps idxs.length - 1) (.postState params.fullRoundsPost.length i))) =
        absorbLoop params (fun i => (spongePrev params step i).eval w) (idxs.map (fun i => w (.input i))) := by
  intro k
  induction k with
  | zero => intro idxs hl _ hpos; omega
  | succ k ih =>
    intro idxs hl step hpos w h
    match idxs with
    | [] => simp at hpos
    | [i1] =>
      unfold spongeAbsorbR1CS at h
      have hst := absorbStepR1CS_sound params step _ _ _ h
      have hidx : step + spongeAbsorbSteps [i1].length - 1 = step := by simp [spongeAbsorbSteps]
      rw [hidx, hst]
      simp only [List.map_cons, List.map_nil, absorbLoop, LinComb.eval_ofVar, LinComb.eval_ofConst, Fp.add_zero]
      rfl
    | [i1, i2] =>
      unfold spongeAbsorbR1CS at h
      rw [R1CSSystem.satisfied_append] at h
      have hst := absorbStepR1CS_sound params step _ _ _ h.1
      have hidx : step + spongeAbsorbSteps [i1, i2].length - 1 = step := by simp [spongeAbsorbSteps]
      rw [hidx, hst]
      simp only [List.map_cons, List.map_nil, absorbLoop, LinComb.eval_ofVar]
      rfl
    | i1 :: i2 :: i3 :: tl =>
      unfold spongeAbsorbR1CS at h
      rw [R1CSSystem.satisfied_append] at h
      have hst := absorbStepR1CS_sound params step _ _ _ h.1
      have hl' : (i3 :: tl).length ≤ k := by
        simp only [List.length_cons] at hl ⊢; omega
      have hrest := ih (i3 :: tl) hl' (step + 1) (by simp) h.2
      have hprev_eq : (fun i => (spongePrev params (step + 1) i).eval w) =
          (fun i => w (.perm step (.postState params.fullRoundsPost.length i))) := by
        funext i; simp [spongePrev]
      rw [hprev_eq, hst] at hrest
      have hidx : step + spongeAbsorbSteps (i1 :: i2 :: i3 :: tl).length - 1 =
          step + 1 + spongeAbsorbSteps (i3 :: tl).length - 1 := by
        simp only [List.length_cons, spongeAbsorbSteps]; omega
      rw [hidx, hrest]
      simp only [List.map_cons, absorbLoop, LinComb.eval_ofVar]
      rfl

theorem poseidonSpongeR1CS_sound (params : PoseidonParams) (n : Nat) {w : SpongeVar n → Fp}
    (h : (poseidonSpongeR1CS params n).satisfied w) :
    w .output = poseidonSponge params (w .domain) (List.ofFn (fun i : Fin n => w (.input i))) := by
  unfold poseidonSpongeR1CS at h
  rw [R1CSSystem.satisfied_append, R1CSSystem.satisfied_cons, R1CSSystem.satisfied_nil_iff] at h
  obtain ⟨hbody, hout, _⟩ := h
  simp only [eqConstraint_satisfied, LinComb.eval_ofVar] at hout
  rw [hout]
  have hofFn : List.ofFn (fun i : Fin n => w (.input i)) = (List.finRange n).map (fun i => w (.input i)) := by
    rw [ofFn_eq_map_finRange]
  rw [hofFn]
  unfold poseidonSponge
  have hlen : ((List.finRange n).map (fun i => w (.input i))).length = n := by simp
  rw [hlen]
  by_cases hn0 : n = 0
  · subst hn0
    simp only [↓reduceIte] at hbody
    have hst := absorbStepR1CS_sound params 0 _ _ _ hbody
    have hsteps : spongeSteps 0 - 1 = 0 := rfl
    rw [hsteps]
    have hval := congrFun hst fin0
    rw [hval]
    have hinit : mkState3 ((spongePrev params 0 fin0).eval w)
        ((spongePrev params 0 fin1).eval w + (LinComb.ofConst 0).eval w)
        ((spongePrev params 0 fin2).eval w + (LinComb.ofConst 0).eval w) =
      mkState3 (w .domain + Fp.ofNat (0 * 2 ^ 64)) 0 0 := by
      funext i
      match i with
      | ⟨0, _⟩ => simp [spongePrev, mkState3, fin0]
      | ⟨1, _⟩ => simp [spongePrev, mkState3, fin1, Fp.add_zero]
      | ⟨2, _⟩ => simp [spongePrev, mkState3, fin2, Fp.add_zero]
    rw [hinit]
    simp only [List.finRange_zero, List.map_nil]
    rfl
  · simp only [hn0, ↓reduceIte] at hbody
    have hpos : 0 < (List.finRange n).length := by simp; omega
    have hst := spongeAbsorbR1CS_sound_gen params n (List.finRange n) (by simp) 0 hpos hbody
    have hsteps : spongeSteps n - 1 = 0 + spongeAbsorbSteps (List.finRange n).length - 1 := by
      simp only [spongeSteps, hn0, ↓reduceIte, Nat.zero_add, List.length_finRange]
      rw [spongeAbsorbSteps_eq n (by omega)]
    rw [hsteps]
    have hval := congrFun hst fin0
    rw [hval]
    have hinit : (fun i => (spongePrev params 0 i).eval w) =
        mkState3 (w .domain + Fp.ofNat (n * 2 ^ 64)) 0 0 := by
      funext i
      match i with
      | ⟨0, _⟩ => simp [spongePrev, mkState3]
      | ⟨1, _⟩ => simp [spongePrev, mkState3]
      | ⟨2, _⟩ => simp [spongePrev, mkState3]
    rw [hinit]
    cases hxs : (List.finRange n).map (fun i => w (.input i)) with
    | nil =>
      have : ((List.finRange n).map (fun i => w (.input i))).length = 0 := by rw [hxs]; rfl
      rw [hlen] at this; exact absurd this hn0
    | cons hd tl => rfl

/-- Compute the permutation input state entering `step` for an honest sponge evaluation. -/
private def spongeStepInit (params : PoseidonParams) (domain : Fp) (xs : List Fp) (target : Nat) :
    Nat → State3 → List Fp → State3
  | cur, s, [] => if cur = target then mkState3 (s fin0) (s fin1) (s fin2) else s
  | cur, s, [x] =>
      let inp := mkState3 (s fin0) (s fin1 + x) (s fin2)
      if cur = target then inp else poseidonPerm params inp
  | cur, s, x :: y :: rest =>
      let inp := mkState3 (s fin0) (s fin1 + x) (s fin2 + y)
      if cur = target then inp
      else spongeStepInit params domain xs target (cur + 1) (poseidonPerm params inp) rest

/-- Honest witness generator for a rate-2 Poseidon sponge of fixed arity `n`. -/
def populateSpongeVar (params : PoseidonParams) (n : Nat) (domain : Fp) (inputs : Fin n → Fp) :
    SpongeVar n → Fp :=
  let xs := List.ofFn inputs
  let init := mkState3 (domain + Fp.ofNat (n * 2 ^ 64)) 0 0
  fun v => match v with
    | .domain => domain
    | .input i => inputs i
    | .output => poseidonSponge params domain xs
    | .perm step pv => populatePermVar params (spongeStepInit params domain xs step 0 init xs) pv

private theorem spongeStepInit_eq_cur (params : PoseidonParams) (d : Fp) (allXs : List Fp)
    (cur : Nat) (s : State3) (rest : List Fp) :
    (match rest with
     | [] => spongeStepInit params d allXs cur cur s [] = mkState3 (s fin0) (s fin1) (s fin2)
     | [x] => spongeStepInit params d allXs cur cur s [x] = mkState3 (s fin0) (s fin1 + x) (s fin2)
     | x :: y :: _ => spongeStepInit params d allXs cur cur s (x :: y :: rest.drop 2) = mkState3 (s fin0) (s fin1 + x) (s fin2 + y)) := by
  cases rest with
  | nil => simp [spongeStepInit]
  | cons x tl =>
    cases tl with
    | nil => simp [spongeStepInit]
    | cons y tl2 => simp [spongeStepInit]

private theorem spongeStepInit_advance (params : PoseidonParams) (d : Fp) (allXs : List Fp)
    (target cur : Nat) (hgt : cur < target) (s : State3) (x y : Fp) (tl : List Fp) :
    spongeStepInit params d allXs target cur s (x :: y :: tl) =
      spongeStepInit params d allXs target (cur + 1)
        (poseidonPerm params (mkState3 (s fin0) (s fin1 + x) (s fin2 + y))) tl := by
  have hne : cur ≠ target := by omega
  simp only [spongeStepInit, hne, ↓reduceIte]

private theorem populateSpongeVar_perm_post {n : Nat} (params : PoseidonParams)
    (d : Fp) (inputs : Fin n → Fp) (step : Nat) (i : Fin 3) :
    populateSpongeVar params n d inputs (.perm step (.postState params.fullRoundsPost.length i)) =
      poseidonPerm params
        (spongeStepInit params d (List.ofFn inputs) step 0
          (mkState3 (d + Fp.ofNat (n * 2 ^ 64)) 0 0) (List.ofFn inputs)) i := by
  simp [populateSpongeVar, populatePermVar, fullStateAt, partStateAt, poseidonPerm]

private theorem spongeAbsorbR1CS_complete_gen {n : Nat} (params : PoseidonParams)
    (d : Fp) (inputs : Fin n → Fp) :
    ∀ (k : Nat) (idxs : List (Fin n)), idxs.length ≤ k →
      ∀ (step : Nat) (s : State3), 0 < idxs.length →
      (step = 0 → s = mkState3 (d + Fp.ofNat (n * 2 ^ 64)) 0 0) →
      (∀ t, step ≤ t →
        spongeStepInit params d (List.ofFn inputs) t 0
          (mkState3 (d + Fp.ofNat (n * 2 ^ 64)) 0 0) (List.ofFn inputs) =
        spongeStepInit params d (List.ofFn inputs) t step s (idxs.map inputs)) →
      (0 < step →
        poseidonPerm params
          (spongeStepInit params d (List.ofFn inputs) (step - 1) 0
            (mkState3 (d + Fp.ofNat (n * 2 ^ 64)) 0 0) (List.ofFn inputs)) = s) →
      (spongeAbsorbR1CS params step idxs).satisfied (populateSpongeVar params n d inputs) := by
  intro k
  induction k with
  | zero => intro idxs hl _ _ hpos; omega
  | succ k ih =>
    intro idxs hl step s hpos h0 hrec hprev_s
    let w := populateSpongeVar params n d inputs
    have hprev_eval : (fun i => (spongePrev params step i).eval w) = s := by
      funext i
      by_cases hs0 : step = 0
      · subst hs0
        rw [h0 rfl]
        match i with
        | ⟨0, _⟩ => simp [spongePrev, mkState3, w, populateSpongeVar]
        | ⟨1, _⟩ => simp [spongePrev, mkState3, w, populateSpongeVar]
        | ⟨2, _⟩ => simp [spongePrev, mkState3, w, populateSpongeVar]
      · have hgt : 0 < step := by omega
        simp only [spongePrev, hs0, ↓reduceIte, LinComb.eval_ofVar]
        have hpost := populateSpongeVar_perm_post params d inputs (step - 1) i
        exact hpost.trans (congrFun (hprev_s hgt) i)
    match idxs with
    | [] => simp at hpos
    | [i1] =>
      unfold spongeAbsorbR1CS absorbStepR1CS
      rw [R1CSSystem.satisfied_append, R1CSSystem.satisfied_cons, R1CSSystem.satisfied_cons,
          R1CSSystem.satisfied_cons, R1CSSystem.satisfied_nil_iff, R1CSSystem.satisfied_mapVar]
      have hcur := hrec step (Nat.le_refl _)
      simp only [List.map_cons, List.map_nil, spongeStepInit, ↓reduceIte] at hcur
      refine ⟨⟨?_, ?_, ?_, trivial⟩, ?_⟩
      · simp only [eqConstraint_satisfied, LinComb.eval_ofVar, w, populateSpongeVar, hcur,
                   populatePermVar, fullStateAt, List.take_zero, applyFullRounds, mkState3, fin0]
        exact (congrFun hprev_eval fin0).symm
      · simp only [eqConstraint_satisfied, LinComb.eval_ofVar, LinComb.eval_add, w, populateSpongeVar, hcur,
                   populatePermVar, fullStateAt, List.take_zero, applyFullRounds, mkState3, fin1]
        exact congrArg (· + inputs i1) (congrFun hprev_eval fin1).symm
      · simp only [eqConstraint_satisfied, LinComb.eval_ofVar, LinComb.eval_add, LinComb.eval_ofConst,
                   Fp.add_zero, w, populateSpongeVar, hcur,
                   populatePermVar, fullStateAt, List.take_zero, applyFullRounds, mkState3, fin2]
        exact (congrFun hprev_eval fin2).symm
      · exact poseidonPermR1CS_complete params _
    | [i1, i2] =>
      unfold spongeAbsorbR1CS absorbStepR1CS
      rw [R1CSSystem.satisfied_append, R1CSSystem.satisfied_append,
          R1CSSystem.satisfied_cons, R1CSSystem.satisfied_cons, R1CSSystem.satisfied_cons,
          R1CSSystem.satisfied_nil_iff, R1CSSystem.satisfied_mapVar]
      have hcur := hrec step (Nat.le_refl _)
      simp only [List.map_cons, List.map_nil, spongeStepInit, ↓reduceIte] at hcur
      refine ⟨⟨⟨?_, ?_, ?_, trivial⟩, ?_⟩, R1CSSystem.satisfied_nil _⟩
      · simp only [eqConstraint_satisfied, LinComb.eval_ofVar, w, populateSpongeVar, hcur,
                   populatePermVar, fullStateAt, List.take_zero, applyFullRounds, mkState3, fin0]
        exact (congrFun hprev_eval fin0).symm
      · simp only [eqConstraint_satisfied, LinComb.eval_ofVar, LinComb.eval_add, w, populateSpongeVar, hcur,
                   populatePermVar, fullStateAt, List.take_zero, applyFullRounds, mkState3, fin1]
        exact congrArg (· + inputs i1) (congrFun hprev_eval fin1).symm
      · simp only [eqConstraint_satisfied, LinComb.eval_ofVar, LinComb.eval_add, w, populateSpongeVar, hcur,
                   populatePermVar, fullStateAt, List.take_zero, applyFullRounds, mkState3, fin2]
        exact congrArg (· + inputs i2) (congrFun hprev_eval fin2).symm
      · exact poseidonPermR1CS_complete params _
    | i1 :: i2 :: i3 :: tl =>
      unfold spongeAbsorbR1CS
      rw [R1CSSystem.satisfied_append]
      have hcur := hrec step (Nat.le_refl _)
      simp only [List.map_cons, spongeStepInit, ↓reduceIte] at hcur
      refine ⟨?_, ?_⟩
      · unfold absorbStepR1CS
        rw [R1CSSystem.satisfied_append, R1CSSystem.satisfied_cons, R1CSSystem.satisfied_cons,
            R1CSSystem.satisfied_cons, R1CSSystem.satisfied_nil_iff, R1CSSystem.satisfied_mapVar]
        refine ⟨⟨?_, ?_, ?_, trivial⟩, ?_⟩
        · simp only [eqConstraint_satisfied, LinComb.eval_ofVar, w, populateSpongeVar, hcur,
                     populatePermVar, fullStateAt, List.take_zero, applyFullRounds, mkState3, fin0]
          exact (congrFun hprev_eval fin0).symm
        · simp only [eqConstraint_satisfied, LinComb.eval_ofVar, LinComb.eval_add, w, populateSpongeVar, hcur,
                     populatePermVar, fullStateAt, List.take_zero, applyFullRounds, mkState3, fin1]
          exact congrArg (· + inputs i1) (congrFun hprev_eval fin1).symm
        · simp only [eqConstraint_satisfied, LinComb.eval_ofVar, LinComb.eval_add, w, populateSpongeVar, hcur,
                     populatePermVar, fullStateAt, List.take_zero, applyFullRounds, mkState3, fin2]
          exact congrArg (· + inputs i2) (congrFun hprev_eval fin2).symm
        · exact poseidonPermR1CS_complete params _
      · let s' := poseidonPerm params (mkState3 (s fin0) (s fin1 + inputs i1) (s fin2 + inputs i2))
        have hl' : (i3 :: tl).length ≤ k := by simp only [List.length_cons] at hl ⊢; omega
        refine ih (i3 :: tl) hl' (step + 1) s' (by simp) (by intro h; omega) ?_ ?_
        · intro t ht
          rw [hrec t (by omega)]
          simp only [List.map_cons]
          exact spongeStepInit_advance params d (List.ofFn inputs) t step (by omega) s (inputs i1) (inputs i2) _
        · intro _
          simp only [Nat.add_sub_cancel, hcur, s']

private theorem spongeStepInit_last_perm (params : PoseidonParams) (d : Fp) (allXs : List Fp) :
    ∀ (k : Nat) (xs : List Fp), xs.length ≤ k → ∀ (step : Nat) (s : State3), 0 < xs.length →
      poseidonPerm params (spongeStepInit params d allXs (step + spongeAbsorbSteps xs.length - 1) step s xs) =
        absorbLoop params s xs := by
  intro k
  induction k with
  | zero => intro xs hl _ _ hpos; omega
  | succ k ih =>
    intro xs hl step s hpos
    match xs with
    | [] => simp at hpos
    | [x] =>
      simp only [spongeAbsorbSteps, spongeStepInit, absorbLoop, List.length_cons, List.length_nil]
      simp only [Nat.add_sub_cancel, ↓reduceIte]
      rfl
    | [x, y] =>
      simp only [spongeAbsorbSteps, spongeStepInit, absorbLoop, List.length_cons, List.length_nil]
      simp only [Nat.add_sub_cancel, ↓reduceIte]
      rfl
    | x :: y :: z :: tl =>
      have hpos_tl : 0 < spongeAbsorbSteps (z :: tl).length := by
        cases tl with
        | nil => simp [spongeAbsorbSteps]
        | cons a b =>
          change 0 < 1 + spongeAbsorbSteps b.length
          omega
      have hidx : step + spongeAbsorbSteps (x :: y :: z :: tl).length - 1 =
          step + 1 + spongeAbsorbSteps (z :: tl).length - 1 := by
        change step + (1 + spongeAbsorbSteps (z :: tl).length) - 1 =
          step + 1 + spongeAbsorbSteps (z :: tl).length - 1
        omega
      have hlt : step < step + 1 + spongeAbsorbSteps (z :: tl).length - 1 := by omega
      rw [hidx, spongeStepInit_advance params d allXs _ step hlt]
      have hl' : (z :: tl).length ≤ k := by
        simp only [List.length_cons] at hl ⊢; omega
      rw [ih (z :: tl) hl' (step + 1) _ (by simp)]
      rfl

theorem poseidonSpongeR1CS_complete (params : PoseidonParams) (n : Nat) (d : Fp) (inputs : Fin n → Fp) :
    (poseidonSpongeR1CS params n).satisfied (populateSpongeVar params n d inputs) := by
  unfold poseidonSpongeR1CS
  rw [R1CSSystem.satisfied_append, R1CSSystem.satisfied_cons, R1CSSystem.satisfied_nil_iff]
  refine ⟨?_, ?_, trivial⟩
  · by_cases hn0 : n = 0
    · subst hn0
      simp only [↓reduceIte, absorbStepR1CS]
      rw [R1CSSystem.satisfied_append, R1CSSystem.satisfied_cons, R1CSSystem.satisfied_cons,
          R1CSSystem.satisfied_cons, R1CSSystem.satisfied_nil_iff, R1CSSystem.satisfied_mapVar]
      refine ⟨⟨?_, ?_, ?_, trivial⟩, poseidonPermR1CS_complete params _⟩
      · simp [eqConstraint_satisfied, spongePrev, populateSpongeVar, populatePermVar, fullStateAt,
              applyFullRounds, spongeStepInit, mkState3, fin0]
      · simp [eqConstraint_satisfied, spongePrev, populateSpongeVar, populatePermVar, fullStateAt,
              applyFullRounds, spongeStepInit, mkState3, fin1, Fp.add_zero]
      · simp [eqConstraint_satisfied, spongePrev, populateSpongeVar, populatePermVar, fullStateAt,
              applyFullRounds, spongeStepInit, mkState3, fin2, Fp.add_zero]
    · simp only [hn0, ↓reduceIte]
      have hofFn : List.ofFn inputs = (List.finRange n).map inputs := ofFn_eq_map_finRange _
      exact spongeAbsorbR1CS_complete_gen params d inputs n (List.finRange n) (by simp) 0
        (mkState3 (d + Fp.ofNat (n * 2 ^ 64)) 0 0) (by simp; omega) (fun _ => rfl)
        (fun _ _ => by rw [hofFn]) (fun h => absurd h (by omega))
  · simp only [eqConstraint_satisfied, LinComb.eval_ofVar]
    rw [populateSpongeVar_perm_post]
    simp only [populateSpongeVar, poseidonSponge]
    have hlen : (List.ofFn inputs).length = n := List.length_ofFn
    rw [hlen]
    by_cases hn0 : n = 0
    · subst hn0
      have hnil : List.ofFn inputs = [] := List.eq_nil_of_length_eq_zero hlen
      rw [hnil]
      simp [spongeSteps, spongeStepInit, mkState3, fin0, fin1, fin2]
    · have hsteps : spongeSteps n - 1 = 0 + spongeAbsorbSteps (List.ofFn inputs).length - 1 := by
        simp only [spongeSteps, hn0, ↓reduceIte, Nat.zero_add, hlen]
        rw [spongeAbsorbSteps_eq n (by omega)]
      rw [hsteps, congrFun (spongeStepInit_last_perm params d (List.ofFn inputs) n (List.ofFn inputs)
            (by rw [hlen]; exact Nat.le_refl n) 0 _ (by rw [hlen]; omega)) fin0]
      generalize hxs : List.ofFn inputs = xs at *
      cases xs with
      | nil => simp at hlen; exact absurd hlen.symm hn0
      | cons hd tl => rfl

/-! ## Pair-Hash Chain R1CS Gadget (`txBindingHash`) -/

inductive ChainVar : Type
  | input (k : Nat)
  | node (k : Nat)
  | levelHash (k : Nat) (v : SpongeVar 2)

private def chainLevelsR1CS (params : PoseidonParams) : Nat → R1CSSystem ChainVar
  | 0 => []
  | k + 1 =>
      chainLevelsR1CS params k ++
      ([ eqConstraint (LinComb.ofVar (.levelHash k .domain)) (LinComb.ofConst DOMAIN_MERKLE),
         eqConstraint (LinComb.ofVar (.levelHash k (.input ⟨0, by decide⟩))) (LinComb.ofVar (.node k)),
         eqConstraint (LinComb.ofVar (.levelHash k (.input ⟨1, by decide⟩))) (LinComb.ofVar (.input k)),
         eqConstraint (LinComb.ofVar (.node (k + 1))) (LinComb.ofVar (.levelHash k .output)) ] ++
       (poseidonSpongeR1CS params 2).mapVar (.levelHash k))

/-- `node n = hashChain params tag input n`. -/
def hashChainR1CS (params : PoseidonParams) (tag : Fp) (n : Nat) : R1CSSystem ChainVar :=
  [eqConstraint (LinComb.ofVar (.node 0)) (LinComb.ofConst tag)] ++ chainLevelsR1CS params n

theorem hashChainR1CS_sound (params : PoseidonParams) (tag : Fp) (n : Nat) {w : ChainVar → Fp}
    (h : (hashChainR1CS params tag n).satisfied w) :
    w (.node n) = hashChain params tag (fun k => w (.input k)) n := by
  unfold hashChainR1CS at h
  rw [R1CSSystem.satisfied_append, R1CSSystem.satisfied_cons, R1CSSystem.satisfied_nil_iff] at h
  obtain ⟨⟨h0, _⟩, hlv⟩ := h
  simp only [eqConstraint_satisfied, LinComb.eval_ofVar, LinComb.eval_ofConst] at h0
  induction n with
  | zero => exact h0
  | succ k ih =>
    unfold chainLevelsR1CS at hlv
    rw [R1CSSystem.satisfied_append, R1CSSystem.satisfied_append, R1CSSystem.satisfied_mapVar] at hlv
    obtain ⟨hprev, hcons, hsp⟩ := hlv
    simp only [R1CSSystem.satisfied_cons, R1CSSystem.satisfied_nil_iff, eqConstraint_satisfied,
               LinComb.eval_ofVar, LinComb.eval_ofConst] at hcons
    obtain ⟨hdom, hin0, hin1, hnext, _⟩ := hcons
    have hsp_eq := poseidonSpongeR1CS_sound params 2 hsp
    simp only [Function.comp] at hsp_eq
    rw [hnext, hsp_eq, hdom, list_ofFn_2, hin0, hin1, ih hprev]
    rfl

def populateChainVar (params : PoseidonParams) (tag : Fp) (xs : Nat → Fp) : ChainVar → Fp
  | .input k => xs k
  | .node k => hashChain params tag xs k
  | .levelHash k sv =>
      let ins : Fin 2 → Fp
        | ⟨0, _⟩ => hashChain params tag xs k
        | ⟨1, _⟩ => xs k
      populateSpongeVar params 2 DOMAIN_MERKLE ins sv

theorem hashChainR1CS_complete (params : PoseidonParams) (tag : Fp) (xs : Nat → Fp) (n : Nat) :
    (hashChainR1CS params tag n).satisfied (populateChainVar params tag xs) := by
  unfold hashChainR1CS
  rw [R1CSSystem.satisfied_append, R1CSSystem.satisfied_cons, R1CSSystem.satisfied_nil_iff]
  refine ⟨⟨?_, trivial⟩, ?_⟩
  · simp only [eqConstraint_satisfied, LinComb.eval_ofVar, LinComb.eval_ofConst]
    rfl
  · induction n with
    | zero => exact R1CSSystem.satisfied_nil _
    | succ k ih =>
      unfold chainLevelsR1CS
      rw [R1CSSystem.satisfied_append, R1CSSystem.satisfied_append, R1CSSystem.satisfied_mapVar]
      refine ⟨ih, ?_, poseidonSpongeR1CS_complete params 2 DOMAIN_MERKLE _⟩
      simp only [R1CSSystem.satisfied_cons, R1CSSystem.satisfied_nil_iff, eqConstraint_satisfied,
                 LinComb.eval_ofVar, LinComb.eval_ofConst]
      refine ⟨rfl, rfl, rfl, ?_, trivial⟩
      simp only [populateChainVar, populateSpongeVar, hashChain]
      rw [list_ofFn_2]

/-! ## Conditional 26-Level Merkle Inclusion R1CS Gadget -/

inductive MerkleVar : Type
  | leaf
  | pubRoot
  | isDummy
  | leafIndex
  | idxRange (v : RangeVar MERKLE_DEPTH)
  | sibling (k : Nat)
  | node (k : Nat)
  | left (k : Nat)
  | right (k : Nat)
  | levelHash (k : Nat) (v : SpongeVar 2)

private def merkleLevelR1CS (params : PoseidonParams) (k : Nat) (hk : k < MERKLE_DEPTH) :
    R1CSSystem MerkleVar :=
  let bit := LinComb.ofVar (.idxRange (.bit ⟨k, hk⟩))
  let cur := LinComb.ofVar (.node k)
  let sib := LinComb.ofVar (.sibling k)
  let l := LinComb.ofVar (.left k)
  let r := LinComb.ofVar (.right k)
  [ mulConstraint bit (sib.sub cur) (l.sub cur),
    mulConstraint bit (cur.sub sib) (r.sub sib),
    eqConstraint (LinComb.ofVar (.levelHash k .domain)) (LinComb.ofConst DOMAIN_MERKLE),
    eqConstraint (LinComb.ofVar (.levelHash k (.input ⟨0, by decide⟩))) l,
    eqConstraint (LinComb.ofVar (.levelHash k (.input ⟨1, by decide⟩))) r,
    eqConstraint (LinComb.ofVar (.node (k + 1))) (LinComb.ofVar (.levelHash k .output)) ] ++
  (poseidonSpongeR1CS params 2).mapVar (.levelHash k)

private def merkleLevelsR1CS (params : PoseidonParams) : (k : Nat) → k ≤ MERKLE_DEPTH → R1CSSystem MerkleVar
  | 0, _ => []
  | k + 1, hk =>
      merkleLevelsR1CS params k (Nat.le_of_succ_le hk) ++
      merkleLevelR1CS params k hk

/-- Complete conditional Merkle path gadget (bypassed *only* when `isDummy = 1`). -/
def merklePathR1CS (params : PoseidonParams) : R1CSSystem MerkleVar :=
  [eqConstraint (LinComb.ofVar (.idxRange .val)) (LinComb.ofVar .leafIndex),
   eqConstraint (LinComb.ofVar (.node 0)) (LinComb.ofVar .leaf)] ++
  (rangeCheckR1CS MERKLE_DEPTH).mapVar .idxRange ++
  merkleLevelsR1CS params MERKLE_DEPTH (Nat.le_refl _) ++
  [mulConstraint ((LinComb.ofConst 1).sub (LinComb.ofVar .isDummy))
    ((LinComb.ofVar (.node MERKLE_DEPTH)).sub (LinComb.ofVar .pubRoot))
    (LinComb.ofConst 0)]

private theorem merkleLevels_sound (params : PoseidonParams) (k : Nat) (hk : k ≤ MERKLE_DEPTH)
    {w : MerkleVar → Fp} (h0 : w (.node 0) = w .leaf)
    (h : (merkleLevelsR1CS params k hk).satisfied w) :
    w (.node k) =
      merkleFoldBits params (w .leaf)
        (fun i => w (.idxRange (.bit i)))
        ⟨fun i => w (.sibling i.val)⟩ k hk := by
  induction k with
  | zero => exact h0
  | succ k ih =>
    unfold merkleLevelsR1CS at h
    rw [R1CSSystem.satisfied_append] at h
    have hprev := ih (Nat.le_of_succ_le hk) h.1
    have hlv := h.2
    unfold merkleLevelR1CS at hlv
    rw [R1CSSystem.satisfied_append, R1CSSystem.satisfied_mapVar] at hlv
    obtain ⟨hcons, hsp⟩ := hlv
    simp only [R1CSSystem.satisfied_cons, R1CSSystem.satisfied_nil_iff,
               mulConstraint_satisfied, eqConstraint_satisfied,
               LinComb.eval_ofVar, LinComb.eval_sub, LinComb.eval_ofConst] at hcons
    obtain ⟨hl, hr, hdom, hin0, hin1, hnext, _⟩ := hcons
    have hsp_eq := poseidonSpongeR1CS_sound params 2 hsp
    simp only [Function.comp] at hsp_eq
    have hl_val : w (.left k) = w (.node k) + w (.idxRange (.bit ⟨k, hk⟩)) * (w (.sibling k) - w (.node k)) := by
      have h1 := congrArg (· + w (.node k)) hl
      dsimp only at h1
      rw [Fp.sub_add_cancel, Fp.add_comm _ (w (.node k))] at h1
      exact h1.symm
    have hr_val : w (.right k) = w (.sibling k) + w (.idxRange (.bit ⟨k, hk⟩)) * (w (.node k) - w (.sibling k)) := by
      have h1 := congrArg (· + w (.sibling k)) hr
      dsimp only at h1
      rw [Fp.sub_add_cancel, Fp.add_comm _ (w (.sibling k))] at h1
      exact h1.symm
    rw [hnext, hsp_eq, hdom, list_ofFn_2, hin0, hin1, hl_val, hr_val, hprev]
    rfl

theorem merklePathR1CS_sound (params : PoseidonParams) {w : MerkleVar → Fp}
    (h : (merklePathR1CS params).satisfied w) :
    (w .leafIndex).val < 2 ^ MERKLE_DEPTH ∧
    (w .isDummy = 0 →
      merkleRootFromIndex params (w .leaf) (w .leafIndex) ⟨fun i => w (.sibling i.val)⟩ = w .pubRoot) := by
  unfold merklePathR1CS at h
  simp only [R1CSSystem.satisfied_append, R1CSSystem.satisfied_cons, R1CSSystem.satisfied_nil_iff,
             R1CSSystem.satisfied_mapVar, eqConstraint_satisfied, mulConstraint_satisfied,
             LinComb.eval_ofVar, LinComb.eval_sub, LinComb.eval_ofConst] at h
  obtain ⟨⟨⟨⟨hidx_eq, hnode0, _⟩, hrng⟩, hlevels⟩, hgate, _⟩ := h
  have hrc := (rangeCheckR1CS_satisfied_iff MERKLE_DEPTH (w ∘ .idxRange)).mp hrng
  simp only [Function.comp] at hrc
  have hidx_lt : (w .leafIndex).val < 2 ^ MERKLE_DEPTH := by
    rw [← hidx_eq]; exact rangeCheck26_sound hrc
  refine ⟨hidx_lt, ?_⟩
  intro hreal
  rw [hreal, Fp.sub_zero, Fp.one_mul] at hgate
  have hroot_eq : w (.node MERKLE_DEPTH) = w .pubRoot := Fp.sub_eq_zero.mp hgate
  have hfold := merkleLevels_sound params MERKLE_DEPTH (Nat.le_refl _) hnode0 hlevels
  -- Uniqueness of 26-bit decomposition: bits equal natToBits 26 leafIndex.val
  have hbits_eq : (fun i : Fin MERKLE_DEPTH => w (.idxRange (.bit i))) = natToBits MERKLE_DEPTH (w .leafIndex).val := by
    have hnat : bitsToNat (fun i => w (.idxRange (.bit i))) = (w .leafIndex).val := by
      rw [← hidx_eq, hrc.2]
      exact (bitsToFp_val_eq_bitsToNat _ pow26_lt_p hrc.1).symm
    have hnat_inj : ∀ k (b1 b2 : Fin k → Fp),
        (∀ i, IsBool (b1 i)) → (∀ i, IsBool (b2 i)) →
        bitsToNat b1 = bitsToNat b2 → b1 = b2 := by
      intro k
      induction k with
      | zero => intro b1 b2 _ _ _; funext i; exact Fin.elim0 i
      | succ k ihk =>
        intro b1 b2 hb1 hb2 heq
        unfold bitsToNat sumFinNat at heq
        have hlt1 := bitsToNat_lt_pow (fun i => b1 i.castSucc) (fun i => hb1 i.castSucc)
        have hlt2 := bitsToNat_lt_pow (fun i => b2 i.castSucc) (fun i => hb2 i.castSucc)
        have hl1 := (hb1 ⟨k, Nat.lt_succ_self k⟩).val_le_one
        have hl2 := (hb2 ⟨k, Nat.lt_succ_self k⟩).val_le_one
        have hlast_val : (b1 ⟨k, Nat.lt_succ_self k⟩).val = (b2 ⟨k, Nat.lt_succ_self k⟩).val := by
          have hlt1' : sumFinNat (fun i : Fin k => (b1 i.castSucc).val * 2 ^ i.castSucc.val) < 2 ^ k := hlt1
          have hlt2' : sumFinNat (fun i : Fin k => (b2 i.castSucc).val * 2 ^ i.castSucc.val) < 2 ^ k := hlt2
          rcases isBool_iff.mp (hb1 ⟨k, Nat.lt_succ_self k⟩) with h1 | h1 <;>
          rcases isBool_iff.mp (hb2 ⟨k, Nat.lt_succ_self k⟩) with h2 | h2
          · rw [h1, h2]
          · simp only [h1, h2, Fp.zero_val, Fp.one_val, Nat.zero_mul, Nat.one_mul, Nat.add_zero] at heq
            omega
          · simp only [h1, h2, Fp.zero_val, Fp.one_val, Nat.zero_mul, Nat.one_mul, Nat.add_zero] at heq
            omega
          · rw [h1, h2]
        have hprev_eq : bitsToNat (fun i => b1 i.castSucc) = bitsToNat (fun i => b2 i.castSucc) := by
          unfold bitsToNat
          simp only [hlast_val] at heq
          exact Nat.add_right_cancel heq
        have hprev_b := ihk (fun i => b1 i.castSucc) (fun i => b2 i.castSucc)
          (fun i => hb1 i.castSucc) (fun i => hb2 i.castSucc) hprev_eq
        funext i
        by_cases hlt : i.val < k
        · exact congrFun hprev_b ⟨i.val, hlt⟩
        · have hi := i.isLt
          have heqk : i = ⟨k, Nat.lt_succ_self k⟩ :=
            Fin.ext (Nat.le_antisymm (Nat.le_of_lt_succ hi) (Nat.not_lt.mp hlt))
          rw [heqk]; exact ZMod.ext hlast_val
    apply hnat_inj MERKLE_DEPTH _ _ hrc.1 (natToBits_isBool MERKLE_DEPTH (w .leafIndex).val)
    rw [hnat, bitsToNat_natToBits, Nat.mod_eq_of_lt hidx_lt]
  unfold merkleRootFromIndex merkleRootFromBits
  rw [← hbits_eq, ← hfold, hroot_eq]

def populateMerkleVar (params : PoseidonParams) (isDummy leaf leafIndex pubRoot : Fp)
    (path : MerklePath) : MerkleVar → Fp :=
  let bits := natToBits MERKLE_DEPTH leafIndex.val
  let nodeAt := fun k =>
    if hk : k ≤ MERKLE_DEPTH then merkleFoldBits params leaf bits path k hk else 0
  let leftAt := fun k =>
    if hk : k < MERKLE_DEPTH then
      nodeAt k + bits ⟨k, hk⟩ * (path.siblings ⟨k, hk⟩ - nodeAt k)
    else 0
  let rightAt := fun k =>
    if hk : k < MERKLE_DEPTH then
      path.siblings ⟨k, hk⟩ + bits ⟨k, hk⟩ * (nodeAt k - path.siblings ⟨k, hk⟩)
    else 0
  fun v => match v with
    | .leaf => leaf
    | .pubRoot => pubRoot
    | .isDummy => isDummy
    | .leafIndex => leafIndex
    | .idxRange rv => populateRangeVar MERKLE_DEPTH leafIndex rv
    | .sibling k => if hk : k < MERKLE_DEPTH then path.siblings ⟨k, hk⟩ else 0
    | .node k => nodeAt k
    | .left k => leftAt k
    | .right k => rightAt k
    | .levelHash k sv =>
        let ins : Fin 2 → Fp
          | ⟨0, _⟩ => leftAt k
          | ⟨1, _⟩ => rightAt k
        populateSpongeVar params 2 DOMAIN_MERKLE ins sv

theorem merklePathR1CS_complete (params : PoseidonParams)
    (isDummy leaf leafIndex pubRoot : Fp) (path : MerklePath)
    (hidx_lt : leafIndex.val < 2 ^ MERKLE_DEPTH)
    (hroot : isDummy = 0 → merkleRootFromIndex params leaf leafIndex path = pubRoot)
    (hbool : IsBool isDummy) :
    (merklePathR1CS params).satisfied (populateMerkleVar params isDummy leaf leafIndex pubRoot path) := by
  unfold merklePathR1CS
  simp only [R1CSSystem.satisfied_append, R1CSSystem.satisfied_cons, R1CSSystem.satisfied_nil_iff,
             R1CSSystem.satisfied_mapVar, eqConstraint_satisfied, mulConstraint_satisfied,
             LinComb.eval_ofVar, LinComb.eval_sub, LinComb.eval_ofConst]
  refine ⟨⟨⟨⟨rfl, ?_, trivial⟩, ?_⟩, ?_⟩, ?_, trivial⟩
  · simp [populateMerkleVar, merkleFoldBits]
  · rw [rangeCheckR1CS_satisfied_iff]
    exact rangeCheck26_complete hidx_lt
  · have hlevels : ∀ k (hk : k ≤ MERKLE_DEPTH),
        (merkleLevelsR1CS params k hk).satisfied
          (populateMerkleVar params isDummy leaf leafIndex pubRoot path) := by
      intro k hk
      induction k with
      | zero => exact R1CSSystem.satisfied_nil _
      | succ k ih =>
        unfold merkleLevelsR1CS
        rw [R1CSSystem.satisfied_append]
        refine ⟨ih (Nat.le_of_succ_le hk), ?_⟩
        unfold merkleLevelR1CS
        rw [R1CSSystem.satisfied_append, R1CSSystem.satisfied_mapVar]
        refine ⟨?_, ?_⟩
        · simp only [R1CSSystem.satisfied_cons, R1CSSystem.satisfied_nil_iff,
                     mulConstraint_satisfied, eqConstraint_satisfied,
                     LinComb.eval_ofVar, LinComb.eval_sub, LinComb.eval_ofConst]
          refine ⟨?_, ?_, rfl, rfl, rfl, ?_, trivial⟩
          · have hk_lt : k < MERKLE_DEPTH := Nat.lt_of_succ_le hk
            simp only [populateMerkleVar, populateRangeVar, hk, hk_lt, Nat.le_of_succ_le hk, ↓reduceDIte]
            exact (add_sub_cancel_left _ _).symm
          · have hk_lt : k < MERKLE_DEPTH := Nat.lt_of_succ_le hk
            simp only [populateMerkleVar, populateRangeVar, hk, hk_lt, Nat.le_of_succ_le hk, ↓reduceDIte]
            exact (add_sub_cancel_left _ _).symm
          · simp only [populateMerkleVar, populateSpongeVar, hk, Nat.le_of_succ_le hk, ↓reduceDIte,
                       merkleFoldBits]
            rw [list_ofFn_2]
            dsimp only
            rw [dif_pos (Nat.lt_of_succ_le hk), dif_pos (Nat.lt_of_succ_le hk)]
        · exact poseidonSpongeR1CS_complete params 2 DOMAIN_MERKLE _
    exact hlevels MERKLE_DEPTH (Nat.le_refl _)
  · rcases isBool_iff.mp hbool with h0 | h1
    · rw [h0]
      simp only [populateMerkleVar, Nat.le_refl, ↓reduceDIte, Fp.sub_zero, Fp.one_mul]
      exact Fp.sub_eq_zero.mpr (hroot h0)
    · rw [h1]
      simp only [populateMerkleVar, Fp.sub_self, Fp.zero_mul]

/-! ## Complete `(N_in, N_out)` Anonymous Ring R1CS Circuit -/

/-- Variables for one input slot (constant shape for real & dummy notes). -/
inductive InputSlotVar : Type
  | isDummy | ownerPkHash | asset | amount | blinding | ringProgramId
  | epkX | epkY | ciphertextHash
  | nullifierSk | ownerDiversifier | leafIndex | nullifierDomain | utxoHashVal
  | pubNullifier | pubRoot | pubProgramId
  | amountRange (v : RangeVar 64)
  | ownerHash (v : SpongeVar 2)
  | utxoHash (v : SpongeVar 8)
  | nullifierHash (v : SpongeVar 3)
  | merkle (v : MerkleVar)

/-- Variables for one output slot. -/
inductive OutputSlotVar : Type
  | ownerPkHash | asset | amount | blinding | ringProgramId
  | epkX | epkY | ciphertextHash | pubCommitment | pubProgramId
  | amountRange (v : RangeVar 64)
  | utxoHash (v : SpongeVar 8)

/-- Variables for the anti-malleability `TxContext`. -/
inductive TxCtxVar : Type
  | relayerPkHash | relayerFee | unshieldRecipientHash
  | publicDeltaAmount | publicDeltaAsset | expirySlot | isShield
  | inflow | outflow | pubBindingHash
  | feeRange (v : RangeVar 64)
  | deltaRange (v : RangeVar 64)
  | expiryRange (v : RangeVar 64)
  | bindingHash (v : ChainVar)

/-- Variables for the complete `(N_in, N_out)` constant-shape circuit. -/
inductive CircuitVar (N_in N_out : Nat) : Type
  | pubRoot
  | pubProgramId
  | pubBindingHash
  | pubNullifier (i : Fin N_in)
  | pubOutCommit (j : Fin N_out)
  | input (i : Fin N_in) (v : InputSlotVar)
  | output (j : Fin N_out) (v : OutputSlotVar)
  | txCtx (v : TxCtxVar)
  | inEq (t : Fin (N_in + N_out + 1)) (i : Fin N_in) (v : IsEqualVar)
  | inTerm (t : Fin (N_in + N_out + 1)) (i : Fin N_in)
  | outEq (t : Fin (N_in + N_out + 1)) (j : Fin N_out) (v : IsEqualVar)
  | outTerm (t : Fin (N_in + N_out + 1)) (j : Fin N_out)
  | deltaEq (t : Fin (N_in + N_out + 1)) (v : IsEqualVar)
  | inflowTerm (t : Fin (N_in + N_out + 1))
  | outflowTerm (t : Fin (N_in + N_out + 1))
  | feeTerm (t : Fin (N_in + N_out + 1))

private def inputSlotR1CS (params : PoseidonParams) : R1CSSystem InputSlotVar :=
  [ boolConstraint (LinComb.ofVar .isDummy),
    mulConstraint (LinComb.ofVar .isDummy) (LinComb.ofVar .amount) (LinComb.ofConst 0),
    eqConstraint (LinComb.ofVar (.amountRange .val)) (LinComb.ofVar .amount),
    eqConstraint (LinComb.ofVar .ringProgramId) (LinComb.ofVar .pubProgramId),
    -- Owner pk derivation (with private diversifier for unlinkable addresses)
    eqConstraint (LinComb.ofVar (.ownerHash .domain)) (LinComb.ofConst DOMAIN_OWNER_PK),
    eqConstraint (LinComb.ofVar (.ownerHash (.input ⟨0, by decide⟩))) (LinComb.ofVar .nullifierSk),
    eqConstraint (LinComb.ofVar (.ownerHash (.input ⟨1, by decide⟩))) (LinComb.ofVar .ownerDiversifier),
    eqConstraint (LinComb.ofVar .ownerPkHash) (LinComb.ofVar (.ownerHash .output)),
    -- UTXO hash
    eqConstraint (LinComb.ofVar (.utxoHash .domain)) (LinComb.ofConst DOMAIN_UTXO),
    eqConstraint (LinComb.ofVar (.utxoHash (.input ⟨0, by decide⟩))) (LinComb.ofVar .ownerPkHash),
    eqConstraint (LinComb.ofVar (.utxoHash (.input ⟨1, by decide⟩))) (LinComb.ofVar .asset),
    eqConstraint (LinComb.ofVar (.utxoHash (.input ⟨2, by decide⟩))) (LinComb.ofVar .amount),
    eqConstraint (LinComb.ofVar (.utxoHash (.input ⟨3, by decide⟩))) (LinComb.ofVar .blinding),
    eqConstraint (LinComb.ofVar (.utxoHash (.input ⟨4, by decide⟩))) (LinComb.ofVar .ringProgramId),
    eqConstraint (LinComb.ofVar (.utxoHash (.input ⟨5, by decide⟩))) (LinComb.ofVar .epkX),
    eqConstraint (LinComb.ofVar (.utxoHash (.input ⟨6, by decide⟩))) (LinComb.ofVar .epkY),
    eqConstraint (LinComb.ofVar (.utxoHash (.input ⟨7, by decide⟩))) (LinComb.ofVar .ciphertextHash),
    eqConstraint (LinComb.ofVar .utxoHashVal) (LinComb.ofVar (.utxoHash .output)),
    -- Domain-separated nullifier (2 for real, 5 for dummy, same gate shape!)
    eqConstraint (LinComb.ofVar .nullifierDomain)
      ((LinComb.ofConst DOMAIN_NULLIFIER).add
        ((LinComb.ofVar .isDummy).scale (DOMAIN_DUMMY_NULLIFIER - DOMAIN_NULLIFIER))),
    eqConstraint (LinComb.ofVar (.nullifierHash .domain)) (LinComb.ofVar .nullifierDomain),
    eqConstraint (LinComb.ofVar (.nullifierHash (.input ⟨0, by decide⟩))) (LinComb.ofVar .nullifierSk),
    eqConstraint (LinComb.ofVar (.nullifierHash (.input ⟨1, by decide⟩))) (LinComb.ofVar .utxoHashVal),
    eqConstraint (LinComb.ofVar (.nullifierHash (.input ⟨2, by decide⟩))) (LinComb.ofVar .leafIndex),
    eqConstraint (LinComb.ofVar .pubNullifier) (LinComb.ofVar (.nullifierHash .output)),
    -- Merkle inclusion wiring
    eqConstraint (LinComb.ofVar (.merkle .leaf)) (LinComb.ofVar .utxoHashVal),
    eqConstraint (LinComb.ofVar (.merkle .pubRoot)) (LinComb.ofVar .pubRoot),
    eqConstraint (LinComb.ofVar (.merkle .isDummy)) (LinComb.ofVar .isDummy),
    eqConstraint (LinComb.ofVar (.merkle .leafIndex)) (LinComb.ofVar .leafIndex) ] ++
  (rangeCheckR1CS 64).mapVar .amountRange ++
  (poseidonSpongeR1CS params 2).mapVar .ownerHash ++
  (poseidonSpongeR1CS params 8).mapVar .utxoHash ++
  (poseidonSpongeR1CS params 3).mapVar .nullifierHash ++
  (merklePathR1CS params).mapVar .merkle

private def outputSlotR1CS (params : PoseidonParams) : R1CSSystem OutputSlotVar :=
  [ eqConstraint (LinComb.ofVar (.amountRange .val)) (LinComb.ofVar .amount),
    eqConstraint (LinComb.ofVar .ringProgramId) (LinComb.ofVar .pubProgramId),
    eqConstraint (LinComb.ofVar (.utxoHash .domain)) (LinComb.ofConst DOMAIN_UTXO),
    eqConstraint (LinComb.ofVar (.utxoHash (.input ⟨0, by decide⟩))) (LinComb.ofVar .ownerPkHash),
    eqConstraint (LinComb.ofVar (.utxoHash (.input ⟨1, by decide⟩))) (LinComb.ofVar .asset),
    eqConstraint (LinComb.ofVar (.utxoHash (.input ⟨2, by decide⟩))) (LinComb.ofVar .amount),
    eqConstraint (LinComb.ofVar (.utxoHash (.input ⟨3, by decide⟩))) (LinComb.ofVar .blinding),
    eqConstraint (LinComb.ofVar (.utxoHash (.input ⟨4, by decide⟩))) (LinComb.ofVar .ringProgramId),
    eqConstraint (LinComb.ofVar (.utxoHash (.input ⟨5, by decide⟩))) (LinComb.ofVar .epkX),
    eqConstraint (LinComb.ofVar (.utxoHash (.input ⟨6, by decide⟩))) (LinComb.ofVar .epkY),
    eqConstraint (LinComb.ofVar (.utxoHash (.input ⟨7, by decide⟩))) (LinComb.ofVar .ciphertextHash),
    eqConstraint (LinComb.ofVar .pubCommitment) (LinComb.ofVar (.utxoHash .output)) ] ++
  (rangeCheckR1CS 64).mapVar .amountRange ++
  (poseidonSpongeR1CS params 8).mapVar .utxoHash

private def txCtxR1CS (params : PoseidonParams) : R1CSSystem TxCtxVar :=
  [ boolConstraint (LinComb.ofVar .isShield),
    mulConstraint (LinComb.ofVar .isShield) (LinComb.ofVar .publicDeltaAmount) (LinComb.ofVar .inflow),
    mulConstraint ((LinComb.ofConst 1).sub (LinComb.ofVar .isShield))
      (LinComb.ofVar .publicDeltaAmount) (LinComb.ofVar .outflow),
    eqConstraint (LinComb.ofVar (.feeRange .val)) (LinComb.ofVar .relayerFee),
    eqConstraint (LinComb.ofVar (.deltaRange .val)) (LinComb.ofVar .publicDeltaAmount),
    eqConstraint (LinComb.ofVar (.expiryRange .val)) (LinComb.ofVar .expirySlot),
    eqConstraint (LinComb.ofVar (.bindingHash (.input 0))) (LinComb.ofVar .relayerPkHash),
    eqConstraint (LinComb.ofVar (.bindingHash (.input 1))) (LinComb.ofVar .relayerFee),
    eqConstraint (LinComb.ofVar (.bindingHash (.input 2))) (LinComb.ofVar .publicDeltaAmount),
    eqConstraint (LinComb.ofVar (.bindingHash (.input 3))) (LinComb.ofVar .publicDeltaAsset),
    eqConstraint (LinComb.ofVar (.bindingHash (.input 4))) (LinComb.ofVar .unshieldRecipientHash),
    eqConstraint (LinComb.ofVar (.bindingHash (.input 5))) (LinComb.ofVar .expirySlot),
    eqConstraint (LinComb.ofVar (.bindingHash (.input 6))) (LinComb.ofVar .isShield),
    eqConstraint (LinComb.ofVar .pubBindingHash) (LinComb.ofVar (.bindingHash (.node 7))) ] ++
  (rangeCheckR1CS 64).mapVar .feeRange ++
  (rangeCheckR1CS 64).mapVar .deltaRange ++
  (rangeCheckR1CS 64).mapVar .expiryRange ++
  (hashChainR1CS params DOMAIN_BINDING 7).mapVar .bindingHash

/-- Select the `t`-th tracked asset variable (inputs, outputs, then `public_delta_asset`). -/
def trackedAssetVar {N_in N_out : Nat} (t : Fin (N_in + N_out + 1)) : CircuitVar N_in N_out :=
  if h1 : t.val < N_in then
    .input ⟨t.val, h1⟩ .asset
  else if h2 : t.val < N_in + N_out then
    .output ⟨t.val - N_in, by omega⟩ .asset
  else
    .txCtx .publicDeltaAsset

private def conservationSlotR1CS {N_in N_out : Nat} (t : Fin (N_in + N_out + 1)) :
    R1CSSystem (CircuitVar N_in N_out) :=
  let asset := LinComb.ofVar (trackedAssetVar t)
  ((List.finRange N_in).flatMap (fun i =>
    [ eqConstraint (LinComb.ofVar (.inEq t i .lhs)) (LinComb.ofVar (.input i .asset)),
      eqConstraint (LinComb.ofVar (.inEq t i .rhs)) asset,
      mulConstraint (LinComb.ofVar (.inEq t i .eq)) (LinComb.ofVar (.input i .amount))
        (LinComb.ofVar (.inTerm t i)) ] ++
    isEqualR1CS.mapVar (.inEq t i))) ++
  ((List.finRange N_out).flatMap (fun j =>
    [ eqConstraint (LinComb.ofVar (.outEq t j .lhs)) (LinComb.ofVar (.output j .asset)),
      eqConstraint (LinComb.ofVar (.outEq t j .rhs)) asset,
      mulConstraint (LinComb.ofVar (.outEq t j .eq)) (LinComb.ofVar (.output j .amount))
        (LinComb.ofVar (.outTerm t j)) ] ++
    isEqualR1CS.mapVar (.outEq t j))) ++
  [ eqConstraint (LinComb.ofVar (.deltaEq t .lhs)) (LinComb.ofVar (.txCtx .publicDeltaAsset)),
    eqConstraint (LinComb.ofVar (.deltaEq t .rhs)) asset,
    mulConstraint (LinComb.ofVar (.deltaEq t .eq)) (LinComb.ofVar (.txCtx .inflow))
      (LinComb.ofVar (.inflowTerm t)),
    mulConstraint (LinComb.ofVar (.deltaEq t .eq)) (LinComb.ofVar (.txCtx .outflow))
      (LinComb.ofVar (.outflowTerm t)),
    mulConstraint (LinComb.ofVar (.deltaEq t .eq)) (LinComb.ofVar (.txCtx .relayerFee))
      (LinComb.ofVar (.feeTerm t)) ] ++
  isEqualR1CS.mapVar (.deltaEq t) ++
  [ eqConstraint
      ((LinComb.sumFin (fun i : Fin N_in => LinComb.ofVar (.inTerm t i))).add
        (LinComb.ofVar (.inflowTerm t)))
      (((LinComb.sumFin (fun j : Fin N_out => LinComb.ofVar (.outTerm t j))).add
        (LinComb.ofVar (.outflowTerm t))).add
        (LinComb.ofVar (.feeTerm t))) ]

/-- Complete constant-shape R1CS constraint system for the Anonymous Solana Privacy Ring. -/
def anonRingR1CS (params : PoseidonParams) (N_in N_out : Nat) :
    R1CSSystem (CircuitVar N_in N_out) :=
  ((List.finRange N_in).flatMap (fun i =>
    [ eqConstraint (LinComb.ofVar (.input i .pubRoot)) (LinComb.ofVar .pubRoot),
      eqConstraint (LinComb.ofVar (.input i .pubProgramId)) (LinComb.ofVar .pubProgramId),
      eqConstraint (LinComb.ofVar (.input i .pubNullifier)) (LinComb.ofVar (.pubNullifier i)) ] ++
    (inputSlotR1CS params).mapVar (.input i))) ++
  ((List.finRange N_out).flatMap (fun j =>
    [ eqConstraint (LinComb.ofVar (.output j .pubProgramId)) (LinComb.ofVar .pubProgramId),
      eqConstraint (LinComb.ofVar (.output j .pubCommitment)) (LinComb.ofVar (.pubOutCommit j)) ] ++
    (outputSlotR1CS params).mapVar (.output j))) ++
  [ eqConstraint (LinComb.ofVar (.txCtx .pubBindingHash)) (LinComb.ofVar .pubBindingHash) ] ++
  (txCtxR1CS params).mapVar .txCtx ++
  (List.finRange (N_in + N_out + 1)).flatMap conservationSlotR1CS

/-- Extract the public inputs directly from a circuit wire assignment. -/
def extractPublic {N_in N_out : Nat} (w : CircuitVar N_in N_out → Fp) : PublicInputs N_in N_out where
  merkle_root := w .pubRoot
  ring_program_id := w .pubProgramId
  tx_binding_hash := w .pubBindingHash
  nullifiers := fun i => w (.pubNullifier i)
  out_commitments := fun j => w (.pubOutCommit j)

/-- Extract the high-level transition witness directly from a circuit wire assignment. -/
def extractWitness {N_in N_out : Nat} (w : CircuitVar N_in N_out → Fp) :
    TransitionWitness N_in N_out where
  inputs := fun i => {
    is_dummy := w (.input i .isDummy)
    utxo := {
      owner_pk_hash := w (.input i .ownerPkHash)
      asset := w (.input i .asset)
      amount := w (.input i .amount)
      blinding := w (.input i .blinding)
      ring_program_id := w (.input i .ringProgramId)
      epk_x := w (.input i .epkX)
      epk_y := w (.input i .epkY)
      ciphertext_hash := w (.input i .ciphertextHash)
    }
    nullifier_sk := w (.input i .nullifierSk)
    owner_diversifier := w (.input i .ownerDiversifier)
    leaf_index := w (.input i .leafIndex)
    path := ⟨fun k => w (.input i (.merkle (.sibling k.val)))⟩
  }
  outputs := fun j => {
    owner_pk_hash := w (.output j .ownerPkHash)
    asset := w (.output j .asset)
    amount := w (.output j .amount)
    blinding := w (.output j .blinding)
    ring_program_id := w (.output j .ringProgramId)
    epk_x := w (.output j .epkX)
    epk_y := w (.output j .epkY)
    ciphertext_hash := w (.output j .ciphertextHash)
  }
  tx_ctx := {
    relayer_pk_hash := w (.txCtx .relayerPkHash)
    relayer_fee := w (.txCtx .relayerFee)
    unshield_recipient_hash := w (.txCtx .unshieldRecipientHash)
    public_delta_amount := w (.txCtx .publicDeltaAmount)
    public_delta_asset := w (.txCtx .publicDeltaAsset)
    expiry_slot := w (.txCtx .expirySlot)
    is_shield := w (.txCtx .isShield)
  }

/-- Populate an honest wire assignment for `anonRingR1CS` from `(pub, wit)`. -/
def populateCircuitWitness (params : PoseidonParams) {N_in N_out : Nat}
    (pub : PublicInputs N_in N_out) (wit : TransitionWitness N_in N_out) :
    CircuitVar N_in N_out → Fp :=
  let trackedVal := fun (t : Fin (N_in + N_out + 1)) =>
    if h1 : t.val < N_in then (wit.inputs ⟨t.val, h1⟩).utxo.asset
    else if h2 : t.val < N_in + N_out then (wit.outputs ⟨t.val - N_in, by omega⟩).asset
    else wit.tx_ctx.public_delta_asset
  fun v => match v with
    | .pubRoot => pub.merkle_root
    | .pubProgramId => pub.ring_program_id
    | .pubBindingHash => pub.tx_binding_hash
    | .pubNullifier i => pub.nullifiers i
    | .pubOutCommit j => pub.out_commitments j
    | .input i iv =>
        let inp := wit.inputs i
        let u := inp.utxo
        let uh := utxoHash params u
        let nd := nullifierDomain inp.is_dummy
        match iv with
        | .isDummy => inp.is_dummy
        | .ownerPkHash => u.owner_pk_hash
        | .asset => u.asset
        | .amount => u.amount
        | .blinding => u.blinding
        | .ringProgramId => u.ring_program_id
        | .epkX => u.epk_x
        | .epkY => u.epk_y
        | .ciphertextHash => u.ciphertext_hash
        | .nullifierSk => inp.nullifier_sk
        | .ownerDiversifier => inp.owner_diversifier
        | .leafIndex => inp.leaf_index
        | .nullifierDomain => nd
        | .utxoHashVal => uh
        | .pubNullifier => pub.nullifiers i
        | .pubRoot => pub.merkle_root
        | .pubProgramId => pub.ring_program_id
        | .amountRange rv => populateRangeVar 64 u.amount rv
        | .ownerHash sv =>
            let ins : Fin 2 → Fp
              | ⟨0, _⟩ => inp.nullifier_sk
              | ⟨1, _⟩ => inp.owner_diversifier
            populateSpongeVar params 2 DOMAIN_OWNER_PK ins sv
        | .utxoHash sv =>
            let ins : Fin 8 → Fp
              | ⟨0, _⟩ => u.owner_pk_hash
              | ⟨1, _⟩ => u.asset
              | ⟨2, _⟩ => u.amount
              | ⟨3, _⟩ => u.blinding
              | ⟨4, _⟩ => u.ring_program_id
              | ⟨5, _⟩ => u.epk_x
              | ⟨6, _⟩ => u.epk_y
              | ⟨7, _⟩ => u.ciphertext_hash
            populateSpongeVar params 8 DOMAIN_UTXO ins sv
        | .nullifierHash sv =>
            let ins : Fin 3 → Fp
              | ⟨0, _⟩ => inp.nullifier_sk
              | ⟨1, _⟩ => uh
              | ⟨2, _⟩ => inp.leaf_index
            populateSpongeVar params 3 nd ins sv
        | .merkle mv =>
            populateMerkleVar params inp.is_dummy uh inp.leaf_index pub.merkle_root inp.path mv
    | .output j ov =>
        let u := wit.outputs j
        match ov with
        | .ownerPkHash => u.owner_pk_hash
        | .asset => u.asset
        | .amount => u.amount
        | .blinding => u.blinding
        | .ringProgramId => u.ring_program_id
        | .epkX => u.epk_x
        | .epkY => u.epk_y
        | .ciphertextHash => u.ciphertext_hash
        | .pubCommitment => pub.out_commitments j
        | .pubProgramId => pub.ring_program_id
        | .amountRange rv => populateRangeVar 64 u.amount rv
        | .utxoHash sv =>
            let ins : Fin 8 → Fp
              | ⟨0, _⟩ => u.owner_pk_hash
              | ⟨1, _⟩ => u.asset
              | ⟨2, _⟩ => u.amount
              | ⟨3, _⟩ => u.blinding
              | ⟨4, _⟩ => u.ring_program_id
              | ⟨5, _⟩ => u.epk_x
              | ⟨6, _⟩ => u.epk_y
              | ⟨7, _⟩ => u.ciphertext_hash
            populateSpongeVar params 8 DOMAIN_UTXO ins sv
    | .txCtx tv =>
        let ctx := wit.tx_ctx
        match tv with
        | .relayerPkHash => ctx.relayer_pk_hash
        | .relayerFee => ctx.relayer_fee
        | .unshieldRecipientHash => ctx.unshield_recipient_hash
        | .publicDeltaAmount => ctx.public_delta_amount
        | .publicDeltaAsset => ctx.public_delta_asset
        | .expirySlot => ctx.expiry_slot
        | .isShield => ctx.is_shield
        | .inflow => publicInflow ctx
        | .outflow => publicOutflow ctx
        | .pubBindingHash => pub.tx_binding_hash
        | .feeRange rv => populateRangeVar 64 ctx.relayer_fee rv
        | .deltaRange rv => populateRangeVar 64 ctx.public_delta_amount rv
        | .expiryRange rv => populateRangeVar 64 ctx.expiry_slot rv
        | .bindingHash sv =>
            populateChainVar params DOMAIN_BINDING (bindingField ctx) sv
    | .inEq t i ev => populateIsEqual (wit.inputs i).utxo.asset (trackedVal t) ev
    | .inTerm t i => assetTermFp (wit.inputs i).utxo.asset (wit.inputs i).utxo.amount (trackedVal t)
    | .outEq t j ev => populateIsEqual (wit.outputs j).asset (trackedVal t) ev
    | .outTerm t j => assetTermFp (wit.outputs j).asset (wit.outputs j).amount (trackedVal t)
    | .deltaEq t ev => populateIsEqual wit.tx_ctx.public_delta_asset (trackedVal t) ev
    | .inflowTerm t => pubInflowAsset wit.tx_ctx (trackedVal t)
    | .outflowTerm t => pubOutflowAsset wit.tx_ctx (trackedVal t)
    | .feeTerm t => relayerFeeAsset wit.tx_ctx (trackedVal t)

/-! ## Soundness & Completeness of the Full R1CS System -/

theorem anonRingR1CS_sound (params : PoseidonParams) {N_in N_out : Nat}
    {w : CircuitVar N_in N_out → Fp}
    (h : (anonRingR1CS params N_in N_out).satisfied w) :
    ValidAnonymousTransition params (extractPublic w) (extractWitness w) := by
  unfold anonRingR1CS at h
  simp only [R1CSSystem.satisfied_append, R1CSSystem.satisfied_flatMap,
             R1CSSystem.satisfied_cons, R1CSSystem.satisfied_nil_iff,
             R1CSSystem.satisfied_mapVar, eqConstraint_satisfied,
             LinComb.eval_ofVar] at h
  obtain ⟨⟨⟨⟨hins, houts⟩, hbind_link, _⟩, hctx⟩, hcons⟩ := h
  have hInputs : ∀ i : Fin N_in,
      let inp := (extractWitness w).inputs i
      IsBool inp.is_dummy ∧
      (inp.is_dummy = 1 → inp.utxo.amount = 0) ∧
      inp.utxo.amount.val < 2 ^ 64 ∧
      inp.leaf_index.val < 2 ^ MERKLE_DEPTH ∧
      inp.utxo.ring_program_id = (extractPublic w).ring_program_id ∧
      inp.utxo.owner_pk_hash = ownerPkHash params inp.nullifier_sk inp.owner_diversifier ∧
      (inp.is_dummy = 0 →
        merkleRootFromIndex params (utxoHash params inp.utxo) inp.leaf_index inp.path =
          (extractPublic w).merkle_root) ∧
      (extractPublic w).nullifiers i =
        computeNullifier params inp.is_dummy inp.nullifier_sk (utxoHash params inp.utxo) inp.leaf_index := by
    intro i
    have hi := hins i (mem_finRange_local i)
    simp only [R1CSSystem.satisfied_append, R1CSSystem.satisfied_cons, R1CSSystem.satisfied_nil_iff,
               R1CSSystem.satisfied_mapVar, eqConstraint_satisfied, LinComb.eval_ofVar] at hi
    obtain ⟨⟨hpr, hpp, hpn, _⟩, hslot⟩ := hi
    unfold inputSlotR1CS at hslot
    simp only [R1CSSystem.satisfied_append, R1CSSystem.satisfied_cons, R1CSSystem.satisfied_nil_iff,
               R1CSSystem.satisfied_mapVar, boolConstraint_satisfied, mulConstraint_satisfied,
               eqConstraint_satisfied, LinComb.eval_ofVar, LinComb.eval_ofConst,
               LinComb.eval_add, LinComb.eval_scale] at hslot
    obtain ⟨⟨⟨⟨⟨hcons_in, hrng⟩, hown⟩, hutxo⟩, hnf⟩, hmerk⟩ := hslot
    simp only [Function.comp] at hcons_in
    obtain ⟨hbool, hdamt, hval_eq, hprog, ho_d, ho_0, ho_1, ho_out,
            hu_d, hu_0, hu_1, hu_2, hu_3, hu_4, hu_5, hu_6, hu_7, hu_out,
            hnd_eq, hn_d, hn_0, hn_1, hn_2, hn_out,
            hm_leaf, hm_root, hm_dum, hm_idx, _⟩ := hcons_in
    have hrc := (rangeCheckR1CS_satisfied_iff 64 _).mp hrng
    have hown_s := poseidonSpongeR1CS_sound params 2 hown
    have hutxo_s := poseidonSpongeR1CS_sound params 8 hutxo
    have hnf_s := poseidonSpongeR1CS_sound params 3 hnf
    have hmerk_s := merklePathR1CS_sound params hmerk
    simp only [Function.comp] at hrc hown_s hutxo_s hnf_s hmerk_s
    have howner_eq :
        w (.input i .ownerPkHash) =
          ownerPkHash params (w (.input i .nullifierSk)) (w (.input i .ownerDiversifier)) := by
      rw [ho_out, hown_s, ho_d, list_ofFn_2, ho_0, ho_1]
      rfl
    have hutxo_eq : w (.input i .utxoHashVal) = utxoHash params ((extractWitness w).inputs i).utxo := by
      rw [hu_out, hutxo_s, hu_d, list_ofFn_8, hu_0, hu_1, hu_2, hu_3, hu_4, hu_5, hu_6, hu_7]
      rfl
    refine ⟨hbool, ?_, ?_, ?_, ?_, howner_eq, ?_, ?_⟩
    · dsimp only [extractWitness]; intro hd1; rw [hd1, Fp.one_mul] at hdamt; exact hdamt
    · dsimp only [extractWitness]; rw [← hval_eq]; exact rangeCheck64_sound hrc
    · dsimp only [extractWitness]; rw [← hm_idx]; exact hmerk_s.1
    · dsimp only [extractWitness, extractPublic]; rw [hprog, hpp]
    · dsimp only [extractWitness, extractPublic]; intro hd0
      have hm := hmerk_s.2 (by rw [hm_dum]; exact hd0)
      rw [hm_leaf, hm_idx, hm_root, hpr, hutxo_eq] at hm
      exact hm
    · dsimp only [extractWitness, extractPublic]
      rw [← hpn, hn_out, hnf_s, hn_d, hnd_eq, list_ofFn_3, hn_0, hn_1, hn_2, hutxo_eq]
      unfold computeNullifier nullifierDomain
      rw [Fp.mul_comm]
      rfl
  have hOutputs : ∀ j : Fin N_out,
      let out := (extractWitness w).outputs j
      out.amount.val < 2 ^ 64 ∧
      out.ring_program_id = (extractPublic w).ring_program_id ∧
      (extractPublic w).out_commitments j = utxoHash params out := by
    intro j
    have hj := houts j (mem_finRange_local j)
    simp only [R1CSSystem.satisfied_append, R1CSSystem.satisfied_cons, R1CSSystem.satisfied_nil_iff,
               R1CSSystem.satisfied_mapVar, eqConstraint_satisfied, LinComb.eval_ofVar] at hj
    obtain ⟨⟨hpp, hpc, _⟩, hslot⟩ := hj
    unfold outputSlotR1CS at hslot
    simp only [R1CSSystem.satisfied_append, R1CSSystem.satisfied_cons, R1CSSystem.satisfied_nil_iff,
               R1CSSystem.satisfied_mapVar, eqConstraint_satisfied,
               LinComb.eval_ofVar, LinComb.eval_ofConst] at hslot
    obtain ⟨⟨⟨hval_eq, hprog, hu_d, hu_0, hu_1, hu_2, hu_3, hu_4, hu_5, hu_6, hu_7, hu_out, _⟩, hrng⟩, hutxo⟩ := hslot
    simp only [Function.comp] at hval_eq hprog hu_d hu_0 hu_1 hu_2 hu_3 hu_4 hu_5 hu_6 hu_7 hu_out
    have hrc := (rangeCheckR1CS_satisfied_iff 64 _).mp hrng
    have hutxo_s := poseidonSpongeR1CS_sound params 8 hutxo
    simp only [Function.comp] at hrc hutxo_s
    refine ⟨?_, ?_, ?_⟩
    · change (w (.output j .amount)).val < 2 ^ 64
      rw [← hval_eq]; exact rangeCheck64_sound hrc
    · change w (.output j .ringProgramId) = w .pubProgramId
      rw [hprog, hpp]
    · change w (.pubOutCommit j) = _
      rw [← hpc, hu_out, hutxo_s, hu_d, list_ofFn_8, hu_0, hu_1, hu_2, hu_3, hu_4, hu_5, hu_6, hu_7]
      rfl
  unfold txCtxR1CS at hctx
  simp only [R1CSSystem.satisfied_append, R1CSSystem.satisfied_cons, R1CSSystem.satisfied_nil_iff,
             R1CSSystem.satisfied_mapVar, boolConstraint_satisfied, mulConstraint_satisfied,
             eqConstraint_satisfied, LinComb.eval_ofVar, LinComb.eval_ofConst, LinComb.eval_sub] at hctx
  obtain ⟨⟨⟨⟨⟨hb_sh, hinflow, houtflow, hfeq, hdeq, heeq,
              hb_0, hb_1, hb_2, hb_3, hb_4, hb_5, hb_6, hb_out, _⟩,
             hfr⟩, hdr⟩, her⟩, hbind⟩ := hctx
  simp only [Function.comp] at hb_sh hinflow houtflow hfeq hdeq heeq hb_0 hb_1 hb_2 hb_3 hb_4 hb_5 hb_6 hb_out
  have hfr_s := rangeCheck64_sound ((rangeCheckR1CS_satisfied_iff 64 _).mp hfr)
  have hdr_s := rangeCheck64_sound ((rangeCheckR1CS_satisfied_iff 64 _).mp hdr)
  have her_s := rangeCheck64_sound ((rangeCheckR1CS_satisfied_iff 64 _).mp her)
  have hbind_s := hashChainR1CS_sound params DOMAIN_BINDING 7 hbind
  simp only [Function.comp] at hfr_s hdr_s her_s hbind_s
  have htx_bind : (extractPublic w).tx_binding_hash = txBindingHash params (extractWitness w).tx_ctx := by
    change w .pubBindingHash = _
    rw [← hbind_link, hb_out, hbind_s]
    simp only [txBindingHash, hashChain, hb_0, hb_1, hb_2, hb_3, hb_4, hb_5, hb_6]
    rfl
  -- Multi-asset conservation bridged from tracked assets to ALL `a : Fp`
  have hcons_tracked : ∀ t : Fin (N_in + N_out + 1),
      sumInAsset (extractWitness w) (w (trackedAssetVar t)) +
        pubInflowAsset (extractWitness w).tx_ctx (w (trackedAssetVar t)) =
      sumOutAsset (extractWitness w) (w (trackedAssetVar t)) +
        pubOutflowAsset (extractWitness w).tx_ctx (w (trackedAssetVar t)) +
        relayerFeeAsset (extractWitness w).tx_ctx (w (trackedAssetVar t)) := by
    intro t
    have ht := hcons t (mem_finRange_local t)
    unfold conservationSlotR1CS at ht
    simp only [R1CSSystem.satisfied_append, R1CSSystem.satisfied_flatMap,
               R1CSSystem.satisfied_cons, R1CSSystem.satisfied_nil_iff,
               R1CSSystem.satisfied_mapVar, eqConstraint_satisfied, mulConstraint_satisfied,
               LinComb.eval_ofVar, LinComb.eval_add, LinComb.eval_sumFin] at ht
    obtain ⟨⟨⟨⟨hin_eqs, hout_eqs⟩, hd_lhs, hd_rhs, hd_in, hd_out, hd_fee, _⟩, hd_isEq⟩, hsum_eq, _⟩ := ht
    have hsum_in : sumFin (fun i => w (.inTerm t i)) =
        sumInAsset (extractWitness w) (w (trackedAssetVar t)) := by
      apply sumFin_congr; intro i
      have hi := hin_eqs i (mem_finRange_local i)
      simp only [R1CSSystem.satisfied_append, R1CSSystem.satisfied_cons, R1CSSystem.satisfied_nil_iff,
                 R1CSSystem.satisfied_mapVar, eqConstraint_satisfied, mulConstraint_satisfied,
                 LinComb.eval_ofVar] at hi
      obtain ⟨⟨hl, hr, hm, _⟩, his⟩ := hi
      have heqv := isEqualR1CS_sound his
      simp only [Function.comp] at heqv
      rw [← hm, heqv]
      unfold assetTermFp extractWitness
      by_cases h : w (.input i .asset) = w (trackedAssetVar t)
      · have h' : w (.inEq t i .lhs) = w (.inEq t i .rhs) := hl.trans (h.trans hr.symm)
        simp [h, h', Fp.one_mul]
      · have h' : w (.inEq t i .lhs) ≠ w (.inEq t i .rhs) := fun he => h (hl.symm.trans (he.trans hr))
        simp [h, h', Fp.zero_mul]
    have hsum_out : sumFin (fun j => w (.outTerm t j)) =
        sumOutAsset (extractWitness w) (w (trackedAssetVar t)) := by
      apply sumFin_congr; intro j
      have hj := hout_eqs j (mem_finRange_local j)
      simp only [R1CSSystem.satisfied_append, R1CSSystem.satisfied_cons, R1CSSystem.satisfied_nil_iff,
                 R1CSSystem.satisfied_mapVar, eqConstraint_satisfied, mulConstraint_satisfied,
                 LinComb.eval_ofVar] at hj
      obtain ⟨⟨hl, hr, hm, _⟩, his⟩ := hj
      have heqv := isEqualR1CS_sound his
      simp only [Function.comp] at heqv
      rw [← hm, heqv]
      unfold assetTermFp extractWitness
      by_cases h : w (.output j .asset) = w (trackedAssetVar t)
      · have h' : w (.outEq t j .lhs) = w (.outEq t j .rhs) := hl.trans (h.trans hr.symm)
        simp [h, h', Fp.one_mul]
      · have h' : w (.outEq t j .lhs) ≠ w (.outEq t j .rhs) := fun he => h (hl.symm.trans (he.trans hr))
        simp [h, h', Fp.zero_mul]
    have hdeq_v := isEqualR1CS_sound hd_isEq
    simp only [Function.comp] at hdeq_v
    have hd_in_eq : w (.inflowTerm t) = pubInflowAsset (extractWitness w).tx_ctx (w (trackedAssetVar t)) := by
      rw [← hd_in, hdeq_v, ← hinflow]
      unfold pubInflowAsset publicInflow assetTermFp extractWitness
      by_cases h : w (.txCtx .publicDeltaAsset) = w (trackedAssetVar t)
      · have h' : w (.deltaEq t .lhs) = w (.deltaEq t .rhs) := hd_lhs.trans (h.trans hd_rhs.symm)
        simp [h, h', Fp.one_mul]
      · have h' : w (.deltaEq t .lhs) ≠ w (.deltaEq t .rhs) := fun he => h (hd_lhs.symm.trans (he.trans hd_rhs))
        simp [h, h', Fp.zero_mul]
    have hd_out_eq : w (.outflowTerm t) = pubOutflowAsset (extractWitness w).tx_ctx (w (trackedAssetVar t)) := by
      rw [← hd_out, hdeq_v, ← houtflow]
      unfold pubOutflowAsset publicOutflow assetTermFp extractWitness
      by_cases h : w (.txCtx .publicDeltaAsset) = w (trackedAssetVar t)
      · have h' : w (.deltaEq t .lhs) = w (.deltaEq t .rhs) := hd_lhs.trans (h.trans hd_rhs.symm)
        simp [h, h', Fp.one_mul]
      · have h' : w (.deltaEq t .lhs) ≠ w (.deltaEq t .rhs) := fun he => h (hd_lhs.symm.trans (he.trans hd_rhs))
        simp [h, h', Fp.zero_mul]
    have hd_fee_eq : w (.feeTerm t) = relayerFeeAsset (extractWitness w).tx_ctx (w (trackedAssetVar t)) := by
      rw [← hd_fee, hdeq_v]
      unfold relayerFeeAsset assetTermFp extractWitness
      by_cases h : w (.txCtx .publicDeltaAsset) = w (trackedAssetVar t)
      · have h' : w (.deltaEq t .lhs) = w (.deltaEq t .rhs) := hd_lhs.trans (h.trans hd_rhs.symm)
        simp [h, h', Fp.one_mul]
      · have h' : w (.deltaEq t .lhs) ≠ w (.deltaEq t .rhs) := fun he => h (hd_lhs.symm.trans (he.trans hd_rhs))
        simp [h, h', Fp.zero_mul]
    rw [← hsum_in, ← hsum_out, ← hd_in_eq, ← hd_out_eq, ← hd_fee_eq]
    exact hsum_eq
  have hcons_all : ∀ a : Fp,
      sumInAsset (extractWitness w) a + pubInflowAsset (extractWitness w).tx_ctx a =
      sumOutAsset (extractWitness w) a + pubOutflowAsset (extractWitness w).tx_ctx a +
        relayerFeeAsset (extractWitness w).tx_ctx a := by
    intro a
    by_cases hin : ∃ i : Fin N_in, w (.input i .asset) = a
    · obtain ⟨i, hi⟩ := hin
      have ht := hcons_tracked ⟨i.val, by omega⟩
      have htv : w (trackedAssetVar ⟨i.val, by omega⟩) = a := by
        unfold trackedAssetVar; simp [i.isLt, hi]
      rwa [htv] at ht
    · by_cases hout : ∃ j : Fin N_out, w (.output j .asset) = a
      · obtain ⟨j, hj⟩ := hout
        have ht := hcons_tracked ⟨N_in + j.val, by omega⟩
        have htv : w (trackedAssetVar ⟨N_in + j.val, by omega⟩) = a := by
          unfold trackedAssetVar
          have h1 : ¬ N_in + j.val < N_in := by omega
          have h2 : N_in + j.val < N_in + N_out := by omega
          have hsub : N_in + j.val - N_in = j.val := by omega
          simp [h1, h2, hsub, hj]
        rwa [htv] at ht
      · by_cases hd : w (.txCtx .publicDeltaAsset) = a
        · have ht := hcons_tracked ⟨N_in + N_out, by omega⟩
          have htv : w (trackedAssetVar ⟨N_in + N_out, by omega⟩) = a := by
            unfold trackedAssetVar
            have h1 : ¬ N_in + N_out < N_in := by omega
            have h2 : ¬ N_in + N_out < N_in + N_out := by omega
            simp [h1, h2, hd]
          rwa [htv] at ht
        · -- `a` is absent from all inputs, outputs, and delta: every term is 0!
          have hz_in : sumInAsset (extractWitness w) a = 0 := by
            unfold sumInAsset
            rw [sumFin_congr (g := fun _ => 0)]
            · exact sumFin_zero
            · intro i; unfold assetTermFp extractWitness
              have hne : w (.input i .asset) ≠ a := fun he => hin ⟨i, he⟩
              simp [hne]
          have hz_out : sumOutAsset (extractWitness w) a = 0 := by
            unfold sumOutAsset
            rw [sumFin_congr (g := fun _ => 0)]
            · exact sumFin_zero
            · intro j; unfold assetTermFp extractWitness
              have hne : w (.output j .asset) ≠ a := fun he => hout ⟨j, he⟩
              simp [hne]
          rw [hz_in, hz_out]
          simp [pubInflowAsset, pubOutflowAsset, relayerFeeAsset, assetTermFp, extractWitness, hd, Fp.add_zero]
  exact {
    inputs_valid := hInputs
    outputs_valid := hOutputs
    ctx_is_shield_bool := hb_sh
    ctx_fee_lt := by change (w (.txCtx .relayerFee)).val < 2 ^ 64; rw [← hfeq]; exact hfr_s
    ctx_delta_lt := by change (w (.txCtx .publicDeltaAmount)).val < 2 ^ 64; rw [← hdeq]; exact hdr_s
    ctx_expiry_lt := by change (w (.txCtx .expirySlot)).val < 2 ^ 64; rw [← heeq]; exact her_s
    ctx_binding_valid := htx_bind
    conservation_fp := hcons_all
  }

theorem anonRingR1CS_complete (params : PoseidonParams) {N_in N_out : Nat}
    (pub : PublicInputs N_in N_out) (wit : TransitionWitness N_in N_out)
    (hvalid : ValidAnonymousTransition params pub wit) :
    (anonRingR1CS params N_in N_out).satisfied (populateCircuitWitness params pub wit) := by
  let w := populateCircuitWitness params pub wit
  unfold anonRingR1CS
  simp only [R1CSSystem.satisfied_append, R1CSSystem.satisfied_flatMap,
             R1CSSystem.satisfied_cons, R1CSSystem.satisfied_nil_iff,
             R1CSSystem.satisfied_mapVar, eqConstraint_satisfied,
             LinComb.eval_ofVar]
  refine ⟨⟨⟨⟨?_, ?_⟩, rfl, trivial⟩, ?_⟩, ?_⟩
  · -- Input slots
    intro i _
    have hi := hvalid.inputs_valid i
    obtain ⟨hbool, hdamt, hamt_lt, hidx_lt, hprog, hown, hroot, hnf⟩ := hi
    refine ⟨⟨rfl, rfl, rfl, trivial⟩, ?_⟩
    unfold inputSlotR1CS
    simp only [R1CSSystem.satisfied_append, R1CSSystem.satisfied_cons, R1CSSystem.satisfied_nil_iff,
               R1CSSystem.satisfied_mapVar, boolConstraint_satisfied, mulConstraint_satisfied,
               eqConstraint_satisfied, LinComb.eval_ofVar, LinComb.eval_ofConst,
               LinComb.eval_add, LinComb.eval_scale]
    refine ⟨⟨⟨⟨⟨?_, ?_⟩, ?_⟩, ?_⟩, ?_⟩, ?_⟩
    · simp only [Function.comp]
      refine ⟨hbool, ?_, rfl, hprog, rfl, rfl, rfl, hown, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl,
              ?_, rfl, rfl, rfl, rfl, hnf, rfl, rfl, rfl, rfl, trivial⟩
      · rcases isBool_iff.mp hbool with h0 | h1
        · simp [w, populateCircuitWitness, h0, Fp.zero_mul]
        · simp [w, populateCircuitWitness, h1, Fp.one_mul, hdamt h1]
      · simp only [w, populateCircuitWitness, nullifierDomain, Fp.mul_comm]
    · rw [rangeCheckR1CS_satisfied_iff]; exact rangeCheck64_complete hamt_lt
    · exact poseidonSpongeR1CS_complete params 2 DOMAIN_OWNER_PK _
    · exact poseidonSpongeR1CS_complete params 8 DOMAIN_UTXO _
    · exact poseidonSpongeR1CS_complete params 3 (nullifierDomain (wit.inputs i).is_dummy) _
    · exact merklePathR1CS_complete params _ _ _ _ _ hidx_lt hroot hbool
  · -- Output slots
    intro j _
    obtain ⟨hamt_lt, hprog, hcom⟩ := hvalid.outputs_valid j
    refine ⟨⟨rfl, rfl, trivial⟩, ?_⟩
    unfold outputSlotR1CS
    simp only [R1CSSystem.satisfied_append, R1CSSystem.satisfied_cons, R1CSSystem.satisfied_nil_iff,
               R1CSSystem.satisfied_mapVar, eqConstraint_satisfied,
               LinComb.eval_ofVar, LinComb.eval_ofConst]
    simp only [Function.comp]
    refine ⟨⟨⟨rfl, hprog, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, hcom, trivial⟩, ?_⟩, ?_⟩
    · rw [rangeCheckR1CS_satisfied_iff]; exact rangeCheck64_complete hamt_lt
    · exact poseidonSpongeR1CS_complete params 8 DOMAIN_UTXO _
  · -- TxContext
    unfold txCtxR1CS
    simp only [R1CSSystem.satisfied_append, R1CSSystem.satisfied_cons, R1CSSystem.satisfied_nil_iff,
               R1CSSystem.satisfied_mapVar, boolConstraint_satisfied, mulConstraint_satisfied,
               eqConstraint_satisfied, LinComb.eval_ofVar, LinComb.eval_ofConst, LinComb.eval_sub]
    simp only [Function.comp]
    refine ⟨⟨⟨⟨⟨hvalid.ctx_is_shield_bool, rfl, rfl, rfl, rfl, rfl,
               rfl, rfl, rfl, rfl, rfl, rfl, rfl, hvalid.ctx_binding_valid, trivial⟩,
              ?_⟩, ?_⟩, ?_⟩, ?_⟩
    · rw [rangeCheckR1CS_satisfied_iff]; exact rangeCheck64_complete hvalid.ctx_fee_lt
    · rw [rangeCheckR1CS_satisfied_iff]; exact rangeCheck64_complete hvalid.ctx_delta_lt
    · rw [rangeCheckR1CS_satisfied_iff]; exact rangeCheck64_complete hvalid.ctx_expiry_lt
    · exact hashChainR1CS_complete params DOMAIN_BINDING _ 7
  · -- Multi-asset conservation slots
    intro t _
    unfold conservationSlotR1CS
    simp only [R1CSSystem.satisfied_append, R1CSSystem.satisfied_flatMap,
               R1CSSystem.satisfied_cons, R1CSSystem.satisfied_nil_iff,
               R1CSSystem.satisfied_mapVar, eqConstraint_satisfied, mulConstraint_satisfied,
               LinComb.eval_ofVar, LinComb.eval_add, LinComb.eval_sumFin]
    have htv : w (trackedAssetVar t) =
        (if h1 : t.val < N_in then (wit.inputs ⟨t.val, h1⟩).utxo.asset
         else if h2 : t.val < N_in + N_out then (wit.outputs ⟨t.val - N_in, by omega⟩).asset
         else wit.tx_ctx.public_delta_asset) := by
      unfold trackedAssetVar
      by_cases h1 : t.val < N_in
      · simp [h1, w, populateCircuitWitness]
      · by_cases h2 : t.val < N_in + N_out
        · simp [h1, h2, w, populateCircuitWitness]
        · simp [h1, h2, w, populateCircuitWitness]
    refine ⟨⟨⟨⟨?_, ?_⟩, rfl, htv.symm, ?_, ?_, ?_, trivial⟩, ?_⟩, ?_, trivial⟩
    · intro i _
      refine ⟨⟨rfl, htv.symm, ?_, trivial⟩, isEqualR1CS_complete _ _⟩
      change (populateIsEqual (wit.inputs i).utxo.asset _ .eq) * (wit.inputs i).utxo.amount =
        assetTermFp (wit.inputs i).utxo.asset (wit.inputs i).utxo.amount _
      simp only [populateIsEqual, assetTermFp]
      exact ite_eq_mul _ _ _
    · intro j _
      refine ⟨⟨rfl, htv.symm, ?_, trivial⟩, isEqualR1CS_complete _ _⟩
      change (populateIsEqual (wit.outputs j).asset _ .eq) * (wit.outputs j).amount =
        assetTermFp (wit.outputs j).asset (wit.outputs j).amount _
      simp only [populateIsEqual, assetTermFp]
      exact ite_eq_mul _ _ _
    · change (populateIsEqual wit.tx_ctx.public_delta_asset _ .eq) * publicInflow wit.tx_ctx =
        pubInflowAsset wit.tx_ctx _
      simp only [populateIsEqual, pubInflowAsset, assetTermFp]
      exact ite_eq_mul _ _ _
    · change (populateIsEqual wit.tx_ctx.public_delta_asset _ .eq) * publicOutflow wit.tx_ctx =
        pubOutflowAsset wit.tx_ctx _
      simp only [populateIsEqual, pubOutflowAsset, assetTermFp]
      exact ite_eq_mul _ _ _
    · change (populateIsEqual wit.tx_ctx.public_delta_asset _ .eq) * wit.tx_ctx.relayer_fee =
        relayerFeeAsset wit.tx_ctx _
      simp only [populateIsEqual, relayerFeeAsset, assetTermFp]
      exact ite_eq_mul _ _ _
    · exact isEqualR1CS_complete _ _
    · exact hvalid.conservation_fp _

end AnonRing
