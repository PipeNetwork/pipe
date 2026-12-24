/-!
# AnonRing.Field — Canonical BN254 Scalar Field, Primality Certificate & Range Gadgets

Defines:
* The BN254 scalar field modulus `p` (`Fr`).
* `ZMod n` and `Fp := ZMod p` with full commutative ring laws.
* An axiom-free, machine-checked Pocklington primality certificate `p_prime : IsPrime p`
  (zero `sorry`, zero `native_decide`, zero custom axioms).
* Integral domain cancellation (`Fp.mul_eq_zero`) and multiplicative inverse (`Fp.inv`).
* Canonical 32-byte big-endian encoding/decoding (`encodeCanonical`, `decodeCanonical`).
* Boolean constraints, finite sums, 26-bit and 64-bit bit-decomposition range checks,
  and standardized power-of-2 denomination bucket predicate.
-/

namespace AnonRing

/-- BN254 scalar field modulus `r` (called `p` throughout the specification). -/
def p : Nat :=
  21888242871839275222246405745257275088548364400416034343698204186575808495617

theorem p_pos : 0 < p := by decide
theorem p_gt_one : 1 < p := by decide
theorem pow64_lt_p : 2 ^ 64 < p := by decide
theorem max_sum_lt_p : 42 * 2 ^ 64 < p := by decide

/-- Residue class modulo `n`, represented canonically in `[0, n)`. -/
@[ext]
structure ZMod (n : Nat) where
  val : Nat
  isLt : val < n
deriving DecidableEq, BEq, Repr

/-- BN254 scalar field `Fp := ZMod p`. -/
abbrev Fp := ZMod p

namespace Fp

/-- Canonical projection from `Nat` into `Fp`. -/
def ofNat (k : Nat) : Fp := ⟨k % p, Nat.mod_lt k p_pos⟩

instance (k : Nat) : OfNat Fp k where
  ofNat := Fp.ofNat k

instance : Inhabited Fp := ⟨0⟩

instance : Add Fp where
  add a b := ⟨(a.val + b.val) % p, Nat.mod_lt _ p_pos⟩

instance : Neg Fp where
  neg a := ⟨(p - a.val) % p, Nat.mod_lt _ p_pos⟩

instance : Sub Fp where
  sub a b := ⟨(a.val + (p - b.val)) % p, Nat.mod_lt _ p_pos⟩

instance : Mul Fp where
  mul a b := ⟨(a.val * b.val) % p, Nat.mod_lt _ p_pos⟩

/-- Recursive exponentiation on `Fp`. -/
def pow (a : Fp) : Nat → Fp
  | 0 => 1
  | n + 1 => pow a n * a

instance : HPow Fp Nat Fp where
  hPow := Fp.pow

@[simp] theorem zero_val : (0 : Fp).val = 0 := by
  change 0 % p = 0
  exact Nat.zero_mod p

@[simp] theorem one_val : (1 : Fp).val = 1 := by
  change 1 % p = 1
  exact Nat.mod_eq_of_lt p_gt_one

@[simp] theorem ofNat_val (k : Nat) : (Fp.ofNat k).val = k % p := rfl

@[simp] theorem add_val (a b : Fp) : (a + b).val = (a.val + b.val) % p := rfl
@[simp] theorem neg_val (a : Fp) : (-a).val = (p - a.val) % p := rfl
@[simp] theorem sub_val (a b : Fp) : (a - b).val = (a.val + (p - b.val)) % p := rfl
@[simp] theorem mul_val (a b : Fp) : (a * b).val = (a.val * b.val) % p := rfl

theorem ofNat_val_eq (a : Fp) : Fp.ofNat a.val = a := by
  apply ZMod.ext
  exact Nat.mod_eq_of_lt a.isLt

theorem ext_mod {a b : Fp} (h : a.val % p = b.val % p) : a = b := by
  apply ZMod.ext
  rwa [Nat.mod_eq_of_lt a.isLt, Nat.mod_eq_of_lt b.isLt] at h

theorem ofNat_add (a b : Nat) : Fp.ofNat (a + b) = Fp.ofNat a + Fp.ofNat b := by
  apply ZMod.ext
  simp [Nat.add_mod]

theorem ofNat_mul (a b : Nat) : Fp.ofNat (a * b) = Fp.ofNat a * Fp.ofNat b := by
  apply ZMod.ext
  simp [Nat.mul_mod]

theorem add_comm (a b : Fp) : a + b = b + a := by
  apply ZMod.ext
  simp [Nat.add_comm]

theorem add_assoc (a b c : Fp) : a + b + c = a + (b + c) := by
  apply ZMod.ext
  change ((a.val + b.val) % p + c.val) % p = (a.val + (b.val + c.val) % p) % p
  rw [Nat.add_mod ((a.val + b.val) % p), Nat.mod_mod, ← Nat.add_mod]
  rw [Nat.add_mod a.val ((b.val + c.val) % p), Nat.mod_mod, ← Nat.add_mod]
  rw [Nat.add_assoc]

theorem add_zero (a : Fp) : a + 0 = a := by
  apply ZMod.ext
  simp [Nat.mod_eq_of_lt a.isLt]

theorem zero_add (a : Fp) : 0 + a = a := by
  rw [add_comm, add_zero]

theorem add_neg_cancel (a : Fp) : a + (-a) = 0 := by
  apply ZMod.ext
  have hle : a.val ≤ p := Nat.le_of_lt a.isLt
  change (a.val + (p - a.val) % p) % p = 0
  rw [Nat.add_mod, Nat.mod_mod, ← Nat.add_mod, Nat.add_sub_of_le hle, Nat.mod_self]

theorem neg_add_cancel (a : Fp) : (-a) + a = 0 := by
  rw [add_comm, add_neg_cancel]

theorem sub_eq_add_neg (a b : Fp) : a - b = a + (-b) := by
  apply ZMod.ext
  simp [Nat.add_mod]

theorem sub_self (a : Fp) : a - a = 0 := by
  rw [sub_eq_add_neg, add_neg_cancel]

theorem sub_eq_zero {a b : Fp} : a - b = 0 ↔ a = b := by
  constructor
  · intro h
    have h1 : (a - b) + b = 0 + b := congrArg (· + b) h
    rw [sub_eq_add_neg, add_assoc, neg_add_cancel, add_zero, zero_add] at h1
    exact h1
  · intro h
    rw [h, sub_self]

theorem sub_zero (a : Fp) : a - 0 = a := by
  apply ZMod.ext
  simp [Nat.mod_eq_of_lt a.isLt]

theorem mul_comm (a b : Fp) : a * b = b * a := by
  apply ZMod.ext
  simp [Nat.mul_comm]

theorem mul_assoc (a b c : Fp) : a * b * c = a * (b * c) := by
  apply ZMod.ext
  change ((a.val * b.val) % p * c.val) % p = (a.val * ((b.val * c.val) % p)) % p
  rw [Nat.mul_mod ((a.val * b.val) % p), Nat.mod_mod, ← Nat.mul_mod]
  rw [Nat.mul_mod a.val ((b.val * c.val) % p), Nat.mod_mod, ← Nat.mul_mod]
  rw [Nat.mul_assoc]

theorem mul_one (a : Fp) : a * 1 = a := by
  apply ZMod.ext
  simp [Nat.mod_eq_of_lt a.isLt]

theorem one_mul (a : Fp) : 1 * a = a := by
  rw [mul_comm, mul_one]

theorem mul_zero (a : Fp) : a * 0 = 0 := by
  apply ZMod.ext
  simp

theorem zero_mul (a : Fp) : 0 * a = 0 := by
  rw [mul_comm, mul_zero]

theorem left_distrib (a b c : Fp) : a * (b + c) = a * b + a * c := by
  apply ZMod.ext
  change (a.val * ((b.val + c.val) % p)) % p = ((a.val * b.val) % p + (a.val * c.val) % p) % p
  rw [Nat.mul_mod a.val ((b.val + c.val) % p), Nat.mod_mod, ← Nat.mul_mod]
  rw [Nat.mul_add, Nat.add_mod]

theorem right_distrib (a b c : Fp) : (a + b) * c = a * c + b * c := by
  rw [mul_comm, left_distrib, mul_comm c a, mul_comm c b]

theorem mul_neg (a b : Fp) : a * (-b) = -(a * b) := by
  have h : a * b + a * (-b) = 0 := by
    rw [← left_distrib, add_neg_cancel, mul_zero]
  have h2 : -(a * b) + (a * b + a * (-b)) = -(a * b) + 0 := congrArg (-(a * b) + ·) h
  rw [← add_assoc, neg_add_cancel, zero_add, add_zero] at h2
  exact h2

theorem neg_mul (a b : Fp) : (-a) * b = -(a * b) := by
  rw [mul_comm, mul_neg, mul_comm]

theorem mul_sub (a b c : Fp) : a * (b - c) = a * b - a * c := by
  rw [sub_eq_add_neg, left_distrib, mul_neg, ← sub_eq_add_neg]

theorem sub_mul (a b c : Fp) : (a - b) * c = a * c - b * c := by
  rw [mul_comm, mul_sub, mul_comm c a, mul_comm c b]

theorem one_ne_zero : (1 : Fp) ≠ 0 := by
  intro h
  have := congrArg ZMod.val h
  simp at this

theorem ofNat_val_lt {k : Nat} (hk : k < p) : (Fp.ofNat k).val = k :=
  Nat.mod_eq_of_lt hk

theorem add_left_cancel {a b c : Fp} (h : a + b = a + c) : b = c := by
  have h1 : (-a) + (a + b) = (-a) + (a + c) := congrArg ((-a) + ·) h
  rw [← add_assoc, ← add_assoc, neg_add_cancel, zero_add, zero_add] at h1
  exact h1

theorem add_right_cancel {a b c : Fp} (h : a + c = b + c) : a = b := by
  rw [add_comm a c, add_comm b c] at h
  exact add_left_cancel h

theorem neg_eq_of_add_eq_zero {a b : Fp} (h : a + b = 0) : b = -a := by
  have h1 : (-a) + (a + b) = (-a) + 0 := congrArg ((-a) + ·) h
  rw [← add_assoc, neg_add_cancel, zero_add, add_zero] at h1
  exact h1

theorem neg_neg (a : Fp) : -(-a) = a := by
  symm
  exact neg_eq_of_add_eq_zero (neg_add_cancel a)

theorem neg_zero : -(0 : Fp) = 0 := by
  symm
  exact neg_eq_of_add_eq_zero (add_zero 0)

theorem sub_add_cancel (a b : Fp) : (a - b) + b = a := by
  rw [sub_eq_add_neg, add_assoc, neg_add_cancel, add_zero]

theorem add_sub_cancel (a b : Fp) : (a + b) - b = a := by
  rw [sub_eq_add_neg, add_assoc, add_neg_cancel, add_zero]

end Fp

/-! ## Primality & Pocklington Certificate for BN254 Scalar Field `p` -/

namespace Primality

/-- Elementary primality predicate over `Nat`. -/
def IsPrime (n : Nat) : Prop :=
  2 ≤ n ∧ ∀ d, d ∣ n → d = 1 ∨ d = n

/-- `a` and `b` are coprime if their only common divisors are `1`. -/
def Coprime (a b : Nat) : Prop := Nat.gcd a b = 1

theorem isPrime_two : IsPrime 2 := by
  refine ⟨Nat.le_refl 2, ?_⟩
  intro d hd
  have hle : d ≤ 2 := Nat.le_of_dvd (by decide) hd
  match d with
  | 0 => simp at hd
  | 1 => left; rfl
  | 2 => right; rfl
  | n + 3 => omega

/-- If `a` has a modular inverse mod `n`, then `Nat.gcd a n = 1`. -/
theorem gcd_eq_one_of_mul_mod_one {a w n : Nat} (h : (a * w) % n = 1) :
    Nat.gcd a n = 1 := by
  have hd1 : Nat.gcd a n ∣ a * w := Nat.dvd_trans (Nat.gcd_dvd_left a n) (Nat.dvd_mul_right a w)
  have hd2 : Nat.gcd a n ∣ n := Nat.gcd_dvd_right a n
  have hmod : (a * w) % n + n * ((a * w) / n) = a * w := Nat.mod_add_div (a * w) n
  have hd3 : Nat.gcd a n ∣ n * ((a * w) / n) := Nat.dvd_trans hd2 (Nat.dvd_mul_right n _)
  have hd_one : Nat.gcd a n ∣ (a * w) % n := by
    have : (a * w) % n = a * w - n * ((a * w) / n) := by omega
    rw [this]
    exact Nat.dvd_sub hd1 hd3
  rw [h] at hd_one
  exact Nat.eq_one_of_dvd_one hd_one

/-- Bezout's identity over `Nat`: `gcd a b` is a difference of multiples of `a` and `b`. -/
theorem gcd_dvd_mul_of_coprime {a b c : Nat} (hg : Nat.gcd a b = 1) (h : a ∣ b * c) : a ∣ c := by
  have bez : ∀ m n : Nat, (∃ x y : Nat, m * x = n * y + Nat.gcd m n ∨ n * y = m * x + Nat.gcd m n) := by
    intro m n
    induction m, n using Nat.gcd.induction with
    | H0 n =>
      refine ⟨0, 1, Or.inr ?_⟩
      simp [Nat.gcd_zero_left]
    | H1 m n hm ih =>
      obtain ⟨x, y, hxy⟩ := ih
      have hg_eq : Nat.gcd (n % m) m = Nat.gcd m n := (Nat.gcd_rec m n).symm
      rw [hg_eq] at hxy
      have hdiv : n = m * (n / m) + n % m := (Nat.div_add_mod n m).symm
      rcases hxy with h1 | h2
      · refine ⟨y + (n / m) * x, x, Or.inr ?_⟩
        calc n * x = (m * (n / m) + n % m) * x := by rw [← hdiv]
          _ = m * ((n / m) * x) + (n % m) * x := by rw [Nat.add_mul, Nat.mul_assoc]
          _ = m * ((n / m) * x) + (m * y + Nat.gcd m n) := by rw [h1]
          _ = m * (y + (n / m) * x) + Nat.gcd m n := by rw [Nat.mul_add]; omega
      · refine ⟨y + (n / m) * x, x, Or.inl ?_⟩
        calc m * (y + (n / m) * x)
            = m * y + m * ((n / m) * x) := Nat.mul_add _ _ _
          _ = (n % m) * x + Nat.gcd m n + m * ((n / m) * x) := by rw [h2]
          _ = (m * (n / m) + n % m) * x + Nat.gcd m n := by rw [Nat.add_mul, Nat.mul_assoc]; omega
          _ = n * x + Nat.gcd m n := by rw [← hdiv]
  obtain ⟨x, y, hxy⟩ := bez a b
  rw [hg] at hxy
  rcases hxy with h1 | h2
  · have hc : a * (x * c) = b * c * y + c := by
      have hmul : (a * x) * c = (b * y + 1) * c := congrArg (· * c) h1
      rw [Nat.mul_assoc, Nat.add_mul, Nat.one_mul] at hmul
      calc a * (x * c) = b * y * c + c := hmul
        _ = b * c * y + c := by
          rw [Nat.mul_assoc b y c, Nat.mul_comm y c, ← Nat.mul_assoc b c y]
    have hd1 : a ∣ a * (x * c) := Nat.dvd_mul_right a _
    have hd2 : a ∣ b * c * y := Nat.dvd_trans h (Nat.dvd_mul_right _ _)
    have : c = a * (x * c) - b * c * y := by omega
    rw [this]
    exact Nat.dvd_sub hd1 hd2
  · have hc : b * c * y = a * (x * c) + c := by
      have hmul : (b * y) * c = (a * x + 1) * c := congrArg (· * c) h2
      rw [Nat.add_mul, Nat.one_mul, Nat.mul_assoc a x c] at hmul
      calc b * c * y = b * y * c := by
            rw [Nat.mul_assoc b c y, Nat.mul_comm c y, ← Nat.mul_assoc b y c]
        _ = a * (x * c) + c := hmul
    have hd1 : a ∣ b * c * y := Nat.dvd_trans h (Nat.dvd_mul_right _ _)
    have hd2 : a ∣ a * (x * c) := Nat.dvd_mul_right a _
    have : c = b * c * y - a * (x * c) := by omega
    rw [this]
    exact Nat.dvd_sub hd1 hd2

theorem IsPrime.dvd_mul {r a b : Nat} (hr : IsPrime r) (h : r ∣ a * b) : r ∣ a ∨ r ∣ b := by
  have hg : Nat.gcd r a = 1 ∨ Nat.gcd r a = r := hr.2 _ (Nat.gcd_dvd_left r a)
  rcases hg with h1 | h2
  · right
    exact gcd_dvd_mul_of_coprime h1 h
  · left
    rw [← h2]
    exact Nat.gcd_dvd_right r a

theorem IsPrime.not_dvd_of_lt {r a : Nat} (ha0 : 0 < a) (hlt : a < r) : ¬ r ∣ a := by
  intro hd
  have := Nat.le_of_dvd ha0 hd
  omega

theorem IsPrime.coprime_of_ne {q1 q2 : Nat} (hq1 : IsPrime q1) (hq2 : IsPrime q2) (hne : q1 ≠ q2) :
    Nat.gcd q1 q2 = 1 := by
  rcases hq1.2 _ (Nat.gcd_dvd_left q1 q2) with h1 | h2
  · exact h1
  · exfalso
    have hd : q1 ∣ q2 := by
      rw [← h2]
      exact Nat.gcd_dvd_right q1 q2
    rcases hq2.2 q1 hd with h | h
    · have := hq1.1; omega
    · exact hne h

theorem IsPrime.mul_dvd_of_dvd_of_ne {q1 q2 d : Nat} (hq1 : IsPrime q1) (hq2 : IsPrime q2)
    (hne : q1 ≠ q2) (h1 : q1 ∣ d) (h2 : q2 ∣ d) : q1 * q2 ∣ d := by
  obtain ⟨k, hk⟩ := h1
  rw [hk] at h2
  have hq2k : q2 ∣ k := gcd_dvd_mul_of_coprime (IsPrime.coprime_of_ne hq2 hq1 hne.symm) h2
  obtain ⟨m, hm⟩ := hq2k
  refine ⟨m, ?_⟩
  rw [hk, hm, Nat.mul_assoc]

/-- Every `n ≥ 2` has a prime divisor `r` with `r * r ≤ n` if it is not prime. -/
theorem exists_prime_dvd_le_sqrt {n : Nat} (hn : 2 ≤ n) (hnp : ¬ IsPrime n) :
    ∃ r, IsPrime r ∧ r ∣ n ∧ r * r ≤ n := by
  -- Well-founded induction helper to find smallest divisor ≥ 2
  have exists_min_dvd : ∀ m, 2 ≤ m → ∃ r, IsPrime r ∧ r ∣ m := by
    intro m
    induction m using Nat.strongRecOn with
    | ind m ih =>
      intro hm
      by_cases hp : IsPrime m
      · exact ⟨m, hp, Nat.dvd_refl m⟩
      · have hnot : ¬ ∀ d, d ∣ m → d = 1 ∨ d = m := fun h => hp ⟨hm, h⟩
        have ⟨d, hd_dvd, hd_ne1, hd_nem⟩ : ∃ d, d ∣ m ∧ d ≠ 1 ∧ d ≠ m := by
          apply Classical.byContradiction
          intro hcontra
          apply hnot
          intro d hd
          by_cases h1 : d = 1
          · exact Or.inl h1
          · by_cases h2 : d = m
            · exact Or.inr h2
            · exfalso; exact hcontra ⟨d, hd, h1, h2⟩
        have hd_pos : 0 < d := Nat.pos_of_dvd_of_pos hd_dvd (by omega)
        have hd_ge2 : 2 ≤ d := by omega
        have hd_le : d ≤ m := Nat.le_of_dvd (by omega) hd_dvd
        have hd_lt : d < m := by omega
        obtain ⟨r, hrp, hrd⟩ := ih d hd_lt hd_ge2
        exact ⟨r, hrp, Nat.dvd_trans hrd hd_dvd⟩
  have hnot : ¬ ∀ d, d ∣ n → d = 1 ∨ d = n := fun h => hnp ⟨hn, h⟩
  have ⟨d, hd_dvd, hd_ne1, hd_nem⟩ : ∃ d, d ∣ n ∧ d ≠ 1 ∧ d ≠ n := by
    apply Classical.byContradiction
    intro hcontra
    apply hnot
    intro d hd
    by_cases h1 : d = 1
    · exact Or.inl h1
    · by_cases h2 : d = n
      · exact Or.inr h2
      · exfalso; exact hcontra ⟨d, hd, h1, h2⟩
  obtain ⟨k, hk⟩ := hd_dvd
  have hd_pos : 0 < d := Nat.pos_of_dvd_of_pos ⟨k, hk⟩ (by omega)
  have hk_pos : 0 < k := by
    cases k with
    | zero => simp at hk; omega
    | succ k' => exact Nat.succ_pos k'
  have hd_ge2 : 2 ≤ d := by omega
  have hk_ge2 : 2 ≤ k := by
    apply Classical.byContradiction
    intro hlt
    have hk1 : k = 1 := by omega
    rw [hk1, Nat.mul_one] at hk
    exact hd_nem hk.symm
  by_cases hdk : d ≤ k
  · have hdd : d * d ≤ n := by
      rw [hk]
      exact Nat.mul_le_mul_left d hdk
    obtain ⟨r, hrp, hrd⟩ := exists_min_dvd d hd_ge2
    have hr_le : r ≤ d := Nat.le_of_dvd (by omega) hrd
    exact ⟨r, hrp, Nat.dvd_trans hrd ⟨k, hk⟩, Nat.le_trans (Nat.mul_le_mul hr_le hr_le) hdd⟩
  · have hkd : k ≤ d := by omega
    have hkk : k * k ≤ n := by
      rw [hk]
      calc k * k ≤ k * d := Nat.mul_le_mul_left k hkd
        _ = d * k := Nat.mul_comm k d
    obtain ⟨r, hrp, hrk⟩ := exists_min_dvd k hk_ge2
    have hr_le : r ≤ k := Nat.le_of_dvd (by omega) hrk
    exact ⟨r, hrp, Nat.dvd_trans hrk ⟨d, by rw [hk, Nat.mul_comm]⟩, Nat.le_trans (Nat.mul_le_mul hr_le hr_le) hkk⟩

/-- Binomial coefficient for Freshman's Dream proof of Fermat's Little Theorem. -/
def choose : Nat → Nat → Nat
  | _, 0 => 1
  | 0, _ + 1 => 0
  | n + 1, k + 1 => choose n k + choose n (k + 1)

theorem choose_self (n : Nat) : choose n n = 1 := by
  induction n with
  | zero => rfl
  | succ n ih =>
    have h0 : ∀ m k, m < k → choose m k = 0 := by
      intro m
      induction m with
      | zero =>
        intro k hk
        cases k with
        | zero => omega
        | succ k' => rfl
      | succ m ih' =>
        intro k hk
        cases k with
        | zero => omega
        | succ k' =>
          simp only [choose]
          rw [ih' k' (by omega), ih' (k' + 1) (by omega)]
    simp only [choose, ih, h0 n (n + 1) (Nat.lt_succ_self n)]

theorem choose_eq_zero_of_lt {n k : Nat} (h : n < k) : choose n k = 0 := by
  induction n generalizing k with
  | zero =>
    cases k with
    | zero => omega
    | succ k' => rfl
  | succ n ih =>
    cases k with
    | zero => omega
    | succ k' =>
      simp only [choose]
      rw [ih (by omega), ih (by omega)]

theorem mul_choose_succ (n k : Nat) : (k + 1) * choose (n + 1) (k + 1) = (n + 1) * choose n k := by
  induction n generalizing k with
  | zero =>
    cases k with
    | zero => rfl
    | succ k' => simp [choose]
  | succ n ih =>
    cases k with
    | zero =>
      have : ∀ m, choose m 1 = m := by
        intro m
        induction m with
        | zero => rfl
        | succ m ihm => simp [choose, ihm, Nat.add_comm]
      simp only [choose, this]
      omega
    | succ k' =>
      have h1 := ih k'
      have h2 := ih (k' + 1)
      have hstep : (k' + 2) * choose (n + 2) (k' + 2)
          = (k' + 2) * choose (n + 1) (k' + 1) + (k' + 2) * choose (n + 1) (k' + 2) := by
        simp only [choose, Nat.mul_add]
      rw [hstep, h2]
      have hsplit : (k' + 2) * choose (n + 1) (k' + 1)
          = (k' + 1) * choose (n + 1) (k' + 1) + choose (n + 1) (k' + 1) := by
        change ((k' + 1) + 1) * choose (n + 1) (k' + 1) = _
        rw [Nat.add_mul, Nat.one_mul]
      rw [hsplit, h1]
      have hadd : (n + 1) * choose n k' + choose (n + 1) (k' + 1) + (n + 1) * choose n (k' + 1)
          = (n + 1) * (choose n k' + choose n (k' + 1)) + choose (n + 1) (k' + 1) := by
        rw [Nat.mul_add]; omega
      rw [hadd]
      change (n + 1) * choose (n + 1) (k' + 1) + choose (n + 1) (k' + 1)
        = (n + 2) * choose (n + 1) (k' + 1)
      have : n + 2 = (n + 1) + 1 := rfl
      rw [this, Nat.add_mul (n + 1) 1, Nat.one_mul]

theorem prime_dvd_choose {r k : Nat} (hr : IsPrime r) (hk0 : 0 < k) (hkr : k < r) :
    r ∣ choose r k := by
  cases r with
  | zero => exact absurd hr.1 (by decide)
  | succ r' =>
    cases k with
    | zero => omega
    | succ k' =>
      have h := mul_choose_succ r' k'
      have hdvd : r' + 1 ∣ (k' + 1) * choose (r' + 1) (k' + 1) := ⟨choose r' k', h⟩
      rcases IsPrime.dvd_mul hr hdvd with h1 | h2
      · exfalso
        exact IsPrime.not_dvd_of_lt (Nat.succ_pos k') hkr h1
      · exact h2

/-- Sum of binomial terms `∑_{k=0}^{n} choose n k * a^k`. -/
def binomSum (a n : Nat) : Nat → Nat
  | 0 => choose n 0 * a ^ 0
  | k + 1 => binomSum a n k + choose n (k + 1) * a ^ (k + 1)

theorem binomSum_succ_eq (a n : Nat) :
    binomSum a n n = (a + 1) ^ n := by
  have binomSum_ge_one : ∀ m k, 1 ≤ binomSum a m k := by
    intro m k
    induction k with
    | zero => simp [binomSum, choose]
    | succ k ih => simp [binomSum]; omega
  have hshift : ∀ m k, binomSum a (m + 1) (k + 1) =
      choose (m + 1) 0 + (a * binomSum a m k + (binomSum a m (k + 1) - choose m 0)) := by
    intro m k
    induction k with
    | zero =>
      simp only [binomSum, choose, Nat.pow_zero, Nat.pow_succ, Nat.mul_one, Nat.one_mul, Nat.add_mul]
      omega
    | succ k ih =>
      calc binomSum a (m + 1) (k + 2)
          = binomSum a (m + 1) (k + 1) + choose (m + 1) (k + 2) * a ^ (k + 2) := rfl
        _ = (choose (m + 1) 0 + (a * binomSum a m k + (binomSum a m (k + 1) - choose m 0)))
            + (choose m (k + 1) + choose m (k + 2)) * a ^ (k + 2) := by
              rw [ih]; rfl
        _ = choose (m + 1) 0 + (a * (binomSum a m k + choose m (k + 1) * a ^ (k + 1))
            + (binomSum a m (k + 1) + choose m (k + 2) * a ^ (k + 2) - choose m 0)) := by
              have hge : choose m 0 ≤ binomSum a m (k + 1) := by
                have hc0 : choose m 0 = 1 := by cases m <;> rfl
                rw [hc0]; exact binomSum_ge_one m (k + 1)
              have hmul : choose m (k + 1) * a ^ (k + 2) = a * (choose m (k + 1) * a ^ (k + 1)) := by
                rw [Nat.pow_succ, Nat.mul_comm (a ^ (k + 1)) a, Nat.mul_comm (choose m (k + 1)) (a * a ^ (k + 1)),
                    Nat.mul_assoc, Nat.mul_comm (a ^ (k + 1)) (choose m (k + 1))]
              rw [Nat.add_mul, hmul, Nat.mul_add]
              omega
        _ = choose (m + 1) 0 + (a * binomSum a m (k + 1) + (binomSum a m (k + 2) - choose m 0)) := rfl
  induction n with
  | zero => simp [binomSum, choose]
  | succ n ih =>
    have hzero : choose n (n + 1) = 0 := choose_eq_zero_of_lt (Nat.lt_succ_self n)
    have hbn : binomSum a n (n + 1) = binomSum a n n := by
      simp [binomSum, hzero]
    rw [hshift n n, hbn, ih]
    have hc1 : choose (n + 1) 0 = 1 := by simp [choose]
    have hc2 : choose n 0 = 1 := by simp [choose]
    rw [hc1, hc2]
    have hpos : 1 ≤ (a + 1) ^ n := by
      clear ih hbn hc1 hc2 hzero
      induction n with
      | zero => simp
      | succ n' ihn => rw [Nat.pow_succ]; exact Nat.mul_pos ihn (Nat.succ_pos a)
    rw [Nat.pow_succ, Nat.mul_add, Nat.mul_one, Nat.mul_comm ((a + 1) ^ n) a]
    omega

theorem binomSum_mod_prime (a r : Nat) (hr : IsPrime r) :
    ∀ k, k < r → binomSum a r k % r = (1 + (if k = 0 then 0 else 0)) % r := by
  intro k hk
  induction k with
  | zero => simp [binomSum, choose]
  | succ k ih =>
    simp only [binomSum]
    rw [Nat.add_mod, ih (by omega)]
    have hdiv : r ∣ choose r (k + 1) := prime_dvd_choose hr (Nat.succ_pos k) hk
    have h0 : (choose r (k + 1) * a ^ (k + 1)) % r = 0 := by
      obtain ⟨q, hq⟩ := hdiv
      rw [hq, Nat.mul_assoc, Nat.mul_mod_right]
    rw [h0]
    simp

/-- Freshman's Dream: `(a + 1)^r ≡ a^r + 1 (mod r)` for prime `r`. -/
theorem pow_add_one_mod_prime {r : Nat} (hr : IsPrime r) (a : Nat) :
    (a + 1) ^ r % r = (a ^ r + 1) % r := by
  have hrpos : 0 < r := by have := hr.1; omega
  rw [← binomSum_succ_eq a r]
  cases r with
  | zero => omega
  | succ r' =>
    simp only [binomSum, choose_self, Nat.one_mul]
    rw [Nat.add_mod, binomSum_mod_prime a (r' + 1) hr r' (Nat.lt_succ_self r')]
    simp [Nat.add_mod, Nat.add_comm]

/-- Fermat's Little Theorem: `a ^ r ≡ a (mod r)` for prime `r`. -/
theorem fermat_pow_self {r : Nat} (hr : IsPrime r) (a : Nat) : a ^ r % r = a % r := by
  induction a with
  | zero =>
    have hrpos : 0 < r := by have := hr.1; omega
    cases r with
    | zero => omega
    | succ r' => simp [Nat.zero_pow (Nat.succ_pos r')]
  | succ a ih =>
    rw [pow_add_one_mod_prime hr a, Nat.add_mod, ih, ← Nat.add_mod]

/-- Fermat's Little Theorem: `a ^ (r - 1) ≡ 1 (mod r)` for prime `r` not dividing `a`. -/
theorem fermat_little {r a : Nat} (hr : IsPrime r) (hnd : ¬ r ∣ a) :
    a ^ (r - 1) % r = 1 := by
  have hr2 : 2 ≤ r := hr.1
  have h1 : (a * a ^ (r - 1)) % r = (a * 1) % r := by
    have : a * a ^ (r - 1) = a ^ r := by
      have hr_eq : r = (r - 1) + 1 := by omega
      calc a * a ^ (r - 1) = a ^ (r - 1) * a := Nat.mul_comm _ _
        _ = a ^ ((r - 1) + 1) := (Nat.pow_succ a (r - 1)).symm
        _ = a ^ r := by rw [← hr_eq]
    rw [this, Nat.mul_one, fermat_pow_self hr a]
  have ha_pow_pos : 1 ≤ a ^ (r - 1) := by
    have ha_pos : 0 < a := by
      cases a with
      | zero => exfalso; exact hnd (Nat.dvd_zero r)
      | succ a' => exact Nat.succ_pos a'
    generalize (r - 1) = k
    induction k with
    | zero => simp
    | succ k' ihk => rw [Nat.pow_succ]; exact Nat.mul_pos ihk ha_pos
  have hdvd : r ∣ a * a ^ (r - 1) - a * 1 := by
    have hmod_eq : (a * a ^ (r - 1)) % r = a % r := by simpa using h1
    have hdiv1 := Nat.div_add_mod (a * a ^ (r - 1)) r
    have hdiv2 := Nat.div_add_mod a r
    rw [hmod_eq] at hdiv1
    refine ⟨a * a ^ (r - 1) / r - a / r, ?_⟩
    rw [Nat.mul_one, Nat.mul_sub_left_distrib]
    omega
  have hd : r ∣ a * (a ^ (r - 1) - 1) := by
    rwa [Nat.mul_sub_left_distrib, Nat.mul_one] at *
  rcases IsPrime.dvd_mul hr hd with ha | hp
  · exact absurd ha hnd
  · obtain ⟨k, hk⟩ := hp
    have hpow_eq : a ^ (r - 1) = r * k + 1 := by omega
    rw [hpow_eq, Nat.add_mod, Nat.mul_mod_right, Nat.zero_add, Nat.mod_mod, Nat.mod_eq_of_lt (by omega)]

/-- Structural-recursive binary modular exponentiation (fast in Lean 4 kernel!). -/
def powModFuel (base exp m acc : Nat) : Nat → Nat
  | 0 => acc % m
  | fuel + 1 =>
    if exp = 0 then acc % m
    else
      let acc' := if exp % 2 = 1 then (acc * base) % m else acc % m
      let base' := (base * base) % m
      powModFuel base' (exp / 2) m acc' fuel

theorem powModFuel_eq (base exp m acc fuel : Nat) (h : exp < 2 ^ fuel) :
    powModFuel base exp m acc fuel = (acc * base ^ exp) % m := by
  induction fuel generalizing base exp acc with
  | zero =>
    simp only [Nat.pow_zero] at h
    have he0 : exp = 0 := by omega
    simp [powModFuel, he0]
  | succ fuel ih =>
    simp only [powModFuel]
    by_cases he : exp = 0
    · simp [he]
    · simp only [he, ↓reduceIte]
      have hhalf : exp / 2 < 2 ^ fuel := by
        rw [Nat.pow_succ] at h
        omega
      rw [ih ((base * base) % m) (exp / 2) _ hhalf]
      have hbase_pow : ((base * base) % m) ^ (exp / 2) % m = (base ^ (2 * (exp / 2))) % m := by
        have hpow_mod : ∀ x k, (x % m) ^ k % m = x ^ k % m := by
          intro x k
          induction k with
          | zero => simp
          | succ k ihk =>
            rw [Nat.pow_succ, Nat.pow_succ, Nat.mul_mod, ihk, ← Nat.mul_mod, Nat.mul_mod (x ^ k), Nat.mod_mod, ← Nat.mul_mod]
        rw [hpow_mod, ← Nat.pow_two, ← Nat.pow_mul]
      rw [Nat.mul_mod, hbase_pow, ← Nat.mul_mod]
      by_cases hodd : exp % 2 = 1
      · simp only [hodd, ↓reduceIte]
        have heq : exp = 1 + 2 * (exp / 2) := by omega
        rw [Nat.mul_mod, Nat.mod_mod, ← Nat.mul_mod]
        calc acc * base * base ^ (2 * (exp / 2)) % m
            = acc * (base ^ 1 * base ^ (2 * (exp / 2))) % m := by rw [Nat.pow_one, Nat.mul_assoc]
          _ = acc * base ^ (1 + 2 * (exp / 2)) % m := by rw [← Nat.pow_add]
          _ = acc * base ^ exp % m := by rw [← heq]
      · simp only [hodd, ↓reduceIte]
        have heq : exp = 2 * (exp / 2) := by omega
        rw [Nat.mul_mod, Nat.mod_mod, ← Nat.mul_mod, ← heq]

theorem pow_mod_dvd {a e n r : Nat} (hd : r ∣ n) : (a ^ e % n) % r = a ^ e % r := by
  obtain ⟨k, hk⟩ := hd
  rw [hk]
  exact Nat.mod_mul_right_mod (a ^ e) r k

/-- Existence of smallest positive order `d` of `a` mod `r`. -/
theorem exists_order {r a : Nat} (hr : IsPrime r) (hnd : ¬ r ∣ a) :
    ∃ d, 0 < d ∧ a ^ d % r = 1 ∧ (∀ m, a ^ m % r = 1 → d ∣ m) := by
  have hex : ∃ m, 0 < m ∧ a ^ m % r = 1 :=
    ⟨r - 1, by have := hr.1; omega, fermat_little hr hnd⟩
  -- Find minimal positive m using well-ordering via Nat.find-style recursion on bound
  have find_min : ∀ B, (∃ m, m ≤ B ∧ 0 < m ∧ a ^ m % r = 1) →
      ∃ d, 0 < d ∧ a ^ d % r = 1 ∧ (∀ k, 0 < k → k < d → a ^ k % r ≠ 1) := by
    intro B
    induction B with
    | zero =>
      rintro ⟨m, hm0, hpos, _⟩
      omega
    | succ B ih =>
      intro hB
      by_cases hprev : ∃ m, m ≤ B ∧ 0 < m ∧ a ^ m % r = 1
      · exact ih hprev
      · obtain ⟨m, hmle, hmpos, hm1⟩ := hB
        refine ⟨m, hmpos, hm1, ?_⟩
        intro k hkpos hklt hk1
        apply hprev
        exact ⟨k, by omega, hkpos, hk1⟩
  obtain ⟨m0, hm0pos, hm01⟩ := hex
  obtain ⟨d, hdpos, hd1, hdmin⟩ := find_min m0 ⟨m0, Nat.le_refl m0, hm0pos, hm01⟩
  refine ⟨d, hdpos, hd1, ?_⟩
  intro m hm1
  have hpow_rem : a ^ m % r = a ^ (m % d) % r := by
    have hsplit : m = d * (m / d) + m % d := (Nat.div_add_mod m d).symm
    have hpow_d : ∀ q, a ^ (d * q) % r = 1 := by
      intro q
      induction q with
      | zero => simp [Nat.mod_eq_of_lt (show 1 < r by have := hr.1; omega)]
      | succ q ihq =>
        rw [Nat.mul_succ, Nat.pow_add, Nat.mul_mod, ihq, hd1]
        simp [Nat.mod_eq_of_lt (show 1 < r by have := hr.1; omega)]
    calc a ^ m % r = a ^ (d * (m / d) + m % d) % r := by rw [← hsplit]
      _ = (a ^ (d * (m / d)) * a ^ (m % d)) % r := by rw [Nat.pow_add]
      _ = (a ^ (d * (m / d)) % r * (a ^ (m % d) % r)) % r := Nat.mul_mod _ _ _
      _ = (1 * (a ^ (m % d) % r)) % r := by rw [hpow_d (m / d)]
      _ = a ^ (m % d) % r := by rw [Nat.one_mul, Nat.mod_mod]
  rw [hm1] at hpow_rem
  have hrem0 : m % d = 0 := by
    apply Classical.byContradiction
    intro hne
    have hpos : 0 < m % d := Nat.pos_of_ne_zero hne
    have hlt : m % d < d := Nat.mod_lt m hdpos
    exact hdmin (m % d) hpos hlt hpow_rem.symm
  exact Nat.dvd_of_mod_eq_zero hrem0

/-- Helper: if `d ∣ q * t`, `q` is prime, and `¬ d ∣ t`, then `q ∣ d`. -/
theorem prime_dvd_of_dvd_mul_not_dvd {q d t : Nat} (hq : IsPrime q)
    (hd : d ∣ q * t) (hnd : ¬ d ∣ t) : q ∣ d := by
  have hg := hq.2 _ (Nat.gcd_dvd_left q d)
  rcases hg with h1 | h2
  · exfalso
    have hg' : Nat.gcd d q = 1 := by rwa [Nat.gcd_comm]
    exact hnd (gcd_dvd_mul_of_coprime hg' hd)
  · rw [← h2]
    exact Nat.gcd_dvd_right q d

/-- Single-prime Pocklington theorem with Bezout inverse witness. -/
theorem pocklington_1 {n a q R v inv : Nat}
    (hn : 2 ≤ n) (hq : IsPrime q)
    (hfact : n - 1 = q * R)
    (hsq : n < q * q)
    (hfermat : a ^ (n - 1) % n = 1)
    (hv : a ^ R % n = v) (hv_gt : 1 < v)
    (hinv : ((v - 1) * inv) % n = 1) :
    IsPrime n := by
  apply Classical.byContradiction
  intro hnp
  obtain ⟨r, hrp, hrn, hrsq⟩ := exists_prime_dvd_le_sqrt hn hnp
  have hr2 : 2 ≤ r := hrp.1
  have hr_nd_a : ¬ r ∣ a := by
    intro hda
    obtain ⟨k, hk⟩ := hda
    have hpow0 : a ^ (n - 1) % r = 0 := by
      have : n - 1 = (n - 1 - 1) + 1 := by omega
      rw [this, Nat.pow_succ, hk, Nat.mul_comm r k, ← Nat.mul_assoc]
      exact Nat.mul_mod_left _ _ |>.trans (by simp [Nat.mul_assoc, Nat.mul_mod_right])
    have h1 : a ^ (n - 1) % r = 1 := by
      rw [← pow_mod_dvd hrn, hfermat, Nat.mod_eq_of_lt (by omega)]
    omega
  obtain ⟨d, hdpos, hd_pow, hd_dvd⟩ := exists_order hrp hr_nd_a
  have hd_n1 : d ∣ n - 1 := hd_dvd (n - 1) (by rw [← pow_mod_dvd hrn, hfermat, Nat.mod_eq_of_lt (by omega)])
  have hd_r1 : d ∣ r - 1 := hd_dvd (r - 1) (fermat_little hrp hr_nd_a)
  have hd_not_R : ¬ d ∣ R := by
    intro hdR
    obtain ⟨m, hm⟩ := hdR
    have hpow_m : ∀ k, a ^ (d * k) % r = 1 := by
      intro k
      induction k with
      | zero => simp [Nat.mod_eq_of_lt (by omega : 1 < r)]
      | succ k ihk =>
        rw [Nat.mul_succ, Nat.pow_add, Nat.mul_mod, ihk, hd_pow]
        simp [Nat.mod_eq_of_lt (by omega : 1 < r)]
    have haR : a ^ R % r = 1 := by rw [hm]; exact hpow_m m
    have hvr : v % r = 1 := by rw [← hv, pow_mod_dvd hrn, haR]
    have hr_v1 : r ∣ v - 1 := by
      have hdiv := Nat.div_add_mod v r
      rw [hvr] at hdiv
      exact ⟨v / r, by omega⟩
    have hg : Nat.gcd (v - 1) n = 1 := gcd_eq_one_of_mul_mod_one hinv
    have hr1 : r ∣ 1 := by
      rw [← hg]
      exact Nat.dvd_gcd hr_v1 hrn
    have := Nat.le_of_dvd (by decide) hr1
    omega
  rw [hfact] at hd_n1
  have hqd : q ∣ d := prime_dvd_of_dvd_mul_not_dvd hq hd_n1 hd_not_R
  have hq_le_d : q ≤ d := Nat.le_of_dvd hdpos hqd
  have hd_le_r1 : d ≤ r - 1 := Nat.le_of_dvd (by omega) hd_r1
  have hq_lt_r : q < r := by omega
  have hqq_lt_rr : q * q < r * r := by
    calc q * q < r * q := Nat.mul_lt_mul_of_pos_right hq_lt_r (by have := hq.1; omega)
      _ < r * r := Nat.mul_lt_mul_of_pos_left hq_lt_r (by omega)
  omega

/-- Two-prime Pocklington theorem with Bezout inverse witnesses. -/
theorem pocklington_2 {n a q1 q2 R v1 inv1 v2 inv2 : Nat}
    (hn : 2 ≤ n) (hq1 : IsPrime q1) (hq2 : IsPrime q2) (hne : q1 ≠ q2)
    (hfact : n - 1 = q1 * q2 * R)
    (hsq : n < (q1 * q2) * (q1 * q2))
    (hfermat : a ^ (n - 1) % n = 1)
    (hv1 : a ^ (q2 * R) % n = v1) (hv1_gt : 1 < v1) (hinv1 : ((v1 - 1) * inv1) % n = 1)
    (hv2 : a ^ (q1 * R) % n = v2) (hv2_gt : 1 < v2) (hinv2 : ((v2 - 1) * inv2) % n = 1) :
    IsPrime n := by
  apply Classical.byContradiction
  intro hnp
  obtain ⟨r, hrp, hrn, hrsq⟩ := exists_prime_dvd_le_sqrt hn hnp
  have hr2 : 2 ≤ r := hrp.1
  have hr_nd_a : ¬ r ∣ a := by
    intro hda
    obtain ⟨k, hk⟩ := hda
    have hpow0 : a ^ (n - 1) % r = 0 := by
      have : n - 1 = (n - 1 - 1) + 1 := by omega
      rw [this, Nat.pow_succ, hk, Nat.mul_comm r k, ← Nat.mul_assoc]
      exact Nat.mul_mod_left _ _ |>.trans (by simp [Nat.mul_assoc, Nat.mul_mod_right])
    have h1 : a ^ (n - 1) % r = 1 := by
      rw [← pow_mod_dvd hrn, hfermat, Nat.mod_eq_of_lt (by omega)]
    omega
  obtain ⟨d, hdpos, hd_pow, hd_dvd⟩ := exists_order hrp hr_nd_a
  have hd_n1 : d ∣ n - 1 := hd_dvd (n - 1) (by rw [← pow_mod_dvd hrn, hfermat, Nat.mod_eq_of_lt (by omega)])
  have hd_r1 : d ∣ r - 1 := hd_dvd (r - 1) (fermat_little hrp hr_nd_a)
  have not_dvd_exp : ∀ e v inv, a ^ e % n = v → 1 < v → ((v - 1) * inv) % n = 1 → ¬ d ∣ e := by
    intro e v inv hve hvgt hinv_e hde
    obtain ⟨m, hm⟩ := hde
    have hpow_m : ∀ k, a ^ (d * k) % r = 1 := by
      intro k
      induction k with
      | zero => simp [Nat.mod_eq_of_lt (by omega : 1 < r)]
      | succ k ihk =>
        rw [Nat.mul_succ, Nat.pow_add, Nat.mul_mod, ihk, hd_pow]
        simp [Nat.mod_eq_of_lt (by omega : 1 < r)]
    have hae : a ^ e % r = 1 := by rw [hm]; exact hpow_m m
    have hvr : v % r = 1 := by rw [← hve, pow_mod_dvd hrn, hae]
    have hr_v1 : r ∣ v - 1 := by
      have hdiv := Nat.div_add_mod v r
      rw [hvr] at hdiv
      exact ⟨v / r, by omega⟩
    have hg : Nat.gcd (v - 1) n = 1 := gcd_eq_one_of_mul_mod_one hinv_e
    have hr1 : r ∣ 1 := by
      rw [← hg]
      exact Nat.dvd_gcd hr_v1 hrn
    have := Nat.le_of_dvd (by decide) hr1
    omega
  have hnd1 : ¬ d ∣ q2 * R := not_dvd_exp _ v1 inv1 hv1 hv1_gt hinv1
  have hnd2 : ¬ d ∣ q1 * R := not_dvd_exp _ v2 inv2 hv2 hv2_gt hinv2
  have hq1d : q1 ∣ d := prime_dvd_of_dvd_mul_not_dvd hq1 (by rw [Nat.mul_assoc] at hfact; rwa [← hfact]) hnd1
  have hq2d : q2 ∣ d := prime_dvd_of_dvd_mul_not_dvd hq2 (by
    have : n - 1 = q2 * (q1 * R) := by rw [hfact, Nat.mul_comm q1 q2, Nat.mul_assoc]
    rwa [← this]) hnd2
  have hFd : q1 * q2 ∣ d := IsPrime.mul_dvd_of_dvd_of_ne hq1 hq2 hne hq1d hq2d
  have hF_le_d : q1 * q2 ≤ d := Nat.le_of_dvd hdpos hFd
  have hd_le_r1 : d ≤ r - 1 := Nat.le_of_dvd (by omega) hd_r1
  have hF_lt_r : q1 * q2 < r := by omega
  have hF_pos : 0 < q1 * q2 := Nat.mul_pos (by have := hq1.1; omega) (by have := hq2.1; omega)
  have hFF_lt_rr : (q1 * q2) * (q1 * q2) < r * r := by
    calc (q1 * q2) * (q1 * q2) < r * (q1 * q2) := Nat.mul_lt_mul_of_pos_right hF_lt_r hF_pos
      _ < r * r := Nat.mul_lt_mul_of_pos_left hF_lt_r (by omega)
  omega

/-- Structural-recursive trial division check: returns `true` iff no `d` with `lo ≤ d < lo + steps` divides `n`. -/
def noDivisorFrom (n lo : Nat) : Nat → Bool
  | 0 => true
  | steps + 1 => (n % lo != 0) && noDivisorFrom n (lo + 1) steps

theorem noDivisorFrom_sound (n lo steps : Nat) (h : noDivisorFrom n lo steps = true) :
    ∀ d, lo ≤ d → d < lo + steps → ¬ d ∣ n := by
  induction steps generalizing lo with
  | zero =>
    intro d h1 h2
    omega
  | succ steps ih =>
    simp only [noDivisorFrom, Bool.and_eq_true, bne_iff_ne, ne_eq] at h
    intro d h1 h2 hd
    by_cases hdeq : d = lo
    · rw [hdeq] at hd
      exact h.1 (Nat.mod_eq_zero_of_dvd hd)
    · exact ih (lo + 1) h.2 d (by omega) (by omega) hd

theorem isPrime_of_trial (n bound : Nat) (hn : 2 ≤ n) (hb : n < bound * bound)
    (hcheck : noDivisorFrom n 2 (bound - 2) = true) : IsPrime n := by
  apply Classical.byContradiction
  intro hnp
  obtain ⟨r, hrp, hrn, hrsq⟩ := exists_prime_dvd_le_sqrt hn hnp
  have hr2 : 2 ≤ r := hrp.1
  have hr_lt : r < bound := by
    apply Classical.byContradiction
    intro hge
    have : bound * bound ≤ r * r := Nat.mul_le_mul (by omega) (by omega)
    omega
  have := noDivisorFrom_sound n 2 (bound - 2) hcheck r hr2 (by omega)
  exact this hrn

/-- Fast structural bit-length bound checker: avoids constructing `2 ^ fuel` in kernel. -/
def bitLenLe (n : Nat) : Nat → Bool
  | 0 => n == 0
  | k + 1 => bitLenLe (n / 2) k

theorem lt_two_pow_of_bitLenLe (n k : Nat) (h : bitLenLe n k = true) : n < 2 ^ k := by
  induction k generalizing n with
  | zero =>
    simp only [bitLenLe, beq_iff_eq] at h
    simp [h]
  | succ k ih =>
    simp only [bitLenLe] at h
    have := ih (n / 2) h
    rw [Nat.pow_succ]
    omega

-- Four small leaf primes proved by kernel trial division (max 303 steps)
private theorem prime_661 : IsPrime 661 :=
  isPrime_of_trial 661 26 (by decide) (by decide) (by decide)

private theorem prime_853 : IsPrime 853 :=
  isPrime_of_trial 853 30 (by decide) (by decide) (by decide)

private theorem prime_1637 : IsPrime 1637 :=
  isPrime_of_trial 1637 41 (by decide) (by decide) (by decide)

set_option maxRecDepth 2048 in
private theorem prime_93001 : IsPrime 93001 :=
  isPrime_of_trial 93001 305 (by decide) (by decide) (by decide)

-- Helper to lift `powModFuel` decision to `a ^ e % n = v` without evaluating `a ^ e` or `2 ^ fuel`
private theorem pow_mod_by_fuel {a e n v fuel : Nat}
    (hfuel : bitLenLe e fuel = true) (hcheck : powModFuel a e n 1 fuel = v) :
    a ^ e % n = v := by
  have heq := powModFuel_eq a e n 1 fuel (lt_two_pow_of_bitLenLe e fuel hfuel)
  rw [Nat.one_mul] at heq
  rw [← heq, hcheck]

-- Fuel-parameterized wrappers so concrete big exponents never trigger Lean's `^` threshold warning.
private theorem pocklington_1_fuel {n a q R v inv f1 f2 : Nat}
    (hn : 2 ≤ n) (hq : IsPrime q) (hfact : n - 1 = q * R) (hsq : n < q * q)
    (hf1 : bitLenLe (n - 1) f1 = true) (hc1 : powModFuel a (n - 1) n 1 f1 = 1)
    (hf2 : bitLenLe R f2 = true) (hc2 : powModFuel a R n 1 f2 = v)
    (hv_gt : 1 < v) (hinv : ((v - 1) * inv) % n = 1) : IsPrime n :=
  pocklington_1 hn hq hfact hsq
    (pow_mod_by_fuel hf1 hc1) (pow_mod_by_fuel hf2 hc2) hv_gt hinv

private theorem pocklington_2_fuel {n a q1 q2 R v1 inv1 v2 inv2 f1 f2 f3 : Nat}
    (hn : 2 ≤ n) (hq1 : IsPrime q1) (hq2 : IsPrime q2) (hne : q1 ≠ q2)
    (hfact : n - 1 = q1 * q2 * R) (hsq : n < (q1 * q2) * (q1 * q2))
    (hf1 : bitLenLe (n - 1) f1 = true) (hc1 : powModFuel a (n - 1) n 1 f1 = 1)
    (hf2 : bitLenLe (q2 * R) f2 = true) (hc2 : powModFuel a (q2 * R) n 1 f2 = v1)
    (hv1_gt : 1 < v1) (hinv1 : ((v1 - 1) * inv1) % n = 1)
    (hf3 : bitLenLe (q1 * R) f3 = true) (hc3 : powModFuel a (q1 * R) n 1 f3 = v2)
    (hv2_gt : 1 < v2) (hinv2 : ((v2 - 1) * inv2) % n = 1) : IsPrime n :=
  pocklington_2 hn hq1 hq2 hne hfact hsq
    (pow_mod_by_fuel hf1 hc1)
    (pow_mod_by_fuel hf2 hc2) hv1_gt hinv1
    (pow_mod_by_fuel hf3 hc3) hv2_gt hinv2

-- Chain of 7 Pocklington certificate nodes (all witness `a = 2`)
set_option maxRecDepth 2048 in
private theorem prime_639533339 : IsPrime 639533339 :=
  pocklington_2_fuel (a := 2) (q1 := 1637) (q2 := 853) (R := 458)
    (v1 := 248876995) (inv1 := 296391531) (v2 := 256057581) (inv2 := 303978671)
    (f1 := 30) (f2 := 20) (f3 := 20)
    (by decide) prime_1637 prime_853 (by decide) (by decide) (by decide)
    (by decide) (by decide)
    (by decide) (by decide) (by decide) (by decide)
    (by decide) (by decide) (by decide) (by decide)

set_option maxRecDepth 2048 in
private theorem prime_65865678001877903 : IsPrime 65865678001877903 :=
  pocklington_1_fuel (a := 2) (q := 639533339) (R := 102990218)
    (v := 8595199928015311) (inv := 39033286818209505)
    (f1 := 57) (f2 := 28)
    (by decide) prime_639533339 (by decide) (by decide)
    (by decide) (by decide)
    (by decide) (by decide) (by decide) (by decide)

set_option maxRecDepth 2048 in
private theorem prime_13818364434197438864469338081 : IsPrime 13818364434197438864469338081 :=
  pocklington_1_fuel (a := 2) (q := 65865678001877903) (R := 209796131360)
    (v := 7935281130018080704632618576) (inv := 12281824895882260584345986666)
    (f1 := 95) (f2 := 39)
    (by decide) prime_65865678001877903 (by decide) (by decide)
    (by decide) (by decide)
    (by decide) (by decide) (by decide) (by decide)

set_option maxRecDepth 2048 in
private theorem prime_12048837557 : IsPrime 12048837557 :=
  pocklington_2_fuel (a := 2) (q1 := 93001) (q2 := 661) (R := 196)
    (v1 := 4746995210) (inv1 := 10304344409) (v2 := 8877273464) (inv2 := 1826643224)
    (f1 := 35) (f2 := 18) (f3 := 26)
    (by decide) prime_93001 prime_661 (by decide) (by decide) (by decide)
    (by decide) (by decide)
    (by decide) (by decide) (by decide) (by decide)
    (by decide) (by decide) (by decide) (by decide)

set_option maxRecDepth 2048 in
private theorem prime_5156902474397 : IsPrime 5156902474397 :=
  pocklington_1_fuel (a := 2) (q := 12048837557) (R := 428)
    (v := 4746712836098) (inv := 5089286551700)
    (f1 := 44) (f2 := 10)
    (by decide) prime_12048837557 (by decide) (by decide)
    (by decide) (by decide)
    (by decide) (by decide) (by decide) (by decide)

set_option maxRecDepth 2048 in
private theorem prime_1670836401704629 : IsPrime 1670836401704629 :=
  pocklington_1_fuel (a := 2) (q := 5156902474397) (R := 324)
    (v := 11046204280772) (inv := 735766788910399)
    (f1 := 52) (f2 := 10)
    (by decide) prime_5156902474397 (by decide) (by decide)
    (by decide) (by decide)
    (by decide) (by decide) (by decide) (by decide)

set_option maxRecDepth 2048 in
/-- Machine-checked, axiom-free primality proof for BN254 scalar field modulus `p`. -/
theorem p_prime : IsPrime p :=
  pocklington_2_fuel (a := 2)
    (q1 := 13818364434197438864469338081) (q2 := 1670836401704629)
    (R := 948026174865265269726259848413184)
    (v1 := 18810536960267738281623319138564098156538132287104634306360290224932305588168)
    (inv1 := 18830771696733986827343121108258373716716634563029220880262390084180817631389)
    (v2 := 15379204794002667769298530452756604474647348591674452342013272253614090326003)
    (inv2 := 86052601511993865195709936845511121156384965108811623497653747272590813794)
    (f1 := 255) (f2 := 162) (f3 := 205)
    (by decide) prime_13818364434197438864469338081 prime_1670836401704629
    (by decide) (by decide) (by decide)
    (by decide) (by decide)
    (by decide) (by decide) (by decide) (by decide)
    (by decide) (by decide) (by decide) (by decide)

end Primality

/-- Re-export BN254 scalar field primality proof. -/
theorem p_prime : Primality.IsPrime p := Primality.p_prime

namespace Fp

/-- `Fp` is an integral domain: `a * b = 0 → a = 0 ∨ b = 0`. -/
theorem mul_eq_zero {a b : Fp} (h : a * b = 0) : a = 0 ∨ b = 0 := by
  have hv : (a.val * b.val) % p = 0 := by
    have := congrArg ZMod.val h
    simpa using this
  have hd : p ∣ a.val * b.val := Nat.dvd_of_mod_eq_zero hv
  rcases Primality.IsPrime.dvd_mul p_prime hd with ha | hb
  · left
    apply ZMod.ext
    rw [zero_val]
    have hmod := Nat.mod_eq_zero_of_dvd ha
    rwa [Nat.mod_eq_of_lt a.isLt] at hmod
  · right
    apply ZMod.ext
    rw [zero_val]
    have hmod := Nat.mod_eq_zero_of_dvd hb
    rwa [Nat.mod_eq_of_lt b.isLt] at hmod

set_option maxRecDepth 2048 in
/-- Multiplicative inverse in `Fp` via Fermat's Little Theorem: `a^(p-2) mod p`. -/
def inv (a : Fp) : Fp :=
  ⟨Primality.powModFuel a.val (p - 2) p 1 255, by
    have hfuel : p - 2 < 2 ^ 255 := Primality.lt_two_pow_of_bitLenLe (p - 2) 255 (by decide)
    rw [Primality.powModFuel_eq a.val (p - 2) p 1 255 hfuel]
    exact Nat.mod_lt _ p_pos⟩

set_option maxRecDepth 2048 in
theorem mul_inv_cancel {a : Fp} (ha : a ≠ 0) : a * a.inv = 1 := by
  have hnd : ¬ p ∣ a.val := by
    intro hd
    have h0 : a.val % p = 0 := Nat.mod_eq_zero_of_dvd hd
    rw [Nat.mod_eq_of_lt a.isLt] at h0
    apply ha
    exact ZMod.ext h0
  apply ZMod.ext
  have hfuel : p - 2 < 2 ^ 255 := Primality.lt_two_pow_of_bitLenLe (p - 2) 255 (by decide)
  simp only [mul_val, inv, one_val]
  rw [Primality.powModFuel_eq a.val (p - 2) p 1 255 hfuel, Nat.one_mul]
  rw [Nat.mul_mod, Nat.mod_mod, ← Nat.mul_mod]
  have hp_eq : a.val * a.val ^ (p - 2) = a.val ^ (p - 1) := by
    have : p - 1 = (p - 2) + 1 := by decide
    rw [this, Nat.pow_succ, Nat.mul_comm]
  rw [hp_eq]
  exact Primality.fermat_little p_prime hnd

theorem inv_mul_cancel {a : Fp} (ha : a ≠ 0) : a.inv * a = 1 := by
  rw [mul_comm, mul_inv_cancel ha]

set_option maxRecDepth 2048 in
@[simp] theorem inv_zero : (0 : Fp).inv = 0 := by
  apply ZMod.ext
  simp [inv]
  have hfuel : p - 2 < 2 ^ 255 := Primality.lt_two_pow_of_bitLenLe (p - 2) 255 (by decide)
  rw [Primality.powModFuel_eq 0 (p - 2) p 1 255 hfuel, Nat.one_mul]
  rw [Nat.zero_pow (by decide : 0 < p - 2), Nat.zero_mod]

end Fp

/-! ## Canonical 32-Byte Big-Endian Encoding & Decoding (`< p`) -/

/-- Fixed 32-byte array matching EIP-197 and Solana `alt_bn128` big-endian byte order. -/
abbrev Bytes32 := Fin 32 → UInt8

/-- Big-endian base-256 interpretation of the first `n` bytes of a byte slice. -/
def bytesToNatBEFuel : Nat → (Nat → UInt8) → Nat
  | 0, _ => 0
  | n + 1, f => bytesToNatBEFuel n f * 256 + (f n).toNat

/-- Big-endian base-256 integer value of a `Bytes32` buffer. -/
def bytesToNatBE (bs : Bytes32) : Nat :=
  bytesToNatBEFuel 32 (fun i => if h : i < 32 then bs ⟨i, h⟩ else 0)

/-- Extract byte `i` (0 = MSB, 31 = LSB) of a natural number in 32-byte big-endian order. -/
def natByteBE (n : Nat) (i : Nat) : UInt8 :=
  UInt8.ofNat ((n / 256 ^ (31 - i)) % 256)

/-- Encode a field element `x ∈ Fp` into its canonical 32-byte big-endian representation. -/
def encodeCanonical (x : Fp) : Bytes32 :=
  fun i => natByteBE x.val i.val

/-- Decode a 32-byte big-endian buffer into `Fp`, rejecting any non-canonical value `≥ p`. -/
def decodeCanonical (bs : Bytes32) : Option Fp :=
  let n := bytesToNatBE bs
  if h : n < p then some ⟨n, h⟩ else none

theorem p_lt_pow256 : p < 256 ^ 32 := by decide

theorem bytesToNatBEFuel_lt (n : Nat) (f : Nat → UInt8) :
    bytesToNatBEFuel n f < 256 ^ n := by
  induction n with
  | zero => simp [bytesToNatBEFuel]
  | succ n ih =>
    simp only [bytesToNatBEFuel, Nat.pow_succ]
    have hbyte : (f n).toNat < 256 := UInt8.toNat_lt_size (f n)
    omega

theorem bytesToNatBEFuel_ext {n : Nat} {f g : Nat → UInt8}
    (h : ∀ i, i < n → f i = g i) :
    bytesToNatBEFuel n f = bytesToNatBEFuel n g := by
  induction n with
  | zero => rfl
  | succ n ih =>
    simp only [bytesToNatBEFuel]
    rw [ih (fun i hi => h i (Nat.lt_succ_of_lt hi)), h n (Nat.lt_succ_self n)]

theorem bytesToNatBEFuel_injective {n : Nat} {f g : Nat → UInt8}
    (h : bytesToNatBEFuel n f = bytesToNatBEFuel n g) :
    ∀ i, i < n → f i = g i := by
  induction n with
  | zero => intro i hi; omega
  | succ n ih =>
    simp only [bytesToNatBEFuel] at h
    have hf : (f n).toNat < 256 := UInt8.toNat_lt_size (f n)
    have hg : (g n).toNat < 256 := UInt8.toNat_lt_size (g n)
    have hlast : (f n).toNat = (g n).toNat := by omega
    have hrest : bytesToNatBEFuel n f = bytesToNatBEFuel n g := by omega
    intro i hi
    by_cases heq : i = n
    · subst heq
      exact UInt8.toNat.inj hlast
    · exact ih hrest i (by omega)

theorem bytesToNatBE_injective {a b : Bytes32} (h : bytesToNatBE a = bytesToNatBE b) :
    a = b := by
  funext i
  have := bytesToNatBEFuel_injective h i.val i.isLt
  simpa [i.isLt] using this

/-- Reconstruction of `x < 2^256` from its 32 big-endian bytes. -/
theorem bytesToNatBEFuel_natByteBE_lt {x : Nat} (hx : x < 256 ^ 32) :
    ∀ k, k ≤ 32 → bytesToNatBEFuel k (fun i => natByteBE x i) = x / 256 ^ (32 - k) := by
  intro k hk
  induction k with
  | zero =>
    simp [bytesToNatBEFuel]
    exact (Nat.div_eq_of_lt hx).symm
  | succ k ih =>
    change bytesToNatBEFuel k (fun i => natByteBE x i) * 256 + (natByteBE x k).toNat = x / 256 ^ (32 - (k + 1))
    rw [ih (by omega)]
    simp only [natByteBE]
    have hsub : 32 - k = (32 - (k + 1)) + 1 := by omega
    have hsub2 : 31 - k = 32 - (k + 1) := by omega
    have hpow_pos : 0 < 256 ^ (32 - (k + 1)) := Nat.pow_pos (by decide)
    have hdiv_step : x / 256 ^ (32 - k) = (x / 256 ^ (32 - (k + 1))) / 256 := by
      rw [hsub, Nat.pow_succ, Nat.div_div_eq_div_mul]
    rw [hdiv_step, hsub2]
    have htoNat : (UInt8.ofNat ((x / 256 ^ (32 - (k + 1))) % 256)).toNat =
        (x / 256 ^ (32 - (k + 1))) % 256 := by
      simp [UInt8.toNat_ofNat_of_lt (Nat.mod_lt _ (by decide : 0 < 256))]
    rw [htoNat]
    have := Nat.div_add_mod (x / 256 ^ (32 - (k + 1))) 256
    omega

theorem bytesToNatBE_encodeCanonical (x : Fp) :
    bytesToNatBE (encodeCanonical x) = x.val := by
  unfold bytesToNatBE encodeCanonical
  rw [bytesToNatBEFuel_ext (g := fun i => natByteBE x.val i) (fun i hi => by simp [hi])]
  rw [bytesToNatBEFuel_natByteBE_lt (Nat.lt_trans x.isLt p_lt_pow256) 32 (Nat.le_refl 32)]
  simp

theorem decodeCanonical_encodeCanonical (x : Fp) :
    decodeCanonical (encodeCanonical x) = some x := by
  unfold decodeCanonical
  rw [bytesToNatBE_encodeCanonical x]
  simp [x.isLt]

theorem decodeCanonical_rejects_ge_p {bs : Bytes32} (h : p ≤ bytesToNatBE bs) :
    decodeCanonical bs = none := by
  unfold decodeCanonical
  have hnot : ¬ bytesToNatBE bs < p := by omega
  simp [hnot]

/-! ## Boolean Constraints, Finite Sums & Bit-Decomposition Range Checks -/

/-- Standard R1CS boolean constraint: `b * (b - 1) = 0`. -/
def IsBool (b : Fp) : Prop :=
  b * (b - 1) = 0

theorem isBool_iff {b : Fp} : IsBool b ↔ b = 0 ∨ b = 1 := by
  constructor
  · intro h
    rcases Fp.mul_eq_zero h with hb0 | hb1
    · exact Or.inl hb0
    · exact Or.inr (Fp.sub_eq_zero.mp hb1)
  · rintro (rfl | rfl)
    · simp [IsBool, Fp.zero_mul]
    · simp [IsBool, Fp.sub_self, Fp.mul_zero]

theorem isBool_alt_iff {b : Fp} : b * (1 - b) = 0 ↔ b = 0 ∨ b = 1 := by
  constructor
  · intro h
    rcases Fp.mul_eq_zero h with hb0 | hb1
    · exact Or.inl hb0
    · exact Or.inr (Fp.sub_eq_zero.mp hb1).symm
  · rintro (rfl | rfl)
    · simp [Fp.zero_mul]
    · simp [Fp.sub_self, Fp.mul_zero]

theorem IsBool.val_le_one {b : Fp} (h : IsBool b) : b.val ≤ 1 := by
  rcases isBool_iff.mp h with rfl | rfl <;> simp

/-- Finite sum in `Fp` over `Fin n`. -/
def sumFin : {n : Nat} → (Fin n → Fp) → Fp
  | 0, _ => 0
  | _ + 1, f => sumFin (fun i => f i.castSucc) + f ⟨_, Nat.lt_succ_self _⟩

/-- Finite sum in `Nat` over `Fin n`. -/
def sumFinNat : {n : Nat} → (Fin n → Nat) → Nat
  | 0, _ => 0
  | _ + 1, f => sumFinNat (fun i => f i.castSucc) + f ⟨_, Nat.lt_succ_self _⟩

theorem sumFin_eq_ofNat_sumFinNat {n : Nat} (f : Fin n → Fp) :
    sumFin f = Fp.ofNat (sumFinNat (fun i => (f i).val)) := by
  induction n with
  | zero =>
    simp [sumFin, sumFinNat]
    rfl
  | succ n ih =>
    simp only [sumFin, sumFinNat]
    rw [ih (fun i => f i.castSucc), Fp.ofNat_add, Fp.ofNat_val_eq]

theorem sumFin_val_eq_sumFinNat {n : Nat} (f : Fin n → Fp)
    (hlt : sumFinNat (fun i => (f i).val) < p) :
    (sumFin f).val = sumFinNat (fun i => (f i).val) := by
  rw [sumFin_eq_ofNat_sumFinNat]
  exact Nat.mod_eq_of_lt hlt

theorem sumFin_congr {n : Nat} {f g : Fin n → Fp} (h : ∀ i, f i = g i) :
    sumFin f = sumFin g := by
  induction n with
  | zero => rfl
  | succ n ih =>
    simp only [sumFin]
    rw [ih (fun i => h i.castSucc), h _]

theorem sumFinNat_congr {n : Nat} {f g : Fin n → Nat} (h : ∀ i, f i = g i) :
    sumFinNat f = sumFinNat g := by
  induction n with
  | zero => rfl
  | succ n ih =>
    simp only [sumFinNat]
    rw [ih (fun i => h i.castSucc), h _]

theorem sumFin_add {n : Nat} (f g : Fin n → Fp) :
    sumFin (fun i => f i + g i) = sumFin f + sumFin g := by
  induction n with
  | zero => simp [sumFin, Fp.add_zero]
  | succ n ih =>
    simp only [sumFin]
    rw [ih (fun i => f i.castSucc) (fun i => g i.castSucc)]
    rw [Fp.add_assoc, Fp.add_assoc]
    congr 1
    rw [← Fp.add_assoc (sumFin _), Fp.add_comm (sumFin _) (f _), Fp.add_assoc]

theorem sumFinNat_le_mul {n B : Nat} (f : Fin n → Nat) (hf : ∀ i, f i ≤ B) :
    sumFinNat f ≤ n * B := by
  induction n with
  | zero => simp [sumFinNat]
  | succ n ih =>
    simp only [sumFinNat, Nat.succ_mul]
    exact Nat.add_le_add (ih (fun i => f i.castSucc) (fun i => hf i.castSucc)) (hf _)

theorem sumFinNat_lt_mul {n B : Nat} (f : Fin n → Nat) (hB : 0 < B) (hf : ∀ i, f i < B) :
    sumFinNat f ≤ n * (B - 1) := by
  apply sumFinNat_le_mul
  intro i
  have := hf i
  omega

theorem sumFin_zero {n : Nat} : sumFin (fun _ : Fin n => (0 : Fp)) = 0 := by
  induction n with
  | zero => rfl
  | succ n ih => simp [sumFin, ih, Fp.add_zero]

theorem sumFinNat_zero {n : Nat} : sumFinNat (fun _ : Fin n => 0) = 0 := by
  induction n with
  | zero => rfl
  | succ n ih => simp [sumFinNat, ih]

/-- Weighted sum `∑_{i=0}^{k-1} bits[i] * 2^i` in `Fp`. -/
def bitsToFp {k : Nat} (bits : Fin k → Fp) : Fp :=
  sumFin (fun i => bits i * Fp.ofNat (2 ^ i.val))

/-- Weighted sum `∑_{i=0}^{k-1} bits[i].val * 2^i` in `Nat`. -/
def bitsToNat {k : Nat} (bits : Fin k → Fp) : Nat :=
  sumFinNat (fun i => (bits i).val * 2 ^ i.val)

theorem bitsToNat_lt_pow {k : Nat} (bits : Fin k → Fp) (hb : ∀ i, IsBool (bits i)) :
    bitsToNat bits < 2 ^ k := by
  unfold bitsToNat
  induction k with
  | zero => simp [sumFinNat]
  | succ k ih =>
    simp only [sumFinNat, Nat.pow_succ]
    have hprev : sumFinNat (fun i : Fin k => (bits i.castSucc).val * 2 ^ i.castSucc.val) < 2 ^ k :=
      ih (fun i => bits i.castSucc) (fun i => hb i.castSucc)
    have hlast : (bits ⟨k, Nat.lt_succ_self k⟩).val ≤ 1 := (hb _).val_le_one
    have hmul : (bits ⟨k, Nat.lt_succ_self k⟩).val * 2 ^ k ≤ 2 ^ k := by
      calc (bits ⟨k, Nat.lt_succ_self k⟩).val * 2 ^ k
          ≤ 1 * 2 ^ k := Nat.mul_le_mul_right _ hlast
        _ = 2 ^ k := Nat.one_mul _
    omega

theorem bitsToFp_val_eq_bitsToNat {k : Nat} (bits : Fin k → Fp)
    (hk : 2 ^ k < p) (hb : ∀ i, IsBool (bits i)) :
    (bitsToFp bits).val = bitsToNat bits := by
  have heq : bitsToFp bits = Fp.ofNat (bitsToNat bits) := by
    unfold bitsToFp bitsToNat
    induction k with
    | zero => rfl
    | succ k ih =>
      simp only [sumFin, sumFinNat]
      have hprev : sumFin (fun i : Fin k => bits i.castSucc * Fp.ofNat (2 ^ i.castSucc.val)) =
          Fp.ofNat (sumFinNat (fun i : Fin k => (bits i.castSucc).val * 2 ^ i.castSucc.val)) :=
        ih (fun i => bits i.castSucc) (by
          have : 2 ^ k ≤ 2 ^ (k + 1) := by rw [Nat.pow_succ]; omega
          omega) (fun i => hb i.castSucc)
      rw [hprev, Fp.ofNat_add, Fp.ofNat_mul, Fp.ofNat_val_eq]
  rw [heq]
  exact Nat.mod_eq_of_lt (Nat.lt_trans (bitsToNat_lt_pow bits hb) hk)

/-- Extract the `k`-bit little-endian binary decomposition of `n` as `Fp` booleans. -/
def natToBits (k : Nat) (n : Nat) : Fin k → Fp :=
  fun i => Fp.ofNat ((n / 2 ^ i.val) % 2)

theorem natToBits_isBool (k n : Nat) (i : Fin k) : IsBool (natToBits k n i) := by
  unfold natToBits
  have hlt : (n / 2 ^ i.val) % 2 < 2 := Nat.mod_lt _ (by decide)
  match h : (n / 2 ^ i.val) % 2 with
  | 0 =>
    apply isBool_iff.mpr; left
    apply ZMod.ext; simp
  | 1 =>
    apply isBool_iff.mpr; right
    apply ZMod.ext; exact Fp.one_val.symm
  | m + 2 => omega

theorem bitsToNat_natToBits (k n : Nat) :
    bitsToNat (natToBits k n) = n % 2 ^ k := by
  unfold bitsToNat natToBits
  induction k with
  | zero => simp [sumFinNat, Nat.mod_one]
  | succ k ih =>
    simp only [sumFinNat]
    have hprev : sumFinNat (fun i : Fin k => (Fp.ofNat ((n / 2 ^ i.castSucc.val) % 2)).val * 2 ^ i.castSucc.val) = n % 2 ^ k :=
      ih
    rw [hprev]
    have hbit_lt : (n / 2 ^ k) % 2 < p := by
      have : (n / 2 ^ k) % 2 < 2 := Nat.mod_lt _ (by decide)
      have := p_gt_one
      omega
    have hval : (Fp.ofNat ((n / 2 ^ k) % 2)).val = (n / 2 ^ k) % 2 := Nat.mod_eq_of_lt hbit_lt
    rw [hval]
    have hpow_pos : 0 < 2 ^ k := Nat.pow_pos (by decide)
    have h1 : n % (2 ^ k * 2) = n % 2 ^ k + ((n / 2 ^ k) % 2) * 2 ^ k := by
      have hdiv := Nat.div_add_mod n (2 ^ k)
      have hdiv2 := Nat.div_add_mod (n / 2 ^ k) 2
      have hlt1 : n % 2 ^ k < 2 ^ k := Nat.mod_lt n hpow_pos
      have hlt2 : (n / 2 ^ k) % 2 < 2 := Nat.mod_lt _ (by decide)
      have hrepr : n = (2 ^ k * 2) * ((n / 2 ^ k) / 2) + (n % 2 ^ k + ((n / 2 ^ k) % 2) * 2 ^ k) := by
        calc n = 2 ^ k * (n / 2 ^ k) + n % 2 ^ k := hdiv.symm
          _ = 2 ^ k * (2 * ((n / 2 ^ k) / 2) + (n / 2 ^ k) % 2) + n % 2 ^ k := by
                congr 2; exact hdiv2.symm
          _ = (2 ^ k * 2) * ((n / 2 ^ k) / 2) + (n % 2 ^ k + ((n / 2 ^ k) % 2) * 2 ^ k) := by
                rw [Nat.mul_add, Nat.mul_assoc, Nat.mul_comm (2 ^ k) ((n / 2 ^ k) % 2)]
                omega
      have hbound : n % 2 ^ k + ((n / 2 ^ k) % 2) * 2 ^ k < 2 ^ k * 2 := by
        cases hc : (n / 2 ^ k) % 2 with
        | zero => simp; omega
        | succ c' =>
          have : c' = 0 := by omega
          subst this; simp; omega
      calc n % (2 ^ k * 2)
          = ((2 ^ k * 2) * ((n / 2 ^ k) / 2) + (n % 2 ^ k + ((n / 2 ^ k) % 2) * 2 ^ k)) % (2 ^ k * 2) := by rw [← hrepr]
        _ = (n % 2 ^ k + ((n / 2 ^ k) % 2) * 2 ^ k) % (2 ^ k * 2) := Nat.mul_add_mod _ _ _
        _ = n % 2 ^ k + ((n / 2 ^ k) % 2) * 2 ^ k := Nat.mod_eq_of_lt hbound
    rw [Nat.pow_succ, h1]

theorem bitsToFp_natToBits {k : Nat} (hk : 2 ^ k < p) {val : Fp} (hv : val.val < 2 ^ k) :
    bitsToFp (natToBits k val.val) = val := by
  apply ZMod.ext
  rw [bitsToFp_val_eq_bitsToNat _ hk (natToBits_isBool k val.val)]
  rw [bitsToNat_natToBits]
  exact Nat.mod_eq_of_lt hv

/-- 64-bit bit-decomposition range check gadget. -/
def RangeCheck64 (val : Fp) (bits : Fin 64 → Fp) : Prop :=
  (∀ i : Fin 64, IsBool (bits i)) ∧ val = bitsToFp bits

/-- 26-bit bit-decomposition range check gadget (for Merkle leaf indices, `D = 26`). -/
def RangeCheck26 (val : Fp) (bits : Fin 26 → Fp) : Prop :=
  (∀ i : Fin 26, IsBool (bits i)) ∧ val = bitsToFp bits

theorem pow26_lt_p : 2 ^ 26 < p := by decide

theorem rangeCheck64_sound {val : Fp} {bits : Fin 64 → Fp} (h : RangeCheck64 val bits) :
    val.val < 2 ^ 64 := by
  rw [h.2, bitsToFp_val_eq_bitsToNat bits pow64_lt_p h.1]
  exact bitsToNat_lt_pow bits h.1

theorem rangeCheck64_complete {val : Fp} (h : val.val < 2 ^ 64) :
    RangeCheck64 val (natToBits 64 val.val) :=
  ⟨natToBits_isBool 64 val.val, (bitsToFp_natToBits pow64_lt_p h).symm⟩

theorem rangeCheck26_sound {val : Fp} {bits : Fin 26 → Fp} (h : RangeCheck26 val bits) :
    val.val < 2 ^ 26 := by
  rw [h.2, bitsToFp_val_eq_bitsToNat bits pow26_lt_p h.1]
  exact bitsToNat_lt_pow bits h.1

theorem rangeCheck26_complete {val : Fp} (h : val.val < 2 ^ 26) :
    RangeCheck26 val (natToBits 26 val.val) :=
  ⟨natToBits_isBool 26 val.val, (bitsToFp_natToBits pow26_lt_p h).symm⟩

/-- Optional standardized power-of-2 denomination bucket predicate for shield/unshield boundaries. -/
def IsPowerOfTwoBucket (amt : Nat) : Prop :=
  ∃ e : Nat, e < 64 ∧ amt = 2 ^ e

end AnonRing
