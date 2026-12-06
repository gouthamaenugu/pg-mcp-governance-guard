/-
  PgMcpGuard.Proofs
  Machine-checked soundness theorems for the PostgreSQL 18 governance guard kernel.
  Pure core Lean 4 (zero Mathlib, zero external packages, zero sorry).
-/
import PgMcpGuard.Spec

namespace PgMcpGuard

/-! ## Capability Lattice Properties -/

theorem capLe_iff (a b : Capability) : capLe a b = true ↔ a ≤ b := by
  simp only [capLe, decide_eq_true_eq]
  rfl

theorem cap_le_refl (a : Capability) : a ≤ a :=
  Nat.le_refl _

theorem cap_le_trans {a b c : Capability} (hab : a ≤ b) (hbc : b ≤ c) : a ≤ c :=
  Nat.le_trans hab hbc

theorem cap_le_antisymm {a b : Capability} (hab : a ≤ b) (hba : b ≤ a) : a = b := by
  cases a <;> cases b <;> first | rfl | (exfalso; revert hab hba; decide)

theorem planOnly_le (c : Capability) : Capability.PlanOnly ≤ c := by
  cases c <;> decide

theorem capability_lattice_order :
    Capability.PlanOnly ≤ Capability.ReadOnly ∧
    Capability.ReadOnly ≤ Capability.ExplainAnalyze ∧
    Capability.ExplainAnalyze ≤ Capability.Admin := by
  decide

theorem minCap_le_left (a b : Capability) : minCap a b ≤ a := by
  unfold minCap
  cases h : capLe a b
  · have hNot : ¬ (a.rank ≤ b.rank) := by
      intro hle
      have : capLe a b = true := (capLe_iff a b).mpr hle
      rw [h] at this
      cases this
    exact Nat.le_of_lt (Nat.lt_of_not_ge hNot)
  · exact Nat.le_refl _

theorem minCap_le_right (a b : Capability) : minCap a b ≤ b := by
  unfold minCap
  cases h : capLe a b
  · exact Nat.le_refl _
  · exact (capLe_iff a b).mp h

theorem le_minCap_iff {x a b : Capability} : x ≤ minCap a b ↔ x ≤ a ∧ x ≤ b := by
  constructor
  · intro hx
    exact ⟨cap_le_trans hx (minCap_le_left a b), cap_le_trans hx (minCap_le_right a b)⟩
  · rintro ⟨hxa, hxb⟩
    unfold minCap
    cases capLe a b
    · exact hxb
    · exact hxa

theorem capLe_ceiling_bounds {c : Capability} {policy : PolicyConfig}
    (h : capLe c (capCeiling policy) = true) :
    c ≤ policy.callerCap ∧ c ≤ policy.toolCap ∧ c ≤ policy.policyCap := by
  have hle : c ≤ capCeiling policy := (capLe_iff c (capCeiling policy)).mp h
  unfold capCeiling at hle
  have h1 := (le_minCap_iff.mp hle).1
  have h2 := le_minCap_iff.mp (le_minCap_iff.mp hle).2
  exact ⟨h1, h2.1, h2.2⟩

/-! ## Sorting, Deduplication & Helper Lemmas -/

theorem mem_insertSortedStr {x a : String} {xs : List String} :
    a ∈ insertSortedStr x xs ↔ a = x ∨ a ∈ xs := by
  induction xs with
  | nil =>
    simp [insertSortedStr]
  | cons y ys ih =>
    simp only [insertSortedStr]
    split
    · rename_i hxy
      have heq : x = y := eq_of_beq hxy
      subst heq
      simp only [List.mem_cons]
      constructor
      · intro h; exact Or.inr h
      · intro h
        cases h with
        | inl hax => exact Or.inl hax
        | inr hay => exact hay
    · split
      · simp only [List.mem_cons]
      · simp only [List.mem_cons, ih]
        constructor
        · intro h
          cases h with
          | inl hay => exact Or.inr (Or.inl hay)
          | inr hrest =>
            cases hrest with
            | inl hax => exact Or.inl hax
            | inr hays => exact Or.inr (Or.inr hays)
        · intro h
          cases h with
          | inl hax => exact Or.inr (Or.inl hax)
          | inr hrest =>
            cases hrest with
            | inl hay => exact Or.inl hay
            | inr hays => exact Or.inr (Or.inr hays)

theorem mem_sortDedupStrings {a : String} {xs : List String} :
    a ∈ sortDedupStrings xs ↔ a ∈ xs := by
  induction xs with
  | nil => simp [sortDedupStrings]
  | cons x xs ih =>
    simp only [sortDedupStrings, mem_insertSortedStr, ih, List.mem_cons]

theorem relationDenyReasons_eq_nil_iff (callerRels catalogRels rs : List String) :
    relationDenyReasons callerRels catalogRels rs = [] ↔
      ∀ r ∈ rs, r ∈ callerRels ∧ r ∈ catalogRels := by
  induction rs with
  | nil =>
    simp [relationDenyReasons]
  | cons r rs ih =>
    simp only [relationDenyReasons, List.append_eq_nil_iff, List.mem_cons]
    constructor
    · rintro ⟨⟨hc1, hc2⟩, hrest⟩ x hx
      cases hx with
      | inl hxr =>
        subst hxr
        simp only [List.contains_iff_mem] at hc1 hc2
        exact ⟨by split at hc1 <;> simp_all, by split at hc2 <;> simp_all⟩
      | inr hxrs =>
        exact (ih.mp hrest) x hxrs
    · intro hAll
      have hr := hAll r (Or.inl rfl)
      refine ⟨⟨by simp [hr.1], by simp [hr.2]⟩, ih.mpr ?_⟩
      intro x hx
      exact hAll x (Or.inr hx)

theorem deny_of_collectDenyReasons_ne_nil {policy : PolicyConfig} {req : GuardRequest}
    (h : collectDenyReasons policy req ≠ []) :
    (authorize policy req).decision = .DENY ∧
    (authorize policy req).executionMode = .Denied ∧
    (authorize policy req).effectiveCap = none := by
  have hEmpty : (collectDenyReasons policy req).isEmpty = false := by
    cases hc : collectDenyReasons policy req with
    | nil => exact absurd hc h
    | cons _ _ => rfl
  simp [authorize, hEmpty, mkDeny]

/-! ## Valid Policy/Request Context & Characterization -/

structure ValidPolicyRequest (policy : PolicyConfig) (req : GuardRequest) : Prop where
  auth        : policy.principalAuthenticated = true
  notExpired  : policy.principalExpired = false
  notPriv     : policy.delegatedRoleIsPrivileged = false
  notPostgres : policy.delegatedRole ≠ "postgres"
  roleAllowed : policy.delegatedRole ∈ policy.allowedRoles
  principalOk : req.claimedPrincipal = "" ∨ req.claimedPrincipal = policy.sessionPrincipal
  toolOk      : req.claimedTool = "" ∨ req.claimedTool = policy.dispatchedTool
  toolAllowed : policy.dispatchedTool ∈ policy.allowedTools
  clusterCal  : req.clusterAlias ∈ policy.callerClusters
  clusterAll  : req.clusterAlias ∈ policy.allowedClusters
  revOk       : req.liveCatalogRevision = policy.catalogRevision
  parseOk     : req.parseStatus = .ok
  astOk       : req.unknownAstNodes = []
  effectsOk   : req.sideEffectFlags = []
  relsOk      : ∀ r ∈ req.referencedRelations, r ∈ policy.callerRelations ∧ r ∈ policy.catalogRelations

private theorem collectDenyReasons_eq_nil_implies (policy : PolicyConfig) (req : GuardRequest)
    (hNil : collectDenyReasons policy req = []) :
    ValidPolicyRequest policy req ∧ dispatchDenyReasons policy req = [] := by
  unfold collectDenyReasons at hNil
  repeat rw [List.append_eq_nil_iff] at hNil
  rcases hNil with ⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨h1, h2⟩, h3⟩, h4⟩, h5⟩, h6⟩, h7⟩, h8⟩, h9⟩, h10⟩, h11⟩, h12⟩, h13⟩, h14⟩, h15⟩, h16⟩
  have hAuth : policy.principalAuthenticated = true := by
    cases h : policy.principalAuthenticated <;> simp [h] at h1; rfl
  have hNotExp : policy.principalExpired = false := by
    cases h : policy.principalExpired <;> simp [h] at h2; rfl
  have hNotPriv : policy.delegatedRoleIsPrivileged = false := by
    cases h : policy.delegatedRoleIsPrivileged <;> simp [h] at h3; rfl
  have hNotPg : policy.delegatedRole ≠ "postgres" := by
    intro hEq; simp [hEq] at h4
  have hRoleMem : policy.delegatedRole ∈ policy.allowedRoles := by
    simp at h5; exact h5
  have hPrin : req.claimedPrincipal = "" ∨ req.claimedPrincipal = policy.sessionPrincipal := by
    cases h : (req.claimedPrincipal == "" || req.claimedPrincipal == policy.sessionPrincipal)
    · simp [h] at h6
    · simp only [Bool.or_eq_true, beq_iff_eq] at h; exact h
  have hToolMatch : req.claimedTool = "" ∨ req.claimedTool = policy.dispatchedTool := by
    cases h : (req.claimedTool == "" || req.claimedTool == policy.dispatchedTool)
    · simp [h] at h7
    · simp only [Bool.or_eq_true, beq_iff_eq] at h; exact h
  have hToolMem : policy.dispatchedTool ∈ policy.allowedTools := by
    simp at h8; exact h8
  have hClustCal : req.clusterAlias ∈ policy.callerClusters := by
    simp at h9; exact h9
  have hClustAll : req.clusterAlias ∈ policy.allowedClusters := by
    simp at h10; exact h10
  have hRev : req.liveCatalogRevision = policy.catalogRevision := by
    cases h : (req.liveCatalogRevision == policy.catalogRevision)
    · simp [h] at h11
    · exact eq_of_beq h
  have hParse : req.parseStatus = .ok := by
    cases h : req.parseStatus <;> simp [h] at h12; rfl
  have hAst : req.unknownAstNodes = [] := by
    cases h : req.unknownAstNodes
    · rfl
    · simp [h] at h13
  have hEff : req.sideEffectFlags = [] := by
    cases h : req.sideEffectFlags
    · rfl
    · simp [h] at h14
  have hRels : ∀ r ∈ req.referencedRelations, r ∈ policy.callerRelations ∧ r ∈ policy.catalogRelations :=
    (relationDenyReasons_eq_nil_iff policy.callerRelations policy.catalogRelations req.referencedRelations).mp h15
  exact ⟨{
    auth := hAuth
    notExpired := hNotExp
    notPriv := hNotPriv
    notPostgres := hNotPg
    roleAllowed := hRoleMem
    principalOk := hPrin
    toolOk := hToolMatch
    toolAllowed := hToolMem
    clusterCal := hClustCal
    clusterAll := hClustAll
    revOk := hRev
    parseOk := hParse
    astOk := hAst
    effectsOk := hEff
    relsOk := hRels
  }, h16⟩

private theorem collectDenyReasons_of_valid {policy : PolicyConfig} {req : GuardRequest}
    (hv : ValidPolicyRequest policy req) (hDisp : dispatchDenyReasons policy req = []) :
    collectDenyReasons policy req = [] := by
  unfold collectDenyReasons
  have hRels : relationDenyReasons policy.callerRelations policy.catalogRelations req.referencedRelations = [] :=
    (relationDenyReasons_eq_nil_iff _ _ _).mpr hv.relsOk
  have hPrinB : (req.claimedPrincipal == "" || req.claimedPrincipal == policy.sessionPrincipal) = true := by
    rcases hv.principalOk with h | h <;> simp [h]
  have hToolB : (req.claimedTool == "" || req.claimedTool == policy.dispatchedTool) = true := by
    rcases hv.toolOk with h | h <;> simp [h]
  have hNotPg : (policy.delegatedRole == "postgres") = false := by
    cases h : (policy.delegatedRole == "postgres")
    · rfl
    · exact absurd (eq_of_beq h) hv.notPostgres
  simp [hv.auth, hv.notExpired, hv.notPriv, hNotPg, hv.roleAllowed, hPrinB, hToolB,
    hv.toolAllowed, hv.clusterCal, hv.clusterAll, hv.revOk, hv.parseOk, hv.astOk, hv.effectsOk, hRels, hDisp]

/-! ## Required Theorem 1: Delegated Identity Containment -/

theorem delegated_identity_containment (policy : PolicyConfig) (req : GuardRequest)
    (hAllow : (authorize policy req).decision = .ALLOW) :
    policy.principalAuthenticated = true ∧
    policy.principalExpired = false ∧
    policy.delegatedRoleIsPrivileged = false ∧
    policy.delegatedRole ≠ "postgres" ∧
    policy.delegatedRole ∈ policy.allowedRoles ∧
    (req.claimedPrincipal = "" ∨ req.claimedPrincipal = policy.sessionPrincipal) ∧
    (req.claimedTool = "" ∨ req.claimedTool = policy.dispatchedTool) ∧
    policy.dispatchedTool ∈ policy.allowedTools ∧
    req.clusterAlias ∈ policy.callerClusters ∧
    req.clusterAlias ∈ policy.allowedClusters ∧
    req.liveCatalogRevision = policy.catalogRevision ∧
    (authorize policy req).delegatedRole = policy.delegatedRole ∧
    (∃ effCap, (authorize policy req).effectiveCap = some effCap ∧
      effCap ≤ policy.callerCap ∧
      effCap ≤ policy.toolCap ∧
      effCap ≤ policy.policyCap) ∧
    (∀ r ∈ req.referencedRelations, r ∈ policy.callerRelations ∧ r ∈ policy.catalogRelations) ∧
    (∀ r ∈ (authorize policy req).approvedRelations, r ∈ policy.callerRelations ∧ r ∈ policy.catalogRelations) := by
  have hReasonsNil : collectDenyReasons policy req = [] := by
    cases hC : collectDenyReasons policy req with
    | nil => rfl
    | cons _ _ =>
      have hNe : collectDenyReasons policy req ≠ [] := by simp [hC]
      have hDeny := (deny_of_collectDenyReasons_ne_nil hNe).1
      rw [hDeny] at hAllow
      cases hAllow
  have hEmpty : (collectDenyReasons policy req).isEmpty = true := by simp [hReasonsNil]
  have ⟨hv, _⟩ := collectDenyReasons_eq_nil_implies policy req hReasonsNil
  have hAuth := hAllow
  unfold authorize at hAuth
  simp only [hEmpty, ↓reduceIte] at hAuth
  cases hDisp : dispatchPlan policy req with
  | none =>
    simp [hDisp, mkDeny] at hAuth
  | some p =>
    rcases p with ⟨reqCap, mode⟩
    simp only [hDisp] at hAuth
    cases hCap : capLe reqCap (capCeiling policy) with
    | false =>
      simp [hCap, mkDeny] at hAuth
    | true =>
      have hBounds := capLe_ceiling_bounds hCap
      have hDec : authorize policy req =
          { decision := .ALLOW
            effectiveCap := some reqCap
            executionMode := mode
            delegatedRole := policy.delegatedRole
            reasonCode := "allowed"
            deniedReasons := []
            approvedRelations := sortDedupStrings req.referencedRelations } := by
        unfold authorize
        simp [hEmpty, hDisp, hCap]
      refine ⟨hv.auth, hv.notExpired, hv.notPriv, hv.notPostgres, hv.roleAllowed,
        hv.principalOk, hv.toolOk, hv.toolAllowed, hv.clusterCal, hv.clusterAll, hv.revOk, ?_, ?_, hv.relsOk, ?_⟩
      · simp [hDec]
      · refine ⟨reqCap, by simp [hDec], hBounds.1, hBounds.2.1, hBounds.2.2⟩
      · intro r hr
        rw [hDec] at hr
        exact hv.relsOk r (mem_sortDedupStrings.mp hr)

/-! ## Required Theorem 2: Read-Only Side-Effect Freedom -/

theorem read_only_side_effect_freedom (policy : PolicyConfig) (req : GuardRequest)
    (hUnsafe : req.stmtKind = .Mutating ∨ req.stmtKind = .Unknown ∨
      req.sideEffectFlags ≠ [] ∨ req.unknownAstNodes ≠ []) :
    (authorize policy req).decision = .DENY ∧
    (authorize policy req).executionMode = .Denied ∧
    (authorize policy req).effectiveCap = none := by
  apply deny_of_collectDenyReasons_ne_nil
  intro hNil
  have ⟨hv, hDisp⟩ := collectDenyReasons_eq_nil_implies policy req hNil
  rcases hUnsafe with hMut | hUnk | hFlags | hNodes
  · unfold dispatchDenyReasons at hDisp
    by_cases hTool1 : policy.dispatchedTool = "governed_read_query"
    · simp [hTool1, hMut] at hDisp
    · by_cases hTool2 : policy.dispatchedTool = "explain_query_plan"
      · simp [hTool2, hMut] at hDisp
      · simp [hTool1, hTool2] at hDisp
  · unfold dispatchDenyReasons at hDisp
    by_cases hTool1 : policy.dispatchedTool = "governed_read_query"
    · simp [hTool1, hUnk] at hDisp
    · by_cases hTool2 : policy.dispatchedTool = "explain_query_plan"
      · simp [hTool2, hUnk] at hDisp
      · simp [hTool1, hTool2] at hDisp
  · exact hFlags hv.effectsOk
  · exact hNodes hv.astOk

/-! ## Required Theorem 3: EXPLAIN vs EXPLAIN ANALYZE Separation -/

theorem explain_disallowed_options_deny (policy : PolicyConfig) (req : GuardRequest)
    (hExplain : req.stmtKind = .Explain)
    (hNoEmpty : req.explainOptions ≠ [])
    (hNoJson : req.explainOptions ≠ ["format=json"]) :
    (authorize policy req).decision = .DENY ∧
    (authorize policy req).executionMode = .Denied ∧
    (authorize policy req).effectiveCap = none := by
  apply deny_of_collectDenyReasons_ne_nil
  intro hNil
  have ⟨_, hDisp⟩ := collectDenyReasons_eq_nil_implies policy req hNil
  unfold dispatchDenyReasons at hDisp
  by_cases hTool1 : policy.dispatchedTool = "governed_read_query"
  · simp [hTool1, hExplain] at hDisp
  · by_cases hTool2 : policy.dispatchedTool = "explain_query_plan"
    · have hValidF : validExplainQueryOptions req.explainOptions = false := by
        unfold validExplainQueryOptions
        have hb1 : (req.explainOptions == []) = false :=
          Bool.eq_false_iff.mpr (fun h => hNoEmpty (eq_of_beq h))
        have hb2 : (req.explainOptions == ["format=json"]) = false :=
          Bool.eq_false_iff.mpr (fun h => hNoJson (eq_of_beq h))
        simp [hb1, hb2]
      simp [hTool2, hExplain, hValidF] at hDisp
      have hLeft := hDisp.1
      split at hLeft <;> simp at hLeft
    · simp [hTool1, hTool2] at hDisp

theorem explain_never_read_only_select (policy : PolicyConfig) (req : GuardRequest)
    (hExplain : req.stmtKind = .Explain) :
    (authorize policy req).executionMode ≠ .ReadOnlySelect := by
  unfold authorize
  by_cases hReasons : collectDenyReasons policy req = []
  · have hEmpty : (collectDenyReasons policy req).isEmpty = true := by simp [hReasons]
    simp only [hEmpty, ↓reduceIte]
    unfold dispatchPlan
    by_cases hTool1 : policy.dispatchedTool = "governed_read_query"
    · simp [hTool1, hExplain, mkDeny]
    · by_cases hTool2 : policy.dispatchedTool = "explain_query_plan"
      · simp only [hTool2, hExplain]
        cases validExplainQueryOptions req.explainOptions <;> simp [mkDeny]
        split <;> simp
      · simp [hTool1, hTool2, mkDeny]
  · have hEmpty : (collectDenyReasons policy req).isEmpty = false := by
      cases hc : collectDenyReasons policy req with
      | nil => exact absurd hc hReasons
      | cons _ _ => rfl
    simp [hEmpty, mkDeny]

theorem explain_read_tool_deny (policy : PolicyConfig) (req : GuardRequest)
    (hReadTool : policy.dispatchedTool = "governed_read_query")
    (hExplain : req.stmtKind = .Explain) :
    (authorize policy req).decision = .DENY ∧
    (authorize policy req).executionMode = .Denied ∧
    (authorize policy req).effectiveCap = none := by
  apply deny_of_collectDenyReasons_ne_nil
  intro hNil
  have ⟨_, hDisp⟩ := collectDenyReasons_eq_nil_implies policy req hNil
  simp [dispatchDenyReasons, hReadTool, hExplain] at hDisp

theorem valid_explain_plan_only_json (policy : PolicyConfig) (req : GuardRequest)
    (hv : ValidPolicyRequest policy req)
    (hPlanTool : policy.dispatchedTool = "explain_query_plan")
    (hExplain : req.stmtKind = .Explain)
    (hOpts : req.explainOptions = [] ∨ req.explainOptions = ["format=json"]) :
    (authorize policy req).decision = .ALLOW ∧
    (authorize policy req).executionMode = .PlanOnlyExplainJson ∧
    (authorize policy req).executionMode ≠ .ReadOnlySelect ∧
    (authorize policy req).effectiveCap = some .PlanOnly := by
  have hValidOpt : validExplainQueryOptions req.explainOptions = true := by
    unfold validExplainQueryOptions
    rcases hOpts with h | h <;> simp [h]
  have hCapOk : capLe .PlanOnly (capCeiling policy) = true :=
    (capLe_iff .PlanOnly (capCeiling policy)).mpr (planOnly_le _)
  have hDispNil : dispatchDenyReasons policy req = [] := by
    simp [dispatchDenyReasons, hPlanTool, hExplain, hValidOpt, hCapOk]
  have hReasonsNil : collectDenyReasons policy req = [] := collectDenyReasons_of_valid hv hDispNil
  have hEmpty : (collectDenyReasons policy req).isEmpty = true := by simp [hReasonsNil]
  have hPlan : dispatchPlan policy req = some (.PlanOnly, .PlanOnlyExplainJson) := by
    simp [dispatchPlan, hPlanTool, hExplain, hValidOpt]
  have hAuth : authorize policy req =
      { decision := .ALLOW
        effectiveCap := some .PlanOnly
        executionMode := .PlanOnlyExplainJson
        delegatedRole := policy.delegatedRole
        reasonCode := "allowed"
        deniedReasons := []
        approvedRelations := sortDedupStrings req.referencedRelations } := by
    unfold authorize
    simp [hEmpty, hPlan, hCapOk]
  rw [hAuth]
  exact ⟨rfl, rfl, (by intro hEq; cases hEq), rfl⟩

theorem explain_vs_explain_analyze_separation :
    (∀ policy req,
      req.stmtKind = .Explain →
      (req.explainOptions = ["analyze"] ∨
       req.explainOptions = ["analyze=true"] ∨
       req.explainOptions = ["analyze=false"] ∨
       (req.explainOptions ≠ [] ∧ req.explainOptions ≠ ["format=json"])) →
      (policy.callerCap = .PlanOnly ∨ policy.callerCap = .ReadOnly ∨ True) →
      (authorize policy req).decision = .DENY ∧
      (authorize policy req).executionMode = .Denied ∧
      (authorize policy req).effectiveCap = none) ∧
    (∀ policy req, req.stmtKind = .Explain → (authorize policy req).executionMode ≠ .ReadOnlySelect) ∧
    (∀ policy req, policy.dispatchedTool = "governed_read_query" → req.stmtKind = .Explain →
      (authorize policy req).decision = .DENY ∧ (authorize policy req).executionMode = .Denied) ∧
    (∀ policy req, ValidPolicyRequest policy req →
      policy.dispatchedTool = "explain_query_plan" →
      req.stmtKind = .Explain →
      (req.explainOptions = [] ∨ req.explainOptions = ["format=json"]) →
      (authorize policy req).decision = .ALLOW ∧
      (authorize policy req).executionMode = .PlanOnlyExplainJson ∧
      (authorize policy req).executionMode ≠ .ReadOnlySelect ∧
      (authorize policy req).effectiveCap = some .PlanOnly) := by
  refine ⟨?_, explain_never_read_only_select, ?_, valid_explain_plan_only_json⟩
  · intro policy req hExplain hBad _
    rcases hBad with hA | hAT | hAF | ⟨hNe1, hNe2⟩
    · exact explain_disallowed_options_deny policy req hExplain (by simp [hA]) (by simp [hA])
    · exact explain_disallowed_options_deny policy req hExplain (by simp [hAT]) (by simp [hAT])
    · exact explain_disallowed_options_deny policy req hExplain (by simp [hAF]) (by simp [hAF])
    · exact explain_disallowed_options_deny policy req hExplain hNe1 hNe2
  · intro policy req hRead hExp
    have h := explain_read_tool_deny policy req hRead hExp
    exact ⟨h.1, h.2.1⟩

/-! ## Required Theorem 4: Fail-Closed Default -/

theorem fail_closed_default (policy : PolicyConfig) (req : GuardRequest)
    (hFail :
      req.parseStatus = .empty ∨
      req.parseStatus = .parse_error ∨
      req.parseStatus = .multi_statement ∨
      req.unknownAstNodes ≠ [] ∨
      (req.claimedPrincipal ≠ "" ∧ req.claimedPrincipal ≠ policy.sessionPrincipal) ∨
      (req.claimedTool ≠ "" ∧ req.claimedTool ≠ policy.dispatchedTool) ∨
      req.liveCatalogRevision ≠ policy.catalogRevision ∨
      policy.principalExpired = true) :
    (authorize policy req).decision = .DENY ∧
    (authorize policy req).executionMode = .Denied ∧
    (authorize policy req).effectiveCap = none := by
  apply deny_of_collectDenyReasons_ne_nil
  intro hNil
  have ⟨hv, _⟩ := collectDenyReasons_eq_nil_implies policy req hNil
  rcases hFail with hEmp | hPE | hMS | hAst | ⟨hP1, hP2⟩ | ⟨hT1, hT2⟩ | hRev | hExp
  · rw [hv.parseOk] at hEmp; cases hEmp
  · rw [hv.parseOk] at hPE; cases hPE
  · rw [hv.parseOk] at hMS; cases hMS
  · exact hAst hv.astOk
  · rcases hv.principalOk with h | h
    · exact hP1 h
    · exact hP2 h
  · rcases hv.toolOk with h | h
    · exact hT1 h
    · exact hT2 h
  · exact hRev hv.revOk
  · rw [hv.notExpired] at hExp; cases hExp

/-! ## Required Theorem 5: Naive EXPLAIN Prefix Counterexample -/

def counterexampleSql : String :=
  "EXPLAIN (ANALYZE, BUFFERS) DELETE FROM orders"

def counterexamplePolicy : PolicyConfig :=
  { policyVersion := "v1"
    sessionPrincipal := "analyst_alice"
    principalAuthenticated := true
    principalExpired := false
    delegatedRole := "role_analyst_ro"
    delegatedRoleIsPrivileged := false
    callerCap := .ReadOnly
    callerClusters := ["primary"]
    callerRelations := ["app_public.orders"]
    toolCap := .PlanOnly
    dispatchedTool := "explain_query_plan"
    allowedTools := ["governed_read_query", "explain_query_plan"]
    policyCap := .ReadOnly
    allowedClusters := ["primary"]
    allowedRoles := ["role_analyst_ro"]
    catalogRelations := ["app_public.orders"]
    catalogRevision := "rev-001" }

def counterexampleRequest : GuardRequest :=
  { clusterAlias := "primary"
    claimedPrincipal := "analyst_alice"
    claimedTool := "explain_query_plan"
    liveCatalogRevision := "rev-001"
    parseStatus := .ok
    stmtKind := .Explain
    explainOptions := ["analyze", "buffers"]
    referencedRelations := ["app_public.orders"]
    sideEffectFlags := [.dml, .explain_analyze]
    unknownAstNodes := [] }

theorem naive_explain_prefix_counterexample :
    naiveExplainPrefix counterexampleSql = true ∧
    (authorize counterexamplePolicy counterexampleRequest).decision = .DENY ∧
    (authorize counterexamplePolicy counterexampleRequest).executionMode = .Denied ∧
    (∀ anyPolicy : PolicyConfig,
      (authorize anyPolicy counterexampleRequest).decision = .DENY ∧
      (authorize anyPolicy counterexampleRequest).executionMode = .Denied ∧
      (authorize anyPolicy counterexampleRequest).effectiveCap = none) := by
  have hNaive : naiveExplainPrefix counterexampleSql = true := by decide
  have hAny : ∀ anyPolicy : PolicyConfig,
      (authorize anyPolicy counterexampleRequest).decision = .DENY ∧
      (authorize anyPolicy counterexampleRequest).executionMode = .Denied ∧
      (authorize anyPolicy counterexampleRequest).effectiveCap = none := by
    intro anyPolicy
    exact read_only_side_effect_freedom anyPolicy counterexampleRequest
      (Or.inr (Or.inr (Or.inl (by decide))))
  have hConcrete := hAny counterexamplePolicy
  exact ⟨hNaive, hConcrete.1, hConcrete.2.1, hAny⟩

end PgMcpGuard
