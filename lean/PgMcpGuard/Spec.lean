/-
  PgMcpGuard.Spec
  Pure core Lean 4 formal specification of the PostgreSQL 18 SQL Capability &
  Governance Guard policy kernel (PLAN-M1 Section 2).
  Zero Mathlib, zero external packages, zero partial/unsafe/sorry.
-/

namespace PgMcpGuard

/-! ## Capability Lattice -/

inductive Capability where
  | PlanOnly
  | ReadOnly
  | ExplainAnalyze
  | Admin
  deriving DecidableEq, Repr, Inhabited

instance : BEq Capability := ⟨fun a b => decide (a = b)⟩

instance : LawfulBEq Capability where
  eq_of_beq h := of_decide_eq_true h
  rfl := decide_eq_true rfl

def Capability.rank : Capability → Nat
  | .PlanOnly       => 0
  | .ReadOnly       => 1
  | .ExplainAnalyze => 2
  | .Admin          => 3

def capLe (a b : Capability) : Bool :=
  decide (a.rank ≤ b.rank)

instance : LE Capability where
  le a b := a.rank ≤ b.rank

instance (a b : Capability) : Decidable (a ≤ b) :=
  inferInstanceAs (Decidable (a.rank ≤ b.rank))

def minCap (a b : Capability) : Capability :=
  if capLe a b then a else b

def Capability.toStr : Capability → String
  | .PlanOnly       => "PlanOnly"
  | .ReadOnly       => "ReadOnly"
  | .ExplainAnalyze => "ExplainAnalyze"
  | .Admin          => "Admin"

def Capability.ofString? : String → Option Capability
  | "PlanOnly" | "plan_only"             => some .PlanOnly
  | "ReadOnly" | "read_only"             => some .ReadOnly
  | "ExplainAnalyze" | "explain_analyze" => some .ExplainAnalyze
  | "Admin" | "admin"                    => some .Admin
  | _                                    => none

/-! ## Request & Decision Enumerations -/

inductive ParseStatus where
  | ok
  | empty
  | parse_error
  | multi_statement
  deriving DecidableEq, Repr, Inhabited

instance : BEq ParseStatus := ⟨fun a b => decide (a = b)⟩

instance : LawfulBEq ParseStatus where
  eq_of_beq h := of_decide_eq_true h
  rfl := decide_eq_true rfl

def ParseStatus.toStr : ParseStatus → String
  | .ok              => "ok"
  | .empty           => "empty"
  | .parse_error     => "parse_error"
  | .multi_statement => "multi_statement"

def ParseStatus.ofString? : String → Option ParseStatus
  | "ok"              => some .ok
  | "empty"           => some .empty
  | "parse_error"     => some .parse_error
  | "multi_statement" => some .multi_statement
  | _                 => none

inductive StmtKind where
  | Select
  | Explain
  | Mutating
  | Unknown
  deriving DecidableEq, Repr, Inhabited

instance : BEq StmtKind := ⟨fun a b => decide (a = b)⟩

instance : LawfulBEq StmtKind where
  eq_of_beq h := of_decide_eq_true h
  rfl := decide_eq_true rfl

def StmtKind.toStr : StmtKind → String
  | .Select   => "Select"
  | .Explain  => "Explain"
  | .Mutating => "Mutating"
  | .Unknown  => "Unknown"

def StmtKind.ofString? : String → Option StmtKind
  | "Select" | "select" | "SELECT"       => some .Select
  | "Explain" | "explain" | "EXPLAIN"    => some .Explain
  | "Mutating" | "mutating" | "MUTATING" => some .Mutating
  | "Unknown" | "unknown" | "UNKNOWN"    => some .Unknown
  | _                                    => none

inductive ExecutionMode where
  | Denied
  | PlanOnlyExplainJson
  | ReadOnlySelect
  deriving DecidableEq, Repr, Inhabited

instance : BEq ExecutionMode := ⟨fun a b => decide (a = b)⟩

instance : LawfulBEq ExecutionMode where
  eq_of_beq h := of_decide_eq_true h
  rfl := decide_eq_true rfl

def ExecutionMode.toStr : ExecutionMode → String
  | .Denied              => "Denied"
  | .PlanOnlyExplainJson => "PlanOnlyExplainJson"
  | .ReadOnlySelect      => "ReadOnlySelect"

inductive SideEffectFlag where
  | ddl
  | dml
  | copy
  | lock
  | set_reset_role
  | do_call
  | select_into
  | for_update_share
  | writable_cte
  | volatile_or_unvetted_fn
  | param_ref
  | unqualified_relation
  | unvetted_type_cast
  | unvetted_operator
  | explain_analyze
  | disallowed_explain_option
  | unapproved_catalog_object
  deriving DecidableEq, Repr, Inhabited

instance : BEq SideEffectFlag := ⟨fun a b => decide (a = b)⟩

instance : LawfulBEq SideEffectFlag where
  eq_of_beq h := of_decide_eq_true h
  rfl := decide_eq_true rfl

def SideEffectFlag.toStr : SideEffectFlag → String
  | .ddl                       => "ddl"
  | .dml                       => "dml"
  | .copy                      => "copy"
  | .lock                      => "lock"
  | .set_reset_role            => "set_reset_role"
  | .do_call                   => "do_call"
  | .select_into               => "select_into"
  | .for_update_share          => "for_update_share"
  | .writable_cte              => "writable_cte"
  | .volatile_or_unvetted_fn   => "volatile_or_unvetted_fn"
  | .param_ref                 => "param_ref"
  | .unqualified_relation      => "unqualified_relation"
  | .unvetted_type_cast        => "unvetted_type_cast"
  | .unvetted_operator         => "unvetted_operator"
  | .explain_analyze           => "explain_analyze"
  | .disallowed_explain_option => "disallowed_explain_option"
  | .unapproved_catalog_object => "unapproved_catalog_object"

def SideEffectFlag.ofString? : String → Option SideEffectFlag
  | "ddl"                       => some .ddl
  | "dml"                       => some .dml
  | "copy"                      => some .copy
  | "lock"                      => some .lock
  | "set_reset_role"            => some .set_reset_role
  | "do_call"                   => some .do_call
  | "select_into"               => some .select_into
  | "for_update_share"          => some .for_update_share
  | "writable_cte"              => some .writable_cte
  | "volatile_or_unvetted_fn"   => some .volatile_or_unvetted_fn
  | "param_ref"                 => some .param_ref
  | "unqualified_relation"      => some .unqualified_relation
  | "unvetted_type_cast"        => some .unvetted_type_cast
  | "unvetted_operator"         => some .unvetted_operator
  | "explain_analyze"           => some .explain_analyze
  | "disallowed_explain_option" => some .disallowed_explain_option
  | "unapproved_catalog_object" => some .unapproved_catalog_object
  | _                           => none

inductive Verdict where
  | ALLOW
  | DENY
  deriving DecidableEq, Repr, Inhabited

instance : BEq Verdict := ⟨fun a b => decide (a = b)⟩

instance : LawfulBEq Verdict where
  eq_of_beq h := of_decide_eq_true h
  rfl := decide_eq_true rfl

def Verdict.toStr : Verdict → String
  | .ALLOW => "ALLOW"
  | .DENY  => "DENY"

def Verdict.exitCode : Verdict → Nat
  | .ALLOW => 0
  | .DENY  => 1

/-! ## Policy Configuration, Request & Decision Structures -/

structure PolicyConfig where
  policyVersion             : String
  sessionPrincipal          : String
  principalAuthenticated    : Bool
  principalExpired          : Bool
  delegatedRole             : String
  delegatedRoleIsPrivileged : Bool
  callerCap                 : Capability
  callerClusters            : List String
  callerRelations           : List String
  toolCap                   : Capability
  dispatchedTool            : String
  allowedTools              : List String
  policyCap                 : Capability
  allowedClusters           : List String
  allowedRoles              : List String
  catalogRelations          : List String
  catalogRevision           : String
  deriving DecidableEq, Repr, Inhabited

structure GuardRequest where
  clusterAlias        : String
  claimedPrincipal    : String
  claimedTool         : String
  liveCatalogRevision : String
  parseStatus         : ParseStatus
  stmtKind            : StmtKind
  explainOptions      : List String
  referencedRelations : List String
  sideEffectFlags     : List SideEffectFlag
  unknownAstNodes     : List String
  deriving DecidableEq, Repr, Inhabited

structure GuardDecision where
  decision          : Verdict
  effectiveCap      : Option Capability
  executionMode     : ExecutionMode
  delegatedRole     : String
  reasonCode        : String
  deniedReasons     : List String
  approvedRelations : List String
  deriving DecidableEq, Repr, Inhabited

def effectiveCapToStr : Option Capability → String
  | some c => c.toStr
  | none   => "None"

/-! ## Deterministic Sorting & Deduplication -/

def insertSortedStr (x : String) : List String → List String
  | [] => [x]
  | y :: ys =>
    if x == y then y :: ys
    else if x < y then x :: y :: ys
    else y :: insertSortedStr x ys

def sortDedupStrings : List String → List String
  | [] => []
  | x :: xs => insertSortedStr x (sortDedupStrings xs)

/-! ## Authorization & Policy Kernel -/

def capCeiling (policy : PolicyConfig) : Capability :=
  minCap policy.callerCap (minCap policy.toolCap policy.policyCap)

def validExplainQueryOptions (opts : List String) : Bool :=
  opts == [] || opts == ["format=json"]

def dispatchPlan (policy : PolicyConfig) (req : GuardRequest) :
    Option (Capability × ExecutionMode) :=
  if policy.dispatchedTool == "governed_read_query" then
    if req.stmtKind == .Select && req.explainOptions == [] then
      some (.ReadOnly, .ReadOnlySelect)
    else
      none
  else if policy.dispatchedTool == "explain_query_plan" then
    if (req.stmtKind == .Select && req.explainOptions == []) ||
       (req.stmtKind == .Explain && validExplainQueryOptions req.explainOptions) then
      some (.PlanOnly, .PlanOnlyExplainJson)
    else
      none
  else
    none

def relationDenyReasons (callerRels catalogRels : List String) : List String → List String
  | [] => []
  | r :: rs =>
    let c1 := if callerRels.contains r then [] else ["relation_not_authorized:" ++ r]
    let c2 := if catalogRels.contains r then [] else ["relation_not_in_catalog:" ++ r]
    c1 ++ c2 ++ relationDenyReasons callerRels catalogRels rs

def dispatchDenyReasons (policy : PolicyConfig) (req : GuardRequest) : List String :=
  if policy.dispatchedTool == "governed_read_query" then
    (match req.stmtKind with
     | .Select   => if req.explainOptions == [] then [] else ["unexpected_explain_options_on_select"]
     | .Explain  => ["explain_disallowed_on_read_tool"]
     | .Mutating => ["mutating_statement_disallowed"]
     | .Unknown  => ["unknown_statement_kind"]) ++
    (if capLe .ReadOnly (capCeiling policy) then [] else ["insufficient_capability"])
  else if policy.dispatchedTool == "explain_query_plan" then
    (match req.stmtKind with
     | .Select   => if req.explainOptions == [] then [] else ["unexpected_explain_options_on_select"]
     | .Explain  =>
       if validExplainQueryOptions req.explainOptions then []
       else if req.explainOptions.any (fun o => o == "analyze" || o == "analyze=true" || o == "analyze=false") then
         ["explain_analyze_disallowed"]
       else
         ["disallowed_explain_option"]
     | .Mutating => ["mutating_statement_disallowed"]
     | .Unknown  => ["unknown_statement_kind"]) ++
    (if capLe .PlanOnly (capCeiling policy) then [] else ["insufficient_capability"])
  else
    ["unsupported_dispatched_tool"]

def collectDenyReasons (policy : PolicyConfig) (req : GuardRequest) : List String :=
  (if policy.principalAuthenticated then [] else ["principal_unauthenticated"]) ++
  (if policy.principalExpired then ["principal_expired"] else []) ++
  (if policy.delegatedRoleIsPrivileged then ["privileged_role_denied"] else []) ++
  (if policy.delegatedRole == "postgres" then ["superuser_role_denied"] else []) ++
  (if policy.allowedRoles.contains policy.delegatedRole then [] else ["role_not_allowed"]) ++
  (if req.claimedPrincipal == "" || req.claimedPrincipal == policy.sessionPrincipal then [] else ["principal_mismatch"]) ++
  (if req.claimedTool == "" || req.claimedTool == policy.dispatchedTool then [] else ["tool_mismatch"]) ++
  (if policy.allowedTools.contains policy.dispatchedTool then [] else ["tool_not_allowed"]) ++
  (if policy.callerClusters.contains req.clusterAlias then [] else ["cluster_not_authorized"]) ++
  (if policy.allowedClusters.contains req.clusterAlias then [] else ["cluster_not_allowed"]) ++
  (if req.liveCatalogRevision == policy.catalogRevision then [] else ["catalog_revision_mismatch"]) ++
  (match req.parseStatus with
   | .ok              => []
   | .empty           => ["empty_sql"]
   | .parse_error     => ["parse_error"]
   | .multi_statement => ["multi_statement"]) ++
  (if req.unknownAstNodes.isEmpty then [] else ["unknown_ast_nodes"]) ++
  (req.sideEffectFlags.map (fun f => "side_effect:" ++ f.toStr)) ++
  relationDenyReasons policy.callerRelations policy.catalogRelations req.referencedRelations ++
  dispatchDenyReasons policy req

def mkDeny (reasons : List String) : GuardDecision :=
  { decision := .DENY
    effectiveCap := none
    executionMode := .Denied
    delegatedRole := ""
    reasonCode := reasons.head?.getD "denied"
    deniedReasons := sortDedupStrings reasons
    approvedRelations := [] }

def authorize (policy : PolicyConfig) (req : GuardRequest) : GuardDecision :=
  let rawReasons := collectDenyReasons policy req
  if rawReasons.isEmpty then
    match dispatchPlan policy req with
    | some (reqCap, mode) =>
      if capLe reqCap (capCeiling policy) then
        { decision := .ALLOW
          effectiveCap := some reqCap
          executionMode := mode
          delegatedRole := policy.delegatedRole
          reasonCode := "allowed"
          deniedReasons := []
          approvedRelations := sortDedupStrings req.referencedRelations }
      else
        mkDeny ["insufficient_capability"]
    | none =>
      mkDeny ["unsupported_dispatched_tool"]
  else
    mkDeny rawReasons

/-! ## Naive Prefix Guard Model (for Constructive Counterexample) -/

private def asciiUpperChar (c : Char) : Char :=
  if 'a' ≤ c && c ≤ 'z' then Char.ofNat (c.toNat - 32) else c

private def charListStartsWith : List Char → List Char → Bool
  | _, [] => true
  | [], _ :: _ => false
  | x :: xs, y :: ys => x == y && charListStartsWith xs ys

def naiveExplainPrefix (sql : String) : Bool :=
  let norm := (sql.toList.dropWhile (fun c => c == ' ' || c == '\t' || c == '\n' || c == '\r')).map asciiUpperChar
  charListStartsWith norm "EXPLAIN ".toList ||
  charListStartsWith norm "EXPLAIN(".toList ||
  norm == "EXPLAIN".toList

end PgMcpGuard
