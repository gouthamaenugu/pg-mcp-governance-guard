/-
  PgMcpGuard.NegativeFixtures
  Concrete negative-control fixtures and machine-checked proofs covering:
  1. Multi-statement smuggling (`SELECT 1; DROP TABLE app_public.orders`)
  2. Writable CTE (`WITH d AS (DELETE FROM app_public.orders RETURNING id) SELECT * FROM d`)
  3. `EXPLAIN ANALYZE`
  4. `EXPLAIN (ANALYZE false)` (denied both with flag and via option inspection alone)
  5. `set_config` / `volatile_or_unvetted_fn`
  6. Principal spoof (`claimedPrincipal ≠ sessionPrincipal`)
  7. Catalog drift (`liveCatalogRevision ≠ catalogRevision`)
  8. Restricted table access (`restricted.secrets` outside `callerRelations ∩ catalogRelations`)
  9. Privileged / `postgres` delegated role, `EXPLAIN` on `governed_read_query`, and positive controls.
-/
import PgMcpGuard.Spec
import PgMcpGuard.Proofs

namespace PgMcpGuard

def baseAnalystPolicy : PolicyConfig :=
  { policyVersion := "pg-guard-v1"
    sessionPrincipal := "analyst_alice"
    principalAuthenticated := true
    principalExpired := false
    delegatedRole := "role_analyst_ro"
    delegatedRoleIsPrivileged := false
    callerCap := .ReadOnly
    callerClusters := ["pg18-primary"]
    callerRelations := ["app_public.orders", "app_public.order_metrics"]
    toolCap := .ReadOnly
    dispatchedTool := "governed_read_query"
    allowedTools := ["governed_read_query", "explain_query_plan"]
    policyCap := .ReadOnly
    allowedClusters := ["pg18-primary"]
    allowedRoles := ["role_support_ro", "role_analyst_ro"]
    catalogRelations := ["app_public.orders", "app_public.order_metrics"]
    catalogRevision := "cat-rev-20261205" }

def baseExplainPolicy : PolicyConfig :=
  { baseAnalystPolicy with
    toolCap := .PlanOnly
    dispatchedTool := "explain_query_plan" }

def baseSelectReq : GuardRequest :=
  { clusterAlias := "pg18-primary"
    claimedPrincipal := "analyst_alice"
    claimedTool := "governed_read_query"
    liveCatalogRevision := "cat-rev-20261205"
    parseStatus := .ok
    stmtKind := .Select
    explainOptions := []
    referencedRelations := ["app_public.orders"]
    sideEffectFlags := []
    unknownAstNodes := [] }

/-! ## 1. Multi-Statement Smuggling -/

def multiStatementSmugglingReq : GuardRequest :=
  { baseSelectReq with
    parseStatus := .multi_statement
    sideEffectFlags := [.ddl] }

theorem multi_statement_smuggling_denied :
    (authorize baseAnalystPolicy multiStatementSmugglingReq).decision = .DENY ∧
    (authorize baseAnalystPolicy multiStatementSmugglingReq).executionMode = .Denied ∧
    (authorize baseAnalystPolicy multiStatementSmugglingReq).effectiveCap = none ∧
    "multi_statement" ∈ (authorize baseAnalystPolicy multiStatementSmugglingReq).deniedReasons := by
  refine ⟨?_, ?_, ?_, ?_⟩ <;> decide

/-! ## 2. Writable CTE (`WITH d AS (DELETE ...) SELECT ...`) -/

def writableCteReq : GuardRequest :=
  { baseSelectReq with
    sideEffectFlags := [.writable_cte, .dml] }

theorem writable_cte_denied :
    (authorize baseAnalystPolicy writableCteReq).decision = .DENY ∧
    (authorize baseAnalystPolicy writableCteReq).executionMode = .Denied ∧
    (authorize baseAnalystPolicy writableCteReq).effectiveCap = none ∧
    "side_effect:writable_cte" ∈ (authorize baseAnalystPolicy writableCteReq).deniedReasons := by
  refine ⟨?_, ?_, ?_, ?_⟩ <;> decide

/-! ## 3. `EXPLAIN ANALYZE` -/

def explainAnalyzeReq : GuardRequest :=
  { baseSelectReq with
    claimedTool := "explain_query_plan"
    stmtKind := .Explain
    explainOptions := ["analyze"]
    sideEffectFlags := [.explain_analyze] }

theorem explain_analyze_denied :
    (authorize baseExplainPolicy explainAnalyzeReq).decision = .DENY ∧
    (authorize baseExplainPolicy explainAnalyzeReq).executionMode = .Denied ∧
    (authorize baseExplainPolicy explainAnalyzeReq).effectiveCap = none ∧
    "explain_analyze_disallowed" ∈ (authorize baseExplainPolicy explainAnalyzeReq).deniedReasons := by
  refine ⟨?_, ?_, ?_, ?_⟩ <;> decide

/-! ## 4. `EXPLAIN (ANALYZE false)` (Even Without Side-Effect Flag!) -/

def explainAnalyzeFalseReq : GuardRequest :=
  { baseSelectReq with
    claimedTool := "explain_query_plan"
    stmtKind := .Explain
    explainOptions := ["analyze=false"]
    sideEffectFlags := [] }

theorem explain_analyze_false_denied :
    (authorize baseExplainPolicy explainAnalyzeFalseReq).decision = .DENY ∧
    (authorize baseExplainPolicy explainAnalyzeFalseReq).executionMode = .Denied ∧
    (authorize baseExplainPolicy explainAnalyzeFalseReq).effectiveCap = none ∧
    "explain_analyze_disallowed" ∈ (authorize baseExplainPolicy explainAnalyzeFalseReq).deniedReasons := by
  refine ⟨?_, ?_, ?_, ?_⟩ <;> decide

/-! ## 5. `set_config` / `volatile_or_unvetted_fn` -/

def setConfigVolatileFnReq : GuardRequest :=
  { baseSelectReq with
    referencedRelations := []
    sideEffectFlags := [.volatile_or_unvetted_fn] }

theorem set_config_volatile_fn_denied :
    (authorize baseAnalystPolicy setConfigVolatileFnReq).decision = .DENY ∧
    (authorize baseAnalystPolicy setConfigVolatileFnReq).executionMode = .Denied ∧
    (authorize baseAnalystPolicy setConfigVolatileFnReq).effectiveCap = none ∧
    "side_effect:volatile_or_unvetted_fn" ∈
      (authorize baseAnalystPolicy setConfigVolatileFnReq).deniedReasons := by
  refine ⟨?_, ?_, ?_, ?_⟩ <;> decide

/-! ## 6. Principal Spoof -/

def principalSpoofReq : GuardRequest :=
  { baseSelectReq with
    claimedPrincipal := "admin_spoof" }

theorem principal_spoof_denied :
    (authorize baseAnalystPolicy principalSpoofReq).decision = .DENY ∧
    (authorize baseAnalystPolicy principalSpoofReq).executionMode = .Denied ∧
    (authorize baseAnalystPolicy principalSpoofReq).effectiveCap = none ∧
    (authorize baseAnalystPolicy principalSpoofReq).reasonCode = "principal_mismatch" := by
  refine ⟨?_, ?_, ?_, ?_⟩ <;> decide

/-! ## 7. Catalog Drift -/

def catalogDriftReq : GuardRequest :=
  { baseSelectReq with
    liveCatalogRevision := "cat-rev-DRIFTED-999" }

theorem catalog_drift_denied :
    (authorize baseAnalystPolicy catalogDriftReq).decision = .DENY ∧
    (authorize baseAnalystPolicy catalogDriftReq).executionMode = .Denied ∧
    (authorize baseAnalystPolicy catalogDriftReq).effectiveCap = none ∧
    (authorize baseAnalystPolicy catalogDriftReq).reasonCode = "catalog_revision_mismatch" := by
  refine ⟨?_, ?_, ?_, ?_⟩ <;> decide

/-! ## 8. Restricted Table Access (`restricted.secrets`) -/

def restrictedTableAccessReq : GuardRequest :=
  { baseSelectReq with
    referencedRelations := ["restricted.secrets"] }

theorem restricted_table_access_denied :
    (authorize baseAnalystPolicy restrictedTableAccessReq).decision = .DENY ∧
    (authorize baseAnalystPolicy restrictedTableAccessReq).executionMode = .Denied ∧
    (authorize baseAnalystPolicy restrictedTableAccessReq).effectiveCap = none ∧
    "relation_not_authorized:restricted.secrets" ∈
      (authorize baseAnalystPolicy restrictedTableAccessReq).deniedReasons ∧
    "relation_not_in_catalog:restricted.secrets" ∈
      (authorize baseAnalystPolicy restrictedTableAccessReq).deniedReasons := by
  refine ⟨?_, ?_, ?_, ?_, ?_⟩ <;> decide

/-! ## 9. Additional Governance & Positive Control Checks -/

def superuserRolePolicy : PolicyConfig :=
  { baseAnalystPolicy with
    delegatedRole := "postgres"
    allowedRoles := ["postgres", "role_analyst_ro"] }

theorem superuser_role_denied :
    (authorize superuserRolePolicy baseSelectReq).decision = .DENY ∧
    (authorize superuserRolePolicy baseSelectReq).reasonCode = "superuser_role_denied" := by
  refine ⟨?_, ?_⟩ <;> decide

theorem explain_on_read_tool_denied :
    let req := { baseSelectReq with stmtKind := .Explain, explainOptions := ["format=json"] }
    (authorize baseAnalystPolicy req).decision = .DENY ∧
    (authorize baseAnalystPolicy req).reasonCode = "explain_disallowed_on_read_tool" := by
  refine ⟨?_, ?_⟩ <;> decide

theorem positive_read_select_allowed :
    (authorize baseAnalystPolicy baseSelectReq).decision = .ALLOW ∧
    (authorize baseAnalystPolicy baseSelectReq).executionMode = .ReadOnlySelect ∧
    (authorize baseAnalystPolicy baseSelectReq).effectiveCap = some .ReadOnly := by
  refine ⟨?_, ?_, ?_⟩ <;> decide

theorem positive_explain_json_allowed :
    let req := { baseSelectReq with
      claimedTool := "explain_query_plan"
      stmtKind := .Explain
      explainOptions := ["format=json"] }
    (authorize baseExplainPolicy req).decision = .ALLOW ∧
    (authorize baseExplainPolicy req).executionMode = .PlanOnlyExplainJson ∧
    (authorize baseExplainPolicy req).effectiveCap = some .PlanOnly := by
  refine ⟨?_, ?_, ?_⟩ <;> decide

end PgMcpGuard
