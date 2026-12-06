/-
  PgMcpGuard.AxiomCheck
  Prints `#print axioms` for every required theorem and negative-control fixture,
  and performs a compile-time `#eval` audit verifying that all `PgMcpGuard` constants
  (imported and local) and all transitive dependencies of every required theorem use
  ONLY axioms in `{propext, Quot.sound, Classical.choice}` (0 sorry, 0 TrustCompiler/ofReduceBool).
-/
import Lean
import PgMcpGuard.Sha256
import PgMcpGuard.Proofs
import PgMcpGuard.NegativeFixtures

open PgMcpGuard

#print axioms delegated_identity_containment
#print axioms read_only_side_effect_freedom
#print axioms explain_vs_explain_analyze_separation
#print axioms fail_closed_default
#print axioms naive_explain_prefix_counterexample

#print axioms capability_lattice_order
#print axioms explain_disallowed_options_deny
#print axioms explain_never_read_only_select
#print axioms explain_read_tool_deny
#print axioms valid_explain_plan_only_json

#print axioms multi_statement_smuggling_denied
#print axioms writable_cte_denied
#print axioms explain_analyze_denied
#print axioms explain_analyze_false_denied
#print axioms set_config_volatile_fn_denied
#print axioms principal_spoof_denied
#print axioms catalog_drift_denied
#print axioms restricted_table_access_denied
#print axioms superuser_role_denied
#print axioms explain_on_read_tool_denied
#print axioms positive_read_select_allowed
#print axioms positive_explain_json_allowed

namespace PgMcpGuardAudit

open Lean Lean.Elab.Command

private partial def visitDeps (env : Environment) (pending : List Name) (seen : NameSet) : NameSet :=
  match pending with
  | [] => seen
  | n :: rest =>
    if seen.contains n then
      visitDeps env rest seen
    else
      let seen' := seen.insert n
      let refs :=
        match env.find? n with
        | some info => info.getUsedConstantsAsSet.toList
        | none => []
      visitDeps env (refs ++ rest) seen'

private def collectTransitiveDeps (env : Environment) (roots : List Name) : NameSet :=
  visitDeps env roots {}

def requiredTheorems : List Name := [
  ``PgMcpGuard.delegated_identity_containment,
  ``PgMcpGuard.read_only_side_effect_freedom,
  ``PgMcpGuard.explain_vs_explain_analyze_separation,
  ``PgMcpGuard.fail_closed_default,
  ``PgMcpGuard.naive_explain_prefix_counterexample,
  ``PgMcpGuard.capability_lattice_order,
  ``PgMcpGuard.explain_disallowed_options_deny,
  ``PgMcpGuard.explain_never_read_only_select,
  ``PgMcpGuard.explain_read_tool_deny,
  ``PgMcpGuard.valid_explain_plan_only_json,
  ``PgMcpGuard.multi_statement_smuggling_denied,
  ``PgMcpGuard.writable_cte_denied,
  ``PgMcpGuard.explain_analyze_denied,
  ``PgMcpGuard.explain_analyze_false_denied,
  ``PgMcpGuard.set_config_volatile_fn_denied,
  ``PgMcpGuard.principal_spoof_denied,
  ``PgMcpGuard.catalog_drift_denied,
  ``PgMcpGuard.restricted_table_access_denied,
  ``PgMcpGuard.superuser_role_denied,
  ``PgMcpGuard.explain_on_read_tool_denied,
  ``PgMcpGuard.positive_read_select_allowed,
  ``PgMcpGuard.positive_explain_json_allowed
]

def runAxiomAudit (required : List Name) : CommandElabM Unit := do
  let env ← getEnv
  let allowed : List Name := [``propext, ``Quot.sound, ``Classical.choice]
  for thm in required do
    if !env.contains thm then
      throwError "missing required theorem: {thm}"
    let thmAxioms ← liftCoreM (collectAxioms thm)
    for ax in thmAxioms do
      if !(allowed.contains ax) then
        throwError "unapproved axiom {ax} in transitive dependencies of {thm}"
  let transitive := collectTransitiveDeps env required
  let mut transitiveCount := 0
  for dep in transitive.toList do
    if let some info := env.find? dep then
      if let .axiomInfo _ := info then
        if !(allowed.contains dep) then
          throwError "unapproved transitive axiom declaration {dep} reachable from required theorems"
    let depAxioms ← liftCoreM (collectAxioms dep)
    for ax in depAxioms do
      if !(allowed.contains ax) then
        throwError "unapproved axiom {ax} in transitive dependency {dep}"
    transitiveCount := transitiveCount + 1
  let mut checkedCount := 0
  for (n, info) in env.constants.toList do
    if n.toString.contains "PgMcpGuard" && !n.toString.contains "PgMcpGuardAudit" then
      if let .axiomInfo _ := info then
        if !(allowed.contains n) then
          throwError "unapproved axiom declaration under PgMcpGuard: {n}"
      let axioms ← liftCoreM (collectAxioms n)
      for ax in axioms do
        if !(allowed.contains ax) then
          throwError "unapproved axiom {ax} used by {n}"
      checkedCount := checkedCount + 1
  if PgMcpGuard.sha256Str "" != "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" then
    throwError "SHA-256 empty vector mismatch"
  if PgMcpGuard.sha256Str "abc" != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" then
    throwError "SHA-256 abc vector mismatch"
  if PgMcpGuard.sha256Str "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq" !=
      "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1" then
    throwError "SHA-256 multi-block vector mismatch"
  IO.println s!"AxiomCheck OK: audited {checkedCount} PgMcpGuard constants, {transitiveCount} transitive dependencies, {required.length} required theorems; axioms subset of [propext, Quot.sound, Classical.choice], 0 sorry."

end PgMcpGuardAudit

section AutomatedAudit

#eval PgMcpGuardAudit.runAxiomAudit PgMcpGuardAudit.requiredTheorems

end AutomatedAudit
