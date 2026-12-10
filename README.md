# pg-mcp-governance-guard

[![CI](https://github.com/gouthamaenugu/pg-mcp-governance-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/gouthamaenugu/pg-mcp-governance-guard/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/pg-mcp-governance-guard.svg)](https://pypi.org/project/pg-mcp-governance-guard/)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Lean 4.35.0](https://img.shields.io/badge/Lean-4.35.0_(Pure_Core)-purple.svg)](lean/lean-toolchain)
[![MCP 2025-11-25](https://img.shields.io/badge/MCP-2025--11--25-10B981.svg)](pyproject.toml)
[![M8ven Score](https://m8ven.ai/badge/mcp/gouthamaenugu-pg-mcp-governance-guard-qtd9me?v=f2a98e0be03408aad1a9a99a4653f92a)](https://m8ven.ai/mcp/gouthamaenugu-pg-mcp-governance-guard-qtd9me?s=readme)
[![Glama MCP](https://img.shields.io/badge/Glama-MCP_Listing-6366F1.svg)](https://glama.ai/mcp/servers/gouthamaenugu/pg-mcp-governance-guard)
[![DOI](https://zenodo.org/badge/github/1485490357.svg)](https://doi.org/10.5281/zenodo.25036378)

`pg-mcp-governance-guard` is a formally verified PostgreSQL 18 SQL capability and governance policy kernel over MCP (`stdio`), combining a pure core Lean 4 (`v4.35.0`) authorization kernel, fail-closed `pglast` (`libpg_query` PostgreSQL 18.6) AST normalization, lock-synchronized live catalog verification, native PostgreSQL 18 delegated role containment, and crash-consistent SHA-256 audit logging.

## Try It in 10 Seconds (`uvx`, No Docker)

```sh
# 1. Try bypassing a read-only guard with EXPLAIN (ANALYZE) DELETE:
uvx pg-mcp-governance-guard check-sql --principal support --method explain_query_plan \
  "EXPLAIN (ANALYZE, BUFFERS) DELETE FROM app_public.orders"
# -> DENY ("explain_options"), exit_code: 1

# 2. Run the 9-case adversarial comparison (Naive Prefix: 5 false allows vs. Guard: 0 false allows):
uvx pg-mcp-governance-guard run-comparison
```

```mermaid
flowchart LR
    Client["MCP Client (Claude / Cursor / Agent)"] -->|stdio JSON-RPC| Guard["Launch-Bound Guard (session_principal)"]
    Guard --> Parser["pglast PG 18.6 AST Normalizer"]
    Parser --> Kernel["Lean 4 Verified Policy Kernel (0 sorry, 0 Mathlib)"]
    Kernel -->|DENY| Audit["fsync SHA-256 Audit Log"]
    Kernel -->|ALLOW| PG["PG 18 BEGIN READ ONLY + SET LOCAL ROLE + ACCESS SHARE Lock"]
    PG -->|Bounded rows / JSON plan| Audit
    Audit --> Client
```

## Positioning vs. Generic MCP Database Toolboxes

Tools such as Google's *MCP Toolbox for Databases* focus on YAML-configured SQL templates, connection pooling, and telemetry, treating authorization primarily as deployment configuration. `pg-mcp-governance-guard` runs standalone over MCP (`stdio`) as a **formally verified SQL capability and governance kernel**; a proposed adapter design (not integration-tested against an upstream Toolbox binary) would let an upstream Toolbox deployment delegate requests to it:

- **Launch-bound identity & method-derived ceilings:** The MCP server binds one `session_principal` at startup (`--principal` or `PG_GUARD_PRINCIPAL`) and derives the capability ceiling from server dispatch (`run_governed_query` -> `ReadOnly`, `explain_query_plan` -> `PlanOnly`). Conflicting caller-supplied `principal`, `tool_id`, or `verify_audit_log` path arguments deny immediately before touching PostgreSQL.
- **Strict `EXPLAIN` vs. `EXPLAIN ANALYZE` separation:** In PostgreSQL, `EXPLAIN ANALYZE` executes the underlying statement. The guard uses `pglast==8.9` (`libpg_query` PG 18.6) — catching omitted-argument nodes such as `EXPLAIN ANALYZE`, `EXPLAIN ANALYSE`, and `EXPLAIN (ANALYZE)` where `opt.arg is None`, as well as duplicate/extra options (`EXPLAIN (FORMAT JSON, FORMAT TEXT)`) that PostgreSQL 18 itself accepts — and compiles `PlanOnly` exclusively through one server-owned `EXPLAIN (FORMAT JSON) <canonical_select>` statement.
- **Zero-TOCTOU DDL synchronization & independent PG18 grants:** Inside each `BEGIN READ ONLY` transaction, the guard sets `SET LOCAL ROLE`, `SET LOCAL search_path = pg_catalog`, `lock_timeout`, and `statement_timeout`, acquires `LOCK TABLE <schema.rel> IN ACCESS SHARE MODE` on approved `ONLY` physical tables to block conflicting DDL (such as `ALTER TABLE` on those locked relations) until transaction rollback, verifies the live catalog revision hash and privilege manifest, enforces server-side `octet_length(row_to_json(_q)::text)` byte bounds prior to wire transfer, and keeps `mcp_authenticator` (`NOINHERIT`) with zero schema/table privileges (`RESET ROLE` restores `mcp_authenticator`, after which reads fail with `permission denied`).

### Worked Examples (`check-sql`)

```sh
# Allowed ReadOnly query (principal=support -> role_support_ro)
pg-mcp-governance-guard check-sql --principal support \
  "SELECT id, customer FROM app_public.orders ORDER BY id"
# -> {"approved_relations": ["app_public.orders"], "decision": "ALLOW", "delegated_role": "role_support_ro", "effective_cap": "ReadOnly", "execution_mode": "ReadOnlySelect", ...}

# Denied EXPLAIN ANALYZE (even under explain_query_plan)
pg-mcp-governance-guard check-sql --principal support --method explain_query_plan \
  "EXPLAIN (ANALYZE, BUFFERS) DELETE FROM app_public.orders"
# -> {"decision": "DENY", "denied_reasons": ["explain_options"], "effective_cap": "None", "execution_mode": "Denied", "exit_code": 1, ...}
```

### MCP Tools & Client Configuration (`stdio`)

All four exposed tools declare explicit MCP `2025-11-25` `ToolAnnotations` (`readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`, `openWorldHint: false`):

| Tool | Capability Ceiling | Purpose |
| --- | --- | --- |
| `run_governed_query` | `ReadOnly` (`ReadOnlySelect`) | Execute an authorized, bounded `SELECT` query inside `BEGIN READ ONLY` + `SET LOCAL ROLE`. |
| `explain_query_plan` | `PlanOnly` (`PlanOnlyExplainJson`) | Return server-compiled `EXPLAIN (FORMAT JSON)` for an authorized `SELECT` (never `EXPLAIN ANALYZE`). |
| `list_authorized_tools` | Metadata | Return sorted tool names authorized for the launch-bound `session_principal`. |
| `verify_audit_log` | Audit | Verify the server-configured SHA-256 hash-chained audit log and checkpoint head. |

Example MCP client (`stdio`) server entry (using `uvx` from [PyPI](https://pypi.org/project/pg-mcp-governance-guard/) or an installed `pg-mcp-governance-guard` binary):

```json
{
  "mcpServers": {
    "pg-mcp-governance-guard": {
      "command": "uvx",
      "args": ["pg-mcp-governance-guard", "serve", "--principal", "support", "--snapshot", "/path/to/snapshot.json"],
      "env": {
        "PG_GUARD_DSN": "postgresql://mcp_authenticator:...@127.0.0.1:5432/postgres",
        "PG_GUARD_AUDIT_LOG": "/var/log/pg-guard/audit.jsonl"
      }
    }
  }
}
```

## Formal Verification Core

[`lean/`](lean/) uses pure core Lean 4 pinned to `leanprover/lean4:v4.35.0` with zero external Lean packages and zero Mathlib (`"packages": []` in [Lake manifest](lean/lake-manifest.json)).

```sh
cd lean
lake build
lake env lean -DwarningAsError=true PgMcpGuard/AxiomCheck.lean
```

`lake build` compiles `PgMcpGuard` and the native parity executable `pg_guard_lean` with `-DwarningAsError=true`. [`AxiomCheck.lean`](lean/PgMcpGuard/AxiomCheck.lean) audits 562 `PgMcpGuard` constants, 4,022 transitive dependencies, and 22 required/negative theorems; all depend strictly on `{propext, Quot.sound, Classical.choice}` (`capability_lattice_order` uses zero axioms) with `0 sorry`. CI also injects an unauthorized axiom to verify build rejection.

| Theorem | What it establishes |
| --- | --- |
| [`delegated_identity_containment`](lean/PgMcpGuard/Proofs.lean#L252) | Every `ALLOW` decision implies an authenticated, unexpired caller, non-privileged delegated role in `allowedRoles`, `effectiveCap ≤ callerCap ⊓ toolCap ⊓ policyCap`, `referencedRelations ⊆ callerRelations ∩ catalogRelations`, and live catalog revision match. |
| [`read_only_side_effect_freedom`](lean/PgMcpGuard/Proofs.lean#L316) | Any `Mutating`, `Unknown`, `unknownAstNodes ≠ []`, or `sideEffectFlags ≠ []` input evaluates to `.DENY`. |
| [`explain_vs_explain_analyze_separation`](lean/PgMcpGuard/Proofs.lean#L434) | `EXPLAIN` with `analyze` / disallowed options forces `.DENY` under `PlanOnly` and `ReadOnly`; valid `EXPLAIN` (`[]` or `["format=json"]`) compiles solely to `.PlanOnlyExplainJson` under `explain_query_plan` and never `.ReadOnlySelect`. |
| [`fail_closed_default`](lean/PgMcpGuard/Proofs.lean#L469) | `empty`, `parse_error`, `multi_statement`, unknown AST nodes, principal/tool mismatches, catalog drift, and expired leases unconditionally return `.DENY`. |
| [`naive_explain_prefix_counterexample`](lean/PgMcpGuard/Proofs.lean#L535) | Constructive proof that `naiveExplainPrefix "EXPLAIN (ANALYZE, BUFFERS) DELETE FROM orders"` returns `true` while `authorize` returns `.DENY`. |
| [`writable_cte_denied`](lean/PgMcpGuard/NegativeFixtures.lean#L75), [`explain_analyze_false_denied`](lean/PgMcpGuard/NegativeFixtures.lean#L107) & [`set_config_volatile_fn_denied`](lean/PgMcpGuard/NegativeFixtures.lean#L121) | Negative-control theorems blocking writable CTEs, explicit `EXPLAIN (ANALYZE false)`, `set_config(...)`, multi-statement smuggling, restricted tables, and superuser roles. |

## Baseline Comparison

`pg-mcp-governance-guard run-comparison` evaluates 9 labeled SQL governance requests across a naive string-prefix guard, a fixed single-parameter order lookup template baseline, and `pg-mcp-governance-guard` (separating requests outside the template's domain from policy denials):

| Evaluator | Cases | Allowed | Policy Denied | Unrepresentable by Template | False Allows | Observed Latency |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Naive Prefix Guard | 9 | 8 | 1 | 0 | **5** | ~4,083 ns |
| Fixed-Template Baseline | 9 | 1 | 1 | 7 | 0 | ~2,459 ns |
| **`pg-mcp-governance-guard`** | **9** | **4** | **5** | **0** | **0** | **~1.03 ms** |

As a proposed adapter design (not integration-tested against an upstream Toolbox binary), a Google *MCP Toolbox for Databases* deployment could delegate requests to an `pg-mcp-governance-guard` instance already bound to the authenticated principal: authorization -> `BEGIN READ ONLY` / `SET LOCAL ROLE` / `ACCESS SHARE` locks / live catalog & privilege verification / bounded execution / `ROLLBACK` -> durable `fsync`ed audit append & checkpoint update -> client acknowledgment.

## Local & Live PostgreSQL 18 Reproduction

### Offline Tests, Ruff, Parity & Stdio

```sh
python3 -m pip install -e . 'mcp==2.3.0' pytest ruff
ruff check .
PG_GUARD_STDIO_BIN="$(command -v pg-mcp-governance-guard)" \
  PG_GUARD_LEAN_BIN="$PWD/lean/.lake/build/bin/pg_guard_lean" \
  python3 -m pytest -q tests --ignore=tests/test_pg18_integration.py
pg-mcp-governance-guard compare-parity --lean-bin lean/.lake/build/bin/pg_guard_lean
pg-mcp-governance-guard run-comparison
```

### Live PostgreSQL 18 Integration (`postgres:18`, 26 Integration Tests / 161 Total)

```sh
docker run -d --rm --name pg18-guard --memory=512m \
  -e POSTGRES_PASSWORD=fixture-ci -p 15432:5432 postgres:18
export PG_GUARD_TEST_DSN=postgresql://postgres:fixture-ci@127.0.0.1:15432/postgres
export PG_GUARD_AUTH_PASSWORD=s5-integration-fixture
PG_GUARD_STDIO_BIN="$(command -v pg-mcp-governance-guard)" \
  PG_GUARD_LEAN_BIN="$PWD/lean/.lake/build/bin/pg_guard_lean" \
  python3 -m pytest -v tests
docker rm -f pg18-guard
```

The live PostgreSQL 18.7 integration suite initializes `mcp_fixture_owner`, revokes `PUBLIC` database/schema privileges, provisions `NOINHERIT` `mcp_authenticator` with `SET`-only membership to disjoint `role_support_ro` (`app_public.orders` only) and `role_analyst_ro` (`orders` + `order_metrics`), rejects 19 privilege-manifest mutations (unexpected role flags, transitive edges, grants, or object owners), blocks conflicting column renames on locked `ONLY` tables, fails closed on `CATALOG_DRIFT_DENIED`, prevents 1 MiB cell wire allocation via server-side `octet_length` checks (`RESULT_BYTES_EXCEEDED`), enforces row and response-level `max_plan_bytes` caps, and cleans up cancelled queries during lock wait and active execution/retrieval (`TIMEOUT`). See [CI workflow](.github/workflows/ci.yml).

## Try to Break the Guard

Found a SQL bypass, `EXPLAIN` option edge case, writable CTE trick, or AST corner case that slips past the normalizer or policy kernel? Open an issue or PR with a minimal failing SQL test case—see [CONTRIBUTING.md](CONTRIBUTING.md) for adding adversarial test cases and [SECURITY.md](SECURITY.md) for responsible vulnerability reporting.

## Scope & Trust Boundaries

- **AST, Catalog & Size Bounds:** Lean proofs verify privilege and execution-mode containment over normalized IR (`NormalizedIR`) and an approved `CatalogSnapshot`; live execution supports ordinary non-partitioned, non-inherited, non-RLS base tables (`relkind = 'r'`) with approved built-in column types and `ONLY`-scoped table references. While row payloads are bounded pre-wire inside PostgreSQL (`octet_length`), `max_plan_bytes` (`65536` default) is a response-size guard measured on the UTF-8 `EXPLAIN (FORMAT JSON)` string returned by `fetchone()`.
- **Shared Authenticator Authority:** `mcp_authenticator` holds `SET ROLE` permission across configured delegated roles within its instance; independent isolation between principals relies on launch-bound `session_principal`, `SET LOCAL ROLE`, and `NOINHERIT` zero-direct-privilege enforcement (`RESET ROLE` restores `mcp_authenticator`, after which table reads fail with `permission denied`).
- **Audit Checkpoint Boundary:** `AuditLog` (`PG_GUARD_AUDIT_LOG`, `PG_GUARD_AUDIT_HEAD`) orders `fsync(log)` -> `fsync(tmp)` -> `os.replace(tmp, head)` -> `fsync(head_dir)` before returning results and heals `partial_tail` or `log_ahead_of_head` crashes while rejecting log-only truncation (`AUDIT_CHAIN_CORRUPT`); defending against joint tampering of both files requires storing `PG_GUARD_AUDIT_HEAD` on separately protected/WORM storage.

## Related Verified Systems

- [`geode-diagnostics-mcp`](https://github.com/gouthamaenugu/geode-diagnostics-mcp) — Lean 4 verified partial-member coverage honesty & read-only Apache Geode diagnostics MCP server
- [`pg-failover-verify`](https://github.com/gouthamaenugu/pg-failover-verify) — Lean 4 verified PG18/Kafka failover CDC reconciler
- [`pg-valkey-invalidation`](https://github.com/gouthamaenugu/pg-valkey-invalidation) — Lean 4 verified fenced version-floor cache invalidation protocol & PG18/Redis race reproducer

## License

Licensed under the [Apache License, Version 2.0](LICENSE).

<!-- mcp-name: io.github.gouthamaenugu/pg-mcp-governance-guard -->
