# Security Policy

## Supported Versions

Security fixes are applied to the `main` branch and published as new PyPI / Official MCP Registry releases.

## Reporting a Vulnerability or Guard Bypass

If you discover a SQL authorization bypass, privilege-escalation path, `EXPLAIN ANALYZE` execution leak, TOCTOU catalog-drift bypass, or audit-log integrity bug:

1. **Private disclosure (preferred for exploitable bypasses):** Open a GitHub Security Advisory at https://github.com/gouthamaenugu/pg-mcp-governance-guard/security/advisories/new or email `goutham.aenugu@gmail.com`.
2. **Include a minimal reproducer:** The exact SQL input, method (`run_governed_query` or `explain_query_plan`), principal/policy configuration, and observed vs. expected verdict.
3. **Non-sensitive edge cases:** Fail-closed false denials or parser enhancement requests can be opened directly as public GitHub issues.

Confirmed bypasses will be fixed with both a Python regression test and a Lean 4 negative-control theorem in `lean/PgMcpGuard/NegativeFixtures.lean`.
