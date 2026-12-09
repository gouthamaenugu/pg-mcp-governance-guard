# Contributing to `pg-mcp-governance-guard`

Contributions—especially adversarial SQL test cases, `libpg_query` AST edge cases, and Lean 4 proof extensions—are very welcome!

## Submitting a SQL Bypass or Edge-Case Test

1. Fork the repository and create a feature branch.
2. Add your test case under `tests/test_parser.py` or `tests/test_policy.py` (and, for policy-level invariants, a negative fixture in `lean/PgMcpGuard/NegativeFixtures.lean`).
3. Run the local verification suite:

```sh
python3 -m pip install -e . 'mcp==2.3.0' pytest ruff
ruff check .
cd lean && lake build && lake env lean -DwarningAsError=true PgMcpGuard/AxiomCheck.lean && cd ..
PG_GUARD_STDIO_BIN="$(command -v pg-mcp-governance-guard)" \
  PG_GUARD_LEAN_BIN="$PWD/lean/.lake/build/bin/pg_guard_lean" \
  python3 -m pytest -q tests --ignore=tests/test_pg18_integration.py
pg-mcp-governance-guard compare-parity --lean-bin lean/.lake/build/bin/pg_guard_lean
```

4. Ensure `AxiomCheck.lean` reports `0 sorry` and zero unapproved axioms (only `{propext, Quot.sound, Classical.choice}`), and open a Pull Request.
