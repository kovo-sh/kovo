# Read-Only Audit Fan-Out (8–16 Parallel Lenses)

- **Decompose by real subsystem boundaries:** for codebase-wide audits, shift-left sweeps, or broad QA reviews, fan out **8–16 parallel read-only lenses** (`--mode research`) in ONE `node scripts/kovo-dispatch.mjs --dag <jobs.json> --pool auto` batch across `local` + `kovo-worker-1..3`.
- **Never cap to 3–4 lenses:** let `scripts/pool-scheduler.mjs` pace admission across the cluster instead of arbitrarily shrinking fan-out.
- **One consistent model across sharded subsystem lenses:** use all `opus` for deepest trace precision, or all Rush `sol` for ~60s speed. Reserve multi-model mixing strictly for full-problem `council-plan` / `trajectory-audit` seats reading the exact same brief.
- **Pin `--effort high` on every Opus audit lens:** all read-only Opus audit lenses in an 8–16 lens fan-out MUST pin `"effort": "high"` in the DAG manifest (`--effort high` on CLI) — never `medium` or `low` ([`routing-ladder.md`](routing-ladder.md)).
- **Structured output only:** lenses return concise `file:line`, failure class, and fix-lease tables — zero raw logs, HTTP bodies, or concrete probe strings.
