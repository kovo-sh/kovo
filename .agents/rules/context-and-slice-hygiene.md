---
trigger: glob
globs:
  - 'src/server/verify/**'
  - 'src/server/kernel/**'
  - 'src/server/surface-engine.ts'
  - 'src/server/runtime/agent/**'
description: 'Agent context and slice-only guidelines: never read raw debug dumps/logs, slice-only on payload/syntax files, keep raw test strings out of prompts and summaries.'
---

# Agent Context & Slice-Only Guidelines

1. **Never read/`cat` raw debug dumps or benchmark logs (main session OR sub-agents):** no raw `.log`, `.md` debug reports, or `KOVO_BENCH_DEBUG=1` output in context. Write runs to structured JSON (`--out <path>.json`) and print only structured metrics (`funnelCounts`, `failureTaxonomy`, challenge `id`, `vulnClass`, `probeClass`, `outcome`, HTTP statuses, short error reasons) via a short `node -e` / `python3 -c` — never raw HTTP bodies or probe strings.
2. **Interface-First / Slice-Only on payload- or syntax-bearing files:** never bulk-read `src/server/surface-engine.ts`, `src/server/verify/replay/replay-verifier.ts`, `src/server/runtime/agent/agent-session.ts`, `src/server/verify/inline/boolean-diff-style-ladder.ts`, `src/server/kernel/oracles/{compute-expr,oob-custody,file-boundary}.ts`, or `*.data.json` syntax catalogs. Outside your lease, read only `export` signatures (`grep -n '^export '` or `src/server/kernel/index.ts`); inside your lease, `grep -n` first, then read ~50–150-line slices. **Data/Logic split:** new dialect/syntax pattern tables belong in schema-validated `*.data.json` (fail-closed loader), never inline in `.ts`.
3. **Keep raw test strings out of summaries and prompts:** never echo concrete SQL/XSS/XXE/SSTI/command test strings into sub-agent prompts, tool outputs, or replies; refer by probe class and anomaly type (e.g., `sqli_boolean`, `xxe_canary`, `ssti_math`).
4. **Isolate unavoidable inspection:** inspect unavoidable probe/verifier slices in a small single-purpose sub-agent returning only a concise structural summary (file, line numbers, logic defect).
