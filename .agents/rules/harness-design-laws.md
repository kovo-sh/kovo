---
trigger: glob
globs:
  - 'src/server/engine/**'
  - 'src/server/runtime/**'
  - 'src/server/verify/coding-prove/**'
description: 'The 6 first-principles Harness Design Laws for Kovo agent loops, runtime spine, and proof choreography.'
---

# Harness Design Laws

Full anti-patterns table and pre-change review gate: [`.agents/skills/harness-design/SKILL.md`](../skills/harness-design/SKILL.md).
Bug fixes, governor/parser fixes, and deleting dead KV middleware or cages run autonomously while all six laws remain intact; editing these laws — or introducing, expanding, or weakening mid-history compaction/context rewriting, KV-prefix mutation, static concurrency cages, or rigid turn/phase gating — requires explicit human sign-off (never autonomous; see [`.agents/room-skills/room-manager/rules/human-only-decisions.md`](../room-skills/room-manager/rules/human-only-decisions.md)).

1. **Preserve KV prefix & verbatim memory:** never compact, truncate, rewrite, or reorder prior turns or tool outputs autonomously (prompt caching is a 5–10× multiplier and verbatim history is working memory). Control context growth at call time via tool ergonomics (`rg`, `jq`, targeted line slices, `/kovo-scratch` spill pointers).
2. **Depth beats fragmentation:** one focused warm-cache worker with real runway beats $N$ underfunded cold workers. Size concurrency dynamically from operator `budgetUsd`, `durationSec`/`deadlineMs`, and live `$/sec` burn rate, shared fairly across engines — never static budget-blind fan-out counts.
3. **Raw host facts, not cages:** surface honest per-turn host telemetry (`spend/budget`, `elapsed/deadline`, `turns`, `explores_since_prove`) so the model decides when to deepen, pivot, or prove — never rigid phase gates or invented caps (see [`runtime-caps.md`](runtime-caps.md)).
4. **Universal tools over crippled fallbacks:** maintain one shared runtime spine (`openWorkspace`, container `rg`/`jq`/`ast-grep`, untruncated `/kovo-scratch`, `kovo.browser`, universal wire codecs, unified `kovo-run --prove` via `src/server/engine/coding-swarm/seam-runtime-bridge.ts`) across arena and production; never ship stripped-down stubs (`exit 127`).
5. **Fix structural causes, not metric symptoms:** before patching a bad metric (`high tokens`, `0 proofs`, `budget hit`, low cache hit rate), trace the earliest architectural layer in retained `kovo.sqlite` metrics and fix the shared primitive instead of bolting on a compensating heuristic.
6. **Monotonic compute scaling is the judge:** preserve or steepen `confirmed(4x) > confirmed(2x) > confirmed(1x)` at strict `0.0%` clean-twin FP with green arena fairness; delete changes that flatten or invert the curve.

A change to an open-work, frontier or settlement rule also ships a test with a real prover verdict ([`test-assertion-integrity.md`](test-assertion-integrity.md) item 6).
