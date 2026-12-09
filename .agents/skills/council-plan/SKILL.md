---
name: council-plan
description: >-
  Run a parallel 4-seat, 4-distinct-model, 3-model-family frontier architecture
  council on a hard engineering or design problem — 1 Claude Opus 5.5
  (`c<N>-opus`) + 1 Claude Fable 5.2 (`c<N>-fable`) seat dispatched as ONE
  `scripts/kovo-dispatch.mjs --dag … --mode research` call across the
  local + kovo-worker-1 pool, PLUS 1 Gemini 4 Carbon High (`c<N>-carbon`) +
  1 Gemini 4 Neon XHigh (`c<N>-neon`) read-only seat spawned in parallel on
  EVERY council, unconditionally and regardless of Gemini swarm quota. Every
  seat gets the SAME full-problem data, anchors, invariants and 6-section
  contract (never sharded by subsystem; model-family framing register);
  recall councils are auto-triggered and grounded by the `$0`
  `scripts/recall-death-map.mjs` funnel table; then triangulate the four independent proposals into one bold,
  falsifiable, parallel-DAG architecture blueprint artifact designed for
  aggressive all-at-once execution (never conservative multi-phase gating). Use when the user asks
  for "council-plan", a multi-model architecture consultation, triangulating
  Opus + Fable + Carbon + Neon, or bold first-principles redesign proposals.
---

# Council Plan — 4-Seat, 4-Model, 3-Family Architecture Triangulation

Use when a problem needs **four independent, read-only architectural proposals** from four distinct models across three families, triangulated into one bold, falsifiable, parallel-DAG blueprint.

> Full Seam-Edge / Recall-Council / Kernel checklists, manifest JSON, and Step 1–5 templates: **[`reference.md`](reference.md)**.

## The 4-Seat Council (one seat per model, never duplicated)

- **1. `c<N>-opus`** (`opus` → `claude-opus-5-5`): deep codebase forensics, exact `file:line` failure chains, LOC-neutral deletions.
- **2. `c<N>-fable`** (`fable` → `claude-fable-5-2`): systems architecture, unwired primitives, formal invariants, stripping complexity.
- **3. `c<N>-carbon`** (`gemini-4-carbon-high`): cross-family forensics, blind spots, hidden coupling, cheapest falsifying experiment.
- **4. `c<N>-neon`** (`gemini-4-neon-xhigh`, fallback `gemini-4-neon-high`): cross-family end-to-end plumbing, concurrency/ops risk, legacy-path deletion order.
- **5. `c<N>-astra`** _(optional, `astra` → `gpt-6.2-astra`, `local` `priority`)_: 4th family (OpenAI) for high-stakes/split councils — strongest dissent + falsifier.
- **Never shard seats by subsystem:** all 4 seats read the **same full-problem data, anchors, invariants, and 6-section contract** independently. **Carbon + Neon are ALWAYS seated regardless of Gemini quota** (drop only if a spawn fails after 1 retry, and note honestly in provenance).

## Hard Invariants (always inline in brief & blueprint)

<a id="anti-debt-protocol-canonical-planning-spec"></a>
<a id="3-dual-register-framing-by-model-family-operator-directive"></a>
<a id="4-zero-bounce-execution-dag-rule-anti-r1-hollow-seam-guard"></a>

- **Dual-register framing (`reference.md`):** shared data/anchors/invariants/6-section contract stay 100% byte-identical; Gemini seats get security-researcher framing, Claude/Astra seats get neutral systems-engineering/QA framing passing `scripts/check-worker-brief.mjs` (`SAFE-PROMPT-ENCODING: a`). Zero raw probe strings, secrets, or debug dumps.
- **Anti-Debt (`ANTI-DEBT-PROTOCOL: a`, `ZERO-FEATURE-FLAGS`):** every seat proposal AND blueprint MUST include a **Seam-Edge Table** (1 named owning stream per edge, real production entrypoint, live-trace counter `> 0`) AND **Legacy Dual Paths Deleted in Same Cutover** (zero default-OFF pipeline flags; [`reference.md`](reference.md#anti-debt-protocol-canonical-planning-spec)).
- **Trunk-First, Thin-Cutover (`TRUNK-FIRST-POLICY: a`):** launch ALL disjoint `<= 4–5` file / `<= 12m` leased streams simultaneously in Wave 0 (never conservative calendar phases), and declare `Landing: main | cutover` on every stream:
  - `Landing: main` (default, ~80–90%): prep/refactors and wired vertical slices (producer + real caller on `main`) auto-merge straight to `main` (`pipelineFlags == []`, zero unwired files).
  - `Landing: cutover` (thin `agents/c<N>-cutover` ONLY): final default-path swap + legacy deletion + Layer 1/2 `verify-flip-gates.sh` + live warm-farm `0.0%` clean-twin FP + mandatory ~2.5m read-only 4-lens seam audit ([`cadence-and-autonomy.md` §4](../room-manager/cadence-and-autonomy.md#4-anti-debt-protocol-execution)).
- **Governance & safety locks:**
  - **`HARNESS-DESIGN-LAW-SIGN-OFF` & `NO-AUTONOMOUS-COMPACTION`:** any council touching `src/server/engine/**`, `src/server/runtime/**`, or `src/server/verify/coding-prove/**` enforces [`harness-design/SKILL.md`](../harness-design/SKILL.md) — law, compaction, KV-prefix, concurrency, or turn/phase-gating changes require a human-only `<pino-action>` card with **NO `recommended` option**.
  - **`NO-ARBITRARY-CAPS-PROPOSALS`:** never propose arbitrary count/TTL/LOC/time caps; use structural invariants + telemetry (any unavoidable cap needs its own non-`recommended` card).
  - **R3-05 kernel councils:** include the 6-row Adversarial Clean-Twin Counterexample Checklist (`0.0%` clean-twin FP), declare `"allowKernel": true` / `"kernelReview": true`, and pre-include kernel reject/manifest files in the lease ([`reference.md`](reference.md#5-kernel-councils-adversarial-clean-twin-counterexample-checklist)).
- **Recall councils (`COUNCIL-CADENCE: a`):** auto-triggered by `FUNNEL_CLIFF`, `LOW_CONVERSION`, repeat-patch tripwire, or recall `< 50%`. Mandatory 60s `$0` pre-council `node scripts/recall-death-map.mjs --runs-dir … --ub-json … --markdown` pasted verbatim into Brief Section 1 targeting `RANKED_BOTTLENECK` ([`reference.md`](reference.md#recall-council-loop-council-cadence-a)).

## Execution Steps (details & templates in [`reference.md`](reference.md#step-15-execution-templates))

1. **Step 1 — Brief + 4 Prompt Files:** write `scratch/council-brief-<slug>.md` (<= 120 lines) + 4 seat prompt files `scratch/council-<slug>-<seat>.prompt.md` (<= 48 KB each, 2–3 line lens header + identical 6-section contract; Claude seats print to stdout, never `Write`).

<a id="step-2a--dispatch-the-2-claude-seats-opus--fable-as-one-read-only-batch"></a>

2. **Step 2a — Dispatch Claude Seats (1 background `--dag`):**
   ```bash
   node scripts/kovo-dispatch.mjs --dag "<artifactDir>/scratch/council-<slug>.jobs.json" --pool remote --timeout-sec 3600
   ```
   (`--pool remote` default; optional `c<N>-astra` runs local via parallel single-job call or `--pool auto`; never `--fallback-model` or `--auto-merge`.)

<a id="step-2b--always-spawn-the-2-gemini-seats-in-parallel"></a>

3. **Step 2b — Spawn Gemini Seats in Parallel (same turn, unconditional):**
   Two read-only spawns (`workspace="inherit"`, zero repo edits; `OPUS-GUARD: a` exempt):
   `swarm(action="add", workspace="inherit", name="c<N>-carbon", model="gemini-4-carbon-high", …)` and `name="c<N>-neon", model="gemini-4-neon-xhigh"` (fallback `gemini-4-neon-high`), writing ONLY `scratch/council-<slug>-carbon.md` / `-neon.md`.
4. **Step 3 — Collect & Clean Up:** wait reactively (`swarm_wait` + batch wakeup, never poll), `swarm(action="kill", ...)` each Gemini seat as soon as its file lands (never kill `monitor`), read all 4 proposals in parallel.
5. **Step 4 — Triangulate Blueprint:** write `<artifactDir>/<slug>-architecture.md` (Provenance, Executive Diagnosis, Triangulation Matrix, Empirical Ground-Truth Cross-Check, Mermaid diagram, Top 5–6 moves + deletions, Anti-Overfitting check, All-At-Once DAG with `Landing:`, merged Seam-Edge Table).
6. **Step 5 — Deliver Concisely:** one message per topic; first-line TL;DR; fixed sections `Verdict` · `Findings` · `Plan` · `Decision`; plain-text numbers; link artifact + `scratch/` proposals; one cohesive `<pino-action>` card where Option `a` (`recommended`) = execute entire blueprint all at once (unless `HARNESS-DESIGN-LAW-SIGN-OFF` / `NO-ARBITRARY-CAPS-PROPOSALS` requires human-only with no `recommended`).
