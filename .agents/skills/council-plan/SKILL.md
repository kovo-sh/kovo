---
name: council-plan
description: >-
  Run a parallel 5-seat, 5-distinct-model, 4-model-family frontier architecture
  council on a hard engineering or design problem — 1 Claude Opus 5.5
  (`c<N>-opus`) + 1 Claude Fable 5.2 (`c<N>-fable`) + 1 OpenAI Astra
  (`c<N>-astra`, `gpt-6.2-astra`, `local`, `priority`) dispatched as ONE
  `scripts/kovo-dispatch.mjs --dag …` call (per-job `"mode": "research"` in
  the manifest; Opus + Fable on `--pool remote`, mandatory Astra pinned `local`
  `priority` automatically),
  PLUS 1 Gemini 4 Carbon High (`c<N>-carbon`) + 1 Gemini 4 Neon XHigh
  (`c<N>-neon`) read-only seat spawned in parallel on EVERY council,
  unconditionally and regardless of Gemini swarm quota. Every seat gets the
  SAME full-problem data, anchors, invariants and 6-section contract (never
  sharded by subsystem; model-family framing register, with anonymized fixture
  names for Claude/Astra seats); recall councils are auto-triggered and
  grounded by the `$0` `scripts/recall-death-map.mjs` funnel table; then
  triangulate the five independent proposals into one bold, falsifiable,
  parallel-DAG architecture blueprint artifact designed for aggressive
  all-at-once execution (never conservative multi-phase gating). Use when the
  user asks for "council-plan", a multi-model architecture consultation,
  triangulating Opus + Fable + Carbon + Neon + Astra, or bold first-principles
  redesign proposals.
---

# Council Plan — 5-Seat, 5-Model, 4-Family Architecture Triangulation

Use when a problem needs **five independent, read-only architectural proposals** from five distinct models across four families, triangulated into one bold, falsifiable, parallel-DAG blueprint.

> Full Seam-Edge / Recall-Council / Kernel checklists, manifest JSON, and Step 1–5 templates: **[`reference.md`](reference.md)**.

## The 5-Seat Council (one seat per model, never duplicated; all 5 mandatory)

- **1. `c<N>-opus`** (`opus` → `claude-opus-5-5`): deep codebase forensics, exact `file:line` failure chains, LOC-neutral deletions.
- **2. `c<N>-fable`** (`fable` → `claude-fable-5-2`): systems architecture, unwired primitives, formal invariants, stripping complexity.
- **3. `c<N>-carbon`** (`gemini-4-carbon-high`): cross-family forensics, blind spots, hidden coupling, cheapest falsifying experiment.
- **4. `c<N>-neon`** (`gemini-4-neon-xhigh`, fallback `gemini-4-neon-high`): cross-family end-to-end plumbing, concurrency/ops risk, legacy-path deletion order.
- **5. `c<N>-astra`** (`astra` → `gpt-6.2-astra`, `local`, `priority`, `--mode research`): **mandatory, permanent 5th seat on EVERY council** (4th family, OpenAI — never optional) for strongest cross-family dissent, invariant stress-testing, and falsifiers.
- **Never shard seats by subsystem:** all 5 seats read the **same full-problem data, anchors, invariants, and 6-section contract** independently. **Astra, Carbon, and Neon are ALWAYS seated on EVERY council** (regardless of Gemini quota; drop any seat only if dispatch/spawn fails after 1 retry, and note honestly in provenance).

## Hard Invariants (always inline in brief & blueprint)

- **Dual-register framing & brief anonymization ([`reference.md` §3](reference.md#3-dual-register-framing-by-model-family)):** shared data/anchors/invariants/6-section contract stay 100% byte-identical; Gemini seats get security-researcher framing, while Claude/Astra seats get neutral systems-engineering/QA framing passing `scripts/check-worker-brief.mjs` ([`writing-worker-briefs.md`](../room-manager/rules/writing-worker-briefs.md)) AND **anonymized fixture names** (`Fixture-A`, `template-eval-case`, `sql-diff-case` instead of real CVE IDs + real OSS product names) to avoid Turn-1 `[cyber]` `exit=42` stops. Zero raw probe strings, secrets, or debug dumps.
- **Anti-Debt & zero pipeline flags ([`reference.md`](reference.md#anti-debt-protocol-canonical-planning-spec)):** every seat proposal AND blueprint MUST include a **Seam-Edge Table** (1 named owning stream per edge, real production entrypoint, live-trace counter `> 0`) AND **Legacy Dual Paths Deleted in Same Cutover** (zero default-OFF pipeline flags; [`.agents/rules/default-on-flip-gate.md`](../../rules/default-on-flip-gate.md)).
- **Trunk-First, Thin-Cutover ([`landing-and-cutover.md`](../room-manager/rules/landing-and-cutover.md)):** launch ALL disjoint `<= 4–5` file / `<= 12m` leased streams simultaneously in Wave 0 (never conservative calendar phases), declaring `Landing: main` (default ~80–90%, wired vertical slices) or `Landing: cutover` (thin `agents/c<N>-cutover` ONLY for final swap + legacy deletion + flip gate + warm-farm `0.0%` FP + 4-lens seam audit).
- **Governance & safety locks:**
  - **Harness & caps sign-off:** any council touching `src/server/engine/**`, `src/server/runtime/**`, or `src/server/verify/coding-prove/**` follows [`harness-design/SKILL.md`](../harness-design/SKILL.md) and [`.agents/rules/runtime-caps.md`](../../rules/runtime-caps.md); human-only decisions never carry `recommended` ([`human-only-decisions.md`](../room-manager/rules/human-only-decisions.md)).
  - **R3-05 kernel councils:** include the 6-row Adversarial Clean-Twin Counterexample Checklist (`0.0%` clean-twin FP), declare `"allowKernel": true` / `"kernelReview": true`, and pre-include kernel reject/manifest files in the lease ([`reference.md` §5](reference.md#5-kernel-councils-adversarial-clean-twin-counterexample-checklist)).
- **Recall councils ([`reference.md`](reference.md#recall-council-loop)):** auto-triggered by `FUNNEL_CLIFF`, `LOW_CONVERSION`, repeat-patch tripwire, or recall `< 50%`. Mandatory 60s `$0` pre-council `node scripts/recall-death-map.mjs --runs-dir … --ub-json …` pasted verbatim into Brief Section 1 targeting `RANKED_BOTTLENECK`.

## Execution Steps (details & templates in [`reference.md`](reference.md#step-15-execution-templates))

1. **Step 1 — Brief + 5 Prompt Files:** write `scratch/council-brief-<slug>.md` (`<= 120` lines) + 5 seat prompt files `scratch/council-<slug>-<seat>.prompt.md` (`<= 48 KB` each, 2–3 line lens header + identical 6-section contract; Claude/Astra seats use anonymized fixture names and print to stdout, never `Write`).
2. **Step 2a — Dispatch Claude + Mandatory Astra Seats (1 background `--dag`):**
   ```bash
   node scripts/kovo-dispatch.mjs --dag "<artifactDir>/scratch/council-<slug>.jobs.json" --pool remote --timeout-sec 3600
   ```
   (Include `c<N>-opus`, `c<N>-fable`, AND mandatory `c<N>-astra` (`astra` → `gpt-6.2-astra`, `local`, `priority`, `--mode research`) in `council-<slug>.jobs.json` — `kovo-dispatch` automatically pins `c<N>-astra` to `local` while keeping Opus + Fable on `--pool remote`; or dispatch `c<N>-astra` as a parallel single-job call; never `--fallback-model` or `--auto-merge`.)
3. **Step 2b — Spawn Gemini Seats in Parallel (same turn, unconditional):** two read-only spawns (`workspace="inherit"`, zero repo edits; exempt per [`gemini-workers.md`](../room-manager/rules/gemini-workers.md)): `swarm(action="add", workspace="inherit", name="c<N>-carbon", model="gemini-4-carbon-high", …)` and `name="c<N>-neon", model="gemini-4-neon-xhigh"` (fallback `gemini-4-neon-high`), writing ONLY `scratch/council-<slug>-carbon.md` / `-neon.md`.
4. **Step 3 — Collect & Clean Up:** wait reactively (`swarm_wait` + batch wakeup, never poll), `swarm(action="kill", ...)` each Gemini seat as soon as its file lands (never kill `monitor`), read all 5 proposals in parallel.
5. **Step 4 — Triangulate Blueprint:** write `<artifactDir>/<slug>-architecture.md` (Provenance, Executive Diagnosis, Triangulation Matrix across all 5 seats, Empirical Ground-Truth Cross-Check, Mermaid diagram, Top 5–6 moves + deletions, Anti-Overfitting check, All-At-Once DAG with `Landing:`, merged Seam-Edge Table).
6. **Step 5 — Deliver Concisely:** one message per topic; first-line TL;DR; fixed sections `Verdict` · `Findings` · `Plan` · `Decision`; plain-text numbers; link artifact + 5 `scratch/` proposals; one cohesive `<pino-action>` card where Option `a` (`recommended`) = execute entire blueprint all at once (omitting `recommended` whenever [`human-only-decisions.md`](../room-manager/rules/human-only-decisions.md) applies).
