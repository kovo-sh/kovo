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
  names for Claude/Astra seats); briefs & blueprints anchor on 3–6 verbatim
  smoking-gun code snippets from `main`, every seat starts with a Bitter-Lesson
  Sniff Test, recall councils are auto-triggered and grounded by the `$0`
  `scripts/recall-death-map.mjs` funnel table, and every Draft Blueprint passes
  a mandatory ~2m post-draft Bitter-Lesson red-team re-audit before delivery;
  triangulate the five independent proposals into one bold, falsifiable,
  parallel-DAG architecture blueprint artifact designed for aggressive
  all-at-once execution (never conservative multi-phase gating). Use when the
  user asks for "council-plan", a multi-model architecture consultation,
  triangulating Opus + Fable + Carbon + Neon + Astra, or bold first-principles
  redesign proposals.
---

# Council Plan — 5-Seat, 5-Model, 4-Family Architecture Triangulation

Use when a problem needs **five independent, read-only architectural proposals** from five distinct models across four families, triangulated into one bold, falsifiable, parallel-DAG blueprint.

- **Orchestrator & ownership (Fresh ephemeral Gemini subagent):** audit fan-out orchestration, 5-seat result collection, Step 4b Bitter-Lesson red-team coordination, and council blueprint synthesis MUST always be orchestrated by a **fresh ephemeral Gemini subagent** spawned by `@coordinator` starting at 0 context (read-only), which writes the blueprint artifact and is **killed immediately on completion** ([`cross-repo-delegation.md`](../room-manager/rules/cross-repo-delegation.md)) — **never** Claude and **never** clogging `@coordinator`'s main thread. Once approved, hand the execution DAG to `@coordinator`.

> Full Seam-Edge / Recall-Council / Kernel checklists, manifest JSON, and Step 1–5 templates: **[`reference.md`](reference.md)**.

## The 5-Seat Council (one seat per model, never duplicated; all 5 mandatory)

- **1. `c<N>-opus`** (`opus-cyber` proactively when `~/.config/kovo/anthropic-cyber.env` is provisioned; falls back cleanly to regular `opus` → `claude-opus-5-5` with anonymized fixtures if absent or on `429`/quota): deep codebase forensics, exact `file:line` failure chains, LOC-neutral deletions.
- **2. `c<N>-fable`** (`fable-cyber` proactively when `~/.config/kovo/anthropic-cyber.env` is provisioned; falls back cleanly to regular `fable` → `claude-fable-5-2` with anonymized fixtures if absent or on `429`/quota): systems architecture, unwired primitives, formal invariants, stripping complexity.
- **3. `c<N>-carbon`** (`gemini-4-carbon-high`): cross-family forensics, blind spots, hidden coupling, cheapest falsifying experiment.
- **4. `c<N>-neon`** (`gemini-4-neon-xhigh`, fallback `gemini-4-neon-high`): cross-family end-to-end plumbing, concurrency/ops risk, legacy-path deletion order.
- **5. `c<N>-astra`** (`astra` → `gpt-6.2-astra`, `local`, `priority`, `--mode research`): **mandatory, permanent 5th seat on EVERY council** (4th family, OpenAI — never optional) for strongest cross-family dissent, invariant stress-testing, and falsifiers.
- **Never shard seats by subsystem:** all 5 seats read the **same full-problem data, anchors, invariants, and 6-section contract** independently. **Astra, Carbon, and Neon are ALWAYS seated on EVERY council** (regardless of Gemini quota; drop any seat only if dispatch/spawn fails after 1 retry, and note honestly in provenance).

## Hard Invariants (always inline in brief & blueprint)

- **Dual-register framing & brief anonymization ([`reference.md` §3](reference.md#3-dual-register-framing-by-model-family)):** shared data/anchors/invariants/6-section contract stay 100% byte-identical; Gemini seats get security-researcher framing, while Claude/Astra seats get neutral systems-engineering/QA framing passing `scripts/check-worker-brief.mjs` ([`writing-worker-briefs.md`](../room-manager/rules/writing-worker-briefs.md)) AND **anonymized fixture names** (`Fixture-A`, `template-eval-case`, `sql-diff-case` instead of real CVE IDs + real OSS product names) to avoid Turn-1 `[cyber]` `exit=42` stops. Zero raw probe strings, secrets, or debug dumps.
- **Verbatim Smoking-Gun Code Evidence & Bitter-Lesson Red-Team ([`reference.md`](reference.md#bitter-lesson-red-team-protocol)):**
  - **Brief (Step 1):** run a scoped pre-council read-only Bitter-Lesson check of the target subsystem (full 12-lens sweeps remain milestone/on-demand) and embed **3–6 verbatim 5–15 line code snippets** from `main` (with exact clickable `file://...#L...` line links) showing the real brittle code, wordlists, or cages being targeted.
  - **Seat Sniff Test:** every seat's 6-section contract MUST open with a **Bitter-Lesson Sniff Test** stating whether each proposed move _deletes_ a wordlist/heuristic/cage via a real host custody or runtime invariant, or _expands_ a list/threshold (which MUST be flagged as `Residual Heuristic (Debt)` and challenged).
  - **Post-Draft Red-Team Re-Audit (Step 4b, ~2m, mandatory BEFORE Step 5):** an independent read-only adversarial pass (`--model opus-cyber --effort high` proactively when `~/.config/kovo/anthropic-cyber.env` is provisioned, falling back cleanly to regular `--model opus --effort high` with anonymized fixtures if absent or on `429`/quota, and/or `gemini-4-neon-xhigh`) reads **ONLY** the Draft Blueprint + verbatim snippets to attack benchmark overfitting, schema/key-name guessing, invented thresholds, or cages — forcing either a cleaner custody/runtime invariant deletion or an explicit `Residual Heuristic (Debt)` callout before user delivery.
- **Anti-Debt & zero pipeline flags ([`reference.md`](reference.md#anti-debt-protocol-canonical-planning-spec)):** every seat proposal AND blueprint MUST include a **Seam-Edge Table** (1 named owning stream per edge, real production entrypoint, live-trace counter `> 0`) AND **Legacy Dual Paths Deleted in Same Cutover** (zero default-OFF pipeline flags; [`.agents/rules/default-on-flip-gate.md`](../../rules/default-on-flip-gate.md)).
- **Trunk-First, Thin-Cutover ([`landing-and-cutover.md`](../room-manager/rules/landing-and-cutover.md)):** launch ALL disjoint `<= 4–5` file / `<= 12m` leased streams simultaneously in Wave 0 (never conservative calendar phases), declaring `Landing: main` (default ~80–90%, wired vertical slices) or `Landing: cutover` (thin `agents/c<N>-cutover` ONLY for final swap + legacy deletion + flip gate + warm-farm `0.0%` FP + 4-lens seam audit).
- **Kernel lanes & atomic seam cutovers ([`parallelism-and-merging.md`](../room-manager/rules/parallelism-and-merging.md)):** execution DAGs may schedule disjoint kernel oracle files as parallel lanes only when both prerequisites (`tests/parity/pin-signatures/<id>.json` and merge-train auto-regeneration of `scripts/kernel-manifest.json`) are on `main`, and must group coupled kernel + host contract changes into one atomic cutover branch.
- **Governance & safety locks:**
  - **Harness & caps sign-off:** any council touching `src/server/engine/**`, `src/server/runtime/**`, or `src/server/verify/coding-prove/**` follows [`harness-design/SKILL.md`](../../skills/harness-design/SKILL.md) and [`.agents/rules/runtime-caps.md`](../../rules/runtime-caps.md); human-only decisions never carry `recommended` ([`human-only-decisions.md`](../room-manager/rules/human-only-decisions.md)). Every `needs your sign-off` item in `## Changes` (`· needs your sign-off (human-only-decisions.md#<1-5>)`) and every `Human Sign-Off` item in the blueprint / `## Execution` MUST cite `human-only-decisions.md#[1-5]` plus a 1-line trigger reason; drop any sign-off gate that cannot cite `#1`–`#5` (preserving `recommended` when zero valid `#1`–`#5` gates remain).
  - **R3-05 kernel councils:** include the 6-row Adversarial Clean-Twin Counterexample Checklist (`0.0%` clean-twin FP), declare `"allowKernel": true` / `"kernelReview": true`, and pre-include kernel reject/manifest files in the lease ([`reference.md` §5](reference.md#5-kernel-councils-adversarial-clean-twin-counterexample-checklist)).
- **Recall councils ([`reference.md`](reference.md#recall-council-loop)):** auto-triggered by `FUNNEL_CLIFF`, `LOW_CONVERSION`, repeat-patch tripwire, or recall `< 50%`. Mandatory 60s `$0` pre-council `node scripts/recall-death-map.mjs --runs-dir … --ub-json …` pasted verbatim into Brief Section 1 targeting `RANKED_BOTTLENECK`.

## Execution Steps (details & templates in [`reference.md`](reference.md#step-15-execution-templates))

1. **Step 1 — Scoped Bitter-Lesson Check + Brief + 5 Prompt Files:** run a scoped pre-council read-only Bitter-Lesson check of the target subsystem (full 12-lens sweeps stay milestone/on-demand), then write `scratch/council-brief-<slug>.md` (`<= 120` lines core framing + **3–6 verbatim 5–15 line `main` smoking-gun snippets** with exact `file://...#L...` links) + 5 seat prompt files `scratch/council-<slug>-<seat>.prompt.md` (`<= 48 KB` each, 2–3 line lens header + identical 6-section contract opening with the **Bitter-Lesson Sniff Test**, with every proposed move ending in `Evidence:` — one real example, one number, one `file:line` snippet or `none`; Claude/Astra seats use anonymized fixture names and print to stdout, never `Write`).
2. **Step 2a — Dispatch Claude + Mandatory Astra Seats (1 background `--dag`):**
   ```bash
   node scripts/kovo-dispatch.mjs --dag "<artifactDir>/scratch/council-<slug>.jobs.json" --pool remote --allow-proactive-cyber --timeout-sec 3600
   ```
   (Include `c<N>-opus`, `c<N>-fable`, AND mandatory `c<N>-astra` (`astra` → `gpt-6.2-astra`, `local`, `priority`, `--mode research`) in `council-<slug>.jobs.json` — `kovo-dispatch` automatically pins `c<N>-astra` to `local` while keeping Opus + Fable on `--pool remote`; multi-job `--dag` manifests using proactive `opus-cyber` / `fable-cyber` MUST pass `--allow-proactive-cyber` or per-job `"allowProactiveCyber": true` — reserved strictly for low-volume cyber-sensitive councils/audits, while routine multi-lens codebase/resilience/shift-left/BL audits MUST use regular `opus`; `--mode research` never merges, and never pass `--fallback-model`.)
3. **Step 2b — Spawn Gemini Seats in Parallel (same turn, unconditional):** two read-only spawns (`workspace="inherit"`, zero repo edits; exempt per [`gemini-workers.md`](../room-manager/rules/gemini-workers.md)): `swarm(action="add", workspace="inherit", name="c<N>-carbon", model="gemini-4-carbon-high", …)` and `name="c<N>-neon", model="gemini-4-neon-xhigh"` (fallback `gemini-4-neon-high`), writing ONLY `scratch/council-<slug>-carbon.md` / `-neon.md`.
4. **Step 3 — Collect & Clean Up:** wait reactively (`swarm_wait` + batch wakeup, never poll), `swarm(action="kill", ...)` each Gemini seat as soon as its file lands (never kill `monitor`), read all 5 proposals in parallel.
5. **Step 4 — Triangulate Draft Blueprint:** write `<artifactDir>/<slug>-architecture.md` (Provenance listing dropped seats & why, compact **Bitter-Lesson Re-Audit Verdict** line populated in Step 4b, Executive Diagnosis, dedicated **"Smoking-Gun Code Evidence"** section with 3–6 verbatim fenced code snippets + clickable `file://...#L...` links keyed to move IDs `M1…Mn`, Triangulation Matrix keyed to numbered moves `M1…Mn` with one cell per seat: `for` / `against: <alt>` / `silent` / `dropped`, Empirical Ground-Truth Cross-Check, Mermaid diagram, numbered moves `M1…Mn` + deletions with Bitter-Lesson disposition, `Example:` / `Data:` / `Snippet:` lines, and stated confidence `high` | `medium` | `low` + one-line reason, Anti-Overfitting check, All-At-Once DAG with `Landing:`, merged Seam-Edge Table). Every `Human Sign-Off` item MUST cite `human-only-decisions.md#[1-5]` + a 1-line trigger reason; drop any sign-off gate that cannot cite `#1`–`#5` (preserving `recommended` when zero valid `#1`–`#5` gates remain).
6. **Step 4b — Post-Draft Bitter-Lesson Red-Team Re-Audit (~2m, mandatory BEFORE Step 5):** run an independent read-only adversarial pass (`--model opus-cyber --effort high` proactively when `~/.config/kovo/anthropic-cyber.env` is provisioned, falling back to regular `--model opus --effort high` with anonymized fixtures if absent or `429`/quota, and/or `gemini-4-neon-xhigh`) reading **ONLY** the Draft Blueprint + verbatim code snippets. Attack any move smelling of benchmark overfitting, schema/key-name guessing, invented thresholds, or a cage; key each red-team hit to its move ID (`M3: <attack> → <resolution>`); revise the Draft Blueprint to either replace it with a cleaner host custody/runtime invariant deletion or explicitly mark it `Residual Heuristic (Debt)`, **drop** any `Human Sign-Off` / `needs your sign-off` gate that cannot cite `human-only-decisions.md#[1-5]` + 1-line reason (preserving `recommended` when zero valid `#1`–`#5` gates remain), run `node scripts/check-council-signoff-citations.mjs <blueprint.md>` (fails closed on uncited sign-off items), and finalize the **"Bitter-Lesson Re-Audit Verdict"** line before Step 5.
7. **Step 5 — Deliver the council report (Pino-parsed format):**
   - Pre-delivery check: run `node scripts/check-council-signoff-citations.mjs <blueprint.md>` (fails closed on any uncited `needs your sign-off` / `Human Sign-Off` item).
   - Sections in exact order: `## Summary`, `## Changes`, `## Why each change`, `## Execution`, then a one-line links list (blueprint, 5 proposals, red-team output), then `<pino-action>` card(s) last: one card with Option `a` `recommended` when zero cited [`human-only-decisions.md`](../room-manager/rules/human-only-decisions.md) `#1`–`#5` gates apply, or **two separate cards** when a council has mixed items — Card 1 (`<TAG>-CORE`, **with `recommended`**) for all non-sign-off waves/moves and Card 2 (`<TAG>-SIGNOFF`, **never `recommended`**) strictly for items explicitly citing `human-only-decisions.md#[1-5]`.
   - Header line above the change list: `<k> of 5 seats answered (<Seats>) · <Dropped> dropped: <reason> · red-team: <verdict>` (omit dropped clause if all 5 answered).
   - Change lines: `N. **<change in plain words>** — <n> of <m> seats · for: <Seat, Seat> · against: <Seat> · confidence: high|medium|low` (plus optional `· needs your sign-off (human-only-decisions.md#<1-5>)` with a 1-line trigger reason in `## Why each change` / `## Execution`; `m` counts only seats that answered).
   - Per-change labelled paragraphs under `## Why each change` (numbered the same): `**Why.**`, `**Example.**`, `**Data.**`, fenced snippet (`<= 8` lines with `file://…#L…` link) when replacing code, `**Caveat.**`, `**Dissent (<Seat>).**`, `**Gap.**`. Never invent material; write `Gap: <what is missing>`.
   - `## Execution`: streams, waves, gates, DAG, file tables, seam edges (folded by Pino for the agents).
