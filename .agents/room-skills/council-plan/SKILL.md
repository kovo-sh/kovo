---
name: council-plan
description: >-
  Run a read-only 5-seat, 4-family architecture council (Opus, Fable, Astra,
  Carbon, Neon) on a hard engineering/design problem and triangulate it into
  one bold, falsifiable, parallel-DAG blueprint after a Bitter-Lesson falsification audit
  pass. Use when the user asks for "council-plan", a multi-model architecture
  consultation, or bold first-principles redesign proposals.
---

# Council Plan — 5-Seat, 5-Model, 4-Family Architecture Triangulation

- **Orchestrator:** `@coordinator` spawns a fresh read-only ephemeral Gemini subagent (model `inherit`, never Flash — [host-model-and-consults.md](../room-manager/rules/host-model-and-consults.md)) to run fan-out, collection, Step 4b and synthesis; it writes the blueprint and is killed on completion ([`cross-repo-delegation.md`](../room-manager/rules/cross-repo-delegation.md)). Never Claude, never `@coordinator`'s main thread. Hand the approved DAG to `@coordinator`.

> Full Seam-Edge / Recall-Council / Kernel checklists, manifest JSON, and Step 1–5 templates: **[`reference.md`](reference.md)**.

## The 5-Seat Council (one seat per model, never duplicated; all 5 mandatory)

- **1. `c<N>-opus`** (`opus`, `claude-opus-5-5`; `opus-cyber` only as the [exit-42 fallback](reference.md#step-2a--claude--mandatory-astra-batch-manifest-scratchcouncil-slugjobsjson)): deep codebase forensics, exact `file:line` failure chains, LOC-neutral deletions.
- **2. `c<N>-fable`** (`fable`, `claude-fable-5-2`; `fable-cyber` only as the [exit-42 fallback](reference.md#step-2a--claude--mandatory-astra-batch-manifest-scratchcouncil-slugjobsjson)): systems architecture, unwired primitives, formal invariants, stripping complexity.
- **3. `c<N>-carbon`** (`gemini-4-carbon-high`): cross-family forensics, blind spots, hidden coupling, cheapest falsifying experiment.
- **4. `c<N>-neon`** (`gemini-4-neon-xhigh`, fallback `gemini-4-neon-high`): cross-family end-to-end plumbing, concurrency/ops risk, legacy-path deletion order.
- **5. `c<N>-astra`** (`astra` → `gpt-6.3-astra`, its `codexAttested` node, `--mode research`): 4th family (OpenAI): cross-family dissent, invariant stress-testing, and falsifiers.
- **Optional red-team seat `c<N>-opus56-red`** (security or oracle councils only; `--model opus-cyber-56 --mode research --allow-proactive-cyber`, `claude-opus-5-6`): read-only concrete counterexamples (`file:line` bugs, clean-twin FP bypasses) with zero veto power. `c<N>-opus` stays on `claude-opus-5-5` and Step 4b keeps its usual models. A fresh Gemini Neon High pass audits every objection for sandbagging and FP traps before a seat may adopt it; it never counts in the `<k> of 5 seats answered` header that `scripts/check-council-report.mts` validates.
- **Never shard seats by subsystem:** all 5 seats read the **same full-problem data, anchors, invariants, and 6-section contract** independently. Seat every model regardless of Gemini quota; drop a seat only if dispatch/spawn fails after 1 retry (note in provenance). The one exception is the **`bitter-lesson-3` variant** (Opus + `gpt-6.3-astra` + Neon) used by [bitter-lesson-factory](../bitter-lesson-factory/SKILL.md); its report is checked with `node scripts/check-council-report.mts --variant bitter-lesson-3 <report.md>` (`<k> of 3 seats answered`, a `dropped` clause when `k < 3`).

## Hard Invariants (always inline in brief & blueprint)

- **Golden Architecture check:** every blueprint names which of the 9 tenets ([AGENTS.md](../../../AGENTS.md#golden-architecture)) each change serves or risks, and the gate that proves it.
- **Shared framing & brief anonymization ([`reference.md` §3](reference.md#3-shared-defensive-framing--brief-anonymization)):** byte-identical shared contract; all 5 seats get the same defensive formal-verification framing and anonymized fixtures, passing `scripts/check-worker-brief.mjs`.
- **Verbatim Smoking-Gun Code Evidence & Bitter-Lesson Falsification Audit ([`reference.md`](reference.md#bitter-lesson-falsification-protocol)):**
  - **Brief (Step 1):** 3–6 verbatim `main` smoking-gun snippets (see Step 1).
  - **Seat Sniff Test:** every seat's 6-section contract opens with the [Bitter-Lesson Sniff Test](reference.md#3-seat-level-bitter-lesson-sniff-test-opening-of-every-6-section-contract).
  - **Post-Draft Falsification Re-Audit (Step 4b):** also strips heuristics or hand-edited registries snuck in by seats or peer rooms (_"how do we maintain this?"_), rejects internal codes before the Section 1 Motivating Examples, and names the irreducible Bedrock beside major deletions.
- **Anti-Debt & zero pipeline flags ([`reference.md`](reference.md#anti-debt-protocol-canonical-planning-spec)):** every seat proposal AND blueprint MUST include a **Seam-Edge Table** (1 named owning stream per edge, real production entrypoint, live-trace counter `> 0`) AND **Legacy Dual Paths Deleted in Same Cutover** (zero default-OFF pipeline flags; [`.agents/rules/default-on-flip-gate.md`](../../rules/default-on-flip-gate.md)).
- **Primitive-obsession ADT check:** every council audits its target subsystem's exported types and seams and, in the same wave, replaces raw `string` values and `boolean?` flag pairs with core branded types or tagged unions ([seam-port-adts.md](../../rules/seam-port-adts.md)).
- **Standard-idiom API check:** every blueprint that adds or changes an agent-facing SDK, CLI or tool surface answers the AGENTS.md gate question (_"Does a standard Web Platform, Playwright or POSIX API already express this?"_); new `kovo.*` verbs are allowed only for host-custodied primitives, and replaced custom aliases are deleted in the same wave ([AGENTS.md](../../../AGENTS.md#engineering-defaults)).
- **Framing challenge & hostile failure quota:** every seat brief challenges the incoming framing (_"can raw facts + general tools delete this subsystem or cap?"_), compares strictly against live `main` (never a strawman draft), and meets a hostile failure quota of at least 3 concrete `file:line` failures or FP counterexamples.
- **Live target-model blind test (when LLM-facing):** run the [design-jam Step 4](../design-jam/SKILL.md) Flash blind test (`node scripts/flash-dx-eval.mts --spec <spec>`) before Step 5 or as a gating Wave-0 falsifier.
- **Trunk-First, Thin-Cutover ([`landing-and-cutover.md`](../room-manager/rules/landing-and-cutover.md)):** launch ALL disjoint per-family vertical slices at `t=0` (coupled subsystems: one 10–15 file Opus vertical PR), each declaring `Landing: main` (default) or `Landing: cutover` (thin `agents/c<N>-cutover` ONLY for final swap + legacy deletion); gates, slice, ratchet and migration patterns per that doc. Close-out runs the [origin-room sign-off](../room-manager/rules/landing-and-cutover.md#origin-room-sign-off-milestone-close-out).
- **Kernel lanes & atomic seam cutovers:** per [`parallelism-and-merging.md`](../room-manager/rules/parallelism-and-merging.md) item 6 and _Atomic kernel + host seam cutovers_.
- **Interface-first wave speed:** Execution DAGs follow [`parallelism-and-merging.md` item 9](../room-manager/rules/parallelism-and-merging.md#sprint-velocity-defaults) (≤ 3 serial hops via Wave 0 contracts, split > 5-file blockers, per-node `"afterBranches"`). The blueprint prints its critical-path hop count and ships the value unlock as at most 2–3 fat parallel PRs ahead of any follow-up mechanical codemods.
- **Plain names, proportional safeguards:** name every change by what the product does in plain English (no internal codenames), and match safeguard spend (reviews, gates, canaries) to the change's blast radius.
- **Census before guessing:** when projected lift or flips depend on unmeasured buckets, offer a fast `$0` census Wave 0 that measures them first.
- **Parallel-council collisions:** when two councils run at once and touch overlapping files or seams, the blueprint carries a 1-page collision diff (shared files, conflicting moves, which council owns each).
- **Kernel severity floor:** propose confirmation-kernel oracles/extensions only above the floor in [`r3-05-kernel-review.md`](../../rules/r3-05-kernel-review.md) (Critical/High, or justified Medium with a structural/cryptographic 0-FP witness); Low/Informational stay advisory leads.
- **Governance & safety locks:**
  - **Harness & caps sign-off:** any council touching `src/server/engine/**`, `src/server/runtime/**`, or `src/server/verify/coding-prove/**` follows [`harness-design/SKILL.md`](../../skills/harness-design/SKILL.md) and [`.agents/rules/runtime-caps.md`](../../rules/runtime-caps.md); human-only decisions never carry `recommended` ([`human-only-decisions.md`](../room-manager/rules/human-only-decisions.md)), while wire-verifiable premise upgrades and wordlist replacements keep `recommended` per [Explicitly NOT human-only](../room-manager/rules/human-only-decisions.md#explicitly-not-human-only-never-tag-humansignoff-true-or-omit-recommended). Every `needs your sign-off` item in `## Changes` (`· needs your sign-off (human-only-decisions.md#<1-5>)`) and every `Human Sign-Off` item in the blueprint / `## Execution` MUST cite `human-only-decisions.md#[1-5]` plus a 1-line trigger reason; drop any sign-off gate that cannot cite `#1`–`#5` (preserving `recommended` when zero valid `#1`–`#5` gates remain).
  - **R3-05 kernel councils:** include the 6-row Clean-Twin Counterexample Checklist (`0.0%` clean-twin FP), declare `"kernelReview": true`, and pre-include the oracle's reject-code file in the lease ([`reference.md` §5](reference.md#5-kernel-councils-clean-twin-counterexample-checklist)). Kernel review runs async after landing ([`r3-05-kernel-review.md`](../../rules/r3-05-kernel-review.md) rule 6): never prescribe `"syncKernelReview": true` or `--sync-kernel-review` as a default; only a human-approved reason may add it, passed as `"syncKernelReviewReason"` (`--sync-kernel-review-reason`; missing → `SYNC_KERNEL_REVIEW_REQUIRES_REASON`).
- **Recall councils ([`reference.md`](reference.md#recall-council-loop)):** auto-seated by [`next-council`](../next-council/SKILL.md) gate triggers; the brief opens with the mandatory `$0` death-map.

## `council-superplan` / design-jam mode (on request only)

Before Step 1, lock the BEFORE/AFTER usage (what the user types and sees today vs after) and 2–3 axioms with the user; for DX or architecture questions do this in an interactive [`design-jam`](../design-jam/SKILL.md) (its own room on request). The locked axioms go into the brief as invariants every seat must honor. Default councils skip this step.

## Execution Steps (details & templates in [`reference.md`](reference.md#step-15-execution-templates))

1. **Step 1 — Scoped Bitter-Lesson Check + Brief + 5 Prompt Files:** write `scratch/council-brief-<slug>.md` and 5 `scratch/council-<slug>-<seat>.prompt.md` files per [`reference.md` Step 1](reference.md#step-1--brief--per-seat-prompt-structure).
2. **Step 2a — Dispatch Claude + Mandatory Astra Seats (1 background `--dag`):** (Manifest with `c<N>-opus`, `c<N>-fable`, `c<N>-astra`; Astra runs on its `codexAttested` node (`local` by default); exit-42 cyber fallback, retries and model pinning: [`reference.md` Step 2a](reference.md#step-2a--claude--mandatory-astra-batch-manifest-scratchcouncil-slugjobsjson).)
3. **Step 2b — Spawn Gemini Seats in Parallel (same turn, unconditional):** read-only `c<N>-carbon` / `c<N>-neon` swarm spawns per [`reference.md` Step 2b](reference.md#step-2b--gemini-parallel-spawns-always-seated-regardless-of-quota).
4. **Step 3 — Collect & Clean Up:** wait reactively (`swarm_wait` + batch wakeup, never poll), `swarm(action="kill", ...)` each Gemini seat as soon as its file lands (never kill `monitor`), read all 5 proposals in parallel.
5. **Step 4 — Triangulate Draft Blueprint:** write `<artifactDir>/<slug>-architecture.md` opening with `## 1. Motivating Examples` ([AGENTS.md](../../../AGENTS.md#communication--design-docs)) per [`reference.md` Step 4](reference.md#step-4--draft-blueprint-artifact-contract-artifactdirslug-architecturemd).
6. **Step 4b — Falsification Re-Audit (~2m, mandatory BEFORE Step 5):** run [`reference.md` Step 4b](reference.md#step-4b--post-draft-bitter-lesson-falsification-re-audit-2m-mandatory-before-step-5) on ONLY the Draft Blueprint + snippets, key hits `M3: <objection> → <resolution>`, revise, run `node scripts/check-council-signoff-citations.mts --blueprint <blueprint.md>`, and finalize the Bitter-Lesson Re-Audit Verdict line.
7. **Step 5 — Deliver the council report (Pino-parsed format):**
   - Run `node scripts/check-council-report.mts <report.md>` (fail-closed: section order, seat header, change lines, `**Why.**`, sign-off citations), then deliver exactly per [`reference.md` Step 5](reference.md#step-5--deliver-the-council-report).
   - **Requesting room:** when a cross-room handoff started the council, put `Requested-by: @<room-handle>` on its own line above `## Summary` (omit it when the coordinator started the council) and deliver the full report plus its `<pino-action>` card(s) to that room; `@coordinator` gets only a one-line status note.
