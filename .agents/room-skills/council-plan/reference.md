# Council Plan — Templates, Anti-Debt & Recall-Council Reference

On-demand reference for [`council-plan/SKILL.md`](SKILL.md).

## Anti-Debt Protocol (canonical planning spec)

Eliminates **hollow wiring** (unit-tested primitives never reached from a real entrypoint) and **flag rot** (default-OFF dual paths on `main`). Execution lifecycle: [`landing-and-cutover.md`](../room-manager/rules/landing-and-cutover.md); full-speed dispatch: [`max-throughput/SKILL.md` §6](../max-throughput/SKILL.md#6-anti-debt-waves-at-full-speed).

### 1. Seam-Edge Table (mandatory in every seat proposal AND blueprint)

| Edge ID | Producer (file:fn)              | Consumer (file:fn)                 | Real Production Entrypoint (cli/execution/engine) | Live-Trace Counter > 0 Assertion             | Owning Stream       |
| :------ | :------------------------------ | :--------------------------------- | :------------------------------------------------ | :------------------------------------------- | :------------------ |
| `E1`    | `src/server/<dir>/a.ts:emitFoo` | `src/server/<dir>/b.ts:consumeFoo` | `execution`                                       | `<counter>` `> 0` in the real loopback trace | `<wave>-foo-wiring` |

- **One row per hop** crossing a stream lease or architecture boundary (call, event, persisted record, tool/schema/prompt contract).
- **Exactly one owning stream per edge** (`A/B`, `shared`, `tbd`, or blank is a defect); the owner writes consumer wiring + live-trace assertion.
- **Real production entrypoint:** `cli`, `execution`, or `engine` (unit-test/mock-only reachability is incomplete).
- **Live-trace assertion:** named counter/event asserted `> 0` in a real end-to-end loopback trace (mocked assertions do not count).

### 2. Legacy Dual Paths Deleted in Same Cutover (mandatory list)

Every replaced legacy module, path, or flag gets a row naming it, its deleting stream, and the cutover merge removing it. Target: zero default-OFF pipeline feature flags ([`.agents/rules/default-on-flip-gate.md`](../../rules/default-on-flip-gate.md)). "Keep legacy behind a flag for now" is a blueprint defect.

### 3. Completeness Check

Blueprint is complete only when: (1) every cross-stream diagram arrow has a Seam-Edge row; (2) every new primitive is a Producer in at least one row with a real entrypoint; (3) every owner is a named stream in the DAG; (4) every replaced path has a deletion row.

## Recall-Council Loop

Recall councils are **data-triggered and data-grounded**, never vibe-scheduled.

### 1. Objective Recall-Council Triggers

Queue a fresh `council-plan` when ANY of these fire:

| Trigger               | Source                           | Condition                                                                                                        |
| :-------------------- | :------------------------------- | :--------------------------------------------------------------------------------------------------------------- |
| `FUNNEL_CLIFF`        | `scripts/recall-death-map.mjs`   | `confirmed === 0` AND (`agentic2xxRate < 0.25` OR any single rejection `reasonCode` `count >= 10`) on any target |
| `LOW_CONVERSION`      | `recall-death-map.mjs --ub-json` | `max(ubCeiling, groundTruthCeiling) > confirmed` (`--ub-json` and/or `--ground-truth`) persisting across a wave  |
| Repeat-patch tripwire | `scripts/parallel-pulse.sh`      | `ESCALATE ARCHITECTURE MOVE` fired on a subsystem (fires `next-council` `ARCH_DEBT_TRIPWIRE` directly)           |

Target the death-map's `RANKED_BOTTLENECK` (`#1` highest-leverage funnel cliff), not the latest anecdote.

### 2. Mandatory 60-Second `$0` Pre-Council Death-Map

Before authoring ANY recall council brief, run (zero LLM, read-only, secret-free):

```bash
node scripts/recall-death-map.mjs --runs-dir <latest-warm-farm-runs-dir> \
  --ub-json <oracle-upper-bound-scorecard.json>
```

(`--sqlite <name>=<path>` adds explicit DBs; `--json` emits machine output.) Paste the resulting <= 40-line funnel table + `Triggers` block **verbatim** into Brief Section 1. A recall brief without the death-map table is a draft — do not dispatch it.

### 3. Dual-Register Framing by Model Family

The empirical baseline, codebase anchors, hard invariants, and 6-section output contract stay **100% byte-identical** across all 5 seats. Only the short narrative wrapper + lens header (and anonymized fixture labels for Claude/Astra) varies by family:

| Seats                                                        | Register of Narrative Wrapper                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| :----------------------------------------------------------- | :------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Gemini** (`c<N>-carbon`, `c<N>-neon`)                      | Full security-researcher framing: differential security-contract workflow analysis, authorization-boundary testing, chained logic flaws, proxy-driven request workflows.                                                                                                                                                                                                                                                                                                                                                                     |
| **Claude + Astra** (`c<N>-opus`, `c<N>-fable`, `c<N>-astra`) | Neutral systems-engineering / multi-tenant QA & HTTP contract verification (role-matrix contract checks, control vs. variant differential requests, tenant-isolation invariants) — zero offensive jargon, passing `scripts/check-worker-brief.mjs` ([`writing-worker-briefs.md`](../room-manager/rules/writing-worker-briefs.md)). **Brief-anonymization rule:** replace real CVE IDs + real OSS product names with anonymized fixture names (`Fixture-A`, `template-eval-case`, `sql-diff-case`) to avoid Turn-1 `[cyber]` `exit=42` stops. |

Both registers enforce filter hygiene: zero raw probe strings, zero secrets, zero raw debug dumps.

### 4. Zero-Bounce Execution DAG (Trunk-First, Thin-Cutover)

Landing modes, cutover gates and 4-lens audit: [`landing-and-cutover.md`](../room-manager/rules/landing-and-cutover.md). Worker sizing, split-on-timeout and in-worker verification: [`parallelism-and-merging.md`](../room-manager/rules/parallelism-and-merging.md#worker-sizing--speed-rules), [`test-ladder.md`](../../rules/test-ladder.md). Kernel declarations: [`r3-05-kernel-review.md` rule 1](../../rules/r3-05-kernel-review.md). Council-specific: every stream declares `"lease"` in the `--dag`; once Wave-0 spine streams land, run a 2–3m single-target cassette record/playback + `recall-death-map.mjs` checkpoint; green red gates via `node scripts/kovo-dispatch-greening.mjs --gate-log <log> [--opus-json <p0.json>] --out <dag.json>` + `kovo-dispatch.mjs --dag`.

### 5. Kernel Councils: Clean-Twin Counterexample Checklist

Any council touching `src/server/kernel/**` MUST include this counterexample table in its blueprint (each clean twin stays `confirmed: false` + named rejecting guard):

| Counterexample                    | Must Hold                                                                                                   |
| :-------------------------------- | :---------------------------------------------------------------------------------------------------------- |
| Self-ID attestation               | A foreign or membership-wrapper ID can never stand in for the caller's own attested ID                      |
| Parent / FK ID aliasing           | A parent or foreign-key ID matching the target ID is not an ownership proof                                 |
| Non-REST transport parity         | GraphQL / RPC / form transports go through the same premises as REST                                        |
| Intervening grants                | A grant issued between the control and variant requests refutes the finding                                 |
| Create-into-restricted-collection | A create landing in a collection the actor may legitimately write is not a contract violation               |
| Missing-header CSRF `403`         | A `403` caused by a missing CSRF header is neither a contract violation nor an authorization-denial premise |

Kernel streams pre-include the lease files listed in [`r3-05-kernel-review.md` rule 1](../../rules/r3-05-kernel-review.md).

## Bitter-Lesson Falsification Protocol

Grounds every council in real code from `main` and blocks heuristic bloat, benchmark overfitting, schema/key-name guessing, and model cages before a blueprint reaches the user.

### 1. Scoped Pre-Council Bitter-Lesson Check (Step 1)

Before authoring the brief, run a quick **scoped read-only Bitter-Lesson check** over the target subsystem on `main` (identifying hardcoded wordlists, schema/key-name regexes, framework-specific branches, invented thresholds, or host-side cages). Full 12-lens codebase sweeps remain milestone/on-demand — never stall a council waiting on a repo-wide sweep.

### 2. Mandatory Verbatim Smoking-Gun Snippets (Brief + Blueprint)

Include **3–6 verbatim 5–15 line code snippets** copied directly from `main` with exact clickable `file://...#L...` line links showing the actual brittle code, wordlists, or cages being targeted:

- **Verbatim only:** never paraphrase, invent pseudo-code, or approximate line ranges; verify exact lines at `HEAD`.
- **Filter-hygiene compliant:** zero secrets, zero raw probe strings or debug dumps; preserve anonymized fixture labels for Claude/Astra briefs.
- **End-to-end thread:** Brief (Step 1, all 3–6 snippets) → Blueprint artifact **"Smoking-Gun Code Evidence"** section (Step 4, all 3–6 snippets keyed to move IDs) (Step 5 chat shows no code by default; see [Step 5](#step-5--deliver-the-council-report)).

### 3. Seat-Level Bitter-Lesson Sniff Test (opening of every 6-section contract)

Every seat MUST open its proposal with a **Bitter-Lesson Sniff Test** table classifying every proposed move before Section 1:

| Move | Classification (`Deletes Heuristic/Cage` \| `Residual Heuristic (Debt)`) | Exact Deleted Code / Invariant or Debt Challenge                      |
| :--- | :----------------------------------------------------------------------- | :-------------------------------------------------------------------- |
| `M1` | `Deletes Heuristic/Cage`                                                 | Deletes `<file:fn>` wordlist via `<host custody / runtime invariant>` |
| `M2` | `Residual Heuristic (Debt)`                                              | Expands `<list/threshold>` — why no invariant yet + deletion trigger  |

- If a move _deletes_ a wordlist, heuristic, or cage via a real host custody or runtime invariant, name both the deleted code and the invariant.
- If a move _adds or expands_ a list, key-name pattern, or threshold, it MUST be flagged as `Residual Heuristic (Debt)` and explicitly challenged.

## Step 1–5 Execution Templates

### Step 1 — Brief & Per-Seat Prompt Structure

Write `<artifactDir>/scratch/council-brief-<slug>.md` (core framing + **3–6 verbatim 5–15 line `main` smoking-gun snippets**):

1. **Problem & Empirical Baseline:** exact symptoms, spend/latency/recall numbers; recall councils paste the `$0` death-map table + `Triggers` block verbatim and target `RANKED_BOTTLENECK`.
2. **Scoped Bitter-Lesson Check & Smoking-Gun Snippets:** 1–2 paragraph summary + 3–6 snippets per [Bitter-Lesson Falsification Protocol §1–2](#bitter-lesson-falsification-protocol).
3. **Hard Invariants & Constraints:** `0.0%` clean-twin FP, R3-05, Bitter-Lesson doctrine (`AGENTS.md`), polyglot / anti-overfitting check, no invented caps ([`.agents/rules/runtime-caps.md`](../../rules/runtime-caps.md)), and explicit human sign-off for any Harness Design Law / compaction / KV-prefix / concurrency / turn-phase gating change ([`human-only-decisions.md`](../room-manager/rules/human-only-decisions.md)).
4. **Key Codebase Anchors:** repo-relative paths + subsystems to inspect read-only at `HEAD`.
5. **Forced 6-Section Output Contract (byte-identical across all 5 seats):**
   - **Opening — Bitter-Lesson Sniff Test** (mandatory, before §1; [table](#3-seat-level-bitter-lesson-sniff-test-opening-of-every-6-section-contract)).
   1. Root structural diagnosis (`file:line` evidence tied to the verbatim smoking-gun snippets)
   2. Core paradigm shift & replacement architecture (with diagram)
   3. Top 5–6 boldest moves ranked by impact ÷ effort (**with exact legacy modules/wordlists/cages to DELETE**); end every proposed move with the [Headline / Why / What the agent sees / Impact / Example](#step-5--deliver-the-council-report) plus `Data:` (one measured number with its source)
   4. Aggressive All-At-Once Dependency DAG (Wave 0 = all disjoint streams; Wave 1+ = hard lease/import/cutover deps only; every stream declares `Landing: main | cutover`)
   5. Falsifiable milestone gates & held-out evaluation criteria
   6. Seam-Edge Table + Legacy Dual Paths Deleted in Same Cutover (paste exact table header)
6. **Filter-Hygiene & Brief-Anonymization:** per §3.

Write 5 files `scratch/council-<slug>-<seat>.prompt.md` (`<= 48 KB` each: `opus`, `fable`, `astra`, `carbon`, `neon`): 2–3 line lens header ("answer independently over the full problem; you will not see other seats' drafts") + full-problem brief (neutral anonymized register for `opus`/`fable`/`astra`; Gemini register for `carbon`/`neon`). End Claude/Astra prompts with: _"print your complete Bitter-Lesson Sniff Test + 6-section markdown proposal as your final stdout answer"_ (never tell `--mode research` Claude/Astra seats to `Write` to `scratch/`).

### Step 2a — Claude + Mandatory Astra Batch Manifest (`scratch/council-<slug>.jobs.json`)

```json
[
  {
    "stream": "c7-opus",
    "model": "opus",
    "mode": "research",
    "promptFile": "council-<slug>-opus.prompt.md",
    "out": "council-<slug>-opus.md"
  },
  {
    "stream": "c7-fable",
    "model": "fable",
    "mode": "research",
    "promptFile": "council-<slug>-fable.prompt.md",
    "out": "council-<slug>-fable.md"
  },
  {
    "stream": "c7-astra",
    "model": "astra",
    "mode": "research",
    "promptFile": "council-<slug>-astra.prompt.md",
    "out": "council-<slug>-astra.md"
  }
]
```

Launch as one background task (`WaitMsBeforeAsync: 500`):

```bash
node scripts/kovo-dispatch.mjs --dag "<artifactDir>/scratch/council-<slug>.jobs.json" --pool remote --timeout-sec 3600
```

- **`c<N>-astra` placement:** Codex runs on its `codexAttested` node (`local` by default, `CODEX_LOCAL_ONLY_REASON`), so `kovo-dispatch.mjs` splits it off while Opus + Fable stay on `--pool remote` (standalone: `--stream c<N>-astra --model astra --mode research --prompt-file … --out …`).
- **Regular models first:** seats run regular `opus` / `fable`. Rerun only a seat that stops with `exit=42` as `opus-cyber` / `fable-cyber` (when `~/.config/kovo/anthropic-cyber.env` is provisioned); never request cyber tiers up front, because cyber capacity is small.
- **Model pinning & failures:** `kovo-dispatch` pins `claude-opus-5-5` / `claude-fable-5-2` / `gpt-6.3-astra` (any downgrade, `safety_stops > 0`, or fallback credit exits `42` with no `out` file). Transient `503` retries once automatically; if still failed, re-dispatch only that seat. On `exit 42`, retry once with strictly neutral architecture framing + anonymized fixtures per §3; if it stops again, proceed with remaining seats and note honestly in provenance. `--mode research` never merges.

### Step 2b — Gemini Parallel Spawns (ALWAYS seated, regardless of quota)

- **Active `/swarm`:** spawn both in the same turn as Step 2a:
  - `swarm(action="add", workspace="inherit", name="c<N>-carbon", model="gemini-4-carbon-high", brief=...)` → writes ONLY `scratch/council-<slug>-carbon.md`
  - `swarm(action="add", workspace="inherit", name="c<N>-neon", model="gemini-4-neon-xhigh", brief=...)` (fallback `gemini-4-neon-high` if unavailable) → writes ONLY `scratch/council-<slug>-neon.md`
- **No active swarm:** `invoke_subagent(TypeName="research", ...)` or Gemini CLI pinned to the same models/paths (or `kovo-dispatch.mjs --model carbon|neon-xhigh --mode research --allow-gemini-research` / `"allowGeminiResearch": true` in DAG JSON so council seats never trip `GEMINI_RESEARCH_OPT_IN_REQUIRED`).
- **Read-only discipline:** `workspace="inherit"`, zero repo edits/commits/branches (a `c*-carbon`/`c*-neon` writer violates [`gemini-workers.md`](../room-manager/rules/gemini-workers.md)). Kill each via `swarm(action="kill", ...)` as soon as its file lands (never kill a standing `monitor`). Retry once on spawn failure; if still failed, note error class honestly in provenance.

### Step 4 — Draft Blueprint Artifact Contract (`<artifactDir>/<slug>-architecture.md`)

Write with `ArtifactMetadata: { UserFacing: true, RequestFeedback: true, Summary: ... }`. Synthesize aggressively (never concatenate 5 essays). Step 4 writes the **Draft Blueprint**, which MUST clear **Step 4b** before Step 5 user delivery:

1. **Provenance Header & Bitter-Lesson Re-Audit Verdict:** link all 5 `scratch/` proposals + Step 4b falsification output, exact models from `[kovo-dispatch] DONE` + swarm `model=`, any fallback/retry, explicitly list dropped seats and why (`exit 42`, quota, timeout) so `n of m` counts are honest, AND include a compact **`Bitter-Lesson Re-Audit Verdict`** line populated in Step 4b.
2. **Executive Diagnosis:** convergent root causes with verified `file:line` evidence.
3. **Smoking-Gun Code Evidence (mandatory dedicated section):** the 3–6 snippets per [§2](#2-mandatory-verbatim-smoking-gun-snippets-brief--blueprint), each keyed to a move ID (`M1…Mn`).
4. **Triangulation Matrix:** rows keyed to numbered moves `M1…Mn`; columns = 5 seats (one cell per seat: `for`, `against: <their alternative>`, `silent`, or `dropped`) + Triangulated Decision (unanimous vs unique catches, same-family vs cross-family agreement, tension resolutions).
5. **Empirical / Ground-Truth Cross-Check:** map real bugs/traces/benchmark failures against proposed moves to catch blind spots all 5 seats missed.
6. **Architecture Diagram (`mermaid`):** one clean `flowchart LR`.
7. **Top 5–6 Ranked Concrete Moves (`M1…Mn`):** number moves `M1…Mn`; for each move include modules to create/edit, exact legacy wordlists/cages/paths to delete, Bitter-Lesson disposition (`Deletes Heuristic/Cage` vs `Residual Heuristic (Debt)`), safety/review gates, plus:
   - [Headline / Why / What the agent sees / Impact / Example](#step-5--deliver-the-council-report);
   - `Data:` measured number citing the Empirical Cross-Check row or the seat file it came from;
   - `Confidence: high|medium|low — <one-line reason>`.
8. **Generalization & Anti-Overfitting Check:** held-out evaluation set beyond one language/framework/app.
9. **Aggressive All-At-Once Dependency DAG & Falsifiable Gates:** per the Step 1 contract §4 (`Landing: main | cutover` per stream, no invented caps). Sign-off gates: SKILL.md Governance.
10. **Merged Seam-Edge Table + Legacy Dual Paths Deleted:** deduplicated, single owner per edge, passing the completeness check.

### Step 4b — Post-Draft Bitter-Lesson Falsification Re-Audit (~2m, mandatory BEFORE Step 5)

Never deliver a Step 4 Draft Blueprint directly to the user. Run an independent ~2-minute read-only Bitter-Lesson counterexample falsification pass first:

- **Strict input isolation:** pass **ONLY** the Draft Blueprint (`<artifactDir>/<slug>-architecture.md`) + the verbatim smoking-gun code snippets from `main` (omit the 5 raw seat drafts and coordinator commentary so the falsification reviewer cannot anchor on group consensus).
- **Dispatch (~2m, read-only):** run `opus --effort high` AND/OR `gemini-4-neon-xhigh`:
  - **Opus (`--model opus --effort high`; cyber fallback per [Step 2a](#step-2a--claude--mandatory-astra-batch-manifest-scratchcouncil-slugjobsjson)):**
    ```bash
    node scripts/kovo-dispatch.mjs --stream c<N>-bl-audit --model opus --effort high \
      --mode research --pool remote \
      --prompt-file "<artifactDir>/scratch/council-<slug>-bl-audit.prompt.md" \
      --out "<artifactDir>/scratch/council-<slug>-bl-audit.md" --timeout-sec 900
    ```
    (Apply §3 neutral anonymized framing + stdout-only instruction.)
  - **Gemini Neon (`gemini-4-neon-xhigh`, optional parallel or alternative):** `swarm(action="add", workspace="inherit", name="c<N>-bl-audit", model="gemini-4-neon-xhigh", ...)` writing ONLY `scratch/council-<slug>-bl-audit-neon.md`, killed immediately via `swarm(action="kill", ...)` once its file lands.
- **Sole mandate:** rigorously stress-test every move in the Draft Blueprint that smells like:
  1. **Benchmark overfitting** (target-/fixture-specific patches dressed up as general architecture),
  2. **Schema or key-name guessing** (hardcoded JSON field names, cookie/header/route wordlists, regex sniffers),
  3. **Invented thresholds or micro-caps** (magic numbers outside [`.agents/rules/runtime-caps.md`](../../rules/runtime-caps.md)),
  4. **Model cages** (host-side restrictions or crutches narrowing universal primitives/LLM reasoning instead of surfacing raw host facts or custody).
- **Mandatory resolution & verdict:** key every falsification hit to its move ID: `M3: <objection> → <resolution: replaced / Residual Heuristic (Debt) / rejected because …>` so Step 5 attaches hits as `**Caveat.**` paragraphs. For every falsification hit, edit `<artifactDir>/<slug>-architecture.md` BEFORE Step 5 to either **(a)** replace the move with a cleaner **host custody or runtime invariant** that deletes the heuristic/cage, OR **(b)** explicitly label it **`Residual Heuristic (Debt)`** with its deletion condition. Apply the sign-off citation rule ([SKILL.md](SKILL.md#hard-invariants-always-inline-in-brief--blueprint)), then run `node scripts/check-council-signoff-citations.mts --blueprint <artifactDir>/<slug>-architecture.md` (fails closed on any uncited sign-off item or a missing `## 1. Motivating Examples` opening). Record the final one-line verdict in the blueprint:
  ```text
  Bitter-Lesson Re-Audit Verdict: <PASS | REVISED> (<reviewer model(s)>; <N> moves tightened to custody/runtime invariants, <M> Residual Heuristic (Debt) flagged)
  ```

### Step 5 — Deliver the council report

- **Pre-delivery gate:** Step 4b is done (the blueprint has the Smoking-Gun section and the final Re-Audit Verdict line) and `check-council-signoff-citations.mts` passes.
- **One message per topic:** never mix merge/status updates into the council report message.
- **Reader & fidelity rule:** the reader is the user, reading for 60 seconds. Write three top layers in exact order, then the execution layer, then the links, then the card. Take every fact from the blueprint, the seat proposals, or the falsification output, and never invent anything. If a change has no example, data, or snippet, write `Gap: <what is missing>` — do not fill the space with prose.

1. `## Summary`: 2–4 plain sentences. Say what is broken, in user terms and with the one number that shows it; what the council proposes; and how far the seats agree. No IDs, no flags, no file names.
2. `## Changes`:
   - Header line above the change list: `<k> of 5 seats answered (<Seats>) · <Dropped> dropped: <reason> · falsification: <verdict>` (omit the dropped clause if all 5 answered; e.g. `3 of 5 seats answered (Carbon, Neon, Astra) · Opus, Fable dropped: safety stop (exit 42) · falsification: REVISED → PASS, 10 hits closed`).
   - One numbered line per change, in execution order:
     `N. **<change in plain words>** — <n> of <m> seats · for: <Seat, Seat> · against: <Seat> · confidence: high|medium|low`
     (add `· needs your sign-off (human-only-decisions.md#<1-5>)` with a 1-line trigger reason only when a cited [`human-only-decisions.md`](../room-manager/rules/human-only-decisions.md) `#1`–`#5` rule applies; `m` counts only the seats that answered).
3. `## Why each change`: one item per change, numbered the same. Each item has these labelled paragraphs, omitting any it has no material for:
   - `**Headline.**` one plain sentence on what changes for the user, with no code identifiers;
   - `**Why.**` one or two sentences on the mechanism;
   - `**What the agent sees.**` the exact commands, messages or errors a coding agent or worker gets today vs after, in two short terminal blocks (Today, After);
   - `**Impact.**` outcome numbers (never lines of code), each with its source (run, cell, seat file) or `not measured`;
   - `**Example.**` one real case, today vs after, in plain words; when the change covers several situations, use a `situation | today | after` table instead;
   - `**Caveat.**` falsification hits on this change, residual-heuristic debt, preconditions;
   - `**Dissent (<Seat>).**` what a seat proposed instead;
   - `**Gap.**` the missing material, said plainly.

   No code by default: show code only when the user asks, then one diff of 8 lines or fewer; never an After block made only of comments. Omit What the agent sees or Example only with a **Gap.** line saying why.

4. `## Execution`: streams, waves, gates, DAG, file tables, and seam edges. Pino folds this section for the agents, so it may stay dense.
5. **Links:** one line linking the blueprint (`file://`), the 5 raw seat proposals (`scratch/`), and the Step 4b falsification output (`scratch/council-<slug>-bl-audit*.md`).
6. **`<pino-action>` card(s), last:** Option `a` (`recommended`) = **"Execute the entire blueprint all at once"** (full parallel DAG + auto-chained cutover — a single-pick go decision, not a bundle of independent parts) when zero cited [`human-only-decisions.md`](../room-manager/rules/human-only-decisions.md) `#1`–`#5` gates apply. Mixed councils (non-sign-off moves plus cited `#1`–`#5` items) emit two cards: `<TAG>-CORE` with `recommended`, and `<TAG>-SIGNOFF` citing `human-only-decisions.md#<1-5>` with no `recommended` (enforced by `check-council-signoff-citations.mts`) but with the stance line per [`human-only-decisions.md`](../room-manager/rules/human-only-decisions.md). Card attributes, titles and `pick='any'`: [`pino-action-cards.md`](../room-manager/rules/pino-action-cards.md).

- **Drop from the top layers:** redundant `TL;DR:` lines that repeat `## Summary`; backticked Verdict callouts; and findings that are not attached to a change (fold each finding into the change that fixes it; if no change fixes it, it is a caveat or an open question, not a top-level section).
