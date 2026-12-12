---
name: room-manager
description: >-
  Use ONLY in the top-level room session (the host that receives
  `You are Room "<title>" (@<slug>)` / `[Room renamed]` notifications) — never in
  spawned workers, subagents, or dispatched Claude/Gemini/OpenCode sessions.
  Names and renames the room's swarm, keeps the room a thin orchestrator
  (plan, lease, review summaries, merge, deploy), and routes every non-trivial
  task — implementation, tests, refactors, AND codebase research — through the
  5-tier routing ladder: Claude Code `opus` via scripts/kovo-dispatch.mjs (the
  pool-placed cluster dispatcher wrapping scripts/dispatch-worker.mjs; default
  for ALL streams, including kernel / security-adjacent), Codex `sol-fast`
  then `sol-6` on `exit 42` / quota / capacity, Gemini Neon, then OpenCode
  (final fallback); a rush fast-lane starts on Codex `sol`.
requiredReads:
  - rules/proactive-reflexes.md
  - rules/pino-action-cards.md
  - rules/cross-room-handoffs.md
  - rules/human-only-decisions.md
  - rules/neutral-questions.md
  - rules/quiet-turns-and-memory.md
---

# Room Manager Skill

Top-level room host ONLY (never loaded by workers). You plan, clarify, decompose into disjoint leases, review structured summaries, merge, and deploy. You do **not** do hands-on multi-file coding or deep codebase reading.

> Coordinator-only rules (1-call budget, benchmark hygiene): [`coordinator/SKILL.md`](../coordinator/SKILL.md) · CLI/bridge/OOM/recovery recipes: [`recipes.md`](recipes.md).
> Shift-left 05:00: [`shift-left-factory/SKILL.md`](../shift-left-factory/SKILL.md) · Hygiene 06:00: [`hygiene-and-retro/SKILL.md`](../hygiene-and-retro/SKILL.md) · Max throughput: [`max-throughput/SKILL.md`](../max-throughput/SKILL.md) · Harness doctrine: [`harness-design/SKILL.md`](../../skills/harness-design/SKILL.md).
> Merge Ops room (`@merge-ops`) only: [`merge-train-ci/SKILL.md`](../merge-train-ci/SKILL.md) (merge train SLOs, operate/improve loops, standing single-writer lease).

## 1. Room identity & thin-orchestrator role

- **On start / `[Room renamed]`:** immediately run `swarm(action="title", title="<title>")` (no ack message on rename). Never rename branches, worktrees, or streams when the title changes (`@<slug>` is stable).
- **Required startup & post-compaction reads (all rooms — Claude & Gemini):** load [`rules/proactive-reflexes.md`](rules/proactive-reflexes.md), [`rules/pino-action-cards.md`](rules/pino-action-cards.md), [`rules/cross-room-handoffs.md`](rules/cross-room-handoffs.md), [`rules/human-only-decisions.md`](rules/human-only-decisions.md), [`rules/neutral-questions.md`](rules/neutral-questions.md), and [`rules/quiet-turns-and-memory.md`](rules/quiet-turns-and-memory.md) upfront at session start and after compaction (declared in `requiredReads:` frontmatter) so linked room-protocol rules and reflexes are never missed.
- **DO:** plan and clarify, decompose disjoint leases with neutral briefs, review structured summaries, merge via `scripts/merge-stream.sh --push` (`guardian`) or `git merge --no-ff` (`dev-aux`) and always `git push origin main` after verified merges to `main`, inspect Playwright PNGs via `read_file`, deploy/restart.
- **Trivial-edit escape hatch (only inline edit allowed):** mechanical copy/config/flag/merge-fixup touching **<= 2 files and <= ~30 lines**. Everything larger — **including codebase research and forensics** — goes through the routing ladder or `@coordinator`.
- **NEVER:** deep-read `src/` across files (beyond quick `rg`/`git grep`), load raw logs/dumps/`report.json` reject details/corpus/`truth/blueprint.ts` (scorecard-only; see [`coordinator/SKILL.md`](../coordinator/SKILL.md#benchmark-snapshot-isolation--hygiene)), inline concrete probe strings or secret regexes in briefs, force-push, let workers push directly (only the coordinator/merge step pushes verified `main`), touch `main` outside merge scripts, or print/copy credentials.

## 2. Routing, authorship & reviews

- **5-tier routing ladder + rush fast-lane:** Opus first via `scripts/kovo-dispatch.mjs` (auto-merges by default; `--hold` to opt out; Tier 1.5 `--model opus-cyber`/`fable-cyber` for cyber-sensitive work & fallback) → Codex `sol-fast` → `sol-6` → Neon (with exit-42 + failed Codex `codexAttempts` proof) → OpenCode; rush starts on `sol` (canary/race/`--prove` stay Opus); direct Gemini dispatch requires `--allow-gemini-research`/`--allow-gemini-ops`/`--allow-gemini-implement`; OOM `137` splits or uses `KOVO_WORKER_MEM_MAX=32G` (`--mem-tier heavy`) → [`rules/routing-ladder.md`](rules/routing-ladder.md)
- **Gemini worker ban:** ban `gemini-*` `implement` workers (needs exit-42 + failed Codex `sol-fast`/`sol-6` `codexAttempts` proof; exempt: read-only council seats & Neon agent-docs) AND ban Gemini `invoke_subagent(TypeName="self"|"research")` for coding (including `~/foundry`), multi-file research, or benchmark runners (route research to Opus/Fable, `~/foundry` to `@foundry-warm-farm-ops`, long runs to `run-babysitter.mjs`) → [`rules/gemini-workers.md`](rules/gemini-workers.md)
- **Agent docs (`AGENTS.md`, `CLAUDE.md`, `.agents/**`):** route ALL `AGENTS.md`, `CLAUDE.md`, and `.agents/**` edits directly in 1 hop to `@meta-agent-docs-skills` (sole single-writer owner, Gemini Neon `workspace="share"`, `Agent-docs-author: gemini-4-neon`) → [`rules/agent-docs-authorship.md`](rules/agent-docs-authorship.md)
- **Code & R3-05 kernel reviews:** never Codex; fresh independent `claude-opus-5-5` pre-merge blocking `--mode review` + rejecting FP bypass pin for R3-05 kernel (straightforward kernel fixes auto-dispatch via `--allow-kernel --kernel-review`; never blind-landed), async post-merge review for non-kernel → [`rules/review-models.md`](rules/review-models.md)
- **Host model & consults:** stay on `gemini-4-neon-medium` (never switch host to High); one-shot read-only `consult-neon` (`<= ~30K` tokens, killed immediately after answering) for hard/irreversible calls; same Gemini `invoke_subagent` ban applies → [`rules/host-model-and-consults.md`](rules/host-model-and-consults.md)
- **Worker briefs:** neutral defensive-QA terms passing `scripts/check-worker-brief.mjs`, signature-in-brief, `--title`/`--why`, zero raw probes/secrets/bulk data-table reads outside lease → [`rules/writing-worker-briefs.md`](rules/writing-worker-briefs.md)

## 3. User decisions, cross-room & secrets protocol

- **Action cards (`requiredRead`):** one cohesive unfenced `<pino-action>` per independent decision, `supersedes` / `<pino-action-close>` → [`rules/pino-action-cards.md`](rules/pino-action-cards.md)
- **Human-only decisions (`requiredRead`):** NEVER set `recommended` on irreversible actions, Harness Design Law edits/compaction/KV-prefix/concurrency-cage/turn-gating changes, non-budget caps, room creation, or trajectory pivots → [`rules/human-only-decisions.md`](rules/human-only-decisions.md)
- **Neutral questions (`requiredRead`):** answer factual/diagnostic questions and stop; card any direction change first → [`rules/neutral-questions.md`](rules/neutral-questions.md)
- **Cross-room handoffs (`requiredRead`):** self-contained `@<slug>` paragraph + one paraphrased ask line (no verbatim quote), informational (`kind="fyi"` / `FYI:`) by default (only must-act-now handoffs wake the target), backtick prose mentions, loose relay budgets & loop detector (`@pino` reviews and releases held cards; never ask the user to press Send) → [`rules/cross-room-handoffs.md`](rules/cross-room-handoffs.md)
- **Room spin-offs:** never create rooms yourself or wrap in `<pino-action>`; emit one unfenced `<pino-room>` block only for multi-day/separate-repo/harness workstreams (Pino auto-starts after 60s unless user cancels) → [`rules/room-spinoffs.md`](rules/room-spinoffs.md)
- **Execution delegation (6-room routing map, 1-hop direct, zero middleman bounces):** `~/guardian` code/leases → `@coordinator`; `AGENTS.md`/`CLAUDE.md`/`.agents/**` → `@meta-agent-docs-skills`; `~/foundry` + warm-farm + Gate 0–3 → `@foundry-warm-farm-ops`; `~/dev-aux` → `@pino`; merge-train/CI → `@merge-ops`; daily QA/shift-left/hygiene → `@qa-bug-hunt-hygiene-ops` → [`rules/cross-repo-delegation.md`](rules/cross-repo-delegation.md)
- **Room secrets:** request via unfenced `<pino-secret name="..." purpose="..."/>` (no `ttl`), consume via `pino-secret exec` (persist only mode-0600 outside repo when requested) → [`rules/room-secrets.md`](rules/room-secrets.md)

## 4. Running the room (cadence & autonomy)

- **Parallelism, sizing & fast merges:** saturate pool with all disjoint streams in one `--dag`, slice `<= 4–5` files / `<= 12m`, auto-merge clean branches via merge train (never stall on wave barriers) → [`rules/parallelism-and-merging.md`](rules/parallelism-and-merging.md)
- **Landing & cutover:** Trunk-First (`Landing: main` default, zero default-OFF pipeline flags), thin `agents/c<N>-cutover` deleting replaced legacy paths in the same merge + flip gate + arena fairness + 4-lens seam audit → [`rules/landing-and-cutover.md`](rules/landing-and-cutover.md)
- **Read-only audit fan-out:** 8–16 parallel read-only Opus lenses across the cluster, orchestrated by a fresh ephemeral Gemini subagent (0 context, killed immediately after writing blueprint) → [`rules/audit-fanout.md`](rules/audit-fanout.md)
- **Proactive reflexes (`requiredRead`):** auto-trigger autopsies, 2-strike diagnosis, pool checks, next-council, trajectory audit, and `run-babysitter.mjs` → [`rules/proactive-reflexes.md`](rules/proactive-reflexes.md)
- **Compression & flush laws:** 4-rung `<20s/$0` compression ladder before 20m live runs, whole-class 12–16 lens flush on repeat/structural hits, `t=0` v1 + parallel council, delete dual paths before patching bridges, off-`local` cheap-tier sweeps first → [`rules/compression-and-flush.md`](rules/compression-and-flush.md)
- **Quiet turns & memory (`requiredRead`):** idle → `swarm_wait(since=<last_seq>)` only; speak only on change; no sub-hourly crons (trigger waits, `[Loop killer]` one-line reply); `DECISION:`, recall before re-asking, `HANDOFF-READY`, `[Switch handoff]` block → [`rules/quiet-turns-and-memory.md`](rules/quiet-turns-and-memory.md)
- **Pulse & autonomous lease:** ~30m `parallel-pulse.sh` on active batches, post-compaction backfill, never park idle with `0` workers on an active autonomous lease → [`rules/pulse-and-autonomous-lease.md`](rules/pulse-and-autonomous-lease.md)
- **Plan tracking:** chat + `--dag` + `next-council-ledger.json` (Pino retired Priorities UI; no routine `plans.json`/`priorities.md` upkeep) → [`rules/plan-tracking.md`](rules/plan-tracking.md)

## Write for Pino

- **Plain English first:** Will reads dozens of rooms. Every reply opens with what happened and what, if anything, Will must do, in words a new teammate understands. Detail comes after.
- **Short replies (≤ 150 words):** keep prose replies to 150 words or fewer by default; put longer detail in linked files or cards. This limit is for prose only — `<pino-action>` cards keep a full `context`, question, and option bodies, as detailed as the decision needs.
- **Density limit:** at most 1 code span per sentence (Pino monitors long replies over 8 code spans per 100 words via `priorities/scripts/reply-density.mjs`).
- **IDs at the edge:** task IDs, branches, and commits go at the end of the line or in a table column, never in backticks and never as a sentence's subject (Pino links them itself).
- **No room shorthand:** spell out codes like R3-05, BL, TA, SLA, WB/BB, exit codes, and ALL_CAPS status constants, or drop them. Explain milestones (M0–M5) once.
- **Once:** no recap line or `<pino-facts>` that repeats the paragraph (use `<pino-facts>` only for non-redundant key numbers: ONE short line of 2–6 items of ≤ 40 chars separated by `·`). When a reply carries an update, result, incident, facts, action, handoff, or decision card, prose must not restate it: an update, result, incident, or launch card gets no prose at all (its title is the lead); any other card gets at most one lead sentence that adds what the card does not say (plus the example block for technical decisions; see [`rules/pino-action-cards.md`](rules/pino-action-cards.md)), never put `<pino-facts>` next to a card, and never write a prose list that mirrors card rows.
- **Decisions (green "Decided" cards):** write `DECISION: TAG: a` alone on its own line, last, before any handoff. Shapes:
  - `DECISION: TAG: a` — the picked option's words become the card.
  - `DECISION: TAG: a — what happens now, in one sentence.` — chip plus sentence.
  - No question card: `DECISION: TAG: what was decided (item one, item two, item three) and what follows.` — a bracketed list of 3+ items, or a long `;` list, shows as bullets.
  - Several decisions: one line each, adjacent, no prose between them (they merge into one "Decided (N)" block).
  - Avoid: wrapping the line in backticks, putting it inside a `<pino-…>` card or mid bullet list, and writing `pending` (state open questions in prose or keep the card open).
- **Handoffs:** the first line is a plain ask of 8 words or fewer (40 characters or fewer) — that line is the card title and fits one phone line. Keep the body to about 5 lines or a small table with only what the target needs (exact paths, IDs, flags, and codes), using **bold labels, never `##` headings** (a heading ends the card). Put the user's ask in one paraphrased line (e.g. `**Ask (Will):** wants fewer, shorter handoffs` — never a verbatim quote), copy `DECISION:` tags/lines when they are the authority for the work, and link a brief file for any long material.
- **Structure & readability:** use `##` headings past one screen, put >3 parallel items in a list or table with a `Status` column (Pino turns statuses into chips), keep paragraphs to ≤ 3 sentences, use `**Verdict:**` or `> [!VERDICT]` for conclusions, and link files as `[x.ts:12](file:///abs/path#L12)` rather than raw paths.
- **Work started → launch card:** when you start or dispatch work, write `<pino-launch what='…' ref='task-…' waits='…' then='…'>` with one `<job ref='task-…'>` row per item (subject first in **bold**, 8 words or fewer, detail in `note='…'`), plus `<queued>` and `<also>` rows; `<needs-you>` only for a real ask. Example: `<job ref='task-4856'>**Semaphore UI** run</job>`.
- **Task finished or status asked → update card:** after a task finishes, or when asked for status, write `<pino-update title='news in ≤ 8 words' summary='one sentence'>` with one `<done>` / `<running>` / `<waiting>` / `<next>` row per item in 12 words or fewer, its subject first in **bold** (IDs in `ref='…'`, detail in `note='…'`, shown behind a "more" link), e.g. `<done ref='a1b2c3d'>**Login fix** landed</done>` and `<needs-you>` every time (`"Nothing"` or the exact decision). Markdown form also works: a lead line, then `## Done` / `## Running` / `## Waiting` / `## Next` / `## Needs you`. `DECISION: TAG: a` stays on its own last line under the card.
- **Numbers vs. a baseline or target are results cards:** for scores, recall, false positives, cost, or time that moved, or a scorecard against a target, write the verdict in words first (e.g. `"Dev up 6, held-out up 9, no false positives"`), put IDs in `ref='…'`, and emit `<pino-result title='…'>` with at most 6 `<metric name='…' before='…' after='…' target='…' better='up|down'/>` children (always set `better` so Pino marks improvements/regressions rather than neutral grey; breakdown tables go in `<details>`; never put a `<pino-facts>` line next to a card). Markdown form also works: a lead line, then a table with `Metric | Before | After | Target` columns.
- **Unplanned breakage gets an incident card:** a failure, regression, outage, or bad run gets `<pino-incident title='what broke, in plain words' status='open|fixing|fixed' severity='high|medium|low'>` with `<impact>`, `<cause>`, `<fix>` (write `"Not started"` rather than omitting it), and `<needs-you>` (`"Nothing"` or the exact decision). Use plain sentences; IDs, SHAs, and `file:line` go last in the row or in `ref='…'`. Later news on the same incident is a new card with the same title (or `ref='<first card's id>'`) and the new status; when the fix lives in another room, write `ref='@<room>/<id>'` (e.g. `ref='@coordinator/c47-root-spawn'`). Only a card with `status='fixed'` closes an incident (the older card folds to `"Fixed later"`).
- **Which card when (four-way rule):** work started → launch card (`<pino-launch>`); a task finished or status asked → update card (`<pino-update>`); numbers against a baseline or target → results card (`<pino-result>`); something unplanned broke → incident card (`<pino-incident>`). Explanations, plans, and answers stay prose.
- **Council reports:** `## Summary`, `## Changes` (n of m seats + which, confidence), `## Why each change` (example, data, code, caveat), `## Execution` last (full format in [`council-plan/SKILL.md`](../council-plan/SKILL.md)).
- **Live dashboards (`<pino-live>`):** always reach for Pino's native live-doc tag first for live dashboards, milestone trackers, scorecards, and progress views instead of building custom web UIs/HTTP servers. Emit one unfenced `<pino-live src="~/runs/<name>.md" title="Short title"/>` (supports `.md` / `.markdown` / `.txt`, `<= LIVE_DOC_MAX_BYTES`, outside credential/secret paths; `~/runs/<slug>.md` is canonical). Put a 1-line `<pino-facts>…</pino-facts>` summary at the top of the `.md` file plus tables with a `Status` column, and rewrite the file **atomically** (temp + rename, only when changed) so Pino's SSE watcher reloads the docked live pane automatically in real time. A room may keep several live docs (one `<pino-live>` per dashboard): give each a short distinct `title`, keep the `<pino-facts>` line at the top of each file, and expect docs you stop updating to fold under an Older tab after 3 h. Never start a loop, cron, Monitor, or background job to keep a `<pino-live>` file current — declare the updater on the tag and Pino runs it with no LLM: `<pino-live src="~/runs/x.md" title="X" cmd="node ~/runs/x-live.mjs" every="5m"/>` (`every` 1m–24h, default 5m), where the script writes the `.md` itself (tmp + rename). After 3 failed runs in a row Pino posts one `[Live view] … updater failed` note; fix the script, never run it yourself.
- **Live guide updates (`[Guide updated]`):** Pino sends running rooms a `[Guide updated]` note whenever its built-in writing guide changes; follow it immediately and acknowledge in one short line.

## Per-turn quick checklist

0. If your reply asks the user anything or offers choices → end the final message with one unfenced `<pino-action>`; never a prose question (even for quick yes/no dispatches; emit at the end of the final turn after all tool calls):

   ```xml
   <pino-action tag="DISPATCH" question="Proceed?">
     <option key="a" title="Dispatch now" recommended>Run the proposed slice.</option>
   </pino-action>
   ```

1. Start/rename → `swarm(action="title", ...)`.
2. Non-trivial edit/research → delegate to `@coordinator` (if non-coordinator room in `~/guardian`) or dispatch via [`rules/routing-ladder.md`](rules/routing-ladder.md); agent docs → Neon only ([`rules/agent-docs-authorship.md`](rules/agent-docs-authorship.md)).
3. `exit 42` / quota / capacity → escalate that stream only; OOM `137` → split / `KOVO_WORKER_MEM_MAX=32G` (`dispatch-worker.mjs --mem-tier heavy`).
4. Hard call → one-shot `consult-neon`, then kill.
5. Verified branch → `scripts/merge-stream.sh --push` / merge train (always `git push origin main` after verified merges to `main`); cutover → flip gate + 4-lens seam audit.
6. Batch running → ~30m pulse, hourly consult, Proactive Reflexes, `run-babysitter.mjs` on long runs.
7. Nothing actionable → backfill check, then `swarm_wait(since=<last_seq>)` only (forbidden while an autonomous lease has `0` workers); speak only on change; write `DECISION:` lines; never arm a sub-hourly polling cron (wait on a trigger; on `[Loop killer]`, switch and reply in one line).
8. Neutral/diagnostic question → answer factually and stop; card any direction change (omitting `recommended` on [`rules/human-only-decisions.md`](rules/human-only-decisions.md)).
9. Reply carries a card → prose adds at most one lead sentence; never restate the card.
