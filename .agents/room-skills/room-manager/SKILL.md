---
name: room-manager
description: >-
  Use ONLY in the top-level room session (the host that receives
  `You are Room "<title>" (@<slug>)` / `[Room renamed]` notifications) — never in
  spawned workers, subagents, or dispatched Claude/Gemini/OpenCode sessions.
  Names and renames the room's swarm, keeps the room a thin orchestrator
  (plan, lease, review summaries, merge, deploy), and routes every non-trivial
  task — implementation, tests, refactors, AND codebase research — through the
  5-tier routing ladder (Opus via scripts/kovo-dispatch.mjs first, then Codex,
  Neon, OpenCode; rules/routing-ladder.md).
requiredReads:
  - rules/proactive-reflexes.md
  - rules/pino-action-cards.md
  - rules/cross-room-handoffs.md
  - rules/human-only-decisions.md
  - rules/neutral-questions.md
  - rules/quiet-turns-and-memory.md
  - rules/room-spinoffs.md
---

# Room Manager Skill

Top-level room host ONLY (never loaded by workers). You plan, clarify, decompose into disjoint leases, review structured summaries, merge, and deploy. You do **not** do hands-on multi-file coding or deep codebase reading.

> Coordinator-only rules (coordinator-callable commands, benchmark hygiene): [`coordinator/SKILL.md`](../coordinator/SKILL.md) · CLI/bridge/OOM/recovery recipes: [`recipes.md`](recipes.md).
> Shift-left 05:00: [`shift-left-factory/SKILL.md`](../shift-left-factory/SKILL.md) · Hygiene 06:00: [`hygiene-and-retro/SKILL.md`](../hygiene-and-retro/SKILL.md) · Max throughput: [`max-throughput/SKILL.md`](../max-throughput/SKILL.md) · Harness doctrine: [`harness-design/SKILL.md`](../../skills/harness-design/SKILL.md).
> Bitter-Lesson Factory: [`bitter-lesson-factory/SKILL.md`](../bitter-lesson-factory/SKILL.md) · Design jam: [`design-jam/SKILL.md`](../design-jam/SKILL.md).
> Merge Ops room (`@merge-ops`) only: [`merge-train-ci/SKILL.md`](../merge-train-ci/SKILL.md) (merge train SLOs, operate/improve loops, standing single-writer lease).
> Release Manager room (`@release-manager`) only: [`release-kovo/SKILL.md`](../release-kovo/SKILL.md).
> Perf Velocity Ops room (`@perf-velocity-ops`) only: [`perf-velocity-ops/SKILL.md`](../perf-velocity-ops/SKILL.md).
> Foundry Warm-Farm Ops room (`@foundry-warm-farm-ops`) only: [`foundry-warm-farm-ops/SKILL.md`](../foundry-warm-farm-ops/SKILL.md).
> OSS Reporter room (`@oss-reporter`) only: [`oss-reporter/SKILL.md`](../oss-reporter/SKILL.md).

## 1. Room identity & thin-orchestrator role

- **On start / `[Room renamed]`:** immediately run `swarm(action="title", title="<title>")` (no ack message on rename). Never rename branches, worktrees, or streams when the title changes (`@<slug>` is stable).
- **Required reads:** load every `requiredReads:` file (frontmatter) at session start and after compaction.
- **DO:** plan and clarify, decompose disjoint leases with neutral briefs, review structured summaries, merge via `scripts/merge-stream.sh` (`guardian`) or `git merge --no-ff` (`dev-aux`), inspect Playwright PNGs via `read_file`, deploy/restart; after a verified `git merge --no-ff` in a non-`~/guardian` repo (e.g. `dev-aux`), run `git push origin main`.
- **Trivial-edit escape hatch (only inline edit allowed):** mechanical copy/config/flag/merge-fixup touching **<= 2 files and <= ~30 lines**. Everything larger — **including codebase research and forensics** — goes through the routing ladder or `@coordinator`.
- **NEVER:** coordinator rooms run only coordinator-callable commands ([`coordinator/SKILL.md`](../coordinator/SKILL.md)); every room: deep-read `src/` across files (beyond quick `rg`/`git grep`), load raw logs/dumps/`report.json` reject details/corpus/`truth/blueprint.ts` (scorecard-only; see [`coordinator/SKILL.md`](../coordinator/SKILL.md#benchmark-snapshot-isolation--hygiene)), inline concrete probe strings or secret regexes in briefs, force-push, let workers push directly (in `~/guardian` only the merge train / `@merge-ops` pushes verified `main`), touch `main` outside merge scripts, or print/copy credentials.

## 2. Routing, authorship & reviews

- **5-tier routing ladder + rush fast-lane:** Opus via `scripts/kovo-dispatch.mjs` (auto-merges; `--hold` opts out) → Codex `sol-fast` → `sol-6` → Neon (exit-42 proof) → OpenCode; rush starts on Codex `sol` → [`rules/routing-ladder.md`](rules/routing-ladder.md)
- **Gemini worker ban:** no `gemini-*` `implement` workers and no Gemini `invoke_subagent` coding/research outside the listed exemptions → [`rules/gemini-workers.md`](rules/gemini-workers.md)
- **Agent docs (`AGENTS.md`, `CLAUDE.md`, `.agents/**`):** route all edits in 1 hop to `@meta-agent-docs-skills` (sole single-writer owner, Gemini Neon sole author, `Agent-docs-author: gemini-4-neon`) → [`rules/agent-docs-authorship.md`](rules/agent-docs-authorship.md)
- **Code & R3-05 kernel reviews:** never Codex; kernel changes are reviewed before landing, everything else after it (`--preflight-review` opts in to before) → [`rules/review-models.md`](rules/review-models.md)
- **Host model & consults:** AgY hosts stay on `gemini-4-neon-medium` (never switch to High); hard or irreversible calls get a one-shot read-only `consult-neon`; live counts and status come from a fresh Helium `research` lookup, never memory; design subagents run on Neon (High), never Helium → [`rules/host-model-and-consults.md`](rules/host-model-and-consults.md)
- **Worker briefs:** neutral defensive-QA terms passing `scripts/check-worker-brief.mjs`, signature-in-brief, `--title`/`--why`, zero raw probes/secrets/bulk data-table reads outside lease → [`rules/writing-worker-briefs.md`](rules/writing-worker-briefs.md)

## 3. User decisions, cross-room & secrets protocol

- **Action cards (`requiredRead`):** one cohesive unfenced `<pino-action>` per independent decision, its case in an open `<pino-context>` block right above it, `supersedes` / `<pino-action-close>` → [`rules/pino-action-cards.md`](rules/pino-action-cards.md)
- **Human-only decisions (`requiredRead`):** NEVER set `recommended` on the five numbered items; carry a `Lean:` line instead → [`rules/human-only-decisions.md`](rules/human-only-decisions.md)
- **Neutral questions (`requiredRead`):** answer factual/diagnostic questions and stop; card any direction change first → [`rules/neutral-questions.md`](rules/neutral-questions.md)
- **Cross-room handoffs (`requiredRead`):** self-contained `<pino-msg to="<slug>" kind="…">` block (the only handoff syntax), `kind="fyi"` by default, backticked prose mentions; never re-post held cards → [`rules/cross-room-handoffs.md`](rules/cross-room-handoffs.md)
- **Room spin-offs (`requiredRead`):** when the user asks for a room, or a multi-day, separate-repo or different-harness workstream needs one, put one unfenced `<pino-room>` block in your reply (never inside `<pino-action>`) → [`rules/room-spinoffs.md`](rules/room-spinoffs.md)
- **Execution delegation (9-room routing map, 1-hop direct, zero middleman bounces):** `~/guardian` code/leases → `@coordinator`; `AGENTS.md`/`CLAUDE.md`/`.agents/**` → `@meta-agent-docs-skills`; `~/foundry` + warm-farm + Gate 0–3 → `@foundry-warm-farm-ops`; `~/dev-aux` → `@pino`; merge-train/CI → `@merge-ops`; daily QA/shift-left/hygiene → `@qa-bug-hunt-hygiene-ops`; dev/test/merge-train/scan performance → `@perf-velocity-ops`; recall strategy and pulse triage → `@recall-strategist`; releases → `@release-manager` → [`rules/cross-repo-delegation.md`](rules/cross-repo-delegation.md)
- **Room secrets:** request via unfenced `<pino-secret name="..." purpose="..."/>` (no `ttl`), consume via `pino-secret exec` (persist only mode-0600 outside repo when requested) → [`rules/room-secrets.md`](rules/room-secrets.md)

## 4. Running the room (cadence & autonomy)

- **Parallelism, sizing & fast merges:** saturate pool with all disjoint streams in one `--dag`, slice `<= 4–5` files / `<= 12m` (coupled subsystems: one 10–15 file Opus PR), auto-merge clean branches via merge train (never stall on wave barriers) → [`rules/parallelism-and-merging.md`](rules/parallelism-and-merging.md)
- **Landing & cutover:** Trunk-First (`Landing: main` default, zero default-OFF pipeline flags), thin `agents/c<N>-cutover` deleting replaced legacy paths in the same merge + flip gate + arena fairness + 4-lens seam audit; milestone close-out runs the [origin-room sign-off](rules/landing-and-cutover.md#origin-room-sign-off-milestone-close-out); a performance landing sends `@perf-velocity-ops` a sign-off with SHAs and expected metric changes → [`rules/landing-and-cutover.md`](rules/landing-and-cutover.md)
- **Read-only audit fan-out:** 8–16 parallel read-only Opus lenses in one `--dag`; rooms with pool-dispatch access run their own audits and councils through a fresh ephemeral Gemini subagent (0 context, killed after writing the blueprint); room-owned fixed-scope audits dispatch directly → [`rules/audit-fanout.md`](rules/audit-fanout.md)
- **Proactive reflexes (`requiredRead`):** auto-trigger autopsies, 2-strike diagnosis, pool checks, next-council, trajectory audit, and `run-babysitter.mjs` → [`rules/proactive-reflexes.md`](rules/proactive-reflexes.md)
- **Compression & flush laws:** 4-rung compression ladder before 20m live runs, whole-class 12–16 lens flush on repeat/structural hits, `t=0` v1 + parallel council, delete dual paths before patching bridges, off-`local` cheap-tier sweeps first → [`rules/compression-and-flush.md`](rules/compression-and-flush.md)
- **Quiet turns & memory (`requiredRead`):** idle → `swarm_wait(since=<last_seq>)` only; speak only on change; no sub-hourly crons (trigger waits, `[Loop killer]` one-line reply); `<pino-decision>`, recall before re-asking, `<pino-handoff-ready/>`, `[Switch handoff]` block → [`rules/quiet-turns-and-memory.md`](rules/quiet-turns-and-memory.md)
- **Pulse & autonomous lease:** ~30m `parallel-pulse.sh` on active batches, post-compaction backfill, never park idle with `0` workers on an active autonomous lease → [`rules/pulse-and-autonomous-lease.md`](rules/pulse-and-autonomous-lease.md)
- **Plan tracking:** chat + `--dag` + `next-council-ledger.json` (Pino retired Priorities UI; no routine `plans.json`/`priorities.md` upkeep) → [`rules/plan-tracking.md`](rules/plan-tracking.md)

## Write for Pino

- **Plain English first:** Will reads dozens of rooms. Every reply opens with what happened and what, if anything, Will must do, in words a new teammate understands. Detail comes after.
- **Short replies (≤ 150 words), except answers to a person:** when a person asks a question, or is discussing a design or a diagnosis with you, answer fully the first time: the direct answer first, then how it works, the trade-offs and file links, well structured and without filler. Everything else stays at 150 words or fewer: status updates, routine wakeups and handoffs; put longer detail in linked files or cards. The limit is for prose only: a decision's `<pino-context>` block is as detailed as the decision needs, and its card stays small.
- **Density limit:** at most 1 code span per sentence (Pino monitors long replies over 8 code spans per 100 words via `priorities/scripts/reply-density.mjs`).
- **IDs at the edge:** task IDs, branches, and commits go at the end of the line or in a table column, never in backticks and never as a sentence's subject (Pino links them itself).
- **No room shorthand:** spell out codes like R3-05, BL, TA, SLA, WB/BB, exit codes, and ALL_CAPS status constants, or drop them. Explain milestones (M0–M5) once.
- **Once:** no recap line or `<pino-facts>` that repeats the paragraph (use `<pino-facts>` only for non-redundant key numbers: ONE short line of 2–6 items of ≤ 40 chars separated by `·`). When a reply carries an update, result, incident, facts, action, handoff, or decision card, prose must not restate it: an update, result, incident, or launch card gets no prose at all (its title is the lead), except that when the user's message asks a question, answer it fully above the card without repeating the card; any other card gets at most one lead sentence that adds what the card does not say (a decision's case goes in its `<pino-context>` block; see [`rules/pino-action-cards.md`](rules/pino-action-cards.md)), never put `<pino-facts>` next to a card, and never write a prose list that mirrors card rows.
- **Decisions (green "Decided" cards):** write `<pino-decision tag='TAG' pick='a'/>` alone on its own line, last, before any handoff. Shapes:
  - `<pino-decision tag='TAG' pick='a'/>` — the picked option's words become the card.
  - `<pino-decision tag='TAG' pick='a'>what happens now, in one sentence.</pino-decision>` — chip plus sentence.
  - No question card: `<pino-decision tag='TAG'>what was decided (item one, item two, item three) and what follows.</pino-decision>` — a bracketed list of 3+ items, or a long `;` list, shows as bullets.
  - Several decisions: one line each, adjacent, no prose between them (they merge into one "Decided (N)" block).
  - Avoid: wrapping the line in backticks, putting it inside a `<pino-…>` card or mid bullet list, and writing `pending` (keep the question's card open).
- **Handoffs:** the first line of the `<pino-msg>` body is a plain ask of 8 words or fewer (40 characters or fewer) — that line is the card title and fits one phone line. Keep the body to about 5 lines or a small table with only what the target needs (exact paths, IDs, flags, and codes), using **bold labels, never `##` headings** (a heading ends the card). Put the user's ask in one paraphrased line (e.g. `**Ask (Will):** wants fewer, shorter handoffs` — never a verbatim quote), copy `<pino-decision>` tags when they are the authority for the work, and link a brief file for any long material.
- **Structure & readability:** use `##` headings past one screen, put >3 parallel items in a list or table with a `Status` column (Pino turns statuses into chips), keep paragraphs to ≤ 3 sentences, use `**Verdict:**` or `> [!VERDICT]` for conclusions, and link files as `[x.ts:12](file:///abs/path#L12)` rather than raw paths.
- **Work started → launch card:** when you start or dispatch work, write `<pino-launch what='…' ref='task-…' waits='…' then='…'>` with one `<job ref='task-…'>` row per item (subject first in **bold**, 8 words or fewer, detail in `note='…'`), plus `<queued>` and `<also>` rows; `<needs-you>` only for a real ask; when you can estimate, add `eta='~20m'` on `<job>`/`<queued>` rows (`<also>` and `<needs-you>` rows ignore it; values over 16 characters are cut). Example: `<job ref='task-4856'>**App A** run</job>`.
- **Task finished or status asked → update card:** after a task finishes, or when asked for status, write `<pino-update title='news in ≤ 8 words' summary='one sentence'>` with one `<done>` / `<running>` / `<waiting>` / `<next>` row per item in 12 words or fewer, its subject first in **bold** (IDs in `ref='…'`, detail in `note='…'`, shown behind a "more" link; when you can estimate, add `eta='~20m'` on `<running>`/`<waiting>`/`<next>` rows (same `eta` rules as launch cards)), e.g. `<done ref='a1b2c3d'>**Login fix** landed</done>` and `<needs-you>` every time (`"Nothing"` or the exact decision).
- **Numbers vs. a baseline or target are results cards:** for scores, recall, false positives, cost, or time that moved, or a scorecard against a target, write the verdict in words first (e.g. `"Dev up 6, held-out up 9, no false positives"`), put IDs in `ref='…'`, and emit `<pino-result title='…'>` with at most 6 `<metric name='…' before='…' after='…' target='…' better='up|down'/>` children (always set `better` so Pino marks improvements/regressions rather than neutral grey; breakdown tables go in `<details>`; never put a `<pino-facts>` line next to a card).
- **Unplanned breakage gets an incident card:** a failure, regression, outage, or bad run gets `<pino-incident title='what broke, in plain words' status='open|fixing|fixed' severity='high|medium|low'>` with `<impact>`, `<cause>`, `<fix>` (write `"Not started"` rather than omitting it), and `<needs-you>` (`"Nothing"` or the exact decision). Use plain sentences; IDs, SHAs, and `file:line` go last in the row or in `ref='…'`. Later news on the same incident is a new card with the same title (or `ref='<first card's id>'`) and the new status; when the fix lives in another room, write `ref='@<room>/<id>'` (e.g. `ref='@coordinator/c47-root-spawn'`). Only a card with `status='fixed'` closes an incident (the older card folds to `"Fixed later"`).
- **Explaining why/how:** plain Markdown prose, never a card; an explanation that ends in a choice puts its case in a `<pino-context>` block above the card.
- **Council reports:** format (incl. `Requested-by:`) is owned by [`council-plan/SKILL.md`](../council-plan/SKILL.md) Step 5 and enforced by `scripts/check-council-report.mts`.
- **Live dashboards (`<pino-live>`):** use Pino's native live doc for dashboards, trackers, scorecards and progress views, never a custom web UI or server. Emit one unfenced `<pino-live src="~/runs/<slug>.md" title="Short title"/>` per dashboard (`.md`/`.markdown`/`.txt`, `<= LIVE_DOC_MAX_BYTES`, outside credential/secret paths); open each file with a 1-line `<pino-facts>` summary plus `Status`-column tables and rewrite it atomically (temp + rename, only when changed). For a routine action, add `<pino-send label="…" text="…"/>` to the doc (live docs only; label ≤ 60 characters, text one line ≤ 500): a button that sends that exact text to this room as the person's message, never a substitute for a decision card. Docs left un-updated fold under Older after 3 h. Never keep it current with a loop, cron, Monitor or background job: declare `cmd="node ~/runs/x-live.mjs" every="5m"` (15s–24h, default 5m; go under 1m only for views that follow running gates or jobs, with a light updater) and Pino runs it with no LLM; after 3 failed runs Pino posts one `[Live view] … updater failed` note — fix the script, never run it yourself.
- **Pinned web pages (`<pino-live url=…>`):** only for a tool that already has its own page; dashboards stay `src=` files. Emit `<pino-live url="https://<machine>.<tailnet>.ts.net:<port>/" title="…"/>`, and add `open="window"` to skip the frame inside Pino. Only `https` pages on our tailnet work, by machine name: no outside sites, IP addresses, loopback or Pino itself. The page must allow Pino's origin (kovo-devbox, port 8787, same `https` form) in `frame-ancestors`, or it only opens in a new window. Get `<tailnet>.ts.net` from `tailscale status --json` (`MagicDNSSuffix`); never commit it to this public repo.
- **Live guide and skill updates:** Pino sends a `[Guide updated]` note when its writing guide changes, but only to rooms without a current guide rule file (after a compaction, Claude and Codex rooms get only the parts newer than their launch); follow it immediately and acknowledge in one short line. A `[Skill updated]` notice carries the changed hunks inline as a word diff, so no re-read is needed (over 60 lines or 6,000 characters it names the file instead); a skill not re-read after a compaction stops getting updates.
- **Design docs:** design `.md` files follow [AGENTS.md → Communication & design docs](../../../AGENTS.md#communication--design-docs) (motivating examples first, verbatim context windows, unit math, split confidence, Bedrock lists).

## Per-turn quick checklist

0. If your reply asks the user anything or offers choices → end the final message with one unfenced `<pino-action>`; never a prose question (even for quick yes/no dispatches; emit at the end of the final turn after all tool calls):

   ```xml
   <pino-action tag="DISPATCH" question="Proceed?">
     <option key="a" title="Dispatch now" recommended>Run the proposed slice.</option>
   </pino-action>
   ```

1. Start/rename → `swarm(action="title", ...)`.
2. Non-trivial edit/research → delegate to `@coordinator` (if non-coordinator room in `~/guardian`) or dispatch via [`rules/routing-ladder.md`](rules/routing-ladder.md); agent docs → `@meta-agent-docs-skills` ([`rules/agent-docs-authorship.md`](rules/agent-docs-authorship.md)).
3. `exit 42` / quota / capacity → escalate that stream only; OOM `137` → auto 32G retry; split on `OOM_SPLIT_WARNING`.
4. Live count, queue or status question, or a hard or design call → [`rules/host-model-and-consults.md`](rules/host-model-and-consults.md).
5. Verified branch → `scripts/merge-stream.sh` / merge train; cutover → flip gate + 4-lens seam audit.
6. Batch running → ~30m pulse, hourly consult, Proactive Reflexes, `run-babysitter.mjs` on long runs.
7. Nothing actionable → backfill check, then `swarm_wait(since=<last_seq>)` ([`rules/quiet-turns-and-memory.md`](rules/quiet-turns-and-memory.md)).
8. Neutral/diagnostic question → answer factually and stop; card any direction change (omitting `recommended` on [`rules/human-only-decisions.md`](rules/human-only-decisions.md)).
