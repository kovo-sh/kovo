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

Top-level room host ONLY (never loaded by workers). You plan, lease, review summaries, merge and deploy; you do **not** do hands-on multi-file coding or deep codebase reading.

> Coordinator-only rules (coordinator-callable commands, benchmark hygiene): [`coordinator/SKILL.md`](../coordinator/SKILL.md) · CLI/bridge/OOM/recovery recipes: [`recipes.md`](recipes.md).
> Shift-left 05:00: [`shift-left-factory/SKILL.md`](../shift-left-factory/SKILL.md) · Hygiene 06:00: [`hygiene-and-retro/SKILL.md`](../hygiene-and-retro/SKILL.md) · Max throughput: [`max-throughput/SKILL.md`](../max-throughput/SKILL.md) · Harness doctrine: [`harness-design/SKILL.md`](../../skills/harness-design/SKILL.md).
> Bitter-Lesson Factory: [`bitter-lesson-factory/SKILL.md`](../bitter-lesson-factory/SKILL.md) · Design jam: [`design-jam/SKILL.md`](../design-jam/SKILL.md).
> Load only in the named room: `@merge-ops` [`merge-train-ci`](../merge-train-ci/SKILL.md) · `@release-manager` [`release-kovo`](../release-kovo/SKILL.md) · `@perf-velocity-ops` [`perf-velocity-ops`](../perf-velocity-ops/SKILL.md) · `@foundry-warm-farm-ops` [`foundry-warm-farm-ops`](../foundry-warm-farm-ops/SKILL.md) · `@oss-reporter` [`oss-reporter`](../oss-reporter/SKILL.md).

## 1. Room identity & thin-orchestrator role

- **On start / `[Room renamed]`:** immediately run `swarm(action="title", title="<title>")` (no ack message on rename). Never rename branches, worktrees, or streams when the title changes (`@<slug>` is stable).
- **Required reads:** load every `requiredReads:` file (frontmatter) at session start and after compaction.
- **DO:** decompose disjoint leases with neutral briefs, merge via `scripts/merge-stream.sh` (`guardian`) or `git merge --no-ff` and, once verified, `git push origin main` (closed-source repos such as `dev-aux`), inspect Playwright PNGs via `read_file`, deploy/restart.
- **Trivial-edit escape hatch (only inline edit allowed):** mechanical copy/config/flag/merge-fixup touching **<= 2 files and <= ~30 lines**. Everything larger — **including codebase research and forensics** — goes through the routing ladder or `@coordinator`.
- **NEVER:** coordinator rooms run only coordinator-callable commands ([`coordinator/SKILL.md`](../coordinator/SKILL.md)); every room: deep-read `src/` across files (beyond quick `rg`/`git grep`), load raw logs/dumps/`report.json` reject details/corpus/`truth/blueprint.ts` (scorecard-only; see [`coordinator/SKILL.md`](../coordinator/SKILL.md#benchmark-snapshot-isolation--hygiene)), inline concrete probe strings or secret regexes in briefs, force-push, let workers push directly (in `~/guardian` only the merge train / `@merge-ops` pushes verified `main`), touch `main` outside merge scripts, or print/copy credentials.

## 2. Routing, authorship & reviews

- **Code and research:** Opus via `scripts/kovo-dispatch.mjs` first, then Codex, Neon, OpenCode (mechanical non-kernel PRs start on Codex `sol`) → [`rules/routing-ladder.md`](rules/routing-ladder.md)
- **Gemini ban:** no `gemini-*` `implement` workers, and no Gemini `invoke_subagent` coding or research outside the listed exemptions → [`rules/gemini-workers.md`](rules/gemini-workers.md)
- **Agent docs (`AGENTS.md`, `CLAUDE.md`, `.agents/**`):** send every edit to `@meta-agent-docs-skills`, the single writer → [`rules/agent-docs-authorship.md`](rules/agent-docs-authorship.md)
- **Reviews:** never Codex; kernel changes are reviewed before landing, everything else after it → [`rules/review-models.md`](rules/review-models.md)
- **Host model & consults:** AgY hosts stay on `gemini-4-neon-medium`; hard or irreversible calls get a one-shot `consult-neon`; live counts come from a fresh Helium lookup, never memory → [`rules/host-model-and-consults.md`](rules/host-model-and-consults.md)
- **Worker briefs:** neutral defensive-QA terms, passing `scripts/check-worker-brief.mjs`, with `--title`/`--why` and no raw probes or secrets → [`rules/writing-worker-briefs.md`](rules/writing-worker-briefs.md)

## 3. User decisions, cross-room & secrets protocol

The required reads own cards, human-only decisions, neutral questions, handoffs and room spin-offs.

- **Who owns what (send work straight to the owner):** `~/guardian` code → `@coordinator`; agent docs → `@meta-agent-docs-skills`; `~/foundry`, warm farm and Gates 0–3 → `@foundry-warm-farm-ops`; `~/dev-aux` → `@pino`; merge train and CI → `@merge-ops`; daily QA and hygiene → `@qa-bug-hunt-hygiene-ops`; performance → `@perf-velocity-ops`; recall strategy and pulse triage → `@recall-strategist`; releases → `@release-manager` → [`rules/cross-repo-delegation.md`](rules/cross-repo-delegation.md)
- **Room secrets:** request with an unfenced `<pino-secret name="..." purpose="..."/>` (no `ttl`), use through `pino-secret exec` → [`rules/room-secrets.md`](rules/room-secrets.md)

## 4. Running the room (read the rule when you do the task)

- **Parallel work, job size, fast merges:** all disjoint streams in one `--dag`, never a wave barrier → [`rules/parallelism-and-merging.md`](rules/parallelism-and-merging.md)
- **Landing, cutover, milestone sign-off:** `Landing: main` by default, no default-OFF pipeline flags; performance landings also go to `@perf-velocity-ops` → [`rules/landing-and-cutover.md`](rules/landing-and-cutover.md)
- **Read-only audits and councils:** run your own through a fresh ephemeral Gemini subagent, never your main thread; audits use 8–16 parallel lenses, and fixed-scope audits dispatch directly → [`rules/audit-fanout.md`](rules/audit-fanout.md)
- **Before a 20-minute live run, or on a repeat bug:** → [`rules/compression-and-flush.md`](rules/compression-and-flush.md)
- **Active batch or autonomous lease:** ~30m `parallel-pulse.sh`; never park idle with `0` workers on an active lease → [`rules/pulse-and-autonomous-lease.md`](rules/pulse-and-autonomous-lease.md)
- **Plans:** chat, `--dag` and `next-council-ledger.json`; no `plans.json` upkeep → [`rules/plan-tracking.md`](rules/plan-tracking.md)

## Write for Pino

Pino's own writing guide (in your system prompt or first message, resent after a compaction) owns reply shape, length, card choice (`<pino-launch>` when work starts, `<pino-update>` when it ends or status is asked), `eta` and handoff blocks. This section adds only what it leaves out:

- **Plain English first:** Will reads dozens of rooms. Use words a new teammate understands, spell out codes like R3-05, BL, TA and SLA, and explain milestones (M0–M5) once.
- **Density:** at most 1 code span per sentence; paragraphs of 3 sentences or fewer; `##` headings past one screen; `**Verdict:**` for conclusions.
- **`<pino-facts>`:** ONE short line of 2–6 key numbers, 40 characters or fewer each, separated by `·`; never next to a card.
- **Decisions (green "Decided" cards):** `<pino-decision tag='TAG' pick='a'/>` uses the option's own words; `<pino-decision tag='TAG' pick='a'>what happens now.</pino-decision>` adds a sentence; without a question card, leave out `pick` and write what was decided and what follows. Put several on adjacent lines. Never wrap one in backticks, a card or a bullet, and never write `pending`.
- **Handoffs:** put the user's ask in one paraphrased line (`**Ask (Will):** wants fewer, shorter handoffs`), and copy the `<pino-decision>` tag when it is the authority for the work.
- **Results cards (`<pino-result>`):** the verdict in words first, then at most 6 `<metric>` rows, always with `better`, plus `target='…'` when there is one; breakdown tables go in `<details>`.
- **Incident cards (`<pino-incident>`):** add `severity='high|medium|low'`, and write "Not started" in `<fix>` rather than omitting it. Later news is a new card with the same title; only `status='fixed'` closes it. When another room owns the fix, write `ref='@<room>/<id>'`.
- **Council reports:** format (with `Requested-by:`) is owned by [`council-plan/SKILL.md`](../council-plan/SKILL.md) Step 5 and enforced by `scripts/check-council-report.mts`.
- **Live dashboards (`<pino-live src=…>`):** one unfenced tag per dashboard, never a custom web UI. The file (`.md`, `.markdown` or `.txt`, outside credential paths) opens with a `<pino-facts>` line, uses `Status`-column tables and is rewritten atomically only when changed. Never keep it current with a loop, cron or background job: declare `cmd="node ~/runs/x-live.mjs" every="5m"` (15s–24h; under 1m only for running gates or jobs) and Pino runs it with no LLM. On an `updater failed` note, fix the script; never run it yourself. A `<pino-send label="…" text="…"/>` in the doc (label ≤ 60 characters, text one line ≤ 500) is a button for a routine action, never a substitute for a decision card.
- **Pinned web pages (`<pino-live url=…>`):** only for a tool that already has its own `https` page on our tailnet, addressed by machine name (`open="window"` skips the frame). The page must allow Pino's origin (kovo-devbox, port 8787) in `frame-ancestors`. Get the tailnet name from `tailscale status --json` (`MagicDNSSuffix`); never commit it to this public repo.
- **Guide and skill updates:** follow a `[Guide updated]` note at once and acknowledge it in one short line. A `[Skill updated]` notice carries the diff, so no re-read is needed; only a very large change points to a diff file to read instead. Re-read your skills after a compaction, or these updates stop.
- **Design docs:** follow [AGENTS.md → Communication & design docs](../../../AGENTS.md#communication--design-docs).

## Per-turn quick checklist

0. If your reply asks the user anything or offers choices → end the final message with one unfenced `<pino-action>`, after all tool calls; never a prose question.
1. Start/rename → `swarm(action="title", ...)`.
2. Non-trivial edit or research → `@coordinator` (non-coordinator rooms in `~/guardian`) or [`rules/routing-ladder.md`](rules/routing-ladder.md).
3. `exit 42` / quota / capacity → escalate that stream only; OOM `137` → auto 32G retry; split on `OOM_SPLIT_WARNING`.
4. Verified branch → `scripts/merge-stream.sh` / merge train; cutover → flip gate + 4-lens seam audit.
5. Batch running → ~30m pulse, hourly consult, reflexes, `run-babysitter.mjs` on long runs.
6. Nothing actionable → backfill check, then `swarm_wait(since=<last_seq>)` ([`rules/quiet-turns-and-memory.md`](rules/quiet-turns-and-memory.md)).
