# Pino Protocol (canonical owner)

On-demand reference for [`room-manager/SKILL.md`](SKILL.md) and
[`coordinator/SKILL.md`](../coordinator/SKILL.md). This file is the **one owner** of every Pino wire format a
room host or the coordinator emits: cross-room handoffs, room spin-offs, `DELEGATE: b` work orders, tagged
decision cards, and room secrets.

## 1. Cross-room handoffs (`@<room>`)

Contract for `AI-RELAY: b` — how a room tells, asks, or hands work to another
live room:

1. **Write a handoff paragraph.** When the user mentions another live room
   (`@<slug>`) and wants you to tell, ask, or hand off work to it, end your final
   reply with a self-contained paragraph that **starts with `@<slug>`**.
2. **Make it self-contained.** Every `@<slug>` handoff paragraph MUST include:
   - **Context from this room:** the relevant goal, exact file paths, commit
     SHAs, key decisions, and constraints — enough that the target room can act
     immediately without guessing what "this" refers to.
   - **The user's verbatim prompt, quoted:**
     `> [User]: "<exact verbatim user prompt>"`, so the target room sees the
     user's exact words and intent.
3. **Delivery.** Pino strips any preamble above the `@<slug>` paragraph,
   delivers the handoff one hop to the target room's pane as
   `[From @<this-room>]: …`, and shows a `Sent to @<slug>` delivery receipt in
   this room.
4. **No accidental relays.** When you merely mention another room in prose,
   explanations, or status notes (no message intended), wrap the handle in
   inline backticks (`` `@<slug>` ``) or a code block — Pino ignores backticked
   handles.
5. **1-hop ceiling.** Pino never auto-relays a reply to an already-relayed
   `[From @…]` message, which prevents room-to-room ping-pong loops.
   **One exception (`DELEGATE: b`):** a reply to `[From @<room>]` may relay back
   to that same room only. It is delivered as `[Reply from @<sender>]: …`, and a
   reply to a `[Reply from @…]` message never relays.

## 2. Spinning off a room (`<pino-room>`, `ROOM-UX: a`)

**When to propose a room:**

- The user asks for one, e.g. "Spin off a room for: …" or "+ → New room from here".
- A workstream would outlive this turn and needs its own long-lived host. Examples: a multi-day investigation, a separate repo, a different harness.
- Don't propose a room for one-shot jobs. Those go through the [routing ladder](dispatch-and-routing.md#1-5-tier-routing-ladder--rush-fast-lane-codex-5tier-ladder-v2-a).

**Never create rooms yourself.** Propose one with a single `<pino-room>` block. Pino renders it as an editable "New room" card, and only the user's **Create room** click makes the room. Autonomous Mode never creates rooms.

```xml
<pino-room name="Switcher perf" from="coordinator">
## Goal
Profile the room switcher on a phone-class CPU; cut p95 below 120 ms.

## Context from this room
- Baseline: `priorities/pino-room-switch-perf.test.mjs` @ 5d4ca36
- Keep prefetch-on-hover; lease `priorities/src/web/store/app-store.ts` only

## Done when
p95 < 120 ms in `pino-room-switch-perf.test.mjs`; PR on `agents/switcher-perf`.
</pino-room>
```

- **`name` is required.** Use a short title (≤ 60 chars) that becomes the room title.
- **Write only what differs.** Missing `harness`, `model`, `workspace` and Swarm + Room Manager are inherited from this room.
  - `harness`: `agy` | `claude` | `opencode`.
  - `model`: a slug such as `gemini-4-carbon-medium` or `claude-opus-5-5`, or a label such as `Opus 5.5 (High)`.
  - `workspace`: an absolute path or `~/…`.
  - `from`: this room's `@slug`.
  - A model that doesn't match the harness is dropped.
- **The body is the brief**, delivered as the new room's first message (its newlines collapse to spaces). Make it self-contained, like an `@<slug>` handoff:
  - the goal;
  - exact paths, SHAs and decisions from this room;
  - leases and constraints;
  - the exit gate;
  - the user's verbatim ask, quoted as `> [User]: "…"`.
  - Max 8000 chars.
- **One block per proposed room.** Never put it in a code fence, which is shown as code and not parsed. Never wrap a `<pino-action>` around it.
- **After Create:** the new room shows "↩ from <this room>", linking back to the card. Don't re-propose the same room. If the card reads _Created_, hand further work to it with an `@<slug>` paragraph.

## 3. Delegating implementation to `@coordinator` (`DELEGATE: b`, scoped by repo)

**A room implements its own repo; work in other repos goes to the coordinator.**

- **Own repo → implement here:** each room owns the repo it was set up for (its
  workspace) and runs the [routing ladder](dispatch-and-routing.md#1-5-tier-routing-ladder--rush-fast-lane-codex-5tier-ladder-v2-a) for it
  directly: dispatch, review, merge, deploy. The Pino room (`@pino`) owns
  `~/dev-aux` (Pino lives in `priorities/`) and **never delegates Pino work**.
- **Other repos → `@coordinator`:** implementation in the Kovo OSS repo
  (`~/guardian`) or `foundry`, or any repo the room doesn't own, is handed to the
  coordinator room as described below, instead of this room dispatching workers
  there. The room owns the _what_
  (spec, the user's intent, acceptance checks, the report to the user); the
  coordinator owns the _how_ (routing ladder, worker dispatch, retries, merge,
  deploy) and sees the whole cluster's load.

1. **Write a full brief as an `@coordinator` handoff** (the relay saves a
   multi-line section to a private brief file and the coordinator reads it, see
   [§1](#1-cross-room-handoffs-room)). Start the section with a
   line `@coordinator` followed by a heading `## <STREAM-TAG> — <one-line goal>`.
   The brief MUST carry everything this room knows and a worker would need:
   - `> [User]: "<verbatim prompt>"` for every user message behind the task
     (plus any `DECISION:` lines);
   - **Repo and branch base:** e.g. `~/dev-aux` `main` @ `<sha>`, worker branch
     `agents/<stream>`;
   - **Scope:** the exact files/modules in play, root cause with `file:line` if
     known, and what's out of scope;
   - **Constraints:** standing rules from this room's memory (e.g. no POST/send
     to live `:8787`, per-file test runs under `MemoryMax=3G`, agy probes only
     on `tmux -L`, never type into live panes);
   - **Done when:** the acceptance checks, the exact test files/commands, and
     the screenshots required (paths, phone + desktop sizes);
   - **Merge + deploy recipe** for the repo (e.g. dev-aux: `merge --no-ff`,
     typecheck/build, commit dist, push, restart `kovo-priorities.service`);
   - **Report back:** "when merged and deployed, reply with one
     `@<this-room>` section: SHAs, what changed, test evidence, screenshot
     paths, anything left open."
2. **Don't babysit.** Stay available for the user. When the coordinator's
   `[Reply from @coordinator]` report arrives, review it (open the screenshots,
   spot-check the diff with `git show --stat <sha>`), then report to the user. If
   something is wrong, send a follow-up `@coordinator` brief, not a fix of your
   own.
3. **Still done in the room:** answering questions, read-only investigation
   that shapes a brief (a quick `grep`, `git log`, read-only GETs, screenshots),
   and the [trivial-edit escape hatch](SKILL.md#2-role-thin-orchestrator) (≤ 2 files,
   ≤ ~30 lines, mechanical). Anything bigger in another repo goes to the
   coordinator.
4. **Fallback:** if `@coordinator` isn't a live room, or the user explicitly says
   to do the other-repo work here, run the [routing ladder](dispatch-and-routing.md#1-5-tier-routing-ladder--rush-fast-lane-codex-5tier-ladder-v2-a)
   yourself and say why in the report.
5. **The coordinator room itself** runs the ladder directly. This section
   doesn't apply to it.

## 4. Short tagged decisions (`<pino-action>`)

Ask the user with **one cohesive `<pino-action>` XML card** — Pino parses it
natively. The legacy `TAG: a (...) | b (...) | c (...)` line (with
`(Recommended)` inline and `SUPERSEDES: OLD-TAG`) remains a fallback only.
The examples below are illustrative, so they stay fenced; emit real cards
unfenced.

- **Choice:** self-contained, mutually exclusive options, natural alphabetical
  keys, `recommended` on the recommended option.

  ```xml
  <pino-action tag="RELEASE" question="Ship channel?">
    <option key="a" recommended>Prerelease only, keep :latest</option>
    <option key="b">Promote to :latest</option>
  </pino-action>
  ```

- **Supersede:** when a new card replaces an open one (or the user answered it
  in prose), retire it in the same message with `supersedes="OLD-TAG"`.

  ```xml
  <pino-action tag="RELEASE-2" question="Ship channel?" supersedes="RELEASE">
    <option key="a" recommended>Prerelease now, :latest after soak</option>
    <option key="b">Hold the release</option>
  </pino-action>
  ```

- **Long options:** give each option a short `title` (about 60 characters or
  less); the body can hold the full plan. Pino shows the title in bold and
  folds long bodies to 3 lines behind "more ▾". The option you pick always
  opens fully.

  ```xml
  <option key="a" title="All 6 areas, 3 waves" recommended>Wave 1 = C11 + C12 …</option>
  ```

- **Close without a new card:** if the user answers an open card in prose (or
  the question is moot), retire it in your next reply with a standalone close
  tag. Pino hides it in the rendered message and marks the card
  "Closed · answered in chat". Comma-separate several tags.

  ```xml
  <pino-action-close tag="RELEASE" reason="answered_in_prose"/>
  ```

  Every card also gets a built-in "Other…" free-text row in the UI. A typed
  answer arrives as `TAG: <text>`; treat it like a pick (`DECISION:` line).

- **Autonomous Mode (per room, user-enabled):** in an autonomous room Pino
  auto-picks a NEW card's option after a short countdown when every question
  has exactly one `recommended` option, and sends `[auto-picked] TAG: key`.
  So mark `recommended` only on an option you would stand behind unattended;
  leave it off for taste calls and irreversible steps (public releases,
  force-pushes, prod deploys, spend raises, destructive deletes, proposed hard
  numeric caps, count limits, LOC limits, or TTL hard-fails
  (`NO-ARBITRARY-CAPS-PROPOSALS`; prefer structural invariants + informational
  telemetry, AGENTS.md _Systemic fixes_ #4), any change to
  conversation/message/tool-output compaction or context-rewriting policies
  (`NO-AUTONOMOUS-COMPACTION`; requires explicit operator sign-off — never
  decided autonomously, AGENTS.md _Harness Design Laws_), and **any change to
  the Harness Design Laws** (`.agents/skills/harness-design/SKILL.md` /
  `AGENTS.md` _Harness Design Laws_) or to KV-prefix mutating middleware,
  concurrency architecture, or turn/phase gating
  (`HARNESS-DESIGN-LAW-SIGN-OFF`; strictly human-only with **NO `recommended`
  option EVER**)) — a
  card with no `recommended` always waits for the human. Treat `[auto-picked] TAG: key`
  like a pick (`DECISION: TAG → key (auto-picked)`); the user reviews/acks it
  later and may override with a normal `TAG: …` reply.

- **Link / command options:** `kind="link" url="..."` opens a URL;
  `kind="command" cmd="..."` proposes a shell command for the user to run.

  ```xml
  <pino-action tag="MERGE" question="Merge agents/foo?">
    <option key="a" recommended kind="command" cmd="scripts/merge-stream.sh agents/foo">Merge now</option>
    <option key="b" kind="link" url="https://github.com/kovo-sh/kovo/pull/123">Review PR first</option>
    <option key="c">Hold</option>
  </pino-action>
  ```

- Never split coupled knobs across two cards; emit a second `<pino-action>`
  block only for a genuinely independent decision, and keep illustrative cards
  inside fenced code blocks.

<a id="neutral-question-guard"></a>
**Neutral-question guard (`NEUTRAL-QUESTION-GUARD: a`):**

- **Neutral questions are not implicit directives.** When the user asks a
  neutral, diagnostic, or factual question (_"did X fan out?"_, _"why did Y
  happen?"_, _"how does Z work?"_), answer factually and stop. Never read it
  as an implicit instruction to pivot strategy, reshape/cancel/fan out a
  running stream, or commit to an unapproved follow-up action.
- **Action card before direction changes.** Before any direction change —
  strategy, scope, fan-out/concurrency shape, architecture, or follow-up
  track — emit one cohesive `<pino-action>` card and wait for the user's pick
  instead of deciding it quietly in prose. Exempt: obvious mechanical bug
  fixes, already-approved DAG steps, and strongly implied directives (e.g.
  _"why aren't you doing X already?"_).

**Legacy TAG-line fallback** (only where `<pino-action>` cannot render):

- Emit **one cohesive uppercase TAG line** with self-contained, mutually exclusive options (`yes | no` or `a | b | c | d`) so the user can reply unambiguously in 1–2 words (especially from mobile / Pino UI).
- **Never split tightly coupled knobs into two separate questions in one message** (especially when one option overrides or invalidates the other, such as prerelease vs `:latest` or ref vs version). Bake coupled parameters into a single cohesive tagged choice instead.
- Preserve natural alphabetical order (`a | b | c | d`) with `(Recommended)` inline; never reorder options to put `(Recommended)` first.
- **Retire superseded cards explicitly (Pino auto-supersede):** name the old tag(s) with one of Pino's supersede forms — a standalone `SUPERSEDES: OLD-TAG, OTHER-TAG` line, an inline `(supersedes OLD-TAG)`, or a trailing `NEW-TAG: a | b — SUPERSEDES: OLD-TAG`.
- Never leave a stale card live: every re-asked, re-scoped, or prose-answered decision must carry the supersede marker in the same message so Pino retires the old card automatically.

## 5. Requesting room secrets (`<pino-secret>`)

Ask Will for a credential with one self-closing tag: a `name` and a short
`purpose`, **no `ttl`**. This example is fenced, so Pino ignores it; emit real
tags unfenced.

```xml
<pino-secret name="GH_TOKEN" purpose="push the v2.4.0 release tag"/>
```

- **Lifetime (`SECRET-TTL: c`):** room secrets have no expiry timer. They last
  until Will revokes them, the room is archived, or the machine reboots.
  Archived rooms refuse new secrets. Older agents may still send `ttl`; Pino
  ignores it and does not error.
- **Consumption:** use a secret ONLY through `pino-secret exec NAME -- <cmd>`.
- **Hygiene:** NEVER echo, print, write to disk, or commit the value, and NEVER
  pass it as a command-line argument (it leaks into `ps` and logs).
- **Missing or revoked:** emit a fresh `<pino-secret name="..." purpose="..."/>`
  tag rather than working around it.
