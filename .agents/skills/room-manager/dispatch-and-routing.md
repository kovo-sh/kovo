# Dispatch & Routing (canonical owner)

On-demand reference for [`room-manager/SKILL.md`](SKILL.md) and
[`coordinator/SKILL.md`](../coordinator/SKILL.md). This file is the **one owner** of the 5-tier routing ladder (+ rush fast-lane),
the `OPUS-GUARD: a` hard ban, `NEON-ONLY-AGENT-DOCS: a`, `SAFE-PROMPT-ENCODING: a`, the host model, R3-05 kernel review dispatch, and
per-worker memory caps. Every other skill links here and never restates these rules.

## 1. 5-Tier routing ladder + rush fast-lane (`CODEX-5TIER-LADDER-V2: a`)

Every room and the coordinator route every non-trivial task through this ladder. Every new task starts at its
lane's Tier 1; **every fallback is non-sticky** (the next task resets to Tier 1). Each step reuses the **same
`--stream`**, so Tier 2–5 continue on the **preserved `agents/<stream>` worktree** (kovo-dispatch pins an
existing branch to `local` and `wt-new.sh --reuse`s it; `.kovo-handoff.json` is never committed).

**Default ladder (general tasks):**

| Tier          | Model                                                                    | Escalate to the next tier when                                                                    | Command                                                                                                                                                                                                                                                                    |
| :------------ | :----------------------------------------------------------------------- | :------------------------------------------------------------------------------------------------ | :------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **1**         | Claude Opus (`claude-opus-5-5`)                                          | Opus exits `42` (`safety_stops > 0`, cyber refusal, downgrade), quota-gated exit `3`, or capacity | `node scripts/kovo-dispatch.mjs --stream "$S" --prompt-file "$BRIEF"` (default `--model opus`, `--fallback handoff`)                                                                                                                                                       |
| **2**         | Codex `gpt-6.2-sol`, effort `high`, `service_tier="fast"`                | Codex exits non-zero (quota, failure, `codex-turn-failed`) or refuses                             | same command + `--model sol-fast`                                                                                                                                                                                                                                          |
| **3**         | Codex `gpt-6-sol`, effort `high`, `daybreak=true`, `service_tier="fast"` | Codex exits non-zero or refuses                                                                   | same command + `--model sol-6`                                                                                                                                                                                                                                             |
| **4**         | Gemini Neon (`gemini-4-neon-high`)                                       | Neon hits a content-safety block                                                                  | `swarm(action="add", model="gemini-4-neon-high")` on the preserved worktree ([§5](#5-tiers-4-5-gemini-neon--opencode-same-preserved-worktree-throughout)); needs the Opus [`exit=42` proof](#2-hard-ban--no-gemini-implementation-spawn-without-exit42-proof-opus-guard-a) |
| **5 (final)** | OpenCode (`opencode-go/deepseek-v4.1-flash`)                             | —                                                                                                 | `--tier security-adjacent --fallback opencode` ([§5](#5-tiers-4-5-gemini-neon--opencode-same-preserved-worktree-throughout))                                                                                                                                               |

**Rush / fast-lane** (the operator is in a rush or pushing for speed): **(1)** Codex `gpt-6.2-sol` effort `high`
`service_tier="ultrafast"` (`--model sol`) → **(2)** Codex `gpt-6-sol` effort `high` + `daybreak` + `fast`
(`--model sol-6`) → **(3)** Claude Opus → **(4)** Gemini Neon → **(5)** OpenCode. Neon still needs the Opus
`exit=42` proof, so a rush-lane task reaches Neon only after its Tier 3 Opus run exits `42`.

- **Scope:** the Rush ladder (`sol` → `sol-6` → `opus` → `neon` → `opencode`) applies to non-kernel
  implementation, research, codebase/high-level JSON debugging, and `--mode ops` (SSH/Docker/SQLite
  inspection) — placed across the cluster (`local` + `kovo-worker-1..3`) via `--pool auto` (the dispatcher still
  pins `--mode ops` jobs to the local node, `scripts/lib/dispatch-ops-mode.mjs`); see the canary /
  `--prove`-transcript exception below.
- **Neutral framing, no cross-task bleed-through:** a refusal or `exit 42` on an earlier stream (e.g. an ops canary
  run) NEVER justifies skipping `sol` on a brand-new non-security debugging or infra task. Frame the new brief in
  neutral systems-engineering / multi-tenant QA contract terms (no CVE IDs, no offensive-security jargon), start at
  `sol` (`--pool auto`), and escalate only if _this_ stream fails or refuses.
- **Canary / prove-transcript ops exception (`RUSH-OPUS-CANARY-FORENSICS`):** Live `recall-canary.mjs` runs,
  benchmark race runners, and `--prove`-transcript forensics consistently trip OpenAI's Daybreak Blue hardware-key
  gate on Codex `sol`; route them straight to **Claude Opus (`--model opus --mode ops`)** even in Rush mode
  (falling back to `invoke_subagent(typeName: "self")` only on Opus `exit=42` / quota exit `3`), while keeping
  `sol` first for all non-security code, scripts, gates, and high-level JSON/infra diagnostics.
- **Code reviews (`SOL-CODE-REVIEWS: a`).** Codex `sol` and `sol-fast` are never used for code reviews, including
  in rush mode. Non-kernel `--dag` branches merge on the deterministic `worker-gate.sh` (~75s). Explicit LLM
  diff reviews (`opus-diff-review.mjs` and `merge-batch.mjs`) always use pinned Claude Opus (`claude-opus-5-5`).
- **Agent Docs → Gemini Neon only (`NEON-ONLY-AGENT-DOCS: a`):** ONLY **Gemini Neon (`gemini-4-neon-high`,
  `workspace="share"`)** may edit `AGENTS.md`, `CLAUDE.md`, or `.agents/**` (user-facing `README.md` and `docs/**`
  stay editable by normal code PRs). Never dispatch Claude Opus, Fable, or Codex (`sol`/`sol-fast`/`sol-6`) to edit
  agent-doc paths — split required agent-doc updates out of code PRs into a parallel Neon stream. Exempt from
  `OPUS-GUARD: a` `exit=42` proof (see [§2(c)](#2-hard-ban--no-gemini-implementation-spawn-without-exit42-proof-opus-guard-a)).

**Invariants:**

- **R3-05 confirmation-kernel reviews stay pinned to a fresh Claude Opus session** (`--mode review`,
  [§7](#7-r3-05-independent-kernel-review-fresh-opus-session)) — never routed to Codex, even in rush mode:
  `kovo-dispatch.mjs` / `dispatch-worker.mjs` reject `--mode review` with any codex `--model` (usage exit `2`).
  `--kernel-review` on a codex implement job still runs its R3-05 review on fresh Claude Opus.
- **Non-sticky:** a fallback applies to that one task/stream only; never carry a tier across tasks.
- **NEVER pass `--auto-fallback opencode` in room sessions** (it skips Tiers 2–4) — keep the default
  `--fallback handoff`. (`--auto-fallback opencode` is reserved strictly for headless CI/cron scripts where
  `swarm(...)` is unavailable.)

```bash
# Codex tiers (verified against codex-cli 0.174: `-c service_tier=`, `-c model_reasoning_effort=`, typed boolean
# `-c daybreak=true`; gpt-6-sol offers no ultrafast tier). Every call passes tier + effort explicitly.
node scripts/kovo-dispatch.mjs --stream "$S" --prompt-file "$BRIEF" --model sol-fast [--auto-merge|--enqueue-merge]  # default Tier 2
node scripts/kovo-dispatch.mjs --stream "$S" --prompt-file "$BRIEF" --model sol-6    [--auto-merge|--enqueue-merge]  # Tier 3 / rush 2
node scripts/kovo-dispatch.mjs --stream "$S" --prompt-file "$BRIEF" --model sol      [--auto-merge|--enqueue-merge]  # rush Tier 1
#   argv: codex exec --ephemeral --json -m gpt-6.2-sol -c service_tier="ultrafast" -c model_reasoning_effort="high" ...
#         (sol-fast: service_tier="fast"; sol-6: -m gpt-6-sol -c service_tier="fast" ... -c daybreak=true)
#   --service-tier fast|ultrafast|priority overrides the alias default (gpt-6-sol / gpt-6.1-sol reject ultrafast).
```

## 2. HARD BAN — no Gemini implementation spawn without `exit=42` proof (`OPUS-GUARD: a`)

`swarm(action="add", model="gemini-*")` is **banned** for ANY implementation, coding, test, script, or non-agent-doc
stream (bypass-corpus authoring and gate repairs included) unless one of:

- **(a) `council-plan` seat:** a read-only (`workspace="inherit"`) worker named `c*-carbon` / `c*-neon`
  (e.g. `council-carbon`, `council-neon`), killed once its file lands. These names are reserved for read-only
  seats: a `c*-carbon` / `c*-neon` writer (`workspace="share"`) is itself a violation. Every `council-plan`
  ALWAYS seats one `c<N>-carbon` (`gemini-4-carbon-high`) + one `c<N>-neon` (`gemini-4-neon-xhigh`, fallback
  `gemini-4-neon-high`) beside its Claude batch, **regardless of Gemini swarm quota**
  ([`council-plan` Step 2b](../council-plan/SKILL.md#step-2b--always-spawn-the-2-gemini-seats-in-parallel)), **or**
- **(b) `exit=42` proof:** the brief cites **both** the exact `exit=42` worker log path (the `log=<path>` of the
  failed `[dispatch-worker] DONE status=handoff exit=42 …` / `[run-batch] HANDOFF_IMMEDIATE job=<stream> exit=42 …`
  / `[kovo-dispatch] HANDOFF_IMMEDIATE job=<stream> exit=42 …` line, under
  `${KOVO_STATE_DIR:-~/.config/kovo}/worker-logs/`) **and** the `.kovo-handoff.json` path that same failed
  `scripts/dispatch-worker.mjs` Claude Opus run wrote on that stream's preserved worktree (for `--mode research`,
  the out-of-repo path printed on stderr). Both must come from the same run, on that same stream, **or**
- **(c) Agent Docs (`NEON-ONLY-AGENT-DOCS: a`):**
  - **Covered paths:** `AGENTS.md`, `CLAUDE.md`, and `.agents/**` (user-facing `README.md` and `docs/**` stay
    editable by normal code PRs).
  - **Authoring rule:** ONLY **Gemini Neon (`gemini-4-neon-high`, `workspace="share"`)** may edit `AGENTS.md`,
    `CLAUDE.md`, or `.agents/**` (never Claude Opus, Fable, or Codex `sol`/`sol-fast`/`sol-6`).
  - **`OPUS-GUARD` exemption:** Agent-docs-only Neon spawns (strictly leased to `AGENTS.md`, `CLAUDE.md`, and/or
    `.agents/**`) do NOT require an Opus `exit=42` proof and are exempt from Playbook A's
    `unjustified_gemini_spawns` count.
  - **Split rule for code PRs:** When an Opus/Sol code PR also requires a skill or `AGENTS.md` update, keep the code
    PR strictly inside code/tests and run the agent-doc update in a parallel Neon stream.
  - **Mechanical enforcement:** `scripts/kovo-dispatch.mjs` fails fast (`AGENT_DOCS_NEON_ONLY`) if an
    Opus/Fable/Codex `implement` job touches agent-doc paths; `scripts/worker-gate.sh` checks that commits modifying
    `AGENTS.md`, `CLAUDE.md`, or `.agents/**` carry the `Agent-docs-author: gemini-4-neon` commit trailer (or
    originate from a Neon swarm branch).

**Zero exceptions** for "quick", "tiny", "trivial", "user-doc", "copy", "test-only", or "non-kernel" tasks (or "Opus
is slow/busy", quota, convenience): all of them go through `node scripts/kovo-dispatch.mjs` (single job or
`--dag`; Claude Opus via `scripts/dispatch-worker.mjs --tier standard --fallback handoff`). **No quick Gemini
workers:** `gemini-4-hydrogen-*` (or any other `gemini-*`) native workers are **never** spawned for UI polish,
layout/copy fixes, mechanical refactors, unit-test/user-doc cleanups, or "trivial 1-file" edits, and a native `self`
subagent is never used for a standard coding task. One-shot Neon High consults ([§6](#6-host-model-neon-medium-default-one-shot-neon-high-consults))
are advisory, not streams: spawn them read-only as `name="consult-neon"` (`workspace="inherit"`) so they fall
under the reserved seat names, and never let them edit files. Violations are counted nightly as
`unjustified_gemini_spawns` by hygiene Playbook A (`> 0` trips the morning anomaly card; see
[`hygiene-and-retro/SKILL.md`](../hygiene-and-retro/SKILL.md) A1/A2).

## 3. Tier 1 — Default for EVERYTHING: Claude Code `opus`

Implementation, tests, refactors, user docs (`README.md`, `docs/**`; never agent docs — see [§2(c)](#2-hard-ban--no-gemini-implementation-spawn-without-exit42-proof-opus-guard-a)), kernel / verifier / security-adjacent work, **and** codebase research /
forensics / architecture lookups / code review all start here (`--tier standard`, the default): Claude Code
pinned to `claude-opus-5-5`, dispatched only through **`scripts/kovo-dispatch.mjs`** — the one declarative
cluster dispatcher for single jobs AND multi-job DAGs. It places EVERY job (a single job too) through
`scripts/pool-scheduler.mjs` on the node with the most headroom (`local`, `kovo-worker-1..3`; never piling onto
`local` by default) and runs `scripts/dispatch-worker.mjs` there (hard no-silent-fallback watchdog, [§4](#4-bridge-guarantees-scriptsdispatch-workermjs)).
Callers pass pure data only — **never hand-write SSH / scp / git-bundle / worktree commands** for a dispatch.

```bash
# Implementation / tests / refactors: own worktree + branch agents/<stream>
# (remote nodes: isolated worktree at HEAD's sha, commits pulled back to agents/<stream>)
node scripts/kovo-dispatch.mjs --stream "$STREAM" --prompt-file "$BRIEF" [--auto-merge]

# Codebase research / forensics / architecture lookups: read-only (Read,Grep,Glob),
# final result text written locally to --out (also from a remote node)
node scripts/kovo-dispatch.mjs --stream "$STREAM" --prompt-file "$BRIEF" --mode research --out "$OUT"

# Live ops: SSH w1..w3 / Docker / SQLite / VM / verify-flip-gates.sh / arena-cluster-race.mjs
# (under run-babysitter.mjs): Bash,Read,Grep,Glob (never Edit/Write), ALWAYS local, current
# checkout (no worktree, no bundle, no commits); not with --auto-merge/--enqueue-merge/--kernel-review
node scripts/kovo-dispatch.mjs --stream "$SLUG" --prompt-file "$BRIEF" --mode ops --out "$OUT"

# Independent R3-05 kernel review in a FRESH Opus session (read-only; run from the
# branch's worktree so HEAD is the reviewed tree)
node scripts/kovo-dispatch.mjs --stream "review-$STREAM" --prompt-file "$BRIEF" --mode review --out "$OUT"

# Parallel wave / DAG: ONE background task, ONE summary table (immediate per-branch merge / coalescing merge train)
node scripts/kovo-dispatch.mjs --dag jobs.json [--auto-merge] [--timeout-sec 5400]
#   jobs.json = [{"stream","promptFile","model"?: "opus"|"fable"|"sol"|"sol-fast"|"sol-6"|"sol-61"|"astra","serviceTier"?,
#                 "mode"?: "implement"|"research"|"review"|"ops","out"?,"lease"?,"dependsOn"?,"title"?,"why"?}]
#   or {"title": "<wave title>", "jobs": [...]} (or --wave-title "<str>")

# Readable Activity-panel labels (ACT-TITLES): ALWAYS pass --title "<= 8 plain words" --why "<= 15-word purpose"
# (single job) or per-job "title"/"why" (DAG); echoed on start lines + stored in worker-registry.json.

# Codex tiers ([§1](#1-5-tier-routing-ladder--rush-fast-lane-codex-5tier-ladder-v2-a)): also quick research / time-sensitive debugging
node scripts/kovo-dispatch.mjs --stream "$SLUG" --prompt-file "$BRIEF" --mode research --model sol --out "$OUT"
```

- `--dag <manifest.json>` is the canonical multi-job manifest flag (accepts both `{"title"?, "jobs": [...]}` and plain `[...]` arrays, with immediate per-branch merge / coalescing merge train); `--batch` remains only as a deprecated alias to `--dag`.
- `--model opus` (default) pins `claude-opus-5-5`; `--model fable` pins `claude-fable-5-2` (`claude -p --model
  fable`, same watchdog). `fable` is for read-only council / research seats.
- **Codex CLI backend** (`scripts/lib/dispatch-codex.mjs`, `codex exec --ephemeral --json`, prompt on stdin) for
  the [§1](#1-5-tier-routing-ladder--rush-fast-lane-codex-5tier-ladder-v2-a) codex tiers: `--model sol` (alias
  `sol-62`) = `gpt-6.2-sol` `ultrafast`; `--model sol-fast` = `gpt-6.2-sol` `fast`; `--model sol-6` = `gpt-6-sol`
  `fast` + `-c daybreak=true`; `--model sol-61` = `gpt-6.1-sol` `priority` (rejects `ultrafast`); `--model astra` =
  `gpt-6.2-astra` `priority` (extra council seat); any `gpt-6.<n>-*` id passes through on `priority`. Every call
  passes `-c model_reasoning_effort="high"` and the tier (`--service-tier <t>` / `"serviceTier"` overrides; codex
  only) explicitly because `~/.codex/config.toml` pins global ones. Modes: `research` `read-only`; `ops`
  `workspace-write` + network (SSH); `implement` `workspace-write` in the stream worktree (`agents/<stream>`,
  reused on fallback; `--auto-merge` / `--enqueue-merge` apply), and the host commits the diff after a clean
  exit; **`review` is rejected** (R3-05 Opus pin). Codex jobs always run **local** (codex CLI + `~/.codex` auth
  live there; `--pool remote` rejects them), skip the Claude usage-quota gate, and relay the final
  `agent_message` to `--out` exactly like Claude seats. No Claude watchdog or exit-42 handoff: a codex failure
  exits non-zero — take the next [§1](#1-5-tier-routing-ladder--rush-fast-lane-codex-5tier-ladder-v2-a) tier.
  `--dry-run` shows `backend: "codex"`, `expectedModel`, `serviceTier`, `reasoningEffort`, `daybreak`, `codexArgv`.
- `--pool auto` (default; `local` under CI / `KOVO_POOL_OFF=1`) | `local` | `remote`. An existing local
  `agents/<stream>` branch pins its job to `local` (resume in place; a remote pull-back never overwrites it).
- `--auto-merge`: each implement job that exits `0` runs `bash scripts/merge-stream.sh agents/<stream>
  --remote-gate auto` the moment it finishes, serialized by a repo-wide merge lock (parallel completions and
  concurrent dispatcher runs never collide). Kernel branches still stop at the R3-05 review lane inside
  `merge-stream.sh`.
- **Exit `42` on a remote node** keeps the [§1](#1-5-tier-routing-ladder--rush-fast-lane-codex-5tier-ladder-v2-a) ladder intact: the worker's WIP is rescued into one commit, pulled
  back to `agents/<stream>`, and the preserved worktree + `.kovo-handoff.json` are re-created locally; stderr
  prints `[kovo-dispatch] HANDOFF_IMMEDIATE job=<stream> exit=42 … worktree=<path> handoff=<path> log=<path>`
  right away (local placements print `[run-batch] HANDOFF_IMMEDIATE`).
- Output is one table (`STREAM | MODE | MODEL | NODE | EXIT | STATUS | LOG`) headed by
  `[kovo-dispatch] DONE exit=<n> …`. `--dry-run` prints the full JSON plan (placement candidates, worker argv,
  bundle transport, pull-back refspec, merge wiring) without probing or spawning anything.
- `scripts/dispatch-worker.mjs` (per-node engine) and `scripts/run-batch.mjs` (generic shell jobs) remain
  available for non-Claude jobs and debugging, but room and coordinator dispatches of Claude Code workers go
  through `kovo-dispatch.mjs`.
- Run dispatches as background tasks.
- `--mode research` / `--mode ops` never write their handoff into `$REPO`: on escalation `.kovo-handoff.json` lands
  outside the repo (`$KOVO_DISPATCH_RESEARCH_HANDOFF_DIR`, default `$TMPDIR/kovo-research-handoffs/`; path on stderr).
- **Live ops route to `--mode ops` by default** (Tier 1 Claude Code `opus`): SSH, Docker, SQLite, VM,
  `verify-flip-gates.sh`, benchmark race runners, cluster diagnostics. `invoke_subagent(typeName: "self")` is the
  fallback ONLY when the ops job exits `42` or is quota-gated (exit `3`).
- **Never** call `claude -p` directly and **never** pass `--fallback-model`.

## 4. Bridge guarantees (`scripts/dispatch-worker.mjs`)

The per-node engine under every Tier 1 job is a hard no-`opus-4-8`-fallback bridge:

- **Fallback kill-switches always injected** into the `claude` child env: `CLAUDE_CODE_NO_MODEL_FALLBACK=1`,
  `CLAUDE_CODE_DISABLE_REFUSAL_FALLBACK=1`, `CLAUDE_CODE_DISABLE_MODEL_ACCESS_FALLBACK=1`; `--fallback-model` is
  never passed; `cwd` is the worker worktree; the prompt goes on stdin.
- **Mode flags:** `implement` -> `--permission-mode bypassPermissions`; `review` -> `--safe-mode --tools
  "Read,Grep,Glob"`; `research` -> `--safe-mode --tools "Read,Grep,Glob,Agent"` + a read-only `explorer` agent
  (both read-only, no Worker Velocity preamble, skip the ~26k hook/CLAUDE.md cache overhead); `ops` -> `--permission-mode bypassPermissions --tools "Bash,Read,Grep,Glob"` (no Edit/Write); all add `--no-session-persistence --model opus --output-format stream-json --verbose`.
- **`--mode research`** targets any repo directory (typically the main checkout; no scratch worktree) and never
  writes into it: its handoff record goes to `$KOVO_DISPATCH_RESEARCH_HANDOFF_DIR` (default
  `$TMPDIR/kovo-research-handoffs/<repo>-<ts>-<pid>.kovo-handoff.json`), its OpenCode fallback prompt is
  prefixed with a read-only directive, and its worker-registry entry is keyed `research:<stream>:<pid>` (`$KOVO_WORKER_STREAM`, else the dir).
- **Live `stream-json` watchdog** (also accepts a single `json` result) rejects: any silent downgrade
  (`claude-opus-4-8`, any `sonnet`, any `haiku`, or any other id that is not `claude-opus-5-5` / a dated or
  `[variant]` suffix of it) on `init`/`assistant` frames, `modelUsage` keys, or `canonicalModel`;
  `safety_stops > 0`; `is_error`; refusal stops; `usage.fallback_credit != null`; and any non-zero exit (or
  missing result frame) without a clean result.
- **On violation:** kills `claude` immediately (`SIGTERM`, then `SIGKILL` after a short grace), leaves the
  worktree **completely untouched** (no reset/clean), and writes `<worktree>/.kovo-handoff.json` (out-of-repo
  for `--mode research`; `reason`, `detectedModels`, `safetyStops`, `fallbackCredit`, `tier`, `worktree`,
  `nextTier: "gemini-neon"`, `tertiaryTier: "opencode-go/deepseek-v4.1-flash"`). `.kovo-handoff.json` is
  coordination state — never commit it.
- **Per-worker memory cap:** every worker child (`claude`, and the OpenCode fallback) runs in its own
  `systemd-run --user --scope` unit (`kovo-worker-<branch>-<ts>-<pid>`) under `kovo-workers.slice` with
  `MemoryMax` = 18G on >= 64 GiB hosts, else 12G (`--mem-max <size>` / `KOVO_WORKER_MEM_MAX`; `--mem-tier heavy` = 32G for benchmark / VM /
  dogfood jobs) and `MemorySwapMax=0`; the slice caps all workers at 64G (`KOVO_WORKERS_MEM_MAX`). A runaway
  kills only its own scope, never this room's pane scope. `[dispatch-worker] DONE status=oom exit=137 …` = cap
  kill, not a model failure: **no** handoff/escalation (never escalate it to Gemini Neon), worktree intact —
  split the task or re-dispatch with `--mem-tier heavy`. Every DONE line carries `mem_peak=<bytes|->
  mem_cap=<size|off>`. No user bus (CI, macOS) -> one warning, uncapped; `KOVO_WORKER_MEM_CAP=0` opts out;
  `--dry-run` shows the wrapper under `memCap`.

<a id="5-tier-2--tier-3-escalation-same-preserved-worktree-throughout"></a>

## 5. Tiers 4-5: Gemini Neon / OpenCode (same preserved worktree throughout)

**Tier 4 — Gemini Neon (`gemini-4-neon-high`), after the [§1](#1-5-tier-routing-ladder--rush-fast-lane-codex-5tier-ladder-v2-a)
Codex tiers fail, and ONLY with an Opus `exit 42` proof.**

- **No pre-routing.** Kernel (`scripts/kernel-manifest.json`), verifier, probe/oracle, and other
  security-adjacent streams start on Tier 1 Claude Opus like everything else; do not dispatch
  `--tier security-adjacent` up front.
- **Reactive escalation:** when an Opus dispatch exits `42` with a `.kovo-handoff.json` (cyber refusal,
  `safety_stops > 0`, model downgrade) **and** the stream's Codex tiers also failed / refused, escalate **that
  stream only** to Gemini Neon on the **exact same preserved worktree** — `swarm(action="add", model="gemini-4-neon-high", workspace="share")` for writers,
  `workspace="inherit"` for read-only research (or `invoke_subagent(typeName: "research")` when no swarm is
  active). Pass the handoff `reason`, the same lease, and the `exit=42` proof (the failed run's `log=` path and
  `.kovo-handoff.json` path, verbatim, plus the failed codex `[dispatch-codex] DONE` lines); do not re-dispatch Claude on that stream. No proof in the brief = no
  Gemini spawn.
- **Never sticky:** the next unrelated task starts back at Tier 1.
- Switch a `waiting` native (fallback) worker on quota exhaustion or capacity limits via
  `swarm(action="model", name="<worker>", model="<model>")` (workers only — never the host itself).

**Tier 5 — Final fallback: OpenCode (`opencode-go/deepseek-v4.1-flash`).**

- Triggered ONLY when Tier 4 hits a content-safety filter block on that stream:
  ```bash
  node "$DISPATCH" --tier security-adjacent --fallback opencode --worktree "$WT" --prompt-file "$BRIEF"
  ```
- Runs `opencode run -m opencode-go/deepseek-v4.1-flash --auto --archived` on the **exact same preserved
  worktree** (the bridge propagates OpenCode's exit code); tell it never to commit `.kovo-handoff.json`. For
  `--mode research` the bridge prefixes the OpenCode prompt with a read-only directive (OpenCode has no
  read-only tool flag).
- **Manual recipe (native worker content-safety block).** Triggers: executor error `A response attempt was
  blocked by content safety filters`, a `[blocked]` board post, or an immediate drop back to `waiting` with zero
  output after reading security/testing source or raw truth/solver files. **Do NOT** inspect the file or make
  the edit in the host thread, and **do NOT** spin retrying the same blocked worker:
  1. Record any committed SHA of the blocked worker, then `swarm(action="kill", name="<worker>")`.
  2. Reuse the preserved worktree when it holds a `.kovo-handoff.json`; otherwise create an isolated one (keeps
     the main checkout untouched even while a verifier runs). Symlink a needed gitignored `node_modules` into
     `$WT` for tests and remove the symlink before committing.
     ```bash
     WT="${XDG_CACHE_HOME:-$HOME/.cache}/opencode-wt/<stream>"
     mkdir -p "$(dirname "$WT")"
     git -C <repo> worktree add -b "opencode/<stream>" "$WT" HEAD
     ```
  3. Run OpenCode headlessly as a background task (`WaitMsBeforeAsync: 500`, `NotificationTimeoutSeconds: 600`).
     Never include secrets or credentials in the prompt; keep the task strictly scoped to the same disjoint lease.
     ```bash
     cd "$WT" && opencode run -m opencode-go/deepseek-v4.1-flash --auto --archived --title "<stream>" \
       "Task: <concise objective>. Strict file lease (edit ONLY these): <files>. Run <targeted tests> and <repo gate>. Commit cleanly on this branch (do NOT push) and print the commit SHA, changed files, and test summary."
     ```
  4. Once the main checkout is idle (no active `inherit` verifier), confirm the lease with
     `git diff --stat HEAD..opencode/<stream>`, merge through `scripts/merge-stream.sh opencode/<stream>`, then
     `git worktree remove --force "$WT" && git branch -d "opencode/<stream>"`.

## 6. Host model: Neon Medium default, one-shot Neon High consults

- **Default model:** room hosts and the coordinator run on **`gemini-4-neon-medium` ("Gemini 4 Neon
  (Medium)")**. Routine native subagents (`invoke_subagent`) use `Model: inherit` (Neon Medium). **Never** route
  routine native helpers to `flash` / `flash_lite` — native conversation-side interactions stay on Neon.
- **Routine native spawns omit `model`** (they inherit `gemini-4-neon-medium`). Hardcode
  `model="gemini-4-neon-high"` ONLY for: (a) the one-shot High consults below (`name="consult-neon"`), (b) Tier 4
  `exit 42` (`safety_stops`) fallback workers carrying the `exit=42` proof, (c) cross-family kernel reviews only
  as the proven `exit=42` fallback for a failed Opus review dispatch ([§7](#7-r3-05-independent-kernel-review-fresh-opus-session)),
  (d) the always-on read-only `council-plan` `c<N>-neon` seat (which pins `gemini-4-neon-xhigh` first; its
  sibling `c<N>-carbon` pins `gemini-4-carbon-high`), and (e) agent-docs-only workers (`NEON-ONLY-AGENT-DOCS: a`).
- **Escalate ONLY these to a one-shot Neon High consult**, via `swarm(action="add", model="gemini-4-neon-high",
  workspace="inherit", name="consult-neon")` (read-only, no file edits), and `swarm(action="kill")` that worker
  **immediately once it answers**:
  - hourly architecture reviews;
  - roadmap, priority, or backlog decisions;
  - security-adjacent triage;
  - design calls that are hard to reverse;
  - anything the user marks "think hard".
- **Why `swarm`, not `invoke_subagent` or a model switch:** `invoke_subagent` cannot select
  `gemini-4-neon-high` (it only accepts `inherit`/`flash`/`flash_lite`/`pro`). **Never** switch the room host or
  coordinator itself to High via `swarm(action="model")` — that re-reads the entire conversation context at High.
- **Consult brief rule:** the High consult starts fresh with zero conversation history, so give it a
  **self-contained brief of <= ~30K tokens**: the question, the options, constraints, key numbers, and the exact
  files or SHAs involved. **Summaries only** — zero raw logs and zero raw benchmark JSON dumps
  ([`cadence-and-autonomy.md` §1](cadence-and-autonomy.md#1-hill-climb-consultation--push-cadence) rule 3).
  Triage the answer and record it as `DECISION:` lines (M1).

## 7. R3-05 independent kernel review (fresh Opus session)

Per AGENTS.md _Independent kernel review lane (R3-05)_, every behavioral confirmation-kernel diff (any author,
including Opus-authored) is reviewed by a **fresh, independent Claude Opus session (`claude-opus-5-5`)** that did
not author the diff — same-family review is allowed (Opus may review Opus):

- **Never Codex:** R3-05 reviews are pinned to fresh Claude Opus in every lane (rush included); a codex
  `--model` with `--mode review` is a usage error ([§1](#1-5-tier-routing-ladder--rush-fast-lane-codex-5tier-ladder-v2-a)).
- **Default (any author) → fresh Claude Opus reviewer** via `node scripts/kovo-dispatch.mjs --stream
  "review-$STREAM" --mode review --prompt-file "$BRIEF" --out "$OUT"` from the branch's worktree (new session;
  never reuse the author's session or transcript; read-only `--safe-mode --tools "Read,Grep,Glob"`).
- **Gemini Neon reviewer only on proven `exit 42`:** the reviewer authors a corpus file, so a Gemini Neon
  reviewer (`swarm(action="add", model="gemini-4-neon-high", workspace="inherit")`) falls under the
  [§2 hard ban](#2-hard-ban--no-gemini-implementation-spawn-without-exit42-proof-opus-guard-a) — spawn it only
  when the Opus review dispatch exits `42`, with that run's `exit=42` log + `.kovo-handoff.json` paths in the brief.
- The reviewer authors the rejecting `"side": "fp"` bypass corpus case, and the merge range carries a concrete
  `Reviewed-by: claude-opus-5-5 <bypass-case-id>` trailer; placeholders (`self`, `tbd`, bare `opus`) fail the gate
  closed. `scripts/merge-stream.sh` enforces it.
- **Read-only handoff:** `--mode review` cannot write, so the dispatcher puts the raw diff path + oracle spec in
  the review brief, and the reviewer returns the bypass case JSON + `Reviewed-by:` line in its `--out` text; the
  author stream (or a tiny follow-up commit) lands the `tests/parity/corpus/*.json` pin and the trailer.
- **Optimistic post-merge review:** under pace rule 2 ([`cadence-and-autonomy.md` §3](cadence-and-autonomy.md#3-standing-pace-rules-pace-rules-a))
  the review may instead run **post-merge**: the kernel PR merges on `Post-review: pending <review-id>` and the
  Red-Blue loop later lands `Closes-post-review: <review-id>` + `Reviewed-by:` + the FP pin;
  `check-kernel-review.ts --fail-on-pending` blocks flips and releases until then.

## 8. Safe prompt encoding (`SAFE-PROMPT-ENCODING: a`)

Prevents false-positive cyber-safety stops (`exit=42` / `<synthetic>`) on authorized defensive-QA dispatches:

- **Pre-dispatch brief lint (`scripts/check-worker-brief.mjs`):** enforced automatically by
  `scripts/kovo-dispatch.mjs` for `--stream` / `--dag` before any Opus/Fable worker spawns. Offensive
  actor/target nouns, raw vuln-class abbreviations, inline template directives, or "adversarial trap" wording
  paired with HTTP/shell/script execution fail with `BRIEF_LINT_FAIL` (exit `2`, exact line numbers +
  replacements; `--dry-run` only reports `briefLint`). Write briefs with neutral defensive-QA nouns:
  `principal_a`/`principal_b`, `control_arm`/`variant_arm`, oracle IDs (`outbound_readback_oracle`,
  `query_differential_oracle`, `template_eval_oracle`), `variant_input`, `clean_twin_negative_control`. Escape
  hatch only when genuinely unavoidable: `--allow-raw-security-terms` or per-job `"allowRawSecurityTerms": true`.
  Standalone check: `node scripts/check-worker-brief.mjs <brief> [--json]`.
- **Plumbing-vs-Data split:** Opus streams own 100% of runner/sandbox/broker/kernel-adapter/CLI/coordinator
  plumbing, importing existing primitives from `src/server/kernel/oracles/`. Isolate any brand-new
  dialect/probe-table data into a tiny pure-data module (its own stream if needed) so a classifier fallback never
  downgrades a whole engineering module.
- **Signature-in-brief:** when a stream only _calls_ an existing kernel/oracle helper, paste its compact
  (~5-line) exported TypeScript signature into the brief so workers never bulk-read oracle files for arg types.
- **Escalation handoff guardrail:** every `exit=42` escalation brief (Codex / Gemini Neon / OpenCode tiers) tells the worker NOT to bulk-read
  syntax/dialect-table files (`*.data.json`, `compute-expr.ts`, `oob-custody.ts`, `boolean-diff-style-ladder.ts`)
  unless they sit inside its file lease (export signatures only otherwise).
- **Neutral banner:** `scripts/dispatch-worker.mjs` prefixes `--mode implement|research` prompts in Kovo
  checkouts with a 2-line authorized-QA context banner (off with `--no-preamble`).
- **Closed-loop telemetry:** every `exit=42` (except `--tier security-adjacent` pre-routing) appends one
  secret-free row `{ ts, stream, mode, model, node, reason, matchedTriggerTerms }` (lint rule IDs only, never
  brief text) to `${KOVO_STATE_DIR:-~/.config/kovo}/safety-stop-ledger.jsonl`; review it before rewording a
  brief that keeps stopping.
