# Dispatch & Routing (canonical owner)

On-demand reference for [`room-manager/SKILL.md`](SKILL.md) and [`coordinator/SKILL.md`](../coordinator/SKILL.md).
**One owner** of the 5-tier routing ladder (+ rush fast-lane), `OPUS-GUARD: a`, `NEON-ONLY-AGENT-DOCS: a`,
`SOL-CODE-REVIEWS: a`, `RUSH-OPUS-CANARY-FORENSICS`, `SAFE-PROMPT-ENCODING: a`, host model + Neon High consults,
R3-05 review dispatch, and bridge/OOM guarantees. Full CLI & recovery recipes: **[`recipes.md`](recipes.md)**.

## 1. 5-Tier routing ladder + rush fast-lane (`CODEX-5TIER-LADDER-V2: a`)

Every non-trivial task starts at its lane's Tier 1; **every fallback is non-sticky** (next task resets to Tier 1).
Each escalation reuses the **same `--stream`** on the **preserved `agents/<stream>` worktree** (`.kovo-handoff.json`
is never committed).

**Default ladder (general tasks):**

| Tier          | Model                                                                    | Escalate when                                                                               | Dispatch (`scripts/kovo-dispatch.mjs`, [`recipes.md` §1](recipes.md#1-scriptskovo-dispatchmjs-recipes-claude-opus--codex-tiers))                                                        |
| :------------ | :----------------------------------------------------------------------- | :------------------------------------------------------------------------------------------ | :-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **1**         | Claude Opus (`claude-opus-5-5`)                                          | Opus exits `42` (`safety_stops > 0`, cyber refusal, downgrade), quota exit `3`, or capacity | `--stream "$S" --prompt-file "$BRIEF"` (default `--model opus`, `--fallback handoff`)                                                                                                   |
| **2**         | Codex `gpt-6.2-sol`, effort `high`, `service_tier="fast"`                | Codex exits non-zero (quota, failure, `codex-turn-failed`) or refuses                       | same command + `--model sol-fast`                                                                                                                                                       |
| **3**         | Codex `gpt-6-sol`, effort `high`, `daybreak=true`, `service_tier="fast"` | Codex exits non-zero or refuses                                                             | same command + `--model sol-6`                                                                                                                                                          |
| **4**         | Gemini Neon (`gemini-4-neon-high`)                                       | Neon hits a content-safety block                                                            | `swarm(action="add", model="gemini-4-neon-high")` on preserved worktree; requires Opus [`exit=42` proof](#2-hard-ban--no-gemini-implementation-spawn-without-exit42-proof-opus-guard-a) |
| **5 (final)** | OpenCode (`opencode-go/deepseek-v4.1-flash`)                             | —                                                                                           | `--tier security-adjacent --fallback opencode` ([`recipes.md` §3](recipes.md#3-tier-5-opencode-fallback--manual-worktree-recovery))                                                     |

**Rush / fast-lane** (operator in a rush or pushing for speed): **(1)** Codex `gpt-6.2-sol` effort `high`
`service_tier="ultrafast"` (`--model sol`) → **(2)** Codex `gpt-6-sol` effort `high` + `daybreak` + `fast`
(`--model sol-6`) → **(3)** Claude Opus → **(4)** Gemini Neon (still requires Tier 3 Opus `exit=42` proof) →
**(5)** OpenCode.

- **Rush scope & neutral framing:** applies to non-kernel implementation, research, codebase/high-level JSON
  debugging, and `--mode ops` (SSH/Docker/SQLite; placed via `--pool auto`, with `--mode ops` pinned local by
  `scripts/lib/dispatch-ops-mode.mjs`). Frame briefs in neutral systems-engineering / QA terms (no CVE IDs or
  offensive jargon). An `exit 42` or refusal on an earlier stream NEVER justifies skipping `sol` on a new
  non-security task.
- **Canary / prove-transcript ops exception (`RUSH-OPUS-CANARY-FORENSICS`):** live `recall-canary.mjs`, benchmark
  race runners, and `--prove`-transcript forensics consistently trip OpenAI's Daybreak Blue gate on Codex `sol`;
  route them straight to **Claude Opus (`--model opus --mode ops`)** even in Rush mode (fallback
  `invoke_subagent(typeName: "self")` ONLY on Opus `exit=42` / quota exit `3`).
- **Code reviews (`SOL-CODE-REVIEWS: a`):** Codex `sol` and `sol-fast` are **never** used for code reviews, even in
  rush mode. Non-kernel `--dag` branches merge on deterministic `worker-gate.sh` (~75s); explicit LLM diff reviews
  (`opus-diff-review.mjs`, `merge-batch.mjs`) and R3-05 kernel reviews (`--mode review`) stay pinned to fresh Claude
  Opus (`claude-opus-5-5`; codex + `--mode review` exits `2`).
- **Agent Docs → Gemini Neon only (`NEON-ONLY-AGENT-DOCS: a`):** ONLY **Gemini Neon (`gemini-4-neon-high`,
  `workspace="share"`)** may edit `AGENTS.md`, `CLAUDE.md`, or `.agents/**` (user-facing `README.md` / `docs/**`
  stay in normal code PRs). Exempt from `OPUS-GUARD: a` `exit=42` proof ([§2(c)](#2-hard-ban--no-gemini-implementation-spawn-without-exit42-proof-opus-guard-a)).
- **NEVER pass `--auto-fallback opencode` in room sessions** (skips Tiers 2–4; keep default `--fallback handoff`;
  reserved strictly for headless CI/cron scripts where `swarm(...)` is unavailable). **Never** call `claude -p`
  directly or pass `--fallback-model`.

## 2. HARD BAN — no Gemini implementation spawn without `exit=42` proof (`OPUS-GUARD: a`)

`swarm(action="add", model="gemini-*")` is **banned** for ANY implementation, coding, test, script, or non-agent-doc
stream (bypass-corpus authoring and gate repairs included) unless one of:

- **(a) `council-plan` seat:** read-only (`workspace="inherit"`) `c*-carbon` / `c*-neon` seat, killed once its file
  lands (a `c*-carbon` / `c*-neon` writer with `workspace="share"` is a violation). Every `council-plan` ALWAYS
  seats `c<N>-carbon` + `c<N>-neon` regardless of quota ([`council-plan` Step 2b](../council-plan/SKILL.md#step-2b--always-spawn-the-2-gemini-seats-in-parallel)), **or**
- **(b) `exit=42` proof:** the brief cites **both** the exact `exit=42` worker log path (under
  `${KOVO_STATE_DIR:-~/.config/kovo}/worker-logs/`) **and** the `.kovo-handoff.json` path from that exact failed
  `scripts/dispatch-worker.mjs` Claude Opus run on that same stream, **or**
- **(c) Agent Docs (`NEON-ONLY-AGENT-DOCS: a`):**
  - Covered paths: `AGENTS.md`, `CLAUDE.md`, `.agents/**` (`README.md` / `docs/**` stay editable by normal code PRs).
  - ONLY Gemini Neon (`gemini-4-neon-high`, `workspace="share"`) may edit these paths (never Opus/Fable/Codex).
  - Exempt from `OPUS-GUARD: a` `exit=42` proof and Playbook A's `unjustified_gemini_spawns`.
  - Split required agent-doc updates out of code PRs into a parallel Neon stream.
  - Enforced by `scripts/kovo-dispatch.mjs` (`AGENT_DOCS_NEON_ONLY`) and `scripts/worker-gate.sh`
    (`scripts/check-agent-docs-author.mts`, requiring `Agent-docs-author: gemini-4-neon` trailer or Neon swarm branch).

**Zero exceptions** for "quick", "tiny", "trivial", "user-doc", "copy", "test-only", or "non-kernel" tasks (no
`gemini-4-hydrogen-*` or native `self` coding workers). One-shot `consult-neon` ([§6](#6-host-model-neon-medium-default-one-shot-neon-high-consults))
is read-only advisory (`workspace="inherit"`). Violations trip hygiene Playbook A's `unjustified_gemini_spawns > 0`
anomaly card ([`hygiene-and-retro/SKILL.md`](../hygiene-and-retro/SKILL.md)).

## 3. Tier 1 — Default for EVERYTHING: Claude Code `opus`

Implementation, tests, refactors, user docs, kernel / security-adjacent work, codebase research/forensics, live ops
(`--mode ops`), and R3-05 reviews all start on Tier 1 pinned `claude-opus-5-5` through **`scripts/kovo-dispatch.mjs`**
(single job or `--dag`, pool-placed via `scripts/pool-scheduler.mjs` across `local` + `kovo-worker-1..3`, running
`scripts/dispatch-worker.mjs`). Run dispatches as background tasks; trust the `[kovo-dispatch] DONE` summary table
(full CLI flags, Codex backend details, and `ACT-TITLES` in [`recipes.md` §1](recipes.md#1-scriptskovo-dispatchmjs-recipes-claude-opus--codex-tiers)).

- `--model opus` (default) pins `claude-opus-5-5`; `--model fable` pins `claude-fable-5-2` (read-only council/research).
- Live ops (`SSH`, `Docker`, `SQLite`, `VM`, `verify-flip-gates.sh`, benchmark race runners) route to `--mode ops`
  by default; `invoke_subagent(typeName: "self")` is fallback ONLY after Opus `exit 42` or quota exit `3`.
- `scripts/dispatch-worker.mjs` and `scripts/run-batch.mjs` remain for non-Claude jobs/debugging; room/coordinator
  Claude dispatches always go through `kovo-dispatch.mjs`.

## 4. Bridge guarantees (`scripts/dispatch-worker.mjs`)

Every Tier 1 job runs behind the hard no-`opus-4-8`-fallback watchdog: fallback kill-switches injected into env,
no `--fallback-model`, live `stream-json` watchdog killing on any silent downgrade / `safety_stops > 0` / refusal /
`fallback_credit != null`, leaving the worktree untouched with `.kovo-handoff.json` (out-of-repo for `research`/`ops`).
Every worker child runs inside a `systemd-run --user --scope` memory cap (`18G` on >=64 GiB hosts else `12G`;
`--mem-tier heavy` = `32G`; slice `64G`). `status=oom exit=137` is a memory kill, **not** a model failure — **never**
escalate OOM to Gemini Neon; split or re-dispatch with `--mem-tier heavy`. Details: [`recipes.md` §2](recipes.md#2-bridge-internals--per-worker-memory-caps-scriptsdispatch-workermjs).

<a id="5-tier-2--tier-3-escalation-same-preserved-worktree-throughout"></a>

## 5. Tiers 4-5: Gemini Neon / OpenCode (same preserved worktree throughout)

- **Tier 4 — Gemini Neon (`gemini-4-neon-high`):** reactive escalation ONLY after Tier 1 Opus exits `42` AND the
  stream's Codex tiers (`sol-fast` → `sol-6`) fail/refuse. No pre-routing (`--tier security-adjacent` up front is
  banned). Spawn `swarm(action="add", model="gemini-4-neon-high", workspace="share")` (or `inherit` for read-only)
  on the **exact same preserved worktree**, citing the handoff `reason`, lease, `exit=42` `log=` + `.kovo-handoff.json`
  paths, and failed `[dispatch-codex] DONE` lines. Non-sticky; switch a waiting fallback worker on quota/capacity
  via `swarm(action="model", name="<worker>", model="<model>")` (workers only, never the host).
- **Tier 5 — OpenCode (`opencode-go/deepseek-v4.1-flash`):** ONLY when Tier 4 hits a content-safety block on that
  stream (`--tier security-adjacent --fallback opencode` or manual isolated worktree recovery — never inspect/edit
  in host thread or retry blocked worker). Exact commands: [`recipes.md` §3](recipes.md#3-tier-5-opencode-fallback--manual-worktree-recovery).

## 6. Host model: Neon Medium default, one-shot Neon High consults

- **Default:** room hosts and coordinator run on **`gemini-4-neon-medium`**. Routine `invoke_subagent` uses
  `Model: inherit` (never `flash` / `flash_lite`). **Never** `swarm(action="model")` the host itself to High.
- Hardcode `model="gemini-4-neon-high"` ONLY for: (a) one-shot `consult-neon`, (b) Tier 4 `exit=42` fallback with
  proof, (c) `exit=42` kernel-review fallback, (d) `council-plan` `c<N>-neon` (`neon-xhigh` first; `c<N>-carbon`
  `carbon-high`), and (e) agent-docs-only workers (`NEON-ONLY-AGENT-DOCS: a`).
- **One-shot High consult (`name="consult-neon"`, `workspace="inherit"`, read-only, killed immediately after answering):**
  escalate ONLY hourly architecture reviews, roadmap/priority/backlog decisions, security-adjacent triage,
  hard-to-reverse design calls, or user "think hard". Pass a self-contained `<= ~30K`-token summaries-only brief
  (zero raw logs/dumps); record outcome as `DECISION:` lines (M1).

## 7. R3-05 independent kernel review (fresh Opus session)

Every behavioral confirmation-kernel diff (any author, including Opus) gets a **fresh, independent Claude Opus
session (`claude-opus-5-5`)** via `kovo-dispatch.mjs --mode review` from the branch worktree (same-family fresh
session allowed; **never Codex**, even in rush mode).

- **Gemini Neon reviewer ONLY on proven `exit 42`:** falls under [§2 hard ban](#2-hard-ban--no-gemini-implementation-spawn-without-exit42-proof-opus-guard-a).
- **Read-only handoff:** reviewer inspects raw diff + oracle spec and returns rejecting `"side": "fp"` bypass corpus
  JSON + concrete `Reviewed-by: claude-opus-5-5 <bypass-case-id>` (placeholders fail closed); author/follow-up commit
  lands the `tests/parity/corpus/*.json` pin + trailer (`scripts/merge-stream.sh` enforces it).
- **Optimistic post-merge review:** under [`cadence-and-autonomy.md` §3](cadence-and-autonomy.md#3-standing-pace-rules-pace-rules-a)
  rule 2, merge on `Post-review: pending <review-id>` and immediately launch `scripts/kernel-redblue-loop.mjs` to
  land `Closes-post-review:` + `Reviewed-by:` + FP pin; `check-kernel-review.ts --fail-on-pending` blocks flips and
  releases until closed.

## 8. Safe prompt encoding (`SAFE-PROMPT-ENCODING: a`)

Prevents false-positive cyber-safety stops (`exit=42` / `<synthetic>`) on authorized defensive-QA dispatches:

- **Pre-dispatch lint (`scripts/check-worker-brief.mjs`):** enforced automatically by `kovo-dispatch.mjs` before
  Opus/Fable spawns (`BRIEF_LINT_FAIL` exit `2` with replacements; `--allow-raw-security-terms` / `"allowRawSecurityTerms": true`
  escape hatch only when unavoidable). Use neutral QA nouns: `principal_a`/`principal_b`, `control_arm`/`variant_arm`,
  oracle IDs (`outbound_readback_oracle`, `query_differential_oracle`, `template_eval_oracle`), `variant_input`,
  `clean_twin_negative_control`.
- **Plumbing-vs-Data split & Signature-in-brief:** Opus owns 100% of runner/sandbox/broker/adapter/CLI plumbing;
  isolate new dialect/probe tables into tiny pure-data modules; paste ~5-line exported TS signatures into briefs so
  workers don't bulk-read oracle files.
- **Escalation guardrail:** every `exit=42` brief forbids bulk-reading syntax/dialect tables (`*.data.json`,
  `compute-expr.ts`, `oob-custody.ts`, `boolean-diff-style-ladder.ts`) outside its lease.
- **Neutral banner & closed-loop telemetry:** `dispatch-worker.mjs` prefixes a 2-line QA banner (`--no-preamble` off)
  and logs secret-free `exit=42` rows (`{ ts, stream, mode, model, node, reason, matchedTriggerTerms }`) to
  `${KOVO_STATE_DIR:-~/.config/kovo}/safety-stop-ledger.jsonl`.
