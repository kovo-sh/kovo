# 5-Tier Routing Ladder & Rush Fast-Lane

Every non-trivial task — implementation, tests, refactors, user docs, codebase research/forensics, live ops, and reviews — starts at its lane's Tier 1 via `scripts/kovo-dispatch.mjs` (CLI flags: [`../recipes.md` §1](../recipes.md#1-scriptskovo-dispatchmjs-recipes-claude-opus--codex-tiers)). **Every fallback is non-sticky** (the next task resets to Tier 1). Each escalation reuses the **same `--stream`** on the **preserved `agents/<stream>` worktree** (never commit `.kovo-handoff.json`).

## Default ladder (general tasks, including kernel / security-adjacent)

| Tier          | Model                                                                    | Escalate when                                                                      | Dispatch                                                                                                                                                              |
| :------------ | :----------------------------------------------------------------------- | :--------------------------------------------------------------------------------- | :-------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **1**         | Claude Opus (`claude-opus-5-5`)                                          | Opus exits `42` (`safety_stops > 0`, refusal, downgrade), quota exit `3`, capacity | `node scripts/kovo-dispatch.mjs --stream "$S" --prompt-file "$BRIEF"` (default `--model opus`, `--fallback handoff`; `--model fable` for read-only)                   |
| **2**         | Codex `gpt-6.2-sol`, effort `high`, `service_tier="fast"`                | Codex exits non-zero (quota, failure, `codex-turn-failed`) or refuses              | same command + `--model sol-fast`                                                                                                                                     |
| **3**         | Codex `gpt-6-sol`, effort `high`, `daybreak=true`, `service_tier="fast"` | Codex exits non-zero or refuses                                                    | same command + `--model sol-6`                                                                                                                                        |
| **4**         | Gemini Neon (`gemini-4-neon-high`)                                       | Neon hits a content-safety block                                                   | `swarm(action="add", model="gemini-4-neon-high")` on preserved worktree; requires Opus `exit=42` proof ([`gemini-workers.md`](gemini-workers.md))                     |
| **5 (final)** | OpenCode (`opencode-go/deepseek-v4.1-flash`)                             | —                                                                                  | `--tier security-adjacent --fallback opencode` or manual worktree recovery ([`../recipes.md` §3](../recipes.md#3-tier-5-opencode-fallback--manual-worktree-recovery)) |

## Rush / fast-lane (operator in a rush or pushing for speed)

Order: **(1)** Codex `--model sol` (`gpt-6.2-sol`, effort `high`, `service_tier="ultrafast"`) → **(2)** Codex `--model sol-6` → **(3)** Claude Opus → **(4)** Gemini Neon (still requires Tier 3 Opus `exit=42` proof) → **(5)** OpenCode.

- **Scope & neutral framing:** applies to non-kernel implementation, research, codebase/JSON debugging, and non-security `--mode ops` (placed via `--pool auto`; `--mode ops` pinned local by `scripts/lib/dispatch-ops-mode.mjs`). Frame briefs in neutral systems-engineering/QA terms; an `exit 42` or refusal on an earlier stream never skips `sol` on a new non-security task.
- **Canary / race / `--prove`-transcript ops exception:** live `recall-canary.mjs`, benchmark race runners, and `--prove`-transcript forensics consistently trip OpenAI's Daybreak Blue gate on Codex `sol`; route them straight to **Claude Opus (`--model opus --mode ops`)** even in rush mode (fallback `invoke_subagent(typeName: "self")` ONLY on Opus `exit=42` or quota exit `3`).

## Opus Reasoning Effort Policy (`--effort low|medium|high`)

- **`low`:** purely mechanical 1–2 file fixes (ratchet/baseline prunes, 1-line test stub fixes, mechanical import/flag renames) — **never** audits.
- **`medium`** (ONLY for well-scoped non-kernel `implement` & known-error `AUTO_REPAIR` attempt 1 — **never** audits): well-specified `<= 5`-file council-blueprint slices, CI/red-main fixes with stack traces, scripts/CLI/tests, DevEx plumbing.
- **`high`** (mandatory for **all Opus codebase audits & read-only research fan-outs**, soundness, and open-ended reasoning — never `medium` or `low`): 8–16 lens audits, bug-hunt, shift-left, handle-teardown, 5-seat `council-plan` seats, unknown root-cause forensics/autopsies, R3-05 kernel changes (`--allow-kernel` / `--kernel-review`), `--mode review`, core concurrency/auth-custody design.
- **Auto-escalation safety net:** if a `medium` job fails its gate or preflight, `kovo-dispatch` automatically escalates its next `AUTO_REPAIR` attempt to `--effort high`.

## Guardrails & non-escalations

- **No pre-routing or shortcuts:** never pass `--tier security-adjacent` up front, never pass `--auto-fallback opencode` in room sessions (strictly for headless CI/cron without `swarm`), and never call `claude -p` directly or pass `--fallback-model`. Room/coordinator Claude dispatches always go through `scripts/kovo-dispatch.mjs` (reserve `dispatch-worker.mjs` / `run-batch.mjs` for non-Claude jobs or debugging).
- **OOM is not a model failure:** `status=oom exit=137` is a systemd memory-cap kill ([`../recipes.md` §2](../recipes.md#2-bridge-internals--per-worker-memory-caps-scriptsdispatch-workermjs)) — **never** escalate OOM to Gemini Neon; split the task or re-dispatch with `KOVO_WORKER_MEM_MAX=32G` (`dispatch-worker.mjs --mem-tier heavy`).
- **Special routing rules:** code/kernel reviews → [`review-models.md`](review-models.md); agent docs (`AGENTS.md`, `CLAUDE.md`, `.agents/**`) → [`agent-docs-authorship.md`](agent-docs-authorship.md); switching waiting fallback workers on quota/capacity uses `swarm(action="model", name="<worker>", model="<model>")` (workers only, never the host).
