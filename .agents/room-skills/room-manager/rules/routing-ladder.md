# 5-Tier Routing Ladder & Rush Fast-Lane

Every non-trivial task — implementation, tests, refactors, user docs, codebase research/forensics, live ops, and reviews — starts at its lane's Tier 1 via `scripts/kovo-dispatch.mjs` (CLI flags: [`../recipes.md` §1](../recipes.md#1-scriptskovo-dispatchmjs-recipes-claude-opus--codex-tiers)). **Every fallback is non-sticky** (the next task resets to Tier 1). Each escalation reuses the **same `--stream`** on the **preserved `agents/<stream>` worktree** (never commit `.kovo-handoff.json`).

## Default ladder (general tasks, including kernel / security-adjacent)

| Tier          | Model                                                                                                                                                                     | Escalate when                                                                                                                                           | Dispatch                                                                                                                                                                                                                                                                                          |
| :------------ | :------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | :------------------------------------------------------------------------------------------------------------------------------------------------------ | :------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| **1**         | Claude Opus (`claude-opus-5-5`)                                                                                                                                           | Opus exits `42` (`genuine-safety-stop` → Tier 1.5 when cyber env present; refusal/downgrade), quota exit `3` or capacity (skip Tier 1.5 → Tier 2)       | `node scripts/kovo-dispatch.mjs --stream "$S" --prompt-file "$BRIEF"` (default `--model opus`, `--fallback handoff`; `--model fable` for read-only)                                                                                                                                               |
| **1.5**       | Claude Cyber Proxy (`--model opus-cyber` → `claude-opus-5-5`; `--model fable-cyber` → `claude-fable-5-2`; same `ANTHROPIC_BASE_URL` as `~/.config/kovo/anthropic-env.sh`) | `opus-cyber` / `fable-cyber` hits `429`/quota, or `~/.config/kovo/anthropic-cyber.env` is absent → fall through to `sol-fast → sol-6 → neon → opencode` | Automatic escalation **ONLY** from Tier 1 regular `opus` (or `fable` for read-only) on `genuine-safety-stop` `exit=42` when `~/.config/kovo/anthropic-cyber.env` is present; **NEVER** triggered on regular quota (`exit 3`), capacity, or test failures (preserves 10× smaller cyber quota pool) |
| **2**         | Codex `gpt-6.2-sol`, effort `high`, `service_tier="fast"`                                                                                                                 | Codex exits non-zero (quota, failure, `codex-turn-failed`) or refuses                                                                                   | same command + `--model sol-fast`                                                                                                                                                                                                                                                                 |
| **3**         | Codex `gpt-6-sol`, effort `high`, `daybreak=true`, `service_tier="fast"`                                                                                                  | Codex exits non-zero or refuses                                                                                                                         | same command + `--model sol-6`                                                                                                                                                                                                                                                                    |
| **4**         | Gemini Neon (`gemini-4-neon-high`)                                                                                                                                        | Neon hits a content-safety block                                                                                                                        | `swarm(action="add", model="gemini-4-neon-high")` or `node scripts/kovo-dispatch.mjs --stream "$S" --model neon --prompt-file "$BRIEF"` on preserved worktree; requires Opus `exit=42` `.kovo-handoff.json` proof ([`gemini-workers.md`](gemini-workers.md))                                      |
| **5 (final)** | OpenCode (`opencode-go/deepseek-v4.1-flash`)                                                                                                                              | —                                                                                                                                                       | `--tier security-adjacent --fallback opencode` or manual worktree recovery ([`../recipes.md` §3](../recipes.md#3-tier-5-opencode-fallback--manual-worktree-recovery))                                                                                                                             |

- **Regular `opus` default for routine audits vs. proactive `opus-cyber` / `fable-cyber` opt-in:**
  - Routine multi-lens codebase, engine-resilience, shift-left, and Bitter-Lesson/dead-code audits **MUST** use regular `--model opus` (`10×` quota, with automatic reactive Tier-1.5 `opus-cyber` fallback on genuine `exit=42`).
  - Proactive `--model opus-cyber` / `fable-cyber` is reserved strictly for low-volume cyber-sensitive work (`council-plan`, `trajectory-audit`, live vuln/`FP_P0` trace forensics). Multi-job `--dag` batches requesting `opus-cyber`/`fable-cyber` proactively require `--allow-proactive-cyber` (or DAG job `"allowProactiveCyber": true`), otherwise refused with `PROACTIVE_CYBER_OPT_IN_REQUIRED`.

## Direct Gemini dispatch (`scripts/lib/dispatch-agy.mts`)

Claude-hosted rooms and scripts can call Gemini directly through the same dispatcher without `swarm`:

```bash
node scripts/kovo-dispatch.mjs --stream <slug> --model neon-low|neon-medium|neon|neon-xhigh|carbon --mode research|ops|implement --prompt-file <f>
```

- **Supported `--model` values:** `neon-low` (`gemini-4-neon`, effort `low`), `neon-medium` (`gemini-4-neon`, effort `medium`), `neon` (`gemini-4-neon`, effort `high`), `neon-xhigh` (`gemini-4-neon`, effort `xhigh`), `carbon` (`gemini-4-carbon`, effort `high`), exact IDs `gemini-4-neon` / `gemini-4-carbon` (`high`), or any `gemini-<ver>-<name>` ID (passthrough at effort `high`).
- **Claude-hosted agent-docs delegation:** a Claude-hosted `@meta-agent-docs-skills` room delegates agent-docs edits through `--dag` with `"model": "neon-low"` (or `"neon"`), `"mode": "implement"`, `"allowGeminiImplement": true`, and an agent-docs-only `"lease"` ([`agent-docs-authorship.md`](agent-docs-authorship.md)).
- **Local-pinned `agy -p` execution:** runs local-pinned `agy -p` (`--mode plan` for `research`; `--mode auto --dangerously-skip-permissions` for `ops`/`implement`), mirroring `scripts/lib/dispatch-codex.mjs` — always local regardless of `--pool`, including automatic splitting of mixed `--dag --pool remote` plans into a sibling local batch for Codex/AgY jobs while Claude jobs stay remote (no Claude quota lane; Claude-only `--effort` is rejected).
- **Mode rules & implement guardrail:**
  - `--mode research` requires `--allow-gemini-research` (or `"allowGeminiResearch": true` in DAG JSON); otherwise rejected with `GEMINI_RESEARCH_OPT_IN_REQUIRED`.
  - `--mode ops` requires `--allow-gemini-ops` (or `"allowGeminiOps": true` in DAG JSON); otherwise rejected with `GEMINI_OPS_OPT_IN_REQUIRED`.
  - `--mode implement` is rejected (`GEMINI_LADDER_SKIP_REFUSED`) unless **either** (a) a Neon agent-docs-only DAG lease + `--allow-gemini-implement` (or `"allowGeminiImplement": true` in DAG JSON), **or** (b) an exit-42 `.kovo-handoff.json` **with recorded failed Codex Tiers 2–3 (`sol-fast` and `sol-6`) in `codexAttempts`** (preventing the "Tier-2 Gemini" skip) — keeping routine coding Opus-first ([`gemini-workers.md`](gemini-workers.md)).
  - `--mode review` is rejected (`AGY_REVIEW_FORBIDDEN`): R3-05 kernel review stays strictly on a fresh Claude Opus session (`claude-opus-5-5`, `--model opus`).

## Rush / fast-lane (operator in a rush or pushing for speed)

Order: **(1)** Codex `--model sol` (`gpt-6.2-sol`, effort `high`, `service_tier="ultrafast"`) → **(2)** Codex `--model sol-6` → **(3)** Claude Opus → **(4)** Gemini Neon (still requires Tier 3 Opus `exit=42` proof) → **(5)** OpenCode.

- **Scope & neutral framing:** applies to non-kernel implementation, research, codebase/JSON debugging, and non-security `--mode ops` (placed via `--pool auto`; `--mode ops` pinned local by `scripts/lib/dispatch-ops-mode.mjs`). Frame briefs in neutral systems-engineering/QA terms; an `exit 42` or refusal on an earlier stream never skips `sol` on a new non-security task.
- **Canary / race / `--prove`-transcript ops exception:** live `recall-canary.mjs`, benchmark race runners, and `--prove`-transcript forensics consistently trip OpenAI's Daybreak Blue gate on Codex `sol`; route them straight to **Claude Opus (`--model opus --mode ops`)** even in rush mode (fallback `invoke_subagent(typeName: "self")` ONLY on Opus `exit=42` or quota exit `3`).

## Opus Reasoning Effort Policy (`--effort low|medium|high`)

- **`low`:** purely mechanical 1–2 file fixes (ratchet/baseline prunes, 1-line test stub fixes, mechanical import/flag renames) — **never** audits.
- **`medium`** (ONLY for well-scoped non-kernel `implement` & known-error `AUTO_REPAIR` attempt 1 — **never** audits): well-specified `<= 5`-file council-blueprint slices, CI/red-main fixes with stack traces, scripts/CLI/tests, DevEx plumbing.
- **`high`** (mandatory for **all Opus codebase audits & read-only research fan-outs**, soundness, and open-ended reasoning — never `medium` or `low`): 8–16 lens audits, bug-hunt, shift-left, handle-teardown, 5-seat `council-plan` seats, unknown root-cause forensics/autopsies, R3-05 kernel changes (`--allow-kernel` / `--kernel-review`), `--mode review`, core concurrency/auth-custody design.
- **Auto-escalation safety net:** if a `medium` job fails its gate or preflight, `kovo-dispatch` automatically escalates its next `AUTO_REPAIR` attempt to `--effort high`.

## Priority lanes (P0–P3)

| Lane              | Use for                                      | Merge value                                       |
| :---------------- | :------------------------------------------- | :------------------------------------------------ |
| **P0** `critical` | live clean-twin false positive or red `main` | `--merge-priority critical` (DAG `mergePriority`) |
| **P1** `high`     | approved councils, cutovers, infra unblocks  | `normal` until `high` lands                       |
| **P2** `normal`   | reactive benchmark / OSS-finder recall packs | `normal` (default)                                |
| **P3** `low`      | background bug-hunt / hygiene                | `normal` until `low` lands                        |

Higher lanes run first; never pause lower-lane intake. The reserved council kernel lane ([`parallelism-and-merging.md`](parallelism-and-merging.md) #7) still applies.

## Guardrails & non-escalations

- **No pre-routing or shortcuts:** never pass `--tier security-adjacent` up front, never pass `--auto-fallback opencode` in room sessions (strictly for headless CI/cron without `swarm`), and never call `claude -p` directly or pass `--fallback-model`. Room/coordinator Claude dispatches always go through `scripts/kovo-dispatch.mjs` (reserve `dispatch-worker.mjs` / `run-batch.mjs` for non-Claude jobs or debugging).
- **OOM is not a model failure:** `status=oom exit=137` is a systemd memory-cap kill ([`../recipes.md` §2](../recipes.md#2-bridge-internals--per-worker-memory-caps-scriptsdispatch-workermjs)) — **never** escalate OOM to Gemini Neon; split the task or re-dispatch with `KOVO_WORKER_MEM_MAX=32G` (`dispatch-worker.mjs --mem-tier heavy`).
- **Special routing rules:** code/kernel reviews → [`review-models.md`](review-models.md); agent docs (`AGENTS.md`, `CLAUDE.md`, `.agents/**`) → [`agent-docs-authorship.md`](agent-docs-authorship.md); switching waiting fallback workers on quota/capacity uses `swarm(action="model", name="<worker>", model="<model>")` (workers only, never the host).
