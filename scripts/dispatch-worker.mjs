#!/usr/bin/env node
/**
 * Claude Code worker dispatch bridge (coordinator Option 1 + 2 + 3).
 *
 * Hard no-silent-fallback bridge between the Antigravity coordinator and a
 * local Claude Code (`claude -p --model opus`) implementation worker:
 *
 *  - Option 2 (risk-tiered pre-router): `--tier security-adjacent` never
 *    spawns `claude`; it writes `<worktree>/.kovo-handoff.json` immediately and
 *    either exits 42 (sol-fast handoff) or runs OpenCode on the worktree.
 *  - Option 3 (pinned-model watchdog): `--tier standard` spawns `claude` with
 *    the three fallback kill-switch env vars, never passes `--fallback-model`,
 *    and inspects every `stream-json` / `json` frame live. Any model downgrade
 *    on a ROOT frame (assistant/init/modelUsage/canonicalModel not matching
 *    `--expected-model`), a non-Claude model on a subagent frame (`parent_tool_use_id`
 *    set; any `claude-*` model is allowed there and tracked in `subagentModels`),
 *    `safety_stops > 0` / `fallback_credit` on ANY frame, `is_error`, a refusal stop,
 *    `usage.fallback_credit != null`, or a non-clean exit kills the child,
 *    preserves the worktree untouched, writes `.kovo-handoff.json`, and
 *    escalates (`--fallback handoff` -> exit 42; `--fallback opencode` ->
 *    `opencode run --format json -m opencode-go/deepseek-v4.1-flash --auto --archived`).
 *    Transient CLI/network failures (`is_error:*` other than refusal/safety/policy/max-turns,
 *    `claude-no-result-frame`, `claude-spawn-error:*`, `claude-exit:*`, all with safety_stops = 0)
 *    are retried ONCE after a 5s backoff before escalating; safety stops / refusals never retry.
 *    A `<synthetic>` gateway frame never kills the child (scripts/lib/dispatch-frame-inspector.mts): the result
 *    frame / close handler classifies the session, and an unrecovered one takes the same single transient retry.
 *    AUTH_MISSING (scripts/lib/dispatch-claude-auth.mts) is typed FIRST: an unauthenticated claude (`is_error`
 *    result `Not logged in` / `Please run /login`, safety_stops = 0) exits 77 `status=auth-missing` — never a retry, exit-42 handoff,
 *    or safety-stop ledger row. A missing credential is warned about before claude spawns.
 *  - Auto-fallback (`--auto-fallback opencode` / `KOVO_DISPATCH_AUTO_FALLBACK=opencode`, default none):
 *    on a GENUINE exit-42 stop of the standard tier (safety_stops / refusal / downgrade / fallback
 *    credit — never a persistent transient error) the handoff is written as usual, then opencode
 *    (`KOVO_DISPATCH_OPENCODE_BIN`) runs ONCE on the preserved worktree, under
 *    the same memory cap, with a neutral handoff note. A verified clean result (implement: new
 *    commit + clean tree; review/research: text result, tree untouched) exits 0
 *    `status=clean-fallback fallback=opencode`; anything else exits 42 as before. Per job only.
 *
 *  - Worker velocity (VELOCITY: c): every worker child gets `KOVO_FAST_TEST_JOBS=4`
 *    (override: `KOVO_DISPATCH_FAST_TEST_JOBS`) so worker-side test runs never starve
 *    the main merge gate, and implement-mode prompts dispatched into a Kovo checkout
 *    are prefixed with a Worker Velocity & Headroom preamble (incremental tsc, no full
 *    `worker-gate.sh`, subagent and validation discipline). Disable with `--no-preamble`.
 *
 *  - Read-only research (`--mode research`): same pinned-model watchdog and escalation
 *    ladder as `review` (`--safe-mode --tools "Read,Grep,Glob,Agent"`; built-in subagents inherit
 *    the same read-only tool pool, no write/Bash tools, no velocity preamble),
 *    but aimed at ANY repo directory (typically a main checkout, no scratch worktree).
 *    Its `.kovo-handoff.json` is written OUTSIDE the repo (`$KOVO_DISPATCH_RESEARCH_HANDOFF_DIR`,
 *    default `$TMPDIR/kovo-research-handoffs/`) so a refusal never dirties a tracked tree,
 *    its OpenCode fallback prompt is prefixed with a read-only directive, and its registry
 *    entry is keyed `research:<stream>:<pid>` ($KOVO_JOB_STREAM, else the dir) so it never shadows a writer row.
 *  - Live ops (`--mode ops`, scripts/lib/dispatch-ops-mode.mjs): `--tools "Bash,Read,Grep,Glob"` (no Edit/Write)
 *    in the given checkout for SSH / Docker / SQLite / VM diagnostics; no commits, research-style handoff + watchdog.
 *
 *  - Quiet output (token budget): the raw worker stream (claude `stream-json`, opencode stdout,
 *    child stderr) goes to a log file OUTSIDE the repo (`$KOVO_DISPATCH_LOG_DIR`, default
 *    `${KOVO_STATE_DIR:-~/.config/kovo}/worker-logs/<branch>-<timestamp>-<pid>-<salt>.log`; `--log <path>`).
 *    stdout gets `[dispatch-worker] PROGRESS` heartbeats, then a compact (<= ~25 line) summary whose first line is
 *    machine-readable (`[dispatch-worker] DONE status=... exit=... log=...`). `--stream` restores full passthrough.
 *    The live watchdog inspects frames independently of where they are echoed.
 *
 *  - Memory caps (scripts/lib/worker-memcap.mjs): every worker child (claude + the opencode fallback)
 *    runs in its own transient `systemd-run --user --scope` unit (`kovo-worker-<slug>-<ts>-<pid>`)
 *    under `kovo-workers.slice` with MemoryMax (default 18G on >= 56 GiB hosts, else 12G; `--mem-tier heavy`
 *    32G; slice total 48G local / 56G headless, worker-memcap SLICE_CAPS) and MemorySwapMax=0, so one runaway kills only its own scope — never the room pane's scope.
 *    A cap kill reports `status=oom exit=137` (no handoff/escalation; worktree preserved); every
 *    DONE line carries `mem_peak=<bytes|-> mem_cap=<size|off>` and the worker's CPU + self-check cost (lib/worker-cost.mts). No user bus -> warn once, run uncapped.
 *
 *  - Live status: real dispatches upsert `worker-registry.json` (running -> done |
 *    handoff | failed) and refresh the AUTO:LIVE block of `priorities.md` via
 *    `scripts/sync-priorities.mjs` (best-effort; never blocks or fails a dispatch).
 *
 * Zero dependencies. Pure helpers and `runDispatch(options, deps)` are exported
 * for hermetic tests; the CLI only runs when executed directly.
 *
 * Exit codes: 0 clean (or dry-run/help), 2 usage error, 42 handoff to the
 * sol-fast tier, 77 claude not logged in, otherwise the propagated OpenCode exit code.
 */

import { spawn as nodeSpawn, spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { accessSync, closeSync, constants as fsConstants, existsSync, mkdirSync, openSync, readFileSync, renameSync, statSync, writeFileSync, writeSync } from 'node:fs'
import { tmpdir, totalmem } from 'node:os'
import { basename, dirname, join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { resolveKovoStateDir } from './lib/kovo-state-dir.mts'
import { buildScopeArgs, createMemCap, DEFAULT_WORKER_MEM_MAX, memCapToken, MEM_TIERS, OOM_EXIT_CODE, parseMemSize, resolveMemCapConfig, WORKERS_SLICE } from './lib/worker-memcap.mjs'
import { HEAVY_WORKER_MEM_MAX, HIGH_RAM_HOST_BYTES, HIGH_RAM_WORKER_MEM_MAX, resolveDefaultWorkerMemMax } from './lib/worker-memcap.mjs'
import { checkpointWorktree, WORKTREE_CHECKPOINT_EXCLUDES } from './lib/kovo-dispatch-timeout-rescue.mjs'
import { withoutJobEnv } from './lib/dispatch-job-env.mts'
import { checkpointBeforeOomRetry, planOomEscalation, resolveWorkerHeap, startDeadlineCheckpoint } from './lib/dispatch-safeguards.mts'
import { resolveKovoTmpDir } from './lib/kovo-tmpdir.mjs'
import {
  CYBER_ENV_FILENAME, CYBER_ENV_MISSING_REASON, CYBER_MODELS, CYBER_SHADOWING_ENV, FABLE_CYBER_MODEL, OPUS_CYBER_MODEL,
  PROXY_MODEL_MISMATCH_REASON,
  cyberEnvFile, cyberEnvPresent, isCyberModel, loadCyberEnv,
} from './lib/dispatch-cyber-env.mts'
import {
  HANDOFF_EXIT_CODE,
  registerWorkerExit,
  registerWorkerModel,
  registerWorkerStart as registerWorkerStartImpl,
  registryExitStatus,
  SYNC_PRIORITIES_SCRIPT,
  upsertWorkerRegistry,
  workerLogLabel,
  workerRegistryKey,
  workerRegistryPath,
  workerStreamName,
} from './lib/worker-registry.mjs'
import { labelLogFields, normalizeLabels, resolveLabels } from './lib/dispatch-title-why.mjs'
import { appendSafetyStopLedger, buildSafetyStopEntry, withDefensiveQaBanner } from './check-worker-brief.mjs'
import { createSubagentInvocationCounter } from './lib/dispatch-subagent-velocity.mts'
import { DISPATCH_DONE_MARKER } from './lib/dispatch-summary-marker.mts'
import { formatWorkerCost, workerCost } from './lib/worker-cost.mts'
import {
  buildVelocityPreamble, CLAUDE_EFFORT_LEVELS, effortChoiceError, isKovoWorktree, WORKER_FAST_TEST_JOBS,
} from './lib/dispatch-velocity-preamble.mts'
import { createOpencodeResultCollector } from './lib/opencode-json-events.mts'
import { formatPreExitChecklist } from './lib/dispatch-preflight.mts'
import { deliverablePinnedPaths, preExitMechanicalLines } from './lib/pre-exit-mechanical-fixer.mts'
import { OPS_MODE, OPS_OPENCODE_DIRECTIVE, OPS_TOOLS, OUT_OF_REPO_HANDOFF_MODES, opsClaudeModeArgs } from './lib/dispatch-ops-mode.mjs'
import { WORKER_GUARD_ENV } from './lib/claude-hooks.mts'
import { HEADLESS_CLAUDE_ARGS, HEADLESS_CLAUDE_ENV } from './lib/dispatch-headless-claude.mts'
import { claudeInboxHookArgs } from './lib/worker-inbox-hook.mts'
import { ensureNodeCompileCacheEnv, nodeCompileCacheNotice } from './lib/node-compile-cache.mts'
import {
  HANDOFF_POSTCOMMIT_STATUS,
  postCommitStop,
  startProgressHeartbeat,
  worktreeProgressFacts,
} from './lib/kovo-dispatch-timeout-rescue.mjs'

import {
  classifyDispatchOutcome, exitCodeForOutcome, HANDOFF_FILENAME, handoffOutcomeFields, isTransientViolation, makeViolation, SYNTHETIC_MODEL,
  violationSignal,
} from './lib/dispatch-outcome.mts'
import { AUTH_MISSING, AUTH_MISSING_EXIT_CODE, claudeAuthWarning, isClaudeAuthMissing } from './lib/dispatch-claude-auth.mts'
import { createFrameInspector as inspectorFor, createStreamParser as parserFor, isExpectedModel, SUBAGENT_MODEL_RE } from './lib/dispatch-frame-inspector.mts'
import { installHangupAsTerm } from './lib/dispatch-teardown.mts'
import { resolveGateBaseEnv } from './lib/dispatch-gate-base.mts'
import { NODE_RUNTIME_MISMATCH, NODE_RUNTIME_MISMATCH_EXIT, resolveWorkerLauncher, resolveWorkerNodeBin, workerPath } from './lib/node-runtime-pin.mts'
export { isExpectedModel, SUBAGENT_MODEL_RE }
export { createSubagentInvocationCounter }
export { classifyDispatchOutcome, isTransientViolation }

export { HANDOFF_EXIT_CODE, HANDOFF_FILENAME }
export const USAGE_EXIT_CODE = 2
export const DEFAULT_EXPECTED_MODEL = 'claude-opus-5-6'
/**
 * Tier-1.5 cyber-verified Claude proxies (`--model opus-cyber|fable-cyber`): custody, model pins and auth parsing live
 * in scripts/lib/dispatch-cyber-env.mts; only those two models ever read the cyber env file.
 */
export { CYBER_ENV_FILENAME, CYBER_ENV_MISSING_REASON, FABLE_CYBER_MODEL, OPUS_CYBER_MODEL, cyberEnvFile, cyberEnvPresent, loadCyberEnv }
export const CLAUDE_MODELS = Object.freeze(['opus', ...CYBER_MODELS])
export const OPENCODE_MODEL = 'opencode-go/deepseek-v4.1-flash'
/** Next rung after an exit-42 handoff (`CODEX-5TIER-LADDER-V2: a`). */
export const NEXT_TIER = 'sol-fast'
export const TERTIARY_TIER = OPENCODE_MODEL
/** Structured JSONL events (one per line) in the worker log, read by Pino's activity pane. */
export const OPENCODE_FORMAT_ARGS = Object.freeze(['--format', 'json'])
export const SECURITY_ADJACENT_REASON = 'pre-routed:security-adjacent'
/** Model a dispatch actually starts on: security-adjacent + `--fallback opencode` never spawns claude. */
export const startModel = (opts) =>
  opts.tier === 'security-adjacent' && opts.fallback === 'opencode' ? OPENCODE_MODEL : opts.expectedModel
export const REVIEW_TOOLS = 'Read,Grep,Glob'
/**
 * research mode: read-only tools + `Agent`. `--tools` bounds EVERY subagent's tool pool too (built-in
 * `Explore`/`general-purpose` subagents only see Read/Grep/Glob/Agent), so research stays write/Bash-free.
 * No custom `--agents`: `--safe-mode` drops them, so built-in subagents are the only research fan-out.
 */
export const RESEARCH_TOOLS = `${REVIEW_TOOLS},Agent`
/** Default out-of-repo directory for `--mode research` handoff records. */
export const RESEARCH_HANDOFF_DIRNAME = 'kovo-research-handoffs'
/** Prefix for the OpenCode fallback prompt of a read-only research dispatch. */
export const RESEARCH_OPENCODE_DIRECTIVE =
  'READ-ONLY RESEARCH TASK: do not create, modify, delete, stage, or commit any file and do not run state-changing commands; report findings as text only.\n\n'
export const DEFAULT_KILL_GRACE_MS = 3000
/** Backoff before the single retry of a transient CLI/network failure (env: KOVO_DISPATCH_TRANSIENT_RETRY_MS). */
export const TRANSIENT_RETRY_DELAY_MS = 5000
/** Default worker-log subdirectory under `${KOVO_STATE_DIR:-~/.config/kovo}`. */
export const WORKER_LOG_DIRNAME = 'worker-logs'
/** Max chars / lines of the worker's final `result` text echoed in the stdout summary. */
export const SUMMARY_RESULT_MAX_CHARS = 1500
export const SUMMARY_MAX_LINES = 25
export const SUMMARY_TRUNCATION_MARKER = '…(see log)'

export const TIERS = Object.freeze(['standard', 'security-adjacent'])
export const MODES = Object.freeze(['implement', 'review', 'research', OPS_MODE])
/** Modes that never edit or commit (no Edit/Write tools; tree must stay untouched). Only ops adds Bash. */
export const READ_ONLY_MODES = Object.freeze(['review', 'research', OPS_MODE])
export const FALLBACKS = Object.freeze(['handoff', 'opencode'])
/** `--auto-fallback` / `KOVO_DISPATCH_AUTO_FALLBACK`: self-heal a genuine Opus exit-42 stop on the preserved worktree. */
export const AUTO_FALLBACKS = Object.freeze(['opencode', 'none'])
export const AUTO_FALLBACK_ENV = 'KOVO_DISPATCH_AUTO_FALLBACK'
export const CLEAN_FALLBACK_STATUS = 'clean-fallback'

/** Env vars always injected into the Claude Code child (never overridable). */
export const CLAUDE_KILL_SWITCH_ENV = Object.freeze({
  CLAUDE_CODE_NO_MODEL_FALLBACK: '1',
  CLAUDE_CODE_DISABLE_REFUSAL_FALLBACK: '1',
  CLAUDE_CODE_DISABLE_MODEL_ACCESS_FALLBACK: '1',
  ...HEADLESS_CLAUDE_ENV,
})
/** `--prompt-cache-ttl`: `auto` = the CLI default (5m); `1h` = the installed Claude Code CLI's 1h prompt-cache TTL. */
export const PROMPT_CACHE_TTL_ENV = Object.freeze({ auto: Object.freeze({}), '1h': Object.freeze({ ENABLE_PROMPT_CACHING_1H: '1' }) })

export const USAGE = `Usage: node scripts/dispatch-worker.mjs [options]

Dispatch a Claude Code worker pinned to one model, with a hard no-fallback
watchdog and a ${NEXT_TIER} / OpenCode escalation ladder on a preserved worktree.

Options:
  --no-preamble                        Do not prepend the Worker Velocity & Headroom preamble.
  --effort <${CLAUDE_EFFORT_LEVELS.join('|')}>       Claude reasoning effort (default: medium in every mode).
  --prompt-cache-ttl <auto|1h>         Claude prompt-cache TTL (default: auto = 5m; 1h for long-gap review sessions).
  --tier <standard|security-adjacent>  Risk tier (default: standard). security-adjacent
                                       never spawns claude (pre-routed handoff).
  --worktree <dir>                     Worker git worktree (default: cwd). research / ops mode: any repo
                                       directory (e.g. a main checkout); no worktree is created.
  --prompt <str>                       Task prompt (sent to claude on stdin).
  --prompt-file <path>                 Read the task prompt from a UTF-8 file.
  --expected-model <id>                Pinned model id (default: ${DEFAULT_EXPECTED_MODEL}).
  --model <${CLAUDE_MODELS.join('|')}>  claude alias (default: opus). ${OPUS_CYBER_MODEL} / ${FABLE_CYBER_MODEL}:
                                       Tier-1.5 cyber proxy; reads KOVO_CYBER_ENV_FILE (default: ${CYBER_ENV_FILENAME} in
                                       the state root; ANTHROPIC_BASE_URL + ANTHROPIC_API_KEY or ANTHROPIC_AUTH_TOKEN),
                                       KOVO_CYBER_OPUS56_MODEL / KOVO_CYBER_FABLE_MODEL pin the model; missing file ->
                                       ${CYBER_ENV_MISSING_REASON}. With --expected-model, a pin naming any other model
                                       -> ${PROXY_MODEL_MISMATCH_REASON} (exit 1, nothing spawned).
  --mode <implement|review|research>   implement: --permission-mode bypassPermissions;
                                       review: --safe-mode --tools "${REVIEW_TOOLS}"; research: --safe-mode
                                       --tools "${RESEARCH_TOOLS}" (built-in read-only subagents only,
                                       no velocity preamble). research writes ${HANDOFF_FILENAME} outside
                                       the repo (default $TMPDIR/${RESEARCH_HANDOFF_DIRNAME}/) (default: implement).
  --mode ops                           Live SSH/Docker/SQLite/VM ops: --permission-mode bypassPermissions
                                       --tools "${OPS_TOOLS}" (never Edit/Write), no commits, research-style handoff.
  --fallback <handoff|opencode>        On violation: handoff -> write ${HANDOFF_FILENAME}, exit ${HANDOFF_EXIT_CODE};
                                       opencode -> write ${HANDOFF_FILENAME}, run
                                       opencode run ${OPENCODE_FORMAT_ARGS.join(' ')} -m ${OPENCODE_MODEL} --auto --archived <prompt>
                                       (default: handoff).
  --auto-fallback <opencode|none>      Only with --tier standard --fallback handoff: on a GENUINE Opus stop
                                       (safety_stops / refusal / downgrade / fallback credit; never a
                                       transient error) write ${HANDOFF_FILENAME}, then run opencode on the
                                       preserved worktree with a neutral handoff note. Clean result
                                       (implement: new commit + clean tree; review/research: text result,
                                       tree untouched) -> exit 0 status=${CLEAN_FALLBACK_STATUS} fallback=opencode;
                                       otherwise exit ${HANDOFF_EXIT_CODE}. Per job only, never sticky
                                       (default: \$${AUTO_FALLBACK_ENV} or none).
  --log <path>                         Raw worker stream log file (default:
                                       \$KOVO_DISPATCH_LOG_DIR or \${KOVO_STATE_DIR:-~/.config/kovo}/${WORKER_LOG_DIRNAME}/
                                       <branch-or-worktree>-<timestamp>-<pid>-<salt>.log; always outside the repo).
  --stream                             Pass the raw claude stream-json / opencode output through to
                                       stdout/stderr (pre-quiet behavior). Default: quiet — raw stream
                                       goes to the log; stdout gets a <= ${SUMMARY_MAX_LINES}-line summary whose first line is
                                       [dispatch-worker] DONE status=<clean|handoff[-postcommit]|opencode|oom|auth-missing|error> ...
                                       mem_peak=<bytes|-> mem_cap=<size|off> log=<path>
  --mem-tier <standard|heavy>          heavy = 32G for benchmark / VM / dogfood jobs (default: standard:
                                       \$KOVO_WORKER_MEM_MAX, else 18G on hosts with >= 56 GiB RAM, 12G on smaller hosts).
  --title <str> / --why <str>          Display-only job title + 1-line purpose (default \$KOVO_JOB_TITLE /
                                       \$KOVO_JOB_WHY): echoed on the start line + stored in worker-registry.json.
  --dry-run                            Print the JSON plan (incl. the systemd-run wrapper); spawn nothing.
  -h, --help                           Show this help.

Env overrides: KOVO_DISPATCH_CLAUDE_BIN, KOVO_DISPATCH_OPENCODE_BIN,
${AUTO_FALLBACK_ENV} (opencode|none; --auto-fallback wins),
KOVO_DISPATCH_LOG_DIR (worker log dir, default \${KOVO_STATE_DIR:-~/.config/kovo}/${WORKER_LOG_DIRNAME}),
KOVO_DISPATCH_RESEARCH_HANDOFF_DIR (research-mode handoff dir, default $TMPDIR/${RESEARCH_HANDOFF_DIRNAME}),
KOVO_DISPATCH_FAST_TEST_JOBS (worker KOVO_FAST_TEST_JOBS, default ${WORKER_FAST_TEST_JOBS}),
KOVO_STATE_DIR (worker-registry.json + priorities.md dir, default ~/.config/kovo),
KOVO_WORKER_REGISTRY=0 (skip the worker registry + priorities.md auto-sync),
KOVO_DISPATCH_TRANSIENT_RETRY_MS (backoff before the ONE retry of a transient claude failure —
is_error / no result frame / spawn error / non-zero exit with safety_stops=0 — default ${TRANSIENT_RETRY_DELAY_MS}),
KOVO_WORKER_MEM_MAX (per-worker cap, default 18G on >= 56 GiB hosts, else 12G),
KOVO_WORKERS_MEM_MAX (${WORKERS_SLICE} total, default 48G local / 56G headless),
KOVO_WORKER_MEM_CAP=0 (run uncapped; capping also falls back to uncapped, with one warning, when
systemd-run --user is unavailable: no user bus, CI, macOS).
Exit codes: 0 clean (incl. status=${CLEAN_FALLBACK_STATUS}), ${USAGE_EXIT_CODE} usage error, ${HANDOFF_EXIT_CODE} handoff to ${NEXT_TIER}, ${OOM_EXIT_CODE} worker
killed by its memory cap (status=oom), ${AUTH_MISSING_EXIT_CODE} claude not logged in (status=${AUTH_MISSING}), else OpenCode's exit code.
`

export class DispatchUsageError extends Error {
  constructor(message) {
    super(message)
    this.name = 'DispatchUsageError'
  }
}

export const DEFAULT_OPTIONS = Object.freeze({
  tier: 'standard',
  worktree: undefined,
  prompt: undefined,
  promptFile: undefined,
  expectedModel: DEFAULT_EXPECTED_MODEL,
  model: 'opus',
  mode: 'implement',
  fallback: 'handoff',
  autoFallback: undefined,
  dryRun: false,
  help: false,
  preamble: true,
  effort: undefined,
  promptCacheTtl: 'auto',
  stream: false,
  log: undefined,
  memTier: undefined,
  title: undefined,
  why: undefined,
})

const VALUE_FLAGS = new Map([
  ['--tier', 'tier'],
  ['--worktree', 'worktree'],
  ['--prompt', 'prompt'],
  ['--prompt-file', 'promptFile'],
  ['--expected-model', 'expectedModel'],
  ['--model', 'model'],
  ['--mode', 'mode'],
  ['--fallback', 'fallback'],
  ['--auto-fallback', 'autoFallback'],
  ['--log', 'log'],
  ['--mem-tier', 'memTier'],
  ['--title', 'title'],
  ['--why', 'why'],
  ['--effort', 'effort'],
  ['--prompt-cache-ttl', 'promptCacheTtl'],
])

function assertChoice(flag, value, choices) {
  if (!choices.includes(value)) {
    throw new DispatchUsageError(`invalid ${flag} "${value}" (expected one of: ${choices.join(', ')})`)
  }
}

/**
 * Parse CLI argv (without node/script) into validated options. Pure: never
 * touches the filesystem (prompt files are read by `resolvePrompt`).
 */
export function parseArgs(argv) {
  const opts = { ...DEFAULT_OPTIONS }
  const seen = new Set()
  for (let i = 0; i < argv.length; i++) {
    const raw = argv[i]
    if (raw === '-h' || raw === '--help') {
      opts.help = true
      continue
    }
    if (raw === '--dry-run') {
      opts.dryRun = true
      continue
    }
    if (raw === '--no-preamble') {
      opts.preamble = false
      continue
    }
    if (raw === '--stream') {
      opts.stream = true
      continue
    }
    const eq = raw.startsWith('--') ? raw.indexOf('=') : -1
    const flag = eq > 0 ? raw.slice(0, eq) : raw
    const key = VALUE_FLAGS.get(flag)
    if (!key) {
      throw new DispatchUsageError(
        raw.startsWith('-') ? `unknown option ${flag}` : `unexpected positional argument "${raw}"`,
      )
    }
    let value
    if (eq > 0) {
      value = raw.slice(eq + 1)
    } else {
      if (i + 1 >= argv.length) throw new DispatchUsageError(`${flag} requires a value`)
      value = argv[++i]
    }
    if (seen.has(key)) throw new DispatchUsageError(`${flag} given more than once`)
    seen.add(key)
    opts[key] = value
  }
  // A cyber model pins its model from the custody file; an explicit --expected-model is the pin it must match.
  if (isCyberModel(opts.model) && seen.has('expectedModel')) opts.requiredModel = opts.expectedModel
  return opts.help ? opts : validateOptions(opts)
}

// One host-RAM threshold (worker-memcap: 56 GiB, so 60 GiB pool nodes get 18G); re-exported for callers.
export { HIGH_RAM_HOST_BYTES, HIGH_RAM_WORKER_MEM_MAX, resolveDefaultWorkerMemMax }

/**
 * resolveMemCapConfig + the host-sized default. Precedence is unchanged: `--mem-tier heavy`
 * > `KOVO_WORKER_MEM_MAX` > host default; only the `source: 'default'` tier is resized. Under
 * `node --test` (NODE_TEST_CONTEXT) the host RAM is not probed unless `totalMemBytes` is injected, so
 * test expectations never depend on the machine running them.
 */
export function resolveDispatchMemCapConfig(flags, env = process.env, { totalMemBytes } = {}) {
  const config = resolveMemCapConfig(flags, env)
  if (config.source !== 'default') return config
  const hostBytes = totalMemBytes ?? (env?.NODE_TEST_CONTEXT ? undefined : totalmem())
  const memMax = resolveDefaultWorkerMemMax(hostBytes)
  if (memMax === config.memMax) return config
  return { ...config, memMax, memMaxBytes: parseMemSize(memMax), source: `default:host-ram>=${HIGH_RAM_HOST_BYTES / 1024 ** 3}GiB` }
}

/** Validate a (possibly programmatic) options object; returns it with defaults applied. */
export function validateOptions(input) {
  const opts = { ...DEFAULT_OPTIONS, ...input }
  if (opts.help) return opts
  assertChoice('--tier', opts.tier, TIERS)
  assertChoice('--mode', opts.mode, MODES)
  assertChoice('--fallback', opts.fallback, FALLBACKS)
  assertChoice('--model', opts.model, CLAUDE_MODELS)
  if (opts.autoFallback !== undefined) assertChoice('--auto-fallback', opts.autoFallback, AUTO_FALLBACKS)
  if (typeof opts.expectedModel !== 'string' || !opts.expectedModel.trim()) {
    throw new DispatchUsageError('--expected-model must be a non-empty model id')
  }
  if (opts.worktree !== undefined && (typeof opts.worktree !== 'string' || !opts.worktree.trim())) {
    throw new DispatchUsageError('--worktree must be a non-empty path')
  }
  if (opts.prompt !== undefined && opts.promptFile !== undefined) {
    throw new DispatchUsageError('--prompt and --prompt-file are mutually exclusive')
  }
  if (opts.prompt === undefined && opts.promptFile === undefined) {
    throw new DispatchUsageError('one of --prompt or --prompt-file is required')
  }
  if (opts.prompt !== undefined && (typeof opts.prompt !== 'string' || !opts.prompt.trim())) {
    throw new DispatchUsageError('--prompt must be non-empty')
  }
  if (opts.log !== undefined && (typeof opts.log !== 'string' || !opts.log.trim())) {
    throw new DispatchUsageError('--log must be a non-empty path')
  }
  if (opts.memTier !== undefined) assertChoice('--mem-tier', opts.memTier, MEM_TIERS)
  const effortError = opts.effort === undefined ? null : effortChoiceError('--effort', opts.effort)
  if (effortError) throw new DispatchUsageError(effortError)
  assertChoice('--prompt-cache-ttl', opts.promptCacheTtl, Object.keys(PROMPT_CACHE_TTL_ENV))
  try {
    resolveMemCapConfig({ memTier: opts.memTier }, {}) // flag syntax only; env sizes are checked at dispatch
  } catch (err) {
    throw new DispatchUsageError(err.message)
  }
  return opts
}

/** Resolve the prompt text (reads `--prompt-file` as UTF-8). */
export function resolvePrompt(opts, readFile = (p) => readFileSync(p, 'utf8')) {
  if (opts.prompt !== undefined) return opts.prompt
  let text
  try {
    text = readFile(resolve(opts.promptFile))
  } catch (err) {
    throw new DispatchUsageError(`cannot read --prompt-file ${opts.promptFile}: ${err?.code ?? err?.message ?? err}`)
  }
  if (!text.trim()) throw new DispatchUsageError(`--prompt-file ${opts.promptFile} is empty`)
  return text
}

/**
 * Env forced into every worker child (claude + opencode). The coordinator's own
 * `KOVO_FAST_TEST_JOBS` (sized for the merge gate) is deliberately NOT inherited;
 * `KOVO_DISPATCH_FAST_TEST_JOBS` (positive integer) overrides the worker cap.
 * PATH starts with the `mise.toml`-pinned Node bin dir (`resolveWorkerNodeBin`), so a worker's ad-hoc
 * `node --test` runs the gate's runtime; a host without it throws NODE_RUNTIME_MISMATCH (runDispatchOnce
 * refuses the worker before any build), never a silent system-node fallback. The CLI itself starts through
 * `resolveWorkerLauncher`: a mise wrapper or shim would rebuild this PATH before it execs the real binary.
 */
export function resolveWorkerEnv(baseEnv = process.env, runtime = process) {
  const raw = baseEnv?.KOVO_DISPATCH_FAST_TEST_JOBS
  const jobs = typeof raw === 'string' && /^[1-9]\d{0,2}$/.test(raw.trim()) ? raw.trim() : WORKER_FAST_TEST_JOBS
  const node = resolveWorkerNodeBin(baseEnv, runtime)
  if (node.kind === 'missing') throw Object.assign(new Error(node.line), { code: NODE_RUNTIME_MISMATCH })
  return { KOVO_FAST_TEST_JOBS: jobs, PATH: workerPath(node.binDir, baseEnv ?? {}) }
}

/** Explicit Claude reasoning effort per mode (`--effort` overrides); never inherit a host default. */
export const CLAUDE_EFFORT_BY_MODE = Object.freeze({ implement: 'medium', review: 'medium', research: 'medium', [OPS_MODE]: 'medium' })

/** True when the mode's Claude worker loads hooks (research / read-only modes run `--safe-mode`, which loads none). */
export function claudeWorkerLoadsHooks(mode) {
  return mode === OPS_MODE || !(mode === 'research' || READ_ONLY_MODES.includes(mode))
}

/**
 * Build the `claude -p` invocation. The prompt is written to stdin. `--strict-mcp-config` (no `--mcp-config`)
 * keeps unversioned host MCP servers out of every worker; `--model opus` stays the alias kovo-dispatch rewrites.
 */
export function buildClaudeInvocation({
  mode = 'implement', worktree, prompt, baseEnv = process.env, claudeBin = 'claude',
  gateEnv = resolveGateBaseEnv(worktree, baseEnv, gitOut),
  effort = CLAUDE_EFFORT_BY_MODE[mode], claudeModel = 'opus', authEnv = null, promptCacheTtl = 'auto',
}) {
  assertChoice('--mode', mode, MODES)
  assertChoice('--effort', effort, CLAUDE_EFFORT_LEVELS)
  const modeArgs =
    mode === OPS_MODE
      ? opsClaudeModeArgs()
      : mode === 'research'
        ? ['--safe-mode', '--tools', RESEARCH_TOOLS]
        : READ_ONLY_MODES.includes(mode)
          ? ['--safe-mode', '--tools', REVIEW_TOOLS]
          : ['--permission-mode', 'bypassPermissions']
  const args = ['-p', ...modeArgs, '--strict-mcp-config', '--no-session-persistence', '--model', claudeModel, '--effort', effort]
  args.push(...HEADLESS_CLAUDE_ARGS)
  // WORKER-STEER-3: per-session operator-inbox hooks (worker-inbox-hook.mts); `--safe-mode` loads no hooks at all.
  if (claudeWorkerLoadsHooks(mode)) args.push(...claudeInboxHookArgs(worktree))
  args.push('--output-format', 'stream-json', '--verbose')
  assertChoice('--prompt-cache-ttl', promptCacheTtl, Object.keys(PROMPT_CACHE_TTL_ENV))
  const envOverrides = { ...CLAUDE_KILL_SWITCH_ENV, ...PROMPT_CACHE_TTL_ENV[promptCacheTtl] }
  const workerEnv = resolveWorkerEnv(baseEnv)
  // Arms the tracked PreToolUse worker guard even outside a linked worktree (`--mode ops` Bash in the main checkout).
  const env = { ...baseEnv, ...workerEnv, ...gateEnv, [WORKER_GUARD_ENV]: '1', ...envOverrides }
  // cyber-tier custody: the proxy credentials ride this child env only (never envOverrides, which plans print).
  if (authEnv) for (const k of CYBER_SHADOWING_ENV) delete env[k]
  Object.assign(env, authEnv)
  return { command: claudeBin, args, env, envOverrides, workerEnv, gateEnv, cwd: worktree, stdin: prompt }
}

/**
 * Build the tertiary OpenCode invocation on the exact same worktree. OpenCode has no
 * read-only tool flag, so `--mode research` prefixes the prompt with a read-only directive.
 */
export function buildOpencodeInvocation({
  worktree, prompt, mode = 'implement', baseEnv = process.env, opencodeBin = 'opencode',
  gateEnv = resolveGateBaseEnv(worktree, baseEnv, gitOut),
}) {
  const workerEnv = resolveWorkerEnv(baseEnv)
  const directive = mode === 'research' ? RESEARCH_OPENCODE_DIRECTIVE : mode === OPS_MODE ? OPS_OPENCODE_DIRECTIVE : ''
  const text = `${directive}${prompt}`
  return {
    command: opencodeBin,
    args: ['run', ...OPENCODE_FORMAT_ARGS, '-m', OPENCODE_MODEL, '--auto', '--archived', text],
    env: { ...baseEnv, ...workerEnv, ...gateEnv },
    envOverrides: {},
    workerEnv,
    gateEnv,
    cwd: worktree,
  }
}

/**
 * The prompt actually sent to the worker: preamble + task for implement-mode
 * dispatches into a Kovo checkout; the raw task otherwise. Handoff records keep
 * hashing the ORIGINAL task prompt.
 */
export function prepareWorkerPrompt(prompt, opts, { worktree, exists = existsSync, readFile, baseEnv = process.env } = {}) {
  if (opts.preamble === false || opts.mode !== 'implement' || !isKovoWorktree(worktree, exists)) {
    return { prompt, preamble: null }
  }
  const { text } = buildVelocityPreamble({
    worktree,
    ...(readFile ? { readFile } : {}),
    workerEnv: resolveWorkerEnv(baseEnv),
  })
  const preamble = `${text}${formatPreExitChecklist()}\n---\n` // pre-exit unwired checklist
  return { prompt: `${preamble}${prompt}`, preamble }
}

/** Build the `.kovo-handoff.json` record (v2 `stopKind` fields from `outcome` when given). */
export function buildHandoffRecord({
  reason,
  outcome = null,
  detectedModels = [],
  subagentModels = [],
  safetyStops = 0,
  fallbackCredit = null,
  tier,
  worktree,
  mode,
  expectedModel,
  fallback,
  claudeExitCode = null,
  prompt,
  promptFile,
  now = new Date(),
}) {
  const record = {
    ...(outcome ? handoffOutcomeFields(outcome) : {}),
    reason,
    detectedModels: [...detectedModels],
    safetyStops,
    fallbackCredit: fallbackCredit ?? null,
    tier,
    worktree,
    nextTier: NEXT_TIER,
    tertiaryTier: TERTIARY_TIER,
    mode,
    expectedModel,
    fallback,
    claudeExitCode,
    createdAt: now.toISOString(),
  }
  if (subagentModels.length > 0) record.subagentModels = [...subagentModels]
  if (promptFile !== undefined) record.promptFile = resolve(promptFile)
  if (typeof prompt === 'string') record.promptSha256 = createHash('sha256').update(prompt).digest('hex')
  return record
}

/**
 * Where a dispatch writes its handoff record. Writer modes: `<worktree>/.kovo-handoff.json`
 * (the escalated tier resumes on that preserved worktree). `research` / `ops`: a unique file OUTSIDE
 * the repo so a read-only dispatch against a main checkout never dirties a tracked tree.
 */
export function resolveHandoffPath({ mode, worktree, env = process.env, now = Date.now(), pid = process.pid }) {
  if (!OUT_OF_REPO_HANDOFF_MODES.includes(mode)) return join(worktree, HANDOFF_FILENAME)
  const dir = env?.KOVO_DISPATCH_RESEARCH_HANDOFF_DIR?.trim() || join(tmpdir(), RESEARCH_HANDOFF_DIRNAME)
  return join(resolve(dir), `${basename(worktree)}-${now}-${pid}${HANDOFF_FILENAME}`)
}

/** Atomically write the handoff record (default `<worktree>/.kovo-handoff.json`); never touches other files. */
export function writeHandoff(worktree, record, target = join(worktree, HANDOFF_FILENAME)) {
  mkdirSync(dirname(target), { recursive: true, mode: 0o700 })
  const tmp = `${target}.${process.pid}.tmp`
  writeFileSync(tmp, `${JSON.stringify(record, null, 2)}\n`, { encoding: 'utf8', mode: 0o600 })
  renameSync(tmp, target)
  return target
}

/** Typed dispatch-outcome builders the frame inspector (scripts/lib/dispatch-frame-inspector.mts) folds signals with. */
const FRAME_DEPS = Object.freeze({ syntheticModel: SYNTHETIC_MODEL, violationSignal, makeViolation, createSubagentInvocationCounter })
/** Stateful `stream-json` / `json` frame inspector pinned to `expectedModel`; `<synthetic>` frames are deferred. */
export const createFrameInspector = (expectedModel = DEFAULT_EXPECTED_MODEL) => inspectorFor({ ...FRAME_DEPS, expectedModel })
/** Line-buffered stdout parser feeding a frame inspector (`push`/`end` return the sticky violation or null). */
export const createStreamParser = (expectedModel = DEFAULT_EXPECTED_MODEL) => parserFor({ ...FRAME_DEPS, expectedModel })

/** Parse a full stdout capture (NDJSON or single JSON) into its final state. */
export function parseFrames(text, expectedModel = DEFAULT_EXPECTED_MODEL) {
  const parser = createStreamParser(expectedModel)
  parser.push(text)
  parser.end()
  return parser.state
}

/** SIGTERM now, SIGKILL after `graceMs` if the child has not exited. */
export function terminateChild(child, graceMs = DEFAULT_KILL_GRACE_MS) {
  if (!child || child.exitCode != null || child.signalCode != null) return
  try {
    child.kill('SIGTERM')
  } catch {
    return
  }
  const timer = setTimeout(() => {
    if (child.exitCode == null && child.signalCode == null) {
      try {
        child.kill('SIGKILL')
      } catch {
        // already gone
      }
    }
  }, graceMs)
  timer.unref?.()
  child.once?.('close', () => clearTimeout(timer))
}

/**
 * buildClaudeInvocation model + auth fields for `opts`. Plain opus passes the full expected model id, never the `opus`
 * alias: a CLI update re-points the alias at a newer model and every job then stops on model-mismatch:init.
 */
const claudeTarget = (opts) => ({
  promptCacheTtl: opts.promptCacheTtl,
  ...(opts.cyber ? { claudeModel: opts.cyber.model, authEnv: opts.cyber.authEnv } : { claudeModel: opts.expectedModel }),
})

/** Build the structured `--dry-run` plan (pure). */
export function buildPlan(opts, { worktree, prompt, workerPrompt = prompt, velocity = null, claudeBin = 'claude', opencodeBin = 'opencode', baseEnv = process.env, memCap = null, opencodeAvailable = null } = {}) {
  const auto = autoFallbackApplicability(opts)
  const common = {
    tier: opts.tier,
    mode: opts.mode,
    worktree,
    readOnly: READ_ONLY_MODES.includes(opts.mode),
    ...(opts.mode === OPS_MODE ? { tools: OPS_TOOLS, worktreeCreated: false } : {}),
    handoffPath: resolveHandoffPath({ mode: opts.mode, worktree, env: baseEnv }),
    expectedModel: opts.expectedModel,
    fallback: opts.fallback,
    autoFallback: {
      ...auto,
      sticky: false,
      ...(auto.mode === 'opencode'
        ? {
            command: opencodeBin,
            binAvailable: opencodeAvailable,
            args: ['run', ...OPENCODE_FORMAT_ARGS, '-m', OPENCODE_MODEL, '--auto', '--archived', '<handoff note + prompt>'],
            onClean: { exitCode: 0, status: CLEAN_FALLBACK_STATUS },
            onFailure: { exitCode: HANDOFF_EXIT_CODE, status: 'handoff' },
          }
        : {}),
    },
    workerEnv: resolveWorkerEnv(baseEnv),
    effort: opts.effort ?? CLAUDE_EFFORT_BY_MODE[opts.mode],
    gateEnv: resolveGateBaseEnv(worktree, baseEnv, gitOut), // dispatch base env (remote job $BASE_SHA) wins
    velocity: velocity
      ? { preambleChars: velocity.preamble ? velocity.preamble.length : 0 }
      : { preambleChars: 0 },
  }
  const { gateEnv } = common
  const opencode = buildOpencodeInvocation({ worktree, prompt: workerPrompt, mode: opts.mode, baseEnv, opencodeBin, gateEnv })
  const claudeArgs = {
    mode: opts.mode, worktree, prompt: workerPrompt, baseEnv, claudeBin, gateEnv, effort: common.effort, ...claudeTarget(opts),
  }
  const claudeInv = opts.tier === 'security-adjacent' ? null : buildClaudeInvocation(claudeArgs)
  common.memCap = buildMemCapPlan(memCap, claudeInv ?? opencode, claudeInv ? null : 'opencode')
  const handoffBase = {
    tier: opts.tier,
    worktree,
    mode: opts.mode,
    expectedModel: opts.expectedModel,
    fallback: opts.fallback,
    prompt,
    promptFile: opts.promptFile,
  }
  if (opts.tier === 'security-adjacent') {
    const outcome = classifyDispatchOutcome({ preRouted: true })
    const handoffPreview = buildHandoffRecord({ ...handoffBase, reason: SECURITY_ADJACENT_REASON, outcome })
    if (opts.fallback === 'opencode') {
      return { ...common, action: 'handoff+opencode', command: opencode.command, args: opencode.args, envOverrides: {}, handoffPreview, exitCode: 'opencode' }
    }
    return { ...common, action: 'handoff', command: null, args: [], envOverrides: {}, handoffPreview, exitCode: HANDOFF_EXIT_CODE }
  }
  const claude = claudeInv
  return {
    ...common,
    action: 'spawn-claude',
    command: claude.command,
    args: claude.args,
    envOverrides: claude.envOverrides,
    promptVia: 'stdin',
    promptChars: workerPrompt.length,
    handoffPreview: buildHandoffRecord({ ...handoffBase, reason: '<violation reason>' }),
    onViolation:
      opts.fallback === 'opencode'
        ? { action: 'handoff+opencode', command: opencode.command, args: opencode.args }
        : { action: 'handoff', exitCode: HANDOFF_EXIT_CODE },
  }
}

/** `plan.memCap`: the exact `systemd-run` wrapper argv for the first worker child (or why it is uncapped). */
export function buildMemCapPlan(memCap, inv, role = null) {
  if (!memCap) return { enabled: false, reason: 'not-resolved' }
  const { config } = memCap
  const base = { memMax: config.memMax, memMaxBytes: config.memMaxBytes, source: config.source, memTier: config.memTier, slice: config.slice, sliceMax: config.sliceMax }
  if (!memCap.enabled) return { enabled: false, reason: memCap.reason, ...base }
  const unit = memCap.unitFor(role ?? undefined)
  return {
    enabled: true,
    ...base,
    unit,
    sliceNeedsSet: Boolean(memCap.probe?.sliceNeedsSet),
    command: 'systemd-run',
    args: buildScopeArgs({ unit, config, command: inv.command, args: inv.args }),
  }
}

function resolveWorktree(dir) {
  const worktree = resolve(dir ?? process.cwd())
  if (!existsSync(worktree) || !statSync(worktree).isDirectory()) {
    throw new DispatchUsageError(`--worktree ${worktree} is not a directory`)
  }
  return worktree
}

function maxPeak(a, b) {
  const vals = [a, b].filter((v) => Number.isFinite(v))
  return vals.length ? Math.max(...vals) : null
}

function writeLine(stream, text) {
  stream?.write?.(text.endsWith('\n') ? text : `${text}\n`)
}

// ---------- Quiet output: worker log + compact summary ----------

function compactTimestamp(now) {
  return new Date(now).toISOString().replace(/[-:]/g, '').replace(/\.(\d{3})Z$/, '$1Z')
}

/** 4-char base36 collision salt for worker log names (padded: `Math.random()` may yield a short base36 tail). */
function logNameSalt(random = Math.random) {
  return random().toString(36).slice(2, 6).padEnd(4, '0')
}

/**
 * Where the raw worker stream is logged. `--log` wins, then `$KOVO_DISPATCH_LOG_DIR`, then
 * `${KOVO_STATE_DIR:-~/.config/kovo}/worker-logs/`. File name:
 * `<label>-<timestamp>-<pid>-<salt>.log` (label: `$KOVO_JOB_STREAM` for shared-checkout modes, else
 * branch/worktree) — the pid + random salt keep concurrent dispatches started in the
 * same millisecond on the same branch (e.g. parallel `--mode research` jobs on `main`) from appending into one log.
 * Under `node --test` without an explicit state/log dir it falls back to `$TMPDIR` (hermetic).
 */
export function resolveWorkerLogPath({ opts = {}, worktree, branch = null, env = process.env, now = Date.now(), pid = process.pid, random = Math.random } = {}) {
  if (opts.log) return resolve(opts.log)
  let dir = env?.KOVO_DISPATCH_LOG_DIR?.trim()
  if (!dir) {
    const hermetic = (env?.NODE_TEST_CONTEXT || process.env.NODE_TEST_CONTEXT) && !env?.KOVO_STATE_DIR
    dir = hermetic ? join(tmpdir(), `kovo-${WORKER_LOG_DIRNAME}`) : join(resolveKovoStateDir(env ?? {}), WORKER_LOG_DIRNAME)
  }
  const named = workerLogLabel({ mode: opts.mode, branch: branch !== 'HEAD' ? branch : null, stream: workerStreamName(env) })
  const label = String(named || basename(worktree ?? 'worker')).replace(/[^A-Za-z0-9._-]+/g, '_').slice(0, 80) || 'worker'
  return join(resolve(dir), `${label}-${compactTimestamp(now)}-${pid}-${logNameSalt(random)}.log`)
}

/** Append-only synchronous log sink (owner-only). Never throws on write after a failed open. */
export function createLogSink(path) {
  let fd = null
  try {
    mkdirSync(dirname(path), { recursive: true, mode: 0o700 })
    fd = openSync(path, 'a', 0o600)
  } catch {
    fd = null
  }
  return {
    path: fd === null ? null : path,
    write(chunk) {
      if (fd === null) return true
      try {
        writeSync(fd, typeof chunk === 'string' ? chunk : Buffer.from(chunk))
      } catch {
        // log is best-effort; the watchdog never depends on it
      }
      return true
    },
    close() {
      if (fd !== null) {
        try {
          closeSync(fd)
        } catch {
          // already closed
        }
        fd = null
      }
    },
  }
}

/** Write to every defined stream (passthrough + log). */
function teeStreams(...streams) {
  const targets = streams.filter(Boolean)
  return { write: (chunk) => { for (const t of targets) t.write?.(chunk); return true } }
}

/** Keep the head of `text` within `maxChars` / `maxLines`, appending the `…(see log)` marker when cut. */
export function truncateResultText(text, { maxChars = SUMMARY_RESULT_MAX_CHARS, maxLines = SUMMARY_MAX_LINES - 3 } = {}) {
  const raw = String(text ?? '').replace(/\r\n?/g, '\n').trim()
  if (!raw) return ''
  let out = raw
  let cut = false
  const lines = out.split('\n')
  if (lines.length > maxLines) {
    out = lines.slice(0, Math.max(1, maxLines)).join('\n')
    cut = true
  }
  if (out.length > maxChars) {
    out = out.slice(0, maxChars)
    cut = true
  }
  return cut ? `${out.trimEnd()}${SUMMARY_TRUNCATION_MARKER}` : out
}

/** Map a dispatch result to the summary status keyword. */
export function summaryStatus(res) {
  if (res.oom) return 'oom'
  if (res.action === 'claude' && res.exitCode === 0) return 'clean'
  if (res.action === AUTH_MISSING) return AUTH_MISSING
  if (res.action === 'auto-fallback' && res.exitCode === 0) return CLEAN_FALLBACK_STATUS
  const handoff = res.postCommit ? HANDOFF_POSTCOMMIT_STATUS : 'handoff' // exit-42 stop after a commit on a clean tree
  if (res.action === 'handoff') return handoff
  if (res.action === 'handoff+opencode') return res.exitCode === HANDOFF_EXIT_CODE ? handoff : 'opencode'
  return 'error'
}

function formatDuration(ms) {
  const s = Math.max(0, Math.round(ms / 1000))
  return s < 60 ? `${s}s` : `${Math.floor(s / 60)}m${String(s % 60).padStart(2, '0')}s`
}

/**
 * The compact stdout summary (<= SUMMARY_MAX_LINES lines). Line 1 is machine-readable:
 * `[dispatch-worker] DONE status=<clean|handoff|opencode|error> exit=<n> mode=<m> model=<..> branch=<b> head=<sha> dur=<d> subagents=<n> mem_peak=<..> mem_cap=<..> log=<path> <worker-cost.mts tokens>`.
 */
export function formatDispatchSummary({
  res, mode, models = [], branch, head, durationMs = 0, logPath, resultText, memCap = 'off', subagents = 0, cost = workerCost(null, []),
}) {
  const one = (v) => String(v ?? '').replace(/\s+/g, '_') || '-'
  const memPeak = Number.isFinite(res.memPeak) ? String(res.memPeak) : '-'
  const af = res.autoFallback
  const afSuffix = af?.outcome === CLEAN_FALLBACK_STATUS ? '' : af?.outcome === 'interrupted' ? '-interrupted' : '-failed'
  const fallbackToken = af ? ` fallback=${af.tool}${afSuffix}` : ''
  const subagentCount = Number.isInteger(subagents) && subagents > 0 ? subagents : 0
  const lines = [
    `${DISPATCH_DONE_MARKER} status=${summaryStatus(res)} exit=${res.exitCode}${fallbackToken} mode=${one(mode)}` +
      ` model=${models.length ? models.map(one).join(',') : 'none'} branch=${one(branch)} head=${one(head)}` +
      ` dur=${formatDuration(durationMs)} subagents=${subagentCount} mem_peak=${memPeak} mem_cap=${one(memCap)}` +
      ` log=${logPath ?? '-'} ${formatWorkerCost(cost)}`,
  ]
  if (res.oom) {
    lines.push(`oom: worker scope ${res.oomUnit ?? '-'} killed at MemoryMax=${one(memCap)} (${res.oomEvidence ?? 'oom'}); worktree preserved, no escalation — split the task or re-dispatch with --mem-tier heavy`)
  }
  if (af) lines.push(`auto-fallback: ${af.tool} outcome=${af.outcome} stop=${af.stopClass}${af.detail ? ` detail=${one(af.detail)}` : ''} (single job, not sticky)`)
  if (res.handoffPath) lines.push(`handoff: ${res.handoffPath} reason=${String(res.reason ?? '').slice(0, 300)}`)
  else if (res.reason && res.action !== 'claude' && !res.oom) lines.push(`reason: ${String(res.reason).slice(0, 300)}`)
  const body = truncateResultText(resultText, { maxLines: SUMMARY_MAX_LINES - lines.length - 1 })
  if (body) lines.push('--- result ---', ...body.split('\n'))
  return `${lines.slice(0, SUMMARY_MAX_LINES).join('\n')}\n`
}

function runOpencode({ worktree, prompt, mode, env, opencodeBin, spawnImpl, stderr, rawOut, rawErr, onOutput, signal, memCap }) {
  const launcher = resolveWorkerLauncher(opencodeBin, env)
  if (launcher.kind === 'unresolved') {
    writeLine(stderr, `[dispatch-worker] ${launcher.line}; falling back to ${NEXT_TIER} handoff`)
    return Promise.resolve({ exitCode: HANDOFF_EXIT_CODE, signal: null, scope: null })
  }
  const base = buildOpencodeInvocation({ worktree, prompt, mode, baseEnv: env, opencodeBin: launcher.bin })
  const { inv, scope } = memCap?.wrap(base, 'opencode') ?? { inv: base, scope: null }
  const formatArgs = OPENCODE_FORMAT_ARGS.join(' ')
  const scopeNote = scope ? `, scope ${scope.unit}` : ''
  writeLine(
    stderr,
    `[dispatch-worker] tertiary: ${base.command} run ${formatArgs} -m ${OPENCODE_MODEL} --auto --archived <prompt> (cwd ${worktree}${scopeNote})`,
  )
  return new Promise((resolvePromise) => {
    let settled = false
    const done = (code, sig = null) => {
      if (!settled) {
        settled = true
        resolvePromise({ exitCode: code, signal: sig, scope })
      }
    }
    let child
    try {
      child = spawnImpl(inv.command, inv.args, { cwd: inv.cwd, env: inv.env, stdio: ['ignore', 'pipe', 'pipe'] })
      scope?.tracker.start()
    } catch (err) {
      writeLine(stderr, `[dispatch-worker] opencode spawn failed (${err?.code ?? err?.message}); falling back to ${NEXT_TIER} handoff`)
      done(HANDOFF_EXIT_CODE)
      return
    }
    const onAbort = () => terminateChild(child)
    signal?.addEventListener?.('abort', onAbort, { once: true })
    child.stdout?.on('data', (c) => {
      rawOut?.write?.(c)
      onOutput?.(c)
    })
    child.stderr?.on('data', (c) => rawErr?.write?.(c))
    child.on('error', (err) => {
      writeLine(stderr, `[dispatch-worker] opencode spawn failed (${err?.code ?? err?.message}); falling back to ${NEXT_TIER} handoff`)
      done(HANDOFF_EXIT_CODE)
    })
    child.on('close', (code, sig) => {
      signal?.removeEventListener?.('abort', onAbort)
      done(typeof code === 'number' ? code : sig ? 1 : 0, sig ?? null)
    })
  })
}

export function resolveTransientRetryDelayMs(env = process.env) {
  const raw = env.KOVO_DISPATCH_TRANSIENT_RETRY_MS
  if (raw === undefined || raw === '') return TRANSIENT_RETRY_DELAY_MS
  const n = Number(raw)
  if (!Number.isInteger(n) || n < 0 || n > 600_000) throw new DispatchUsageError(`KOVO_DISPATCH_TRANSIENT_RETRY_MS must be an integer 0..600000 (got "${raw}")`)
  return n
}

// ---------- --auto-fallback (single-job opencode self-heal on a genuine exit-42 stop) ----------

/** `--auto-fallback` wins over `$KOVO_DISPATCH_AUTO_FALLBACK`; default `none`. Invalid env fails fast (usage error). */
export function resolveAutoFallback(opts, env = process.env) {
  if (opts?.autoFallback !== undefined) return opts.autoFallback
  const raw = env?.[AUTO_FALLBACK_ENV]?.trim()
  if (!raw) return 'none'
  if (!AUTO_FALLBACKS.includes(raw)) {
    throw new DispatchUsageError(`invalid ${AUTO_FALLBACK_ENV} "${raw}" (expected one of: ${AUTO_FALLBACKS.join(', ')})`)
  }
  return raw
}

/**
 * Why auto-fallback does / does not apply to this dispatch (pure). It only ever covers the
 * standard Opus tier with the plain exit-42 handoff ladder: security-adjacent never runs claude,
 * and `--fallback opencode` already runs opencode unconditionally.
 */
export function autoFallbackApplicability(opts) {
  const mode = opts.autoFallback ?? 'none'
  if (mode === 'none') return { mode, applies: false, why: 'disabled' }
  if (opts.tier !== 'standard') return { mode, applies: false, why: `not-applicable:tier=${opts.tier}` }
  if (opts.fallback !== 'handoff') return { mode, applies: false, why: `superseded:--fallback ${opts.fallback}` }
  return { mode, applies: true, why: 'genuine-exit-42-stop-only' }
}

/** Resolve `bin` to an executable path (explicit path, or a `$PATH` lookup); null when unavailable. */
export function resolveExecutable(bin, env = process.env) {
  if (typeof bin !== 'string' || !bin) return null
  const isExec = (p) => {
    try {
      accessSync(p, fsConstants.X_OK)
      return statSync(p).isFile()
    } catch {
      return false
    }
  }
  if (bin.includes('/')) return isExec(resolve(bin)) ? resolve(bin) : null
  for (const dir of String(env?.PATH ?? '').split(':')) {
    if (dir && isExec(join(dir, bin))) return join(dir, bin)
  }
  return null
}

/** Neutral systems-engineering handoff note prepended to the original prompt (no raw reason text, no secrets). */
export function buildAutoFallbackPrompt(prompt, { mode = 'implement', stopClass = 'safety-stop' } = {}) {
  const writer = !READ_ONLY_MODES.includes(mode)
  const note = [
    'HANDOFF NOTE (dispatch-worker auto-fallback, single job):',
    `- The previous worker session on this same worktree stopped before finishing (stop class: ${stopClass}).`,
    writer
      ? '- The worktree is preserved as-is. Inspect `git status` and `git log` first, keep any useful work, and finish the task below within the same file lease.'
      : '- Complete the read-only task below and report findings as text only.',
    writer
      ? `- Finish by committing on the current branch (do not push, do not touch main). Leave no uncommitted changes and never commit ${HANDOFF_FILENAME}.`
      : '- Do not modify, stage, or commit anything.',
    '',
    '--- original task ---',
    '',
  ].join('\n')
  return `${note}\n${prompt}`
}

/** `git status --porcelain` lines minus the coordination-only handoff record (null when not a git tree). */
export function gitDirtyLines(worktree, git = gitOut) {
  const out = git(worktree, ['status', '--porcelain', '--untracked-files=all'])
  if (out === null) return null
  return out.split('\n').filter((l) => l && !l.endsWith(` ${HANDOFF_FILENAME}`))
}

/**
 * Fail-closed acceptance of an auto-fallback run that exited 0 (pure over the `git` seam).
 * implement: HEAD advanced past `beforeHead`, tree clean, handoff record never committed.
 * review/research: HEAD + dirty set unchanged and a non-empty text result.
 */
export function verifyAutoFallbackOutcome({ mode, worktree, beforeHead, beforeDirty, resultText, git = gitOut }) {
  const head = git(worktree, ['rev-parse', 'HEAD'])
  const dirty = gitDirtyLines(worktree, git)
  if (READ_ONLY_MODES.includes(mode)) {
    if (head !== beforeHead) return { ok: false, why: 'read-only-head-moved', head }
    if (JSON.stringify(dirty) !== JSON.stringify(beforeDirty)) return { ok: false, why: 'read-only-tree-mutated', head }
    if (!String(resultText ?? '').trim()) return { ok: false, why: 'empty-result', head }
    return { ok: true, why: 'clean-result', head }
  }
  if (!head || dirty === null) return { ok: false, why: 'not-a-git-worktree', head }
  if (head === beforeHead) return { ok: false, why: 'no-new-commit', head }
  if (dirty.length > 0) return { ok: false, why: `dirty-tree:${dirty.length}`, head }
  if (beforeHead) {
    const names = git(worktree, ['diff', '--name-only', beforeHead, head])
    if (names === null) return { ok: false, why: 'diff-unavailable', head }
    if (names.split('\n').some((n) => basename(n) === HANDOFF_FILENAME)) return { ok: false, why: 'handoff-record-committed', head }
  }
  return { ok: true, why: 'clean-commit', head }
}

/** Sleep `ms` unless `signal` aborts first; resolves true when aborted. */
function sleepUnlessAborted(ms, signal) {
  if (signal?.aborted) return Promise.resolve(true)
  return new Promise((done) => {
    const onAbort = () => {
      clearTimeout(timer)
      done(true)
    }
    const timer = setTimeout(() => {
      signal?.removeEventListener?.('abort', onAbort)
      done(false)
    }, ms)
    signal?.addEventListener?.('abort', onAbort, { once: true })
  })
}

function runClaude({ worktree, prompt, opts, env, claudeBin, spawnImpl, stderr, rawOut, rawErr, killGraceMs, signal, memCap, role }) {
  const target = claudeTarget(opts)
  const base = buildClaudeInvocation({ mode: opts.mode, worktree, prompt, baseEnv: env, claudeBin, effort: opts.effort, ...target })
  const { inv, scope } = memCap?.wrap(base, role) ?? { inv: base, scope: null }
  const parser = createStreamParser(opts.expectedModel)
  return new Promise((resolvePromise) => {
    let settled = false
    let killed = false
    const finish = (result) => {
      if (!settled) {
        settled = true
        resolvePromise({ signal: null, ...result, state: parser.state, scope })
      }
    }
    let child
    try {
      child = spawnImpl(inv.command, inv.args, { cwd: inv.cwd, env: inv.env, stdio: ['pipe', 'pipe', 'pipe'] })
      scope?.tracker.start()
    } catch (err) {
      finish({ violation: makeViolation([violationSignal('spawn_error', { code: err?.code ?? err?.message })]), exitCode: null })
      return
    }
    let violation = null
    const kill = () => {
      if (!killed) {
        killed = true
        terminateChild(child, killGraceMs)
      }
    }
    const onAbort = () => {
      violation ??= makeViolation([violationSignal('aborted')])
      kill()
    }
    signal?.addEventListener?.('abort', onAbort, { once: true })

    child.stdin?.on?.('error', () => {})
    child.stdin?.end?.(prompt)
    child.stdout?.on('data', (chunk) => {
      if (killed) return
      rawOut?.write?.(chunk)
      const v = parser.push(chunk)
      if (v) {
        violation ??= v
        writeLine(stderr, `[dispatch-worker] violation: ${v.reason} — killing claude`)
        kill()
      }
    })
    child.stderr?.on('data', (chunk) => rawErr?.write?.(chunk))
    child.on('error', (err) => {
      violation ??= makeViolation([violationSignal('spawn_error', { code: err?.code ?? err?.message })])
      finish({ violation, exitCode: null })
    })
    child.on('close', (code, sig) => {
      signal?.removeEventListener?.('abort', onAbort)
      if (!killed) violation ??= parser.end()
      const st = parser.state
      if (!violation) {
        if (typeof code === 'number' && code !== 0 && !st.sawCleanResult) {
          violation = makeViolation([violationSignal('exit', { code })])
        } else if (code == null && sig) {
          violation = makeViolation([violationSignal('signal', { signal: sig })])
        } else if (!st.sawResult) {
          violation = makeViolation([violationSignal('no_result')])
        }
      }
      finish({ violation, exitCode: typeof code === 'number' ? code : null, signal: sig ?? null })
    })
  })
}

/**
 * Run a dispatch. Returns `{ exitCode, action, reason?, handoffPath? }`.
 * deps: { claudeBin, opencodeBin, spawnImpl, stdout, stderr, env, killGraceMs, signal, onWorkerStart,
 *         memCapRun, platform, memCapReadFile, cgroupRoot, nodeRuntime } (memCap* = scripts/lib/worker-memcap.mjs seams;
 *         nodeRuntime = `{ version, execPath }` checked against the mise.toml Node pin, default this process)
 * A memory-cap kill returns `{ exitCode: 137, action: 'oom', oom: true, oomUnit, memPeak }` (no handoff).
 * Returns also `{ logPath, summary }` for real (non-dry-run) dispatches; `summary` is what was
 * printed to stdout (quiet mode: the ONLY stdout output).
 * `onWorkerStart({ worktree, opts })` fires once a real (non-dry-run) worker lifecycle begins.
 */
export async function runDispatch(options, deps = {}) {
  const say = (line) => writeLine(deps.stderr ?? process.stderr, line)
  const hostTotalBytes = deps.totalMemBytes ?? totalmem()
  const heavy = { memMax: HEAVY_WORKER_MEM_MAX, bytes: parseMemSize(HEAVY_WORKER_MEM_MAX) }
  const aborted = () => Boolean(deps.signal?.aborted)
  const plan = (res, escalated) => planOomEscalation({ res, escalated, aborted: aborted(), hostTotalBytes, heavy })
  const first = await runDispatchOnce(options, deps)
  const step = plan(first, false)
  if (step.line) say(step.line)
  if (!step.retry) return first
  // Commit the OOM-killed worker's WIP so the heavy retry resumes from a clean, recoverable tree.
  if (first.mode === 'implement') {
    say(checkpointBeforeOomRetry({ worktree: first.worktree, stream: first.stream, checkpoint: checkpointWip }))
  }
  const retry = await runDispatchOnce(options, { ...deps, memTierOverride: 'heavy' })
  const last = plan(retry, true)
  if (last.line) say(last.line)
  return { ...retry, oomEscalatedFrom: first.memMax }
}

/** One dispatch attempt (runDispatch adds the single OOM -> `--mem-tier heavy` escalation around it). */
async function runDispatchOnce(options, deps) {
  const env = deps.env ?? process.env
  const stdout = deps.stdout ?? process.stdout
  const stderr = deps.stderr ?? process.stderr
  const spawnImpl = deps.spawnImpl ?? nodeSpawn
  let claudeBin = deps.claudeBin ?? env.KOVO_DISPATCH_CLAUDE_BIN ?? 'claude'
  const opencodeBin = deps.opencodeBin ?? env.KOVO_DISPATCH_OPENCODE_BIN ?? 'opencode'
  const killGraceMs = deps.killGraceMs ?? DEFAULT_KILL_GRACE_MS

  let opts
  let worktree
  let prompt
  let memConfig
  let retryDelayMs
  try {
    opts = Array.isArray(options) ? parseArgs(options) : validateOptions(options)
    if (opts.help) {
      stdout.write(USAGE)
      return { exitCode: 0, action: 'help' }
    }
    // Display-only title / why (ACT-TITLES): explicit flags win over KOVO_JOB_TITLE / KOVO_JOB_WHY.
    const labels = resolveLabels(normalizeLabels(opts, 'dispatch-worker', DispatchUsageError), env)
    opts = { ...opts, title: labels.title, why: labels.why, autoFallback: resolveAutoFallback(opts, env) }
    if (isCyberModel(opts.model)) {
      const cyber = (deps.loadCyberEnv ?? loadCyberEnv)(opts.model, env)
      if (!cyber.ok) {
        writeLine(stderr, `[dispatch-worker] ${cyber.reason} (${cyber.detail}): ${cyberEnvFile(env)}`)
        return { exitCode: 1, action: CYBER_ENV_MISSING_REASON, reason: cyber.reason }
      }
      if (opts.requiredModel !== undefined && cyber.model !== opts.requiredModel) {
        const pin = JSON.stringify(cyber.model.slice(0, 80))
        writeLine(stderr, `[dispatch-worker] ${PROXY_MODEL_MISMATCH_REASON}: proxy pins ${pin}, expected model is ${opts.requiredModel}`)
        return { exitCode: 1, action: PROXY_MODEL_MISMATCH_REASON, reason: PROXY_MODEL_MISMATCH_REASON }
      }
      opts = { ...opts, expectedModel: cyber.model, cyber: { model: cyber.model, authEnv: cyber.authEnv } }
    }
    worktree = resolveWorktree(opts.worktree)
    prompt = resolvePrompt(opts)
    retryDelayMs = deps.transientRetryDelayMs ?? resolveTransientRetryDelayMs(env)
    try {
      memConfig = resolveDispatchMemCapConfig({ memTier: deps.memTierOverride ?? opts.memTier }, env, { totalMemBytes: deps.totalMemBytes })
    } catch (err) {
      throw new DispatchUsageError(err.message) // invalid KOVO_WORKER_MEM_MAX / KOVO_WORKERS_MEM_MAX
    }
  } catch (err) {
    if (err instanceof DispatchUsageError) {
      writeLine(stderr, `[dispatch-worker] error: ${err.message}\n\n${USAGE}`)
      return { exitCode: USAGE_EXIT_CODE, action: 'usage-error', reason: err.message }
    }
    throw err
  }

  // Fail closed before any worker build: a host without the pinned Node never runs a worker on the system node.
  const nodeBin = resolveWorkerNodeBin(env, deps.nodeRuntime ?? process)
  if (nodeBin.kind === 'missing') {
    writeLine(stderr, `[dispatch-worker] ${nodeBin.line}`)
    return { exitCode: NODE_RUNTIME_MISMATCH_EXIT, action: NODE_RUNTIME_MISMATCH, reason: nodeBin.line }
  }
  if (opts.tier !== 'security-adjacent') {
    const launcher = resolveWorkerLauncher(claudeBin, env)
    if (launcher.kind === 'unresolved') {
      writeLine(stderr, `[dispatch-worker] ${launcher.line}`)
      // A dry run starts nothing: it still prints its plan after the line above.
      if (!opts.dryRun) return { exitCode: NODE_RUNTIME_MISMATCH_EXIT, action: NODE_RUNTIME_MISMATCH, reason: launcher.line }
    } else claudeBin = launcher.bin
  }
  const velocity = prepareWorkerPrompt(prompt, opts, { worktree, baseEnv: env })
  // Neutral defensive-QA context (implement/research, Kovo checkouts, same opt-out as the velocity preamble).
  const bannerOn = opts.preamble !== false && isKovoWorktree(worktree)
  const workerPrompt = withDefensiveQaBanner(velocity.prompt, { mode: opts.mode, enabled: bannerOn }).prompt
  if (velocity.preamble) writeLine(stderr, '[dispatch-worker] velocity preamble injected')

  const startedAt = Date.now()
  const branch = gitOut(worktree, ['rev-parse', '--abbrev-ref', 'HEAD'])
  const startHead = gitOut(worktree, ['rev-parse', 'HEAD']) // post-commit stop tag + PROGRESS commit counts
  const progress = () => worktreeProgressFacts({ worktree, startHead, gitOut, dirtyLines: gitDirtyLines })
  const memCap = createMemCap({
    config: memConfig,
    env,
    ...(deps.memCapRun ? { run: deps.memCapRun } : {}),
    ...(deps.platform ? { platform: deps.platform } : {}),
    ...(deps.memCapReadFile ? { readFile: deps.memCapReadFile } : {}),
    ...(deps.cgroupRoot ? { cgroupRoot: deps.cgroupRoot } : {}),
    branch,
    worktree,
    now: startedAt,
    apply: !opts.dryRun, // dry-run never mutates the shared slice
    warn: (text) => writeLine(stderr, text),
  })
  // Worker children get a cgroup-aware heap (scope/slice MemoryMax or this cgroup), never more than the cap allows.
  const readCgroupLimit = deps.readCgroupLimit ? { readCgroupLimit: deps.readCgroupLimit } : {}
  const heap = resolveWorkerHeap({ memCap, env, hostTotalBytes: deps.totalMemBytes ?? totalmem(), ...readCgroupLimit })
  // Persistent on-disk V8 compile cache for every worker / gate / test spawn (KOVO_NODE_COMPILE_CACHE=0 opts out).
  const compileCache = ensureNodeCompileCacheEnv({ ...env, ...heap.env })
  const compileCacheNotice = nodeCompileCacheNotice(compileCache.status)
  if (compileCacheNotice) writeLine(stderr, compileCacheNotice)
  const childEnv = withoutJobEnv(compileCache.env) // per-job KOVO_JOB_* vars never reach the worker (nested dispatches)
  const workerHeap = { heapMb: heap.heapMb, limitBytes: heap.limitBytes, source: heap.source }
  const stream = branch && branch !== 'HEAD' ? branch.replace(/^agents\//, '') : basename(worktree)

  if (opts.dryRun) {
    const opencodeAvailable = opts.autoFallback === 'opencode' ? Boolean(resolveExecutable(opencodeBin, env)) : null
    const plan = buildPlan(opts, {
      worktree, prompt, workerPrompt, velocity, claudeBin, opencodeBin, baseEnv: childEnv, memCap, opencodeAvailable,
    })
    const labelled = { ...plan, workerHeap, ...(opts.title ? { title: opts.title } : {}), ...(opts.why ? { why: opts.why } : {}) }
    stdout.write(`${JSON.stringify(labelled, null, 2)}\n`)
    return { exitCode: 0, action: 'dry-run', plan: labelled }
  }

  const quiet = !opts.stream
  const log = quiet || opts.log ? createLogSink(resolveWorkerLogPath({ opts, worktree, branch, env, now: startedAt })) : null
  const rawOut = quiet ? log : teeStreams(stdout, log)
  const rawErr = quiet ? log : teeStreams(stderr, log)
  // Progress notes: stderr in --stream mode; quiet mode keeps stderr to start/violation/handoff lines.
  const note = (text) => {
    if (!quiet) writeLine(stderr, text)
    log?.write(`${text}\n`)
  }
  writeLine(
    stderr,
    `[dispatch-worker] start tier=${opts.tier} mode=${opts.mode} model=${startModel(opts)} ` +
      `mem_cap=${memCapToken(memCap)} heap_mb=${heap.heapMb} log=${log?.path ?? '-'}${quiet ? '' : ' (stream)'}${labelLogFields(opts)}`,
  )

  // Raw JSONL stays untouched in the log; only the summary/verifier read the parsed assistant text.
  const opencodeResult = createOpencodeResultCollector()
  const captureOpencode = (chunk) => opencodeResult.push(chunk)
  let claudeState = null
  const selfCheckRuns = [] // over every claude attempt of this dispatch

  const handoffBase = {
    tier: opts.tier,
    worktree,
    mode: opts.mode,
    expectedModel: opts.expectedModel,
    fallback: opts.fallback,
    prompt,
    promptFile: opts.promptFile,
  }
  let memPeak = null
  let postCommit = null
  let stopKind = null // the escalated outcome's typed variant, recorded in safety-stop-ledger.jsonl
  const oomResult = (mem) => {
    writeLine(stderr, `[dispatch-worker] oom: scope ${mem.unit} hit MemoryMax=${memCap.config.memMax} (${mem.evidence}, peak ${mem.memPeak ?? '?'}B); worktree preserved, no handoff`)
    const exitCode = exitCodeForOutcome(classifyDispatchOutcome({ oom: true }))
    return { exitCode, oom: true, oomUnit: mem.unit, oomEvidence: mem.evidence, memPeak: maxPeak(memPeak, mem.memPeak) }
  }
  // A dispatcher abort (signal / operator stop) is inconclusive, never a verdict: exit 130 (`aborted`), retryable.
  const abortedResult = (reason, extra = {}) => {
    writeLine(stderr, `[dispatch-worker] aborted (${reason}); worktree preserved, not escalated`)
    return { exitCode: 130, action: 'aborted', reason, memPeak, ...extra }
  }
  // The ONE abort classification of both opencode rungs (auto-fallback and `--fallback opencode`; QA 36471066e,
  // 1fcb55c19): a dispatcher abort before or during opencode judged nothing, so the result is the inconclusive abort.
  const opencodeAborted = (extra = () => ({})) => (deps.signal?.aborted ? abortedResult('dispatcher-aborted', extra()) : null)
  // Single-job self-heal: opencode on the preserved worktree; anything short of a verified clean
  // result keeps the exit-42 handoff (annotated so the next tier knows opencode already ran).
  const runAutoFallback = async (record, handoffPath, stopClass) => {
    const annotate = (outcome, detail, extra = {}) => {
      const autoFallback = { tool: 'opencode', model: OPENCODE_MODEL, outcome, stopClass, detail, ...extra }
      writeHandoff(worktree, { ...record, autoFallback }, handoffPath)
      return autoFallback
    }
    const fail = (outcome, detail = null) => {
      const autoFallback = annotate(outcome, detail)
      writeLine(stderr, `[dispatch-worker] auto-fallback opencode ${outcome}${detail ? ` (${detail})` : ''}; worktree preserved, exit ${HANDOFF_EXIT_CODE}`)
      return { exitCode: HANDOFF_EXIT_CODE, action: 'handoff', reason: record.reason, handoffPath, memPeak, autoFallback }
    }
    const preAbort = opencodeAborted()
    if (preAbort) return preAbort
    if (!resolveExecutable(opencodeBin, env)) return fail('unavailable', 'opencode-binary-not-found')
    onWorkerModel(OPENCODE_MODEL)
    const beforeHead = gitOut(worktree, ['rev-parse', 'HEAD'])
    const beforeDirty = gitDirtyLines(worktree)
    writeLine(stderr, `[dispatch-worker] auto-fallback: ${stopClass} on ${opts.expectedModel}; running opencode on the preserved worktree (this job only)`)
    const oc = await runOpencode({
      worktree, prompt: buildAutoFallbackPrompt(workerPrompt, { mode: opts.mode, stopClass }), mode: opts.mode, env: childEnv,
      opencodeBin, spawnImpl, stderr, rawOut, rawErr, onOutput: captureOpencode, signal: deps.signal, memCap,
    })
    const mem = memCap.finish(oc.scope, oc)
    memPeak = maxPeak(memPeak, mem.memPeak)
    const aborted = opencodeAborted(() => ({ autoFallback: annotate('interrupted', 'dispatcher-aborted') }))
    if (aborted) return aborted
    if (mem.oom) return fail('failed', `oom-kill:${mem.unit}`)
    if (oc.exitCode !== 0) return fail('failed', `opencode-exit:${oc.exitCode}`)
    const check = verifyAutoFallbackOutcome({ mode: opts.mode, worktree, beforeHead, beforeDirty, resultText: opencodeResult.text() })
    if (!check.ok) return fail('rejected', check.why)
    const autoFallback = annotate(CLEAN_FALLBACK_STATUS, check.why, { head: check.head })
    note(`[dispatch-worker] auto-fallback opencode ${check.why}; exit 0`)
    return { exitCode: 0, action: 'auto-fallback', reason: record.reason, handoffPath, memPeak, autoFallback }
  }

  // Keep worker-registry.json's `model` truthful when the job switches to opencode mid-run.
  const onWorkerModel = (model) => {
    try {
      deps.onWorkerModel?.(model)
    } catch (err) {
      writeLine(stderr, `[dispatch-worker] worker registry model hook failed: ${err?.message ?? err}`)
    }
  }
  const escalate = async (rawRecord, outcome) => {
    stopKind = outcome.stopKind
    const stopClass = outcome.stopClass
    postCommit = opts.mode === 'implement' ? postCommitStop({ startHead, facts: progress() }) : null
    const record = postCommit ? { ...rawRecord, postCommit } : rawRecord
    const handoffPath = writeHandoff(worktree, record, resolveHandoffPath({ mode: opts.mode, worktree, env }))
    writeLine(stderr, `[dispatch-worker] handoff written: ${handoffPath} (reason: ${record.reason})`)
    if (stopClass && autoFallbackApplicability(opts).applies) return runAutoFallback(record, handoffPath, stopClass)
    if (opts.fallback === 'opencode') {
      const preAbort = opencodeAborted()
      if (preAbort) return preAbort
      onWorkerModel(OPENCODE_MODEL)
      const oc = await runOpencode({
        worktree, prompt: workerPrompt, mode: opts.mode, env: childEnv,
        opencodeBin, spawnImpl, stderr, rawOut, rawErr, onOutput: captureOpencode, signal: deps.signal, memCap,
      })
      const mem = memCap.finish(oc.scope, oc)
      const aborted = opencodeAborted(() => ({ handoffPath, memPeak: maxPeak(memPeak, mem.memPeak) }))
      if (aborted) return aborted
      const out = { exitCode: oc.exitCode, action: 'handoff+opencode', reason: record.reason, handoffPath, memPeak: maxPeak(memPeak, mem.memPeak) }
      return mem.oom ? { ...out, ...oomResult(mem) } : out
    }
    note(`[dispatch-worker] exit ${HANDOFF_EXIT_CODE}: coordinator should spawn a ${NEXT_TIER} worker on the preserved worktree`)
    return { exitCode: exitCodeForOutcome(outcome), action: 'handoff', reason: record.reason, handoffPath, memPeak }
  }

  const lifecycle = async () => {
    // Real (non-dry-run) worker lifecycle starts here; the CLI records it in worker-registry.json.
    try {
      deps.onWorkerStart?.({ worktree, opts, ...(workerStreamName(env) ? { stream: workerStreamName(env) } : {}) })
    } catch (err) {
      writeLine(stderr, `[dispatch-worker] worker registry start hook failed: ${err?.message ?? err}`)
    }

    if (opts.tier === 'security-adjacent') {
      const outcome = classifyDispatchOutcome({ preRouted: true })
      return escalate(buildHandoffRecord({ ...handoffBase, reason: SECURITY_ADJACENT_REASON, outcome }), outcome)
    }

    const authWarning = claudeAuthWarning(env)
    if (authWarning) writeLine(stderr, authWarning)
    // AUTH_MISSING is typed before the transient retry and the `<synthetic>` -> exit-42 outcome fold.
    const authMissing = (r) => !r.mem.oom && isClaudeAuthMissing(r)
    const authMissingResult = () => {
      writeLine(stderr, `[dispatch-worker] ${AUTH_MISSING}: claude is not logged in on this node (run \`claude /login\`); no retry, no handoff`)
      return { exitCode: AUTH_MISSING_EXIT_CODE, action: AUTH_MISSING, reason: AUTH_MISSING, memPeak }
    }
    const attempt = async (role) => {
      const r = await runClaude({
        memCap, worktree, prompt: workerPrompt, opts, env: childEnv,
        claudeBin, spawnImpl, stderr, rawOut, rawErr, killGraceMs, signal: deps.signal, role,
      })
      claudeState = r.state
      selfCheckRuns.push(...r.state.selfCheckRuns)
      const m = memCap.finish(r.scope, { exitCode: r.exitCode, signal: r.signal })
      memPeak = maxPeak(memPeak, m.memPeak)
      return { ...r, mem: m }
    }
    let run = await attempt(deps.memTierOverride ? 'oom-heavy' : undefined) // distinct scope unit for the OOM retry
    if (authMissing(run)) return authMissingResult()
    let retriedReason = null
    // Transient CLI/network failures (never safety stops / refusals) get ONE retry after a backoff
    // before escalating, so an API blip does not burn a fallback-tier handoff.
    if (!run.mem.oom && run.violation && isTransientViolation(run.violation, run.state) && !deps.signal?.aborted) {
      retriedReason = run.violation.reason
      writeLine(stderr, `[dispatch-worker] transient error (${retriedReason}); retrying once in ${Math.round(retryDelayMs / 1000)}s`)
      log?.write(`[dispatch-worker] transient retry after: ${retriedReason}\n`)
      if (await sleepUnlessAborted(retryDelayMs, deps.signal)) return abortedResult('dispatcher-aborted')
      run = await attempt('retry')
      if (authMissing(run)) return authMissingResult()
    }
    const { violation, exitCode, state, mem } = run
    if (mem.oom) return { action: 'oom', reason: `oom-kill:${mem.unit}`, ...oomResult(mem) }
    if (violation?.signals.some((s) => s.kind === 'aborted')) return abortedResult(violation.reason)
    const outcome = classifyDispatchOutcome({ ...state, signals: violation?.signals, retried: Boolean(retriedReason) })
    if (outcome.stopKind === 'clean') {
      const subagents = state.subagentModels.length > 0 ? `; subagents: ${state.subagentModels.join(', ')}` : ''
      const models = `${state.detectedModels.join(', ') || 'none'}${subagents}`
      note(`[dispatch-worker] clean ${opts.expectedModel} session (models: ${models})${retriedReason ? ' after a transient retry' : ''}`)
      return { exitCode: exitCodeForOutcome(outcome), action: 'claude', memPeak, ...(retriedReason ? { retriedReason } : {}) }
    }
    const escalated = await escalate(
      buildHandoffRecord({
        ...handoffBase,
        reason: retriedReason ? `${violation.reason} (after transient retry: ${retriedReason})` : violation.reason,
        detectedModels: state.detectedModels,
        subagentModels: state.subagentModels,
        safetyStops: state.safetyStops,
        fallbackCredit: state.fallbackCredit,
        claudeExitCode: exitCode,
        outcome,
      }),
      outcome,
    )
    return retriedReason ? { ...escalated, retriedReason } : escalated
  }

  let res
  const beat = { write: (l) => stdout.write(l), probe: progress, startedAt, intervalMs: deps.progressIntervalMs }
  const heartbeat = startProgressHeartbeat(beat)
  const deadlineArgs = { env, mode: opts.mode, worktree, stream, checkpoint: checkpointWip }
  const deadline = startDeadlineCheckpoint({ ...deadlineArgs, say: (l) => writeLine(stderr, l) })
  try {
    res = await lifecycle()
    // Mechanical pre-exit repairs (ticket-prefixed test rename) + unwired / contract-change summaries.
    if (opts.mode === 'implement' && res.exitCode === 0 && startHead && isKovoWorktree(worktree)) {
      const pinned = deliverablePinnedPaths(prompt)
      for (const line of preExitMechanicalLines(worktree, startHead, pinned)) writeLine(stderr, `[dispatch-worker] ${line}`)
    }
  } finally {
    heartbeat.stop()
    deadline.stop()
    log?.close()
  }
  if (postCommit && res.exitCode === HANDOFF_EXIT_CODE) res = { ...res, postCommit }
  if (res.exitCode === HANDOFF_EXIT_CODE && res.reason !== SECURITY_ADJACENT_REASON) {
    const node = env.KOVO_POOL_NODE || 'local'
    try {
      const entry = { stream, mode: opts.mode, model: startModel(opts), node, reason: res.reason, stopKind, prompt }
      deps.onSafetyStop?.(buildSafetyStopEntry(entry))
    } catch (err) {
      writeLine(stderr, `[dispatch-worker] safety-stop ledger hook failed: ${err?.message ?? err}`)
    }
  }
  const ranOpencode = res.action === 'handoff+opencode' || Boolean(res.autoFallback && res.autoFallback.outcome !== 'unavailable')
  const opencodeText = ranOpencode ? opencodeResult.text().trim() : ''
  const resultText = res.action === 'handoff+opencode' ? opencodeText : opencodeText || claudeState?.resultText
  const models = claudeState?.detectedModels ?? (res.action === 'handoff+opencode' ? [OPENCODE_MODEL] : [])
  const subagents = claudeState?.subagentInvocations ?? 0
  const summary = formatDispatchSummary({
    res,
    mode: opts.mode,
    models: res.autoFallback && ranOpencode ? [...models, OPENCODE_MODEL] : models,
    branch,
    head: gitOut(worktree, ['rev-parse', '--short', 'HEAD']),
    durationMs: Date.now() - startedAt,
    logPath: log?.path ?? null,
    resultText,
    memCap: memCapToken(memCap),
    subagents,
    cost: workerCost(memCap.cpuSec(), selfCheckRuns),
  })
  stdout.write(summary)
  const attempt = { mode: opts.mode, worktree, stream, memTier: memCap.config.memTier, memMax: memCap.config.memMax }
  return { ...res, ...attempt, logPath: log?.path ?? null, summary, subagents }
}

// Worker registry + live priorities sync live in scripts/lib/worker-registry.mjs (re-exported for callers).
const registerWorkerStart = (info, deps) => {
  const handle = registerWorkerStartImpl({ ...info, model: startModel(info.opts) }, deps)
  const labels = normalizeLabels(info.opts, 'worker registry')
  // Pino Activity panel labels; undefined clears a previous run's title/why on a reused registry key.
  if (handle) upsertWorkerRegistry(handle.path, handle.stream, { title: labels.title, why: labels.why })
  return handle
}
export { registerWorkerExit, registerWorkerModel, registerWorkerStart, registryExitStatus, upsertWorkerRegistry }
export { SYNC_PRIORITIES_SCRIPT, workerRegistryKey, workerRegistryPath }

/** dispatch-safeguards CheckpointFn: the shared worktree checkpoint primitive (node_modules / .kovo* excluded). */
function checkpointWip(worktree, subject) {
  const git = (cwd, args) => {
    const r = spawnSync('git', ['-C', cwd, ...args], { encoding: 'utf8', timeout: 30_000 })
    return { code: r.status ?? 1, stdout: (r.stdout ?? '').trim() }
  }
  return checkpointWorktree(worktree, { subject, git, excludes: WORKTREE_CHECKPOINT_EXCLUDES })
}

function gitOut(cwd, args) {
  const r = spawnSync('git', ['-C', cwd, ...args], { encoding: 'utf8', timeout: 5000 })
  return r.status === 0 ? r.stdout.trim() : null
}

async function main() {
  // CLI entry: point TMPDIR (read live by os.tmpdir(): research handoffs, hermetic logs) and every worker /
  // tsx / test child at ~/.cache/kovo/tmp, never the inode-capped /tmp tmpfs.
  const scratch = resolveKovoTmpDir(process.env)
  process.env.TMPDIR = scratch
  process.env.KOVO_TMPDIR = scratch
  const controller = new AbortController()
  const onSignal = () => controller.abort()
  process.once('SIGINT', onSignal)
  process.once('SIGTERM', onSignal)
  let handle = null
  let exitCode = 1
  let oom = false
  let subagents
  try {
    ;({ exitCode, oom = false, subagents } = await runDispatch(process.argv.slice(2), {
      signal: controller.signal,
      onWorkerStart: (info) => {
        handle = registerWorkerStart(info)
      },
      onWorkerModel: (model) => registerWorkerModel(handle, model),
      onSafetyStop: (entry) => appendSafetyStopLedger(entry),
    }))
  } finally {
    registerWorkerExit(handle, exitCode, { oom, subagents })
  }
  process.exitCode = exitCode
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  installHangupAsTerm() // SIGHUP aborts like SIGTERM: the claude child is terminated, never left running detached
  main().catch((err) => {
    process.stderr.write(`[dispatch-worker] fatal: ${err?.stack ?? err}\n`)
    process.exitCode = 1
  })
}
