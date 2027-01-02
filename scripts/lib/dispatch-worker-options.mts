/**
 * dispatch-worker options: the constants every dispatch shares, the usage text, argv parsing and validation, the
 * per-worker memory-cap config and the prompt / worktree / retry-delay inputs of `scripts/dispatch-worker.mjs` (which
 * re-exports the public names).
 */
import { existsSync, readFileSync, statSync } from 'node:fs'
import { totalmem } from 'node:os'
import { resolve } from 'node:path'
import { AUTH_MISSING, AUTH_MISSING_EXIT_CODE } from './dispatch-claude-auth.mts'
import {
  CYBER_ENV_FILENAME,
  CYBER_ENV_MISSING_REASON,
  CYBER_MODELS,
  FABLE_CYBER_MODEL,
  isCyberModel,
  OPUS_CYBER_MODEL,
  PROXY_MODEL_MISMATCH_REASON,
} from './dispatch-cyber-env.mts'
import { OPS_MODE, OPS_TOOLS } from './dispatch-ops-mode.mjs'
import { HANDOFF_FILENAME } from './dispatch-outcome.mts'
import {
  CLAUDE_EFFORT_LEVELS,
  effortChoiceError,
  WORKER_FAST_TEST_JOBS,
} from './dispatch-velocity-preamble.mts'
import {
  HIGH_RAM_HOST_BYTES,
  MEM_TIERS,
  type MemCapConfig,
  OOM_EXIT_CODE,
  parseMemSize,
  resolveDefaultWorkerMemMax,
  resolveMemCapConfig,
  WORKERS_SLICE,
} from './worker-memcap.mjs'
import { HANDOFF_EXIT_CODE } from './worker-registry.mjs'

export type Env = Readonly<Record<string, string | undefined>>

/** Validated dispatch options (`parseArgs` / `validateOptions`). */
export interface DispatchOptions {
  tier: string
  worktree: string | undefined
  prompt: string | undefined
  promptFile: string | undefined
  expectedModel: string
  model: string
  mode: string
  fallback: string
  autoFallback: string | undefined
  dryRun: boolean
  help: boolean
  preamble: boolean
  effort: string | undefined
  promptCacheTtl: string
  stream: boolean
  log: string | undefined
  memTier: string | undefined
  title: string | undefined
  why: string | undefined
  /** An explicit `--expected-model` on a cyber tier: the pin its custody file must match. */
  requiredModel?: string
  /** The loaded cyber-tier custody (set by the dispatch, never by argv). */
  cyber?: { readonly model: string; readonly authEnv: Readonly<Record<string, string>> }
}

export const USAGE_EXIT_CODE = 2
export const DEFAULT_EXPECTED_MODEL = 'claude-opus-5-6'

export const CLAUDE_MODELS: readonly string[] = Object.freeze(['opus', ...CYBER_MODELS])
export const OPENCODE_MODEL = 'opencode-go/deepseek-v4.1-flash'
/** Next rung after an exit-42 handoff (`CODEX-5TIER-LADDER-V2: a`). */
export const NEXT_TIER = 'sol-fast'
export const TERTIARY_TIER = OPENCODE_MODEL
/** Structured JSONL events (one per line) in the worker log, read by Pino's activity pane. */
export const OPENCODE_FORMAT_ARGS: readonly string[] = Object.freeze(['--format', 'json'])
export const SECURITY_ADJACENT_REASON = 'pre-routed:security-adjacent'
/** Model a dispatch actually starts on: security-adjacent + `--fallback opencode` never spawns claude. */
export const startModel = (
  opts: Pick<DispatchOptions, 'tier' | 'fallback' | 'expectedModel'>,
): string =>
  opts.tier === 'security-adjacent' && opts.fallback === 'opencode'
    ? OPENCODE_MODEL
    : opts.expectedModel
export const REVIEW_TOOLS = 'Read,Grep,Glob'
/**
 * research mode: read-only tools + `Agent`. `--tools` bounds EVERY subagent's tool pool too (built-in
 * `Explore`/`general-purpose` subagents only see Read/Grep/Glob/Agent), so research stays write/Bash-free.
 * No custom `--agents`: `--safe-mode` drops them, so built-in subagents are the only research fan-out.
 */
export const RESEARCH_TOOLS = `${REVIEW_TOOLS},Agent`
/** Default out-of-repo directory for `--mode research` handoff records. */
export const RESEARCH_HANDOFF_DIRNAME = 'kovo-research-handoffs'

/** Backoff before the single retry of a transient CLI/network failure (env: KOVO_DISPATCH_TRANSIENT_RETRY_MS). */
export const TRANSIENT_RETRY_DELAY_MS = 5000
/** Default worker-log subdirectory under `${KOVO_STATE_DIR:-~/.config/kovo}`. */
export const WORKER_LOG_DIRNAME = 'worker-logs'
/** Max chars / lines of the worker's final `result` text echoed in the stdout summary. */
export const SUMMARY_RESULT_MAX_CHARS = 1500
export const SUMMARY_MAX_LINES = 25
export const SUMMARY_TRUNCATION_MARKER = '…(see log)'

export const TIERS: readonly string[] = Object.freeze(['standard', 'security-adjacent'])
export const MODES: readonly string[] = Object.freeze(['implement', 'review', 'research', OPS_MODE])
/** Modes that never edit or commit (no Edit/Write tools; tree must stay untouched). Only ops adds Bash. */
export const READ_ONLY_MODES: readonly string[] = Object.freeze(['review', 'research', OPS_MODE])
export const FALLBACKS: readonly string[] = Object.freeze(['handoff', 'opencode'])
/** `--auto-fallback` / `KOVO_DISPATCH_AUTO_FALLBACK`: self-heal a genuine Opus exit-42 stop on the preserved worktree. */
export const AUTO_FALLBACKS: readonly string[] = Object.freeze(['opencode', 'none'])
export const AUTO_FALLBACK_ENV = 'KOVO_DISPATCH_AUTO_FALLBACK'
export const CLEAN_FALLBACK_STATUS = 'clean-fallback'

/** `--prompt-cache-ttl`: `auto` = the CLI default (5m); `1h` = the installed Claude Code CLI's 1h prompt-cache TTL. */
export const PROMPT_CACHE_TTL_ENV: Readonly<Record<string, Readonly<Record<string, string>>>> =
  Object.freeze({ auto: Object.freeze({}), '1h': Object.freeze({ ENABLE_PROMPT_CACHING_1H: '1' }) })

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
  constructor(message: string) {
    super(message)
    this.name = 'DispatchUsageError'
  }
}

export const DEFAULT_OPTIONS: Readonly<DispatchOptions> = Object.freeze({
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

type ValueKey =
  | 'tier'
  | 'worktree'
  | 'prompt'
  | 'promptFile'
  | 'expectedModel'
  | 'model'
  | 'mode'
  | 'fallback'
  | 'autoFallback'
  | 'log'
  | 'memTier'
  | 'title'
  | 'why'
  | 'effort'
  | 'promptCacheTtl'
const VALUE_FLAGS = new Map<string, ValueKey>([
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

/** Throws a usage error unless `value` is one of `choices`. */
export function assertChoice(flag: string, value: string, choices: readonly string[]): void {
  if (!choices.includes(value)) {
    throw new DispatchUsageError(
      `invalid ${flag} "${value}" (expected one of: ${choices.join(', ')})`,
    )
  }
}

/**
 * Parse CLI argv (without node/script) into validated options. Pure: never
 * touches the filesystem (prompt files are read by `resolvePrompt`).
 */
export function parseArgs(argv: readonly string[]): DispatchOptions {
  const opts: DispatchOptions = { ...DEFAULT_OPTIONS }
  const seen = new Set<ValueKey>()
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
    let value: string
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

/**
 * resolveMemCapConfig + the host-sized default. Precedence is unchanged: `--mem-tier heavy`
 * > `KOVO_WORKER_MEM_MAX` > host default; only the `source: 'default'` tier is resized. Under
 * `node --test` (NODE_TEST_CONTEXT) the host RAM is not probed unless `totalMemBytes` is injected, so
 * test expectations never depend on the machine running them.
 */
export function resolveDispatchMemCapConfig(
  flags: { readonly memTier?: string | undefined },
  env: Env = process.env,
  { totalMemBytes }: { totalMemBytes?: number | undefined } = {},
): MemCapConfig {
  const config = resolveMemCapConfig(flags, env)
  if (config.source !== 'default') return config
  const hostBytes = totalMemBytes ?? (env?.NODE_TEST_CONTEXT ? undefined : totalmem())
  const memMax = resolveDefaultWorkerMemMax(hostBytes)
  if (memMax === config.memMax) return config
  return {
    ...config,
    memMax,
    memMaxBytes: parseMemSize(memMax),
    source: `default:host-ram>=${HIGH_RAM_HOST_BYTES / 1024 ** 3}GiB`,
  }
}

/** Validate a (possibly programmatic) options object; returns it with defaults applied. */
export function validateOptions(input: Partial<DispatchOptions>): DispatchOptions {
  const opts: DispatchOptions = { ...DEFAULT_OPTIONS, ...input }
  if (opts.help) return opts
  assertChoice('--tier', opts.tier, TIERS)
  assertChoice('--mode', opts.mode, MODES)
  assertChoice('--fallback', opts.fallback, FALLBACKS)
  assertChoice('--model', opts.model, CLAUDE_MODELS)
  if (opts.autoFallback !== undefined)
    assertChoice('--auto-fallback', opts.autoFallback, AUTO_FALLBACKS)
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
    throw new DispatchUsageError((err as Error).message)
  }
  return opts
}

/** Resolve the prompt text (reads `--prompt-file` as UTF-8). */
export function resolvePrompt(
  opts: Pick<DispatchOptions, 'prompt' | 'promptFile'>,
  readFile: (path: string) => string = p => readFileSync(p, 'utf8'),
): string {
  if (opts.prompt !== undefined) return opts.prompt
  const promptFile = opts.promptFile as string // validateOptions: exactly one of prompt / promptFile
  let text: string
  try {
    text = readFile(resolve(promptFile))
  } catch (cause) {
    const err = cause as NodeJS.ErrnoException | undefined
    throw new DispatchUsageError(
      `cannot read --prompt-file ${opts.promptFile}: ${err?.code ?? err?.message ?? err}`,
    )
  }
  if (!text.trim()) throw new DispatchUsageError(`--prompt-file ${opts.promptFile} is empty`)
  return text
}

/** The `--worktree` directory (default: cwd) as an absolute path. */
export function resolveWorktree(dir: string | undefined): string {
  const worktree = resolve(dir ?? process.cwd())
  if (!existsSync(worktree) || !statSync(worktree).isDirectory()) {
    throw new DispatchUsageError(`--worktree ${worktree} is not a directory`)
  }
  return worktree
}

/** Backoff before the transient retry (`KOVO_DISPATCH_TRANSIENT_RETRY_MS`, else TRANSIENT_RETRY_DELAY_MS). */
export function resolveTransientRetryDelayMs(env: Env = process.env): number {
  const raw = env.KOVO_DISPATCH_TRANSIENT_RETRY_MS
  if (raw === undefined || raw === '') return TRANSIENT_RETRY_DELAY_MS
  const n = Number(raw)
  if (!Number.isInteger(n) || n < 0 || n > 600_000)
    throw new DispatchUsageError(
      `KOVO_DISPATCH_TRANSIENT_RETRY_MS must be an integer 0..600000 (got "${raw}")`,
    )
  return n
}
