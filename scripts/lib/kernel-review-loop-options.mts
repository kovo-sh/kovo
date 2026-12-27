/**
 * Command line of the kernel review loop (`scripts/kernel-review-loop.mjs`): its exit codes, defaults and time limits,
 * the usage text, argv parsing (`parseArgs`) with its inverse (`optionsToArgv`), and the log directory an invocation
 * resolves to.
 */
import { homedir } from 'node:os'
import { basename, isAbsolute, join, resolve } from 'node:path'
import { isConcreteReviewId } from './kernel-post-review.ts'
import { reviewerLaunch } from './kernel-review-launcher.mts'
import { sanitizeText } from './kernel-review-verdict.mts'

export const HANDOFF_EXIT_CODE = 42
export const USAGE_EXIT_CODE = 2
export const DEFAULT_MAX_ROUNDS = 5
export const MAX_ROUNDS_CAP = 20
export const DEFAULT_MAX_FUZZ_FIXES = 2
export const DEFAULT_FUZZ_TEST = 'tests/kernel-property-fn-fp-fuzzer.test.ts'
export const DEFAULT_REVIEWER_MODEL = 'claude-opus-5-6'
export const BYPASS_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{2,95}$/
/** Operator wall-clock budget per dispatch-worker session (one Opus review / fix); `--dispatch-timeout-ms`. */
export const DEFAULT_DISPATCH_TIMEOUT_MS = 3 * 60 * 60_000
/** Operator wall-clock budget per fuzz / check-kernel-review / preflight step; `--step-timeout-ms`. */
export const DEFAULT_STEP_TIMEOUT_MS = 30 * 60_000
/** Read-only git plumbing (rev-parse / log / diff / status) on one local worktree. */
export const GIT_STEP_TIMEOUT_MS = 2 * 60_000
/** Upper bound for either timeout flag: the review lane's 24h SLA (r3-05-kernel-review.md). */
export const TIMEOUT_CEILING_MS = 24 * 60 * 60_000
/** A reviewer that wrote a parseable verdict gets this long to exit before its group is stopped; `--verdict-grace-ms`. */
export const DEFAULT_VERDICT_GRACE_MS = 2 * 60_000

export const USAGE = `Usage: node scripts/kernel-review-loop.mjs --worktree <dir> --base <ref> --bypass-id <id> [options]

Autonomous dual-session review loop for confirmation-kernel branches: Pre-R1 soundness fuzz gate, then up to
--max-rounds fresh independent Reviewer Opus rounds; REJECTED findings (sanitized) feed an Author Opus fix.

Options:
  --worktree <dir>        Kernel branch worktree (required).
  --base <ref>            Review base ref; the reviewer audits git diff <base>..HEAD (required).
  --bypass-id <id>        Parity corpus case id the reviewer must author (tests/parity/corpus/<id>.json).
  --max-rounds <n>        Review rounds (default ${DEFAULT_MAX_ROUNDS}, max ${MAX_ROUNDS_CAP}).
  --fuzz-test <path>      Pre-R1 fuzz suite, run as node --test <path> in the worktree
                          (default ${DEFAULT_FUZZ_TEST}).
  --max-fuzz-fixes <n>    Author fix attempts for a red fuzz gate before giving up (default ${DEFAULT_MAX_FUZZ_FIXES}).
  --fuzz-attested <sha>   The caller already ran the fuzz suite green at <sha> on a pool node: the gate is green only
                          while the worktree is exactly <sha> and clean (needs --max-rounds 1 --max-fuzz-fixes 0).
  --reviewer-model <id>   Reviewer model id for the Reviewed-by trailer: the Opus reviewer ${DEFAULT_REVIEWER_MODEL} (the default).
  --reviewer-route cyber  Run the Opus reviewer on Opus Cyber (dispatch-worker --model opus-cyber-56; post-merge safety-stop ladder).
  --review-id <id>        Close this open post-review (Post-review: pending <id>, or expedited-<sha12> for an
                          Expedited-kernel-fix: commit): the reviewer commit must also carry Closes-post-review: <id>,
                          and approval requires check-kernel-review.ts --list-pending to report it closed.
  --recut-from <sha>      The closer lands as <sha>..HEAD replayed onto main: the approval preflight gates that tip.
  --dispatch-timeout-ms <n>  Hard wall clock per dispatch-worker session (default ${DEFAULT_DISPATCH_TIMEOUT_MS}).
  --step-timeout-ms <n>   Hard wall clock per fuzz / gate step (default ${DEFAULT_STEP_TIMEOUT_MS}).
                          Both max ${TIMEOUT_CEILING_MS}; a timeout stops the loop with status=inconclusive (exit 75).
  --verdict-grace-ms <n>  Once the reviewer verdict file parses, wait this long for the dispatch to exit, then stop its
                          process group and record the verdict (default ${DEFAULT_VERDICT_GRACE_MS}).
  --prior-gate-failures <json>  JSON array of a previous attempt's approval-gate failures; the round-1
                          reviewer prompt lists them so it does not repeat them.
  --log-dir <dir>         Loop log directory (must be outside the worktree).
  --dry-run               Print the JSON plan; spawn nothing, write nothing.
  -h, --help              Show this help.

Env: KOVO_REDBLUE_DISPATCH_BIN (dispatch-worker replacement / test mock), KOVO_REDBLUE_LOG_DIR,
KOVO_STATE_DIR (default ~/.config/kovo).
Exit codes: 0 approved, 1 not approved, ${USAGE_EXIT_CODE} usage error, ${HANDOFF_EXIT_CODE} dispatch-worker handoff (escalate to Opus Cyber).
`

export class RedBlueUsageError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'RedBlueUsageError'
  }
}

/** Parsed argv before validation: every value flag may still be its raw string. */
interface RawLoopOptions {
  worktree: string | undefined
  base: string | undefined
  bypassId: string | undefined
  maxRounds: string | number
  fuzzTest: string
  maxFuzzFixes: string | number
  reviewerModel: string
  logDir: string | undefined
  reviewId: string | undefined
  dispatchTimeoutMs: string | number
  stepTimeoutMs: string | number
  fuzzAttested: string | undefined
  verdictGraceMs: string | number
  priorGateFailures: string | readonly string[]
  recutFrom: string | undefined
  reviewerRoute: string | undefined
  dryRun: boolean
}

/** One validated loop invocation. */
export interface ReviewLoopOptions extends RawLoopOptions {
  help: false
  worktree: string
  base: string
  bypassId: string
  maxRounds: number
  maxFuzzFixes: number
  dispatchTimeoutMs: number
  stepTimeoutMs: number
  verdictGraceMs: number
  priorGateFailures: readonly string[]
}

/** `--help` returns before validation, so its other fields are whatever argv held. */
export type ParsedLoopArgs = ReviewLoopOptions | (RawLoopOptions & { help: true })

type ValueKey = Exclude<keyof RawLoopOptions, 'dryRun'>

const VALUE_FLAGS = new Map<string, ValueKey>([
  ['--worktree', 'worktree'],
  ['--base', 'base'],
  ['--bypass-id', 'bypassId'],
  ['--max-rounds', 'maxRounds'],
  ['--recut-from', 'recutFrom'],
  ['--fuzz-test', 'fuzzTest'],
  ['--max-fuzz-fixes', 'maxFuzzFixes'],
  ['--reviewer-model', 'reviewerModel'],
  ['--log-dir', 'logDir'],
  ['--reviewer-route', 'reviewerRoute'],
  ['--review-id', 'reviewId'],
  ['--dispatch-timeout-ms', 'dispatchTimeoutMs'],
  ['--step-timeout-ms', 'stepTimeoutMs'],
  ['--fuzz-attested', 'fuzzAttested'],
  ['--verdict-grace-ms', 'verdictGraceMs'],
  ['--prior-gate-failures', 'priorGateFailures'],
])

function parseIntFlag(flag: string, raw: string | number, min: number, max: number): number {
  if (!/^\d+$/.test(String(raw)))
    throw new RedBlueUsageError(`${flag} must be an integer, got "${raw}"`)
  const n = Number(raw)
  if (n < min || n > max)
    throw new RedBlueUsageError(`${flag} must be between ${min} and ${max}, got ${n}`)
  return n
}

function required(flag: string, value: string | undefined): string {
  if (!value) throw new RedBlueUsageError(`${flag} is required`)
  return value
}

/** Parse + validate CLI argv (without node/script). Pure: never touches the filesystem. */
export function parseArgs(argv: readonly string[]): ParsedLoopArgs {
  const opts: RawLoopOptions = {
    worktree: undefined,
    base: undefined,
    bypassId: undefined,
    maxRounds: DEFAULT_MAX_ROUNDS,
    fuzzTest: DEFAULT_FUZZ_TEST,
    maxFuzzFixes: DEFAULT_MAX_FUZZ_FIXES,
    reviewerModel: DEFAULT_REVIEWER_MODEL,
    logDir: undefined,
    reviewId: undefined,
    dispatchTimeoutMs: DEFAULT_DISPATCH_TIMEOUT_MS,
    stepTimeoutMs: DEFAULT_STEP_TIMEOUT_MS,
    fuzzAttested: undefined,
    verdictGraceMs: DEFAULT_VERDICT_GRACE_MS,
    priorGateFailures: [],
    recutFrom: undefined,
    reviewerRoute: undefined,
    dryRun: false,
  }
  let help = false
  for (let i = 0; i < argv.length; i++) {
    const raw = argv[i] as string
    if (raw === '-h' || raw === '--help') {
      help = true
      continue
    }
    if (raw === '--dry-run') {
      opts.dryRun = true
      continue
    }
    const eq = raw.startsWith('--') ? raw.indexOf('=') : -1
    const flag = eq > 0 ? raw.slice(0, eq) : raw
    const key = VALUE_FLAGS.get(flag)
    if (!key)
      throw new RedBlueUsageError(
        raw.startsWith('-') ? `unknown option ${flag}` : `unexpected positional argument "${raw}"`,
      )
    const value = eq > 0 ? raw.slice(eq + 1) : argv[++i]
    if (value === undefined || value === '' || (eq < 0 && value.startsWith('--')))
      throw new RedBlueUsageError(`${flag} requires a value`)
    opts[key] = value
  }
  if (help) return { ...opts, help }
  const worktree = required('--worktree', opts.worktree)
  const base = required('--base', opts.base)
  const bypassId = required('--bypass-id', opts.bypassId)
  if (base.startsWith('-')) throw new RedBlueUsageError(`--base must be a git ref, got "${base}"`)
  if (!BYPASS_ID_RE.test(bypassId))
    throw new RedBlueUsageError(
      `--bypass-id must match ${BYPASS_ID_RE} (file-name safe), got "${bypassId}"`,
    )
  if (!/^[a-z][a-z0-9.-]*\d[a-z0-9.-]*$/i.test(opts.reviewerModel)) {
    throw new RedBlueUsageError(
      `--reviewer-model must be a concrete versioned model id (e.g. ${DEFAULT_REVIEWER_MODEL}), got "${opts.reviewerModel}"`,
    )
  }
  const launch = reviewerLaunch(opts)
  if (typeof launch === 'string') throw new RedBlueUsageError(launch)
  if (opts.reviewId !== undefined && !isConcreteReviewId(opts.reviewId)) {
    throw new RedBlueUsageError(
      `--review-id must be a concrete post-review id (e.g. k1-tenancy-guard-r2), got "${opts.reviewId}"`,
    )
  }
  const maxRounds = parseIntFlag('--max-rounds', opts.maxRounds, 1, MAX_ROUNDS_CAP)
  const maxFuzzFixes = parseIntFlag('--max-fuzz-fixes', opts.maxFuzzFixes, 0, 10)
  const dispatchTimeoutMs = parseIntFlag(
    '--dispatch-timeout-ms',
    opts.dispatchTimeoutMs,
    1,
    TIMEOUT_CEILING_MS,
  )
  const stepTimeoutMs = parseIntFlag('--step-timeout-ms', opts.stepTimeoutMs, 1, TIMEOUT_CEILING_MS)
  const verdictGraceMs = parseIntFlag(
    '--verdict-grace-ms',
    opts.verdictGraceMs,
    0,
    TIMEOUT_CEILING_MS,
  )
  if (
    opts.fuzzAttested !== undefined &&
    (!/^[0-9a-f]{40}$/.test(opts.fuzzAttested) || maxRounds !== 1 || maxFuzzFixes !== 0)
  ) {
    throw new RedBlueUsageError(
      '--fuzz-attested needs a full 40-hex commit sha, --max-rounds 1 and --max-fuzz-fixes 0',
    )
  }
  if (opts.recutFrom !== undefined && !/^[0-9a-f]{40}$/.test(opts.recutFrom))
    throw new RedBlueUsageError('--recut-from needs a 40-hex sha')
  const priorGateFailures = parsePriorGateFailures(opts.priorGateFailures)
  if (isAbsolute(opts.fuzzTest) || opts.fuzzTest.split(/[\\/]/).includes('..')) {
    throw new RedBlueUsageError(
      `--fuzz-test must be a worktree-relative path, got "${opts.fuzzTest}"`,
    )
  }
  return {
    ...opts,
    help,
    worktree,
    base,
    bypassId,
    maxRounds,
    maxFuzzFixes,
    dispatchTimeoutMs,
    stepTimeoutMs,
    verdictGraceMs,
    priorGateFailures,
  }
}

/**
 * `--prior-gate-failures <json>`: a JSON array of the previous attempt's independent approval-gate failures (the async
 * post-merge lane's errored attempt, kernel-post-merge-review.mts), rendered into the round-1 reviewer prompt.
 */
function parsePriorGateFailures(raw: string | readonly string[]): string[] {
  if (typeof raw !== 'string') return raw.map(g => sanitizeText(g))
  let doc: unknown
  try {
    doc = JSON.parse(raw)
  } catch {
    doc = null
  }
  if (!Array.isArray(doc) || !doc.every(g => typeof g === 'string')) {
    throw new RedBlueUsageError('--prior-gate-failures must be a JSON array of strings')
  }
  return doc.map(g => sanitizeText(g))
}

/** `{ worktree, base, bypassId, maxRounds, ..., dryRun }` -> argv, so object callers get the same validation. */
export function optionsToArgv(obj: Readonly<Record<string, unknown>> = {}): string[] {
  const argv: string[] = []
  for (const [flag, key] of VALUE_FLAGS) {
    const v = obj[key]
    if (v !== undefined && v !== null)
      argv.push(flag, Array.isArray(v) ? JSON.stringify(v) : String(v))
  }
  if (obj.dryRun) argv.push('--dry-run')
  if (obj.help) argv.push('--help')
  return argv
}

export function resolveLogDir({
  opts,
  worktree,
  env = process.env,
  now = Date.now(),
}: {
  readonly opts: { readonly logDir?: string | undefined }
  readonly worktree: string
  readonly env?: NodeJS.ProcessEnv
  readonly now?: number
}): string {
  if (opts.logDir) return resolve(opts.logDir)
  const root =
    env.KOVO_REDBLUE_LOG_DIR?.trim() ||
    join(env.KOVO_STATE_DIR?.trim() || join(homedir(), '.config', 'kovo'), 'redblue-logs')
  const stamp = new Date(now).toISOString().replace(/[:.]/g, '-')
  return resolve(root, `${basename(worktree).replace(/[^\w.-]+/g, '_')}-${stamp}`)
}
