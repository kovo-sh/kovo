/**
 * kovo-dispatch-preflight.mts — synchronous pre-spawn validator for `scripts/kovo-dispatch.mjs` (KILL-USELESS-WAKEUPS c).
 *
 * Every `exit 2` pre-spawn bounce (flag combinations, `--dag` schema / duplicate streams / unknown or cyclic
 * `dependsOn`, prompt files, brief lint, `lease` globs, `--target-branch`) is decided here as a structured
 * `PreflightError[]` before any background worker task exists. One authoritative path: the dispatcher's own
 * `parseDispatchArgs` (JOB_KEYS / DAG_KEYS / parseLease / targetBranchProblem / queueFlagProblem) and
 * `lintDispatchJobs` are injected as required ports rather than re-implemented, so the preflight can never accept
 * an invocation the dispatcher rejects (or the reverse). Zero SSH, zero spawns: only the ports' local file reads.
 *
 * `--append` is not a dispatch invocation: the caller routes it to `runDagAppend` before calling this validator
 * (runKovoDispatch already branches on it before `parseDispatchArgs`).
 */
import { isLocalCliModel } from './dispatch-agy.mts'
import { LOCAL_POOL_DISABLED_FIX_HINT, localPoolDisabledMessage } from './dispatch-local-lock.mts'
import { SIGNOFF_ORIGIN_FIX_HINT } from './kovo-dispatch-signoff.mts'
import { REPEAT_PATCH_FIX_HINT } from './repeat-patch-tripwire.mts'
import { dagLeaseOf } from './raw-facts-brief-gate.mts'

export const PREFLIGHT_ERROR_CODES = [
  'ARGV_INVALID',
  'DAG_INVALID',
  'PROMPT_FILE_UNREADABLE',
  'PROMPT_FILE_EMPTY',
  'BRIEF_LINT_FAIL',
  'DELIVERABLE_SCHEMA_INVALID',
  'DEVBOX_BRIEF_PATH',
  'SYNC_KERNEL_REVIEW_REQUIRES_REASON',
  'LOCAL_POOL_DISABLED',
  'DAG_PARALLELISM_VIOLATION',
  'SIGNOFF_ORIGIN_MISSING',
  'REPEAT_PATCH_TRIPWIRE_TRIGGERED',
] as const
export type PreflightErrorCode = (typeof PREFLIGHT_ERROR_CODES)[number]

export interface PreflightError {
  readonly code: PreflightErrorCode
  /** `argv`, `--dag`, or `<stream>.promptFile`. */
  readonly field: string
  readonly message: string
  readonly fixHint: string
}

/** The parsed job fields the preflight reads (scripts/kovo-dispatch.mjs normalizeJob output). */
export interface PreflightJob {
  readonly stream: string
  readonly promptFile: string
  readonly model: string
}

/** The parsed dispatcher options the preflight reads (scripts/kovo-dispatch.mjs parseDispatchArgs output). */
export interface PreflightParsedOpts {
  readonly help: boolean
  readonly jobs: readonly PreflightJob[]
  readonly dag: readonly unknown[] | null
  /** Resolved placement (parseDispatchArgs defaults it to `auto`, or `local` when the pool is off by env). */
  readonly pool: 'auto' | 'local' | 'remote'
  readonly allowRawSecurityTerms?: boolean
}

export interface BriefLintFinding {
  readonly id: string
  readonly line: number
  readonly matched: string
  readonly replacement: string
  readonly rationale: string
}

/** scripts/check-worker-brief.mjs lintDispatchJobs per-job verdict. */
export type BriefLintJobResult =
  | {
      readonly stream: string
      readonly promptFile: string
      readonly status: 'pass' | 'allowed' | 'fail'
      readonly findings: readonly BriefLintFinding[]
    }
  | {
      readonly stream: string
      readonly promptFile: string
      readonly status: 'unreadable'
      readonly error: string
    }

export interface DispatchPreflightPorts {
  /** scripts/kovo-dispatch.mjs parseDispatchArgs (throws `isUsageError` errors on every exit-2 parse bounce). */
  readonly parseArgs: (
    argv: readonly string[],
    o: { readonly env: Readonly<Record<string, string | undefined>>; readonly cwd: string },
  ) => PreflightParsedOpts
  readonly isUsageError: (err: unknown) => boolean
  /** scripts/check-worker-brief.mjs lintDispatchJobs. */
  readonly lintJobs: (
    jobs: readonly PreflightJob[],
    o: {
      readonly allowAll: boolean
      readonly isClaudeJob: (job: PreflightJob) => boolean
      readonly readFile: (path: string) => string
      readonly leaseOf: (job: PreflightJob) => readonly string[]
    },
  ) => { readonly ok: boolean; readonly jobs: readonly BriefLintJobResult[] }
  readonly readFile: (path: string) => string
  /**
   * scripts/kovo-dispatch.mjs `dispatchRunModels`: every model `job` may run as under the parsed dispatch `opts` (a
   * codex job's Opus headroom spill included), so the brief lint covers the backend that actually runs.
   */
  readonly runModels: (job: PreflightJob, opts: PreflightParsedOpts) => readonly string[]
  /**
   * scripts/lib/dispatch-local-lock.mts `readLocalPoolLock(env).kind === 'locked'`: the registry parks `local` and no
   * human emergency env opens it (NO-DEVBOX-WORK a). Read only when the parsed pool is `local`.
   */
  readonly localPoolLocked: () => boolean
}

export interface DispatchPreflightInput {
  readonly argv: readonly string[]
  readonly cwd: string
  readonly env: Readonly<Record<string, string | undefined>>
  readonly ports: DispatchPreflightPorts
}

export type DispatchPreflightSummary =
  | { readonly kind: 'help' }
  | {
      readonly kind: 'dispatch'
      readonly streams: readonly string[]
      /** `--dag` node count (cmd nodes included), `null` for a single `--stream` job. */
      readonly dagNodes: number | null
      readonly briefLint: readonly {
        readonly stream: string
        readonly status: 'pass' | 'allowed'
      }[]
    }

export type DispatchPreflightResult =
  | { readonly ok: true; readonly summary: DispatchPreflightSummary }
  | { readonly ok: false; readonly errors: readonly PreflightError[] }

const FIX_HINTS = {
  ARGV_INVALID:
    'Fix the flag named in the message (see the dispatcher --help); a single job needs --stream + ' +
    '--prompt-file, --wait-leases needs a --dag whose jobs declare "lease" globs.',
  DAG_INVALID:
    'Fix the --dag manifest entry named in the message: allowed job/DAG keys only, unique ids/streams, known ' +
    'acyclic dependsOn/leaseWait ids, non-empty repo-relative "lease" globs.',
  PROMPT_FILE_UNREADABLE:
    'Point promptFile at an existing readable UTF-8 brief (DAG paths resolve beside the manifest).',
  PROMPT_FILE_EMPTY: 'Write the worker brief into the prompt file before dispatching.',
  DEVBOX_BRIEF_PATH:
    'Inline the spec into the brief; remote pool workers cannot read devbox `/brain/` directories ' +
    '(or pass --pool local / --allow-devbox-brief-paths when the job really runs on this devbox).',
  SYNC_KERNEL_REVIEW_REQUIRES_REASON:
    'AGENTS.md R3-05 defaults kernel jobs to the async post-merge review (--kernel-review alone); drop ' +
    '--sync-kernel-review / "syncKernelReview", or justify it with --sync-kernel-review-reason <text> / ' +
    '"syncKernelReviewReason" (>= 8 chars, e.g. the human approval or release-cut gate).',
  LOCAL_POOL_DISABLED: LOCAL_POOL_DISABLED_FIX_HINT,
  SIGNOFF_ORIGIN_MISSING: SIGNOFF_ORIGIN_FIX_HINT,
  REPEAT_PATCH_TRIPWIRE_TRIGGERED: REPEAT_PATCH_FIX_HINT,
  DAG_PARALLELISM_VIOLATION:
    'Follow each "fix:" line in the message (drop unneeded dependsOn/afterBranches edges, split a Wave 0 contract ' +
    'job or an oversized blocker); for a genuinely unavoidable serial cutover pass --allow-deep-dag "<reason>" / ' +
    'manifest "allowDeepDagReason" (>= 8 chars, names every flagged job id, logged as DAG_PARALLELISM_OVERRIDE).',
  DELIVERABLE_SCHEMA_INVALID:
    'Fix the brief\'s "## Deliverable Check" section: exactly one fenced ```json block with only must_exist / ' +
    'must_not_exist / exit_commands arrays of typed rules (scripts/lib/cutover-manifest-check.mts); exit_commands ' +
    'are argv-only and never re-run worker-gate.sh, tsc --noEmit or a whole-repo test run. Cutover-shaped streams ' +
    '(*-cutover*, *-delete-*, *-retire-*) must carry one; this is never waivable.',
} as const satisfies Record<Exclude<PreflightErrorCode, 'BRIEF_LINT_FAIL'>, string>

/** check-worker-brief.mjs finding ids raised by the Deliverable Check manifest validation. */
const DELIVERABLE_FINDING_IDS: ReadonlySet<string> = new Set([
  'deliverable-schema-invalid',
  'deliverable-check-required',
  'deliverable-exit-cmd-duplicate-gate',
])

/**
 * Preflight-only opt-out: the brief may cite devbox-only paths (the job runs on this devbox). The dispatcher's
 * parser never sees it — kovo-dispatch-validate.mts strips it from the argv it hands back.
 */
export const ALLOW_DEVBOX_BRIEF_PATHS_FLAG = '--allow-devbox-brief-paths'

/** Errors only this preflight decides (the dispatcher's own parse / brief-lint path never re-checks them). */
export const isPreflightOnlyError = (e: PreflightError): boolean =>
  e.code === 'DEVBOX_BRIEF_PATH' || e.code === 'LOCAL_POOL_DISABLED'

/**
 * A devbox-only agent-state path cited inside brief text: a home-anchored `.gemini/` directory (`~`, `$HOME`,
 * `/home/<user>`, `/Users/<user>`, `/root`) or an absolute antigravity `brain/` path.
 * Require a path boundary so a repo-relative path with those directory names still works.
 */
const DEVBOX_PATH_RE = new RegExp(
  String.raw`(?<![\w./~$-])(?:` +
    String.raw`(?:~|\$HOME|\$\{HOME\}|/(?:home|Users)/[^/\s]+|/root)/\.gemini/|` +
    String.raw`(?:/[^/\s]+)*/\.gemini/antigravity-cli/brain/)[^\s\x60"'<>)]*`,
  'g',
)

function devboxPathErrors(job: PreflightJob, text: string): PreflightError[] {
  return text.split('\n').flatMap((line, i) =>
    [...line.matchAll(DEVBOX_PATH_RE)].map(m => ({
      code: 'DEVBOX_BRIEF_PATH' as const,
      field: promptField(job),
      message:
        `${job.stream}: ${job.promptFile} L${i + 1} cites devbox-only path ${JSON.stringify(m[0])} ` +
        'but the job may run on a remote pool worker',
      fixHint: FIX_HINTS.DEVBOX_BRIEF_PATH,
    })),
  )
}

/** parseDispatchArgs manifest flags (`--batch` is the deprecated `--dag` alias). */
const MANIFEST_FLAGS = ['--dag', '--batch'] as const

type ReadOutcome =
  | { readonly ok: true; readonly text: string }
  | { readonly ok: false; readonly error: string }

function errorCode(err: unknown): string {
  if (err instanceof Error) {
    const code: unknown = Reflect.get(err, 'code')
    return typeof code === 'string' ? code : err.message
  }
  return String(err)
}

/** Each brief is read once: the prompt-file checks and the brief lint share the outcome. */
function memoReader(readFile: (path: string) => string): (path: string) => ReadOutcome {
  const seen = new Map<string, ReadOutcome>()
  return path => {
    const hit = seen.get(path)
    if (hit) return hit
    let outcome: ReadOutcome
    try {
      outcome = { ok: true, text: readFile(path) }
    } catch (err) {
      outcome = { ok: false, error: errorCode(err) }
    }
    seen.set(path, outcome)
    return outcome
  }
}

const promptField = (job: { readonly stream: string }): string => `${job.stream}.promptFile`

function unreadable(stream: string, promptFile: string, error: string): PreflightError {
  const message = `${stream}: cannot read prompt file ${promptFile}: ${error}`
  return {
    code: 'PROMPT_FILE_UNREADABLE',
    field: promptField({ stream }),
    message,
    fixHint: FIX_HINTS.PROMPT_FILE_UNREADABLE,
  }
}

function lintErrors(r: BriefLintJobResult): readonly PreflightError[] {
  if (r.status === 'unreadable') return [unreadable(r.stream, r.promptFile, r.error)]
  if (r.status !== 'fail') return []
  return r.findings.map((f): PreflightError => {
    if (DELIVERABLE_FINDING_IDS.has(f.id)) {
      return {
        code: 'DELIVERABLE_SCHEMA_INVALID',
        field: promptField(r),
        message: `${r.stream}: ${r.promptFile} L${f.line} [${f.id}] ${f.matched}`,
        fixHint: FIX_HINTS.DELIVERABLE_SCHEMA_INVALID,
      }
    }
    return {
      code: 'BRIEF_LINT_FAIL',
      field: promptField(r),
      message: `${r.stream}: ${r.promptFile} L${f.line} [${f.id}] ${JSON.stringify(f.matched)} — ${f.rationale}`,
      fixHint:
        `Replace with ${f.replacement}, or pass --allow-raw-security-terms / "allowRawSecurityTerms": true ` +
        'when unavoidable (hardcoded home paths are never allowed).',
    }
  })
}

/** Validate one kovo-dispatch invocation without spawning anything. Non-usage port errors propagate (real bugs). */
export function validateDispatchInvocation(input: DispatchPreflightInput): DispatchPreflightResult {
  const { cwd, env, ports } = input
  const allowDevboxPaths = input.argv.includes(ALLOW_DEVBOX_BRIEF_PATHS_FLAG)
  const argv = input.argv.filter(a => a !== ALLOW_DEVBOX_BRIEF_PATHS_FLAG)
  let opts: PreflightParsedOpts
  try {
    opts = ports.parseArgs(argv, { env, cwd })
  } catch (err) {
    if (!ports.isUsageError(err)) throw err
    const dag = argv.some(a => MANIFEST_FLAGS.some(f => a === f || a.startsWith(`${f}=`)))
    const field = dag ? '--dag' : 'argv'
    const message = err instanceof Error ? err.message : String(err)
    // A parse bounce the dispatcher tags with its own preflight code keeps it (structured, not a generic ARGV_INVALID).
    const tagged = errorCode(err)
    if (
      tagged === 'SYNC_KERNEL_REVIEW_REQUIRES_REASON' ||
      tagged === 'DAG_PARALLELISM_VIOLATION' ||
      tagged === 'SIGNOFF_ORIGIN_MISSING' ||
      tagged === 'REPEAT_PATCH_TRIPWIRE_TRIGGERED'
    ) {
      return { ok: false, errors: [{ code: tagged, field, message, fixHint: FIX_HINTS[tagged] }] }
    }
    const code = dag ? 'DAG_INVALID' : 'ARGV_INVALID'
    return {
      ok: false,
      errors: [{ code, field, message, fixHint: FIX_HINTS[code] }],
    }
  }
  if (opts.help) return { ok: true, summary: { kind: 'help' } }
  // pool `local` (--pool local, KOVO_POOL_OFF=1, CI) against a parked `local`: fail closed before any brief is read.
  if (opts.pool === 'local' && ports.localPoolLocked()) {
    const message = localPoolDisabledMessage('pool local (--pool local / KOVO_POOL_OFF=1 / CI)')
    return {
      ok: false,
      errors: [
        {
          code: 'LOCAL_POOL_DISABLED',
          field: 'argv',
          message,
          fixHint: FIX_HINTS.LOCAL_POOL_DISABLED,
        },
      ],
    }
  }
  const read = memoReader(ports.readFile)
  const errors: PreflightError[] = []
  const lintable: PreflightJob[] = []
  for (const job of opts.jobs) {
    const outcome = read(job.promptFile)
    if (!outcome.ok) errors.push(unreadable(job.stream, job.promptFile, outcome.error))
    else if (!outcome.text.trim()) {
      const message = `${job.stream}: prompt file ${job.promptFile} is empty`
      errors.push({
        code: 'PROMPT_FILE_EMPTY',
        field: promptField(job),
        message,
        fixHint: FIX_HINTS.PROMPT_FILE_EMPTY,
      })
    } else {
      lintable.push(job)
      // Only the brief TEXT is scanned: the --prompt-file path itself may live anywhere on this devbox.
      if (opts.pool !== 'local' && !allowDevboxPaths)
        errors.push(...devboxPathErrors(job, outcome.text))
    }
  }
  const readText = (path: string): string => {
    const outcome = read(path)
    if (outcome.ok) return outcome.text
    throw new Error(outcome.error)
  }
  const lint = ports.lintJobs(lintable, {
    allowAll: opts.allowRawSecurityTerms === true,
    isClaudeJob: job => ports.runModels(job, opts).some(m => !isLocalCliModel(m)),
    readFile: readText,
    leaseOf: dagLeaseOf(opts.dag),
  })
  errors.push(...lint.jobs.flatMap(lintErrors))
  if (errors.length) return { ok: false, errors }
  const briefLint = lint.jobs.flatMap(r =>
    r.status === 'pass' || r.status === 'allowed' ? [{ stream: r.stream, status: r.status }] : [],
  )
  const summary = {
    kind: 'dispatch',
    streams: opts.jobs.map(j => j.stream),
    dagNodes: opts.dag?.length ?? null,
    briefLint,
  } as const
  return { ok: true, summary }
}
