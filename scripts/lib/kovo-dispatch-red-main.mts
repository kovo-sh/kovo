/**
 * The ONE red-main verdict primitive for every repair / dispatch path, plus the auto-repair red-lock deferral.
 *
 * Failure class: a red main (`main-red.lock`), or a main whose base state is unknown, must never start an LLM
 * auto-repair, and a normal bounce must never become a red-main hard stop. Callers used to parse red-main text
 * (a `\bMAIN_RED\b` regex blind to `MAIN_RED_UNKNOWN`, then a token scan over the status line AND summary, which
 * keeps failing test titles: a test titled "... MAIN_RED locked red ..." turned a gate bounce into a red-main stop).
 * `redMainVerdict` reads ONLY structured fields the producers emit: the result `status` (merge-stream's status
 * token is lifted into `status` by kovo-dispatch-results.mjs `mergeOutcome`) and merge-batch's `mainRed` fact
 * (`MAIN_RED_UNKNOWN`, an inconclusive base re-run, is red: unknown = red). It never scans line / summary text
 * (tests/red-main-verdict-single-primitive.test.ts also fails any script that pattern-matches red-main text).
 * `runAutoRepair` also re-checks the lock before every attempt: while it is held the row is returned untouched
 * (still `merge-failed`, so it stays repairable once main is green) and `AUTO_REPAIR_DEFERRED_RED_MAIN` is logged with
 * its real trigger: the held lock, or the local main-alone probe (kovo-dispatch-dag-repair.mts `mainRedOnItsOwn`).
 * A host-dependency gap (pre-enqueue-host-deps.mts `host-deps`) is neither: `recordHostDepsMissing` ledgers it once
 * as HOST_DEPS_MISSING (`merge-queue-daemon.mjs --status` dispatch_rejections) and nothing defers on it.
 *
 * A held lock defers only a bounce main can have caused (`redMainHold`): a branch-local static / trailer / diff-scoped
 * pre-enqueue failure repairs at once while main heals (a 6h lock once parked such branches, then the train gated
 * them only to GATE_FAILED on their own error), a whole-tree check asks the main-alone probe, and a fast-test bounce
 * defers only when the lock's structured `failed_tests` names one of its failing files.
 */

import { recordDispatchRejection } from './dispatch-rejections.mts'
import { mainHealthFromLock } from './main-health-verdict.mts'
import { readRedLock } from './main-red-lock-ownership.mts'
import { type GateVerdict, preEnqueueVerdict } from './merge-gate-phases.mts'
import { MERGE_STATUS } from './merge-status.mts'
import type { PreEnqueueFailReason } from './pre-enqueue-check.mts'
import { HOST_DEPS_REASON } from './pre-enqueue-host-deps.mts'

/** GateVerdict / classifier reason of a red-main stop (kovo-dispatch-results.mjs HARD_STOPS order: first). */
export const RED_MAIN_REASON = 'red-main'
/** Structured statuses that are a red-main block by themselves (merge-stream / merge-batch / merge-train / daemon). */
const RED_MAIN_STATUSES: ReadonlySet<string> = new Set([
  MERGE_STATUS.MAIN_RED,
  MERGE_STATUS.BLOCKED_RED_MAIN,
  MERGE_STATUS.LOCKED_RED,
  'BLOCKED_RED_LOCK',
])

/** The structured fields of a merge result the verdicts read (`line` / `summary` text is never read here). */
interface MergeFields {
  readonly status?: string | null
  /** merge-batch's red-main fact beside a non-red status (merge-batch-main-red.mts MAIN_RED_UNKNOWN). */
  readonly mainRed?: string | null
  readonly preEnqueueReason?: unknown
  /** The failed pre-enqueue check's `failedFiles` (kovo-dispatch-results.mjs `preEnqueueMerge`). */
  readonly preEnqueueFailedFiles?: readonly string[]
}

/** `token`: the structured status or `mainRed` fact that made main red. */
type RedMainVerdict = { readonly red: true; readonly token: string } | { readonly red: false }

/**
 * Whether a merge result says main is red or its base state is unknown: a red-main `status`, else any `mainRed`
 * fact (fail closed: every fact a producer emits is a red / unknown main). Free text is never consulted.
 */
export function redMainVerdict(merge: MergeFields | null | undefined): RedMainVerdict {
  if (merge?.status && RED_MAIN_STATUSES.has(merge.status))
    return { red: true, token: merge.status }
  if (typeof merge?.mainRed === 'string' && merge.mainRed)
    return { red: true, token: merge.mainRed }
  return { red: false }
}

/**
 * Verdict of a merge result that needs no gate-text parsing: the red-main stop first (it wins over every
 * verdict), then a pre-enqueue bounce from its structured `preEnqueueReason`; null for any other bounce.
 */
export function structuredMergeVerdict(merge: MergeFields | null | undefined): GateVerdict | null {
  if (redMainVerdict(merge).red) return { repairable: false, reason: RED_MAIN_REASON }
  return merge?.preEnqueueReason === undefined ? null : preEnqueueVerdict(merge.preEnqueueReason)
}

/**
 * What holds an auto-repair on a red main: `main-red.lock`, the main-alone probe's `red` verdict, or its transient
 * `fault` (unknown = red; main-health-verdict.mts never caches it, so the red-main wait re-probes every poll).
 */
export type RedMainTrigger = 'lock' | 'probe' | 'fault'
const TRIGGER_TEXT: Readonly<Record<RedMainTrigger, string>> = {
  lock: 'main-red.lock held',
  probe:
    'no main-red.lock; the local probe found main failing the whole-tree pre-enqueue check on its own',
  fault:
    'no main-red.lock; the main-alone probe faulted again on a re-probe (unknown = red, never a final verdict)',
}

/**
 * True (and logs AUTO_REPAIR_DEFERRED_RED_MAIN naming its trigger) when an auto-repair attempt must wait for main to
 * go green. `redMainHold` returns the trigger, or false when main is green; a bare `true` is the lock (the
 * historical `mainRedLocked` boolean contract).
 */
export function deferAutoRepairOnRedMain(
  stream: string,
  attempt: number,
  redMainHold: () => RedMainTrigger | boolean,
  say: (line: string) => void,
): boolean {
  const hold = redMainHold()
  if (hold === false) return false
  const trigger: RedMainTrigger = hold === true ? 'lock' : hold
  say(
    `[kovo-dispatch] AUTO_REPAIR_DEFERRED_RED_MAIN job=${stream} attempt=${attempt} trigger=${trigger} ` +
      `(${TRIGGER_TEXT[trigger]}; the row stays repairable once main is green)`,
  )
  return true
}

/**
 * What a held main-red.lock can mean for one pre-enqueue bounce, by its structured reason (exhaustive: a new reason
 * fails the typecheck until it is placed). `own`: a property of the branch's own diff / commits / trailers, which no
 * main state produces. `whole-tree`: checked on the whole merged tree (main alone may fail it; tsc errors in
 * branch-modified files excepted); the main-alone probe (kovo-dispatch-main-alone-probe.mts) must run every one of
 * them, diff-gated ones (the Proof-GT replay) included, or it reports `green` for a check it never ran. `tests`: impacted suites, attributed to main only by the lock's failing tests.
 * `host`: a host fault, never a red main (the main-alone path ledgers / stops it).
 */
type LockScope = 'own' | 'whole-tree' | 'tests' | 'host'
const LOCK_SCOPE: Readonly<Record<PreEnqueueFailReason, LockScope>> = {
  tsc: 'whole-tree',
  static: 'whole-tree',
  unwired: 'whole-tree',
  'fast-test': 'tests',
  'docker-suite': 'tests',
  conflict: 'own',
  'provider-secret': 'own',
  'stale-revert': 'own',
  'parity-pin': 'own',
  'proof-gt-replay': 'whole-tree',
  'cutover-deferral': 'own',
  'prove-flip-not-met': 'own',
  'contract-change': 'own',
  'verdict-flip': 'own',
  'host-deps': 'host',
  'node-runtime': 'host',
}
const scopeOf = (reason: unknown): LockScope | null =>
  typeof reason === 'string' && Object.hasOwn(LOCK_SCOPE, reason)
    ? LOCK_SCOPE[reason as PreEnqueueFailReason]
    : null

/** Whether main ALONE can fail `reason` (the whole merged tree is checked): the main-alone probe decides. */
export function wholeTreePreEnqueueReason(reason: unknown): boolean {
  return scopeOf(reason) === 'whole-tree'
}

/** Whether `reason` is a fault of the host the check ran on: no verdict on the branch, never an LLM repair. */
export function hostFaultPreEnqueueReason(reason: PreEnqueueFailReason): boolean {
  return LOCK_SCOPE[reason] === 'host'
}

/** The main-alone verdict (kovo-dispatch-dag-repair.mts `mainRedOnItsOwn`): red / fault trigger, green, or a host-deps gap. */
type MainAlone = 'probe' | 'fault' | false | typeof HOST_DEPS_REASON
/** One bounce's red-main hold: a deferral trigger, a host-deps stop, or false (repair now). */
export type RedMainHold = RedMainTrigger | false | typeof HOST_DEPS_REASON
export interface RedMainHoldDeps {
  readonly stream: string
  /** `main-red.lock` path (kovo-dispatch-dag.mjs `redLockPath`). */
  readonly lockFile: string
  /** Files the branch changed vs its base; null = unknown (a tsc error is then never called branch-local). */
  readonly branchFiles: () => readonly string[] | null
  /** Main ALONE on the whole-tree check (production: async, main-health-verdict.mts); asked only when needed. */
  readonly mainAlone: () => MainAlone | Promise<MainAlone>
  readonly say: (line: string) => void
}

/** Why a held lock defers this bounce (`main`), repairs it now (`own`), or asks the main-alone probe. */
type LockedBounce =
  | { readonly kind: 'main'; readonly why: string }
  | { readonly kind: 'own'; readonly why: string }
  | { readonly kind: 'probe' }

/** Files a log line names (display only: the attribution itself always reads the FULL lists, QA 53303ca53). */
const WHY_FILES_SHOWN = 12
const listed = (files: readonly string[]): string =>
  files.length > WHY_FILES_SHOWN
    ? `${files.slice(0, WHY_FILES_SHOWN).join(',')} (+${files.length - WHY_FILES_SHOWN} more)`
    : files.join(',')

/**
 * Attribution of one bounce under a held lock. Reads the UNtruncated `preEnqueueFailedFiles` and lock `failed_tests`:
 * a main-caused failing file at any index defers (only the `why` text is shortened, by `listed`).
 */
function attributeLockedBounce(
  merge: MergeFields | null | undefined,
  lockTests: readonly string[],
  branchFiles: () => readonly string[] | null,
): LockedBounce {
  const reason = merge?.preEnqueueReason
  const failed = merge?.preEnqueueFailedFiles ?? []
  const scope = scopeOf(reason)
  switch (scope) {
    case null: // a merge-gate bounce (or an off-contract reason): the train's own MAIN_RED attribution holds
      return { kind: 'main', why: `no pre-enqueue attribution (reason=${String(reason ?? '-')})` }
    case 'host':
      return { kind: 'probe' }
    case 'own':
      return {
        kind: 'own',
        why: `${String(reason)} is a property of the branch's own diff / commits`,
      }
    case 'whole-tree': {
      const files = reason === 'tsc' ? new Set(branchFiles() ?? []) : new Set<string>()
      const own = failed.filter(f => files.has(f))
      return own.length
        ? { kind: 'own', why: `tsc errors in branch-modified ${listed(own)}` }
        : { kind: 'probe' }
    }
    case 'tests': {
      if (!lockTests.length) return { kind: 'main', why: 'the lock names no failing tests' }
      if (!failed.length) return { kind: 'main', why: 'the bounce names no failing test files' }
      const named = new Set(lockTests)
      const onMain = failed.filter(f => named.has(f))
      return onMain.length
        ? { kind: 'main', why: `failing ${listed(onMain)} named in main-red.lock` }
        : { kind: 'own', why: `failing ${listed(failed)} not named in main-red.lock` }
    }
    default:
      return assertNever(scope)
  }
}

function assertNever(x: never): never {
  throw new Error(`kovo-dispatch-red-main: unplaced lock scope ${JSON.stringify(x)}`)
}

/** The held lock's text; null = no lock. A lock that exists but cannot be read names no failing tests (logged). */
function lockText(deps: RedMainHoldDeps): string | null {
  try {
    return readRedLock(deps.lockFile)?.text ?? null
  } catch (err) {
    deps.say(
      `[kovo-dispatch] RED_LOCK_UNREADABLE job=${deps.stream} lock=${deps.lockFile} ` +
        `(${(err as NodeJS.ErrnoException).code ?? String(err)}; held, naming no failing tests)`,
    )
    return ''
  }
}

/**
 * The red-main hold of one bounce about to be auto-repaired (runAutoRepair `mainRedLocked`): `'lock'` / `'probe'`
 * defer it, `HOST_DEPS_REASON` stops it, false repairs it now. No lock: the main-alone probe decides. A held lock
 * defers only a bounce main can have caused (`attributeLockedBounce`); a branch-local one logs
 * AUTO_REPAIR_RED_LOCK_BRANCH_LOCAL and repairs while main heals. An unreadable lock names no failing tests.
 * The lock's failing tests are the main-health `red` verdict's FULL list (main-health-verdict.mts `mainHealthFromLock`).
 * Synchronous whenever the lock decides; a Promise only when it asks an async `mainAlone`.
 */
export function redMainHold(
  merge: MergeFields | null | undefined,
  deps: RedMainHoldDeps,
): RedMainHold | Promise<RedMainHold> {
  const text = lockText(deps)
  if (text === null) return deps.mainAlone()
  const a = attributeLockedBounce(merge, mainHealthFromLock(text).failedTests, deps.branchFiles)
  if (a.kind === 'main') return 'lock'
  const branchLocal = (why: string): false => {
    deps.say(
      `[kovo-dispatch] AUTO_REPAIR_RED_LOCK_BRANCH_LOCAL job=${deps.stream} ` +
        `reason=${String(merge?.preEnqueueReason)} (main-red.lock held, not deferred: ${why})`,
    )
    return false
  }
  if (a.kind === 'own') return branchLocal(a.why)
  const settle = (hold: MainAlone): RedMainHold =>
    hold !== false ? hold : branchLocal('main alone passes the whole-tree pre-enqueue check')
  const alone = deps.mainAlone()
  return alone instanceof Promise ? alone.then(settle) : settle(alone)
}

/** Ledger reason of a host-dependency gap (a host fault: never a red main, never a deferral). */
export const HOST_DEPS_MISSING = 'HOST_DEPS_MISSING'

/**
 * Log and ledger one HOST_DEPS_MISSING line for `stream` (`detail`: the PRE_ENQUEUE_HOST_DEPS_MISSING lines). The
 * record lands in `<state>/dispatch-rejections.jsonl`, which `merge-queue-daemon.mjs --status` reports.
 */
export function recordHostDepsMissing(
  stream: string,
  detail: string,
  deps: { readonly env: NodeJS.ProcessEnv; readonly say: (line: string) => void },
): void {
  deps.say(
    `[kovo-dispatch] ${HOST_DEPS_MISSING} job=${stream} (a host fault, not a red main: no deferral)\n${detail}`,
  )
  recordDispatchRejection(
    {
      reason: HOST_DEPS_MISSING,
      streams: [stream],
      promptFiles: [],
      ruleIds: [],
      message: detail,
      argv: [],
      preflight: null,
    },
    {
      env: deps.env,
      cwd: process.cwd(),
      stderr: { write: (s: string) => deps.say(s.trimEnd()) },
      now: () => new Date(),
    },
  )
}
