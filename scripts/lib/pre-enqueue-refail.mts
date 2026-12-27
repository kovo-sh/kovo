/**
 * Re-enqueue refail check (SPLIT-COST a): a branch whose last merge gate ended GATE_FAILED re-enters the train at a
 * NEW head only after the exact test files that failed in that gate pass on the new head (merged with current main).
 *
 * The failing files are recorded at failure time as the failure record's required `failedTests` field
 * (merge-train-settlement.mts `failureRecord`, read off the gate log by `gateLogFailedTests`: the runner's per-file FAIL
 * verdict rows, `FLAKE_RETRY_FAIL:` included). The enqueue path (`preEnqueueCheckCli`) runs them as a pinned list on
 * the same placed pre-enqueue runner before its impacted-suite check; a failure refuses the enqueue
 * (`ENQUEUE_REFUSED_REFAIL`, ledgered in the `--status` dispatch-rejection ledger). An inconclusive run (infra fault,
 * deferred) admits: the merge gate decides. The SAME head is the same-head refusal's case
 * (merge-train-head-refusal.mts); `--skip-check` skips both.
 */
import { existsSync, readFileSync } from 'node:fs'
import { appendDispatchRejection } from './dispatch-rejection-ledger.mts'
import { gateFailFile } from './merge-train-red-lock.mts'
import { resolveStateDir } from './post-merge-review-ledger.mts'

export const ENQUEUE_REFUSED_REFAIL = 'ENQUEUE_REFUSED_REFAIL'

/**
 * Sorted unique test files a gate log names on the runner's FAIL verdict rows, minus `baseRed`: the failing tests
 * merge-batch's settle step classed red on main (MainRedVerdict.tests, carried on the GATE_FAILED row). Main's own
 * failures never refuse a branch; a failure of its own still does. [] when there is no readable log.
 */
export function gateLogFailedTests(logPath: string | null, baseRed: readonly string[]): string[] {
  if (!logPath || !existsSync(logPath)) return []
  const red = new Set(baseRed)
  const files = new Set<string>()
  for (const line of readFileSync(logPath, 'utf8').split('\n')) {
    const file = gateFailFile(line)
    if (file && !red.has(file)) files.add(file)
  }
  return [...files].sort()
}

/** The queue-entry fields the plan reads (merge-train-queue.mjs ticket; `failure` is its failure record). */
export interface RefailTicketView {
  readonly state: string
  readonly failure?: unknown
}

export type RefailPlan =
  | { readonly kind: 'none' }
  | { readonly kind: 'rerun'; readonly failedSha: string; readonly tests: readonly string[] }

const NONE: RefailPlan = Object.freeze({ kind: 'none' })
const isObj = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null

/** Which tests a new head `sha` must pass first: the last GATE_FAILED record of another head names them. Pure. */
export function refailPlan(ticket: RefailTicketView | null, sha: string): RefailPlan {
  if (!ticket || ticket.state === 'landed' || !isObj(ticket.failure)) return NONE
  const { status, sha: failedSha, failedTests } = ticket.failure
  if (status !== 'GATE_FAILED' || typeof failedSha !== 'string' || failedSha === sha) return NONE
  // A record written before `failedTests` existed names no file: the gate decides again.
  if (!Array.isArray(failedTests)) return NONE
  const tests = failedTests.filter((f): f is string => typeof f === 'string')
  return tests.length ? { kind: 'rerun', failedSha, tests } : NONE
}

/** The verdict shape the refail run reads (a PreEnqueueResult of the pinned pre-enqueue check). */
export type RefailCheckResult =
  | { readonly ok: true; readonly skipped?: string }
  | { readonly ok: false; readonly reason: string; readonly failedFiles: readonly string[] }

export interface RefailInput {
  readonly branch: string
  readonly sha: string
  readonly stream: string
  readonly ticket: RefailTicketView | null
}

export interface RefailDeps<R extends RefailCheckResult> {
  /** Is `file` present in the head being enqueued? (a test the fix deleted cannot fail again) */
  readonly exists: (file: string) => boolean
  /** The pinned pre-enqueue check of exactly `tests` on the head merged with current main. */
  readonly runCheck: (tests: readonly string[]) => R
  /** Human line for one check verdict (`formatPreEnqueueLine`). */
  readonly describe: (r: R) => string
  readonly say: (line: string) => void
  readonly env: Record<string, string | undefined>
}

/** Admitted (null) or the refusal line, after the pinned re-run of the last gate's failing tests (module doc). */
export function preEnqueueRefail<R extends RefailCheckResult>(
  input: RefailInput,
  deps: RefailDeps<R>,
): { readonly line: string; readonly result: Extract<R, { ok: false }> } | null {
  const plan = refailPlan(input.ticket, input.sha)
  if (plan.kind === 'none') return null
  const at = `branch=${input.branch} sha=${input.sha.slice(0, 12)} failed_sha=${plan.failedSha.slice(0, 12)}`
  const tests = plan.tests.filter(deps.exists)
  const gone = plan.tests.filter(f => !tests.includes(f))
  if (gone.length) deps.say(`PRE_ENQUEUE_REFAIL ${at} dropped_absent=${gone.join(',')}`)
  if (!tests.length) return null
  deps.say(`PRE_ENQUEUE_REFAIL ${at} tests=${tests.join(',')}`)
  const r = deps.runCheck(tests)
  deps.say(`PRE_ENQUEUE_REFAIL ${deps.describe(r)}`)
  const verdict: RefailCheckResult = r
  if (verdict.ok) return null
  const still = verdict.failedFiles.filter(f => tests.includes(f))
  const failing = still.length ? still : verdict.failedFiles
  const message =
    `head ${input.sha.slice(0, 12)} still fails its last merge gate's tests (${verdict.reason}: ` +
    `${failing.join(', ') || 'no file named'}); fix them before re-enqueueing`
  const line = `${ENQUEUE_REFUSED_REFAIL} ${at} reason=${verdict.reason} tests=${failing.join(',')} "${message}"`
  const rec = {
    ts: new Date().toISOString(),
    stream: input.stream,
    streams: [input.stream],
    reason: ENQUEUE_REFUSED_REFAIL,
    message,
    branch: input.branch,
    sha: input.sha,
    failedSha: plan.failedSha,
    tests: failing,
    pid: process.pid,
  }
  const dir = resolveStateDir(deps.env as NodeJS.ProcessEnv)
  const code = appendDispatchRejection(dir, rec)
  if (code !== null)
    deps.say(`${ENQUEUE_REFUSED_REFAIL}_LEDGER_WRITE_FAILED dir=${dir} error=${code}`)
  return { line, result: r as Extract<R, { ok: false }> }
}
