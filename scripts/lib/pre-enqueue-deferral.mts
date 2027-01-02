/**
 * Pre-enqueue results that carry no verdict: a plain skip, and an infra-inconclusive skip deferred to the merge
 * gate (which runs every check on the merged tree). `preEnqueueDeferral` is the one reader of the deferral tag.
 *
 * Every verdict-bearing check of an enqueue (job-done `preEnqueueCheckJob`, `merge-train-queue.mjs enqueue`) ledgers its
 * head's FINAL outcome (a first-try FAIL whose isolated flake retry recovered is a pass: `recordFlakeRecoveredPass`)
 * as one typed row per branch + head, `<queue dir>/pre-enqueue-verdicts/<branch>@<sha>.json` (latest only, atomic
 * rename; a read is one O(1) file, never a scan of history). Each row records the train main it was computed against
 * (`trainMainAnchor`). The queue's ONE admission point (`enqueueBranch`) reads it back through `preEnqueueStanding`:
 *   - a head whose standing verdict is a FAIL against the CURRENT train main is refused
 *     (`ENQUEUE_REFUSED_PRE_ENQUEUE_FAIL`), whichever producer enqueues it (remerge, orphan repair, discovery,
 *     `--skip-check`); a new head re-checks, and a main move re-arms the same head (`PRE_ENQUEUE_FAIL_REARMED`);
 *   - otherwise the ticket carries the typed `PreEnqueueFact` of its head's latest check (`preEnqueue` on the queue
 *     entry, shown by `--status`): an `unverified` ticket (the check reached no verdict) gates solo unless its check
 *     never ran for want of a node (`checkNeverRan`: such tickets share batches of their own), and a
 *     speculative candidate stacks on it like on any head (merge-train-speculative.mts). A `containers_left` ticket (only
 *     its container suites gave way to a landing's, all else passed) groups like a `verified` one and is not re-checked:
 *     the landing check of any group runs the group's container suites. It is no pass: it stands in for no gate;
 *   - a torn / malformed row (read, then failed to parse) is logged once (`PRE_ENQUEUE_VERDICT_UNREADABLE`, ledgered
 *     for `--status`) and replaced by an `inconclusive` row: that key re-checks (gates solo), never a pass, and no
 *     other key is blocked;
 *   - a row that could not be READ (EACCES, EMFILE, EIO, ...) is no fact about the head: the ledger is left untouched
 *     (a standing FAIL survives) and the head is not admitted (`ENQUEUE_REFUSED_PRE_ENQUEUE_UNREADABLE`, logged with
 *     the error): a re-enqueue re-reads it.
 * Beside the row, the branch's one open failure record (pre-enqueue-open-failures.mts) keeps the test files of its last
 * failed check until a check passes: the branch's next self-check and pre-enqueue check always run them. A second one says
 * that a container suite of it failed in a check. A branch with a failure on record lands alone until its containers have
 * passed once: while that record stands, or after a gate failure of an earlier head (`afterGateFailure`), a
 * `containers_left` head is admitted as `unverified`.
 * Rows of the retired append-only `pre-enqueue-verdicts.jsonl` carried no main: they are not read (their heads
 * re-check).
 */
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs'
import { hostname } from 'node:os'
import { dirname, join } from 'node:path'
import { parseBootIdentity, type BootIdentity } from './boot-safe-lock.mts'
import { appendDispatchRejection } from './dispatch-rejection-ledger.mts'
import { containerFailureStands } from './gate-failure-history.mts'
import { redact } from './log-redact.mts'
import { mainConflictMessage } from './merge-conflict-message.mts'
import type { InfraFault } from './merge-infra-verdict.mts'
import { assertNever } from './merge-infra-verdict.mts'
import type { PreEnqueueResult } from './pre-enqueue-check.mts'
import { clearOpenCheckFailure, writeOpenCheckFailure } from './pre-enqueue-open-failures.mts'
import { ownFailedTests } from './pre-enqueue-own-failures.mts'

const INCONCLUSIVE_SKIP = 'infra-inconclusive:'

export const skippedResult = (why: string, elapsedMs = 0): PreEnqueueResult => ({
  ok: true,
  skipped: why,
  tsc: 'skipped',
  elapsedMs,
  selected: 0,
  deferredBuild: 0,
  selection: why,
})

/** A skipped advisory check carries no test attestation. The merge train runs the full gate. */
export function deferredResult(
  fault: InfraFault,
  detail: string,
  elapsedMs: number,
): PreEnqueueResult {
  return skippedResult(
    `${INCONCLUSIVE_SKIP}${fault} ${detail.replace(/\s+/g, ' ').trim()}`,
    elapsedMs,
  )
}

/**
 * A check whose every part passed but the container suites, which gave way to a landing's (pre-enqueue-docker-suites.mts).
 * It is a deferral to every reader of one; only its verdict row and ticket fact tell it apart, by `left`.
 */
export function containersLeftResult(
  detail: string,
  elapsedMs: number,
  testedMain: string | undefined,
): PreEnqueueResult {
  const why = `${INCONCLUSIVE_SKIP}containers_left ${detail.replace(/\s+/g, ' ').trim()}`
  return {
    ...{ ok: true, skipped: why, tsc: 'skipped', left: 'containers' },
    ...{ elapsedMs, selected: 0, deferredBuild: 0, selection: why },
    ...(testedMain === undefined ? {} : { testedMain }),
  }
}

/**
 * The `<fault> <detail>` of a check that reached no verdict (deferred to the merge gate), else null. A head-bound
 * R3-05 overlap folds it into a typed merge-train deferral that keeps the review attestation, never a throw.
 */
export function preEnqueueDeferral(r: PreEnqueueResult): string | null {
  return r.ok && r.skipped?.startsWith(INCONCLUSIVE_SKIP)
    ? r.skipped.slice(INCONCLUSIVE_SKIP.length)
    : null
}

/** One check's verdict on one branch head (a ledger row). */
export type PreEnqueueVerdict =
  | { readonly kind: 'passed' }
  /** `failedFiles`: the check's failing files (`PreEnqueueFailure.failedFiles`; a recovered flake must match them). */
  | {
      readonly kind: 'failed'
      readonly reason: string
      readonly failedFiles: readonly string[]
      /** The check's `log=` field, when it keeps its full output (`PreEnqueueFailure.log`). */
      readonly log?: string
      /** The first error, secrets masked: the check's own, or the fuller one of its isolated retry. Absent on old rows. */
      readonly firstError?: string
      /** The check's output tail (`PreEnqueueFailure.detail`), secrets masked. Absent on old rows. */
      readonly detail?: string
    }
  | { readonly kind: 'inconclusive'; readonly diagnostic: string }
  /** Every part passed but the container suites, which gave way to a landing's. */
  | { readonly kind: 'containers_left'; readonly diagnostic: string }

/** A failed check's facts, as the repair brief of a refused head lists them (merge-train-orphan-brief.mts). */
export type PreEnqueueFailedVerdict = Extract<PreEnqueueVerdict, { kind: 'failed' }>

/** The pre-enqueue fact a queue ticket carries (`preEnqueue`): its head's latest check. */
export type PreEnqueueFact =
  /** The check passed: it orders and groups tickets, and may stand in for a gate (merge-train-force-land.mts). */
  | { readonly kind: 'verified' }
  /** The check reached no verdict (deferred to the merge gate): the ticket gates solo. */
  | { readonly kind: 'unverified'; readonly diagnostic: string }
  /**
   * Only the check's container suites are missing: they gave way to a landing's, and every other part passed. The ticket
   * groups, leads and rides like a `verified` one, and is not re-checked; it never stands in for a gate or a passed check.
   */
  | { readonly kind: 'containers_left'; readonly diagnostic: string }
  /** No check recorded for this head (`--skip-check`, a disabled check, discovery, a ticket written before). */
  | { readonly kind: 'unchecked' }
  /**
   * An `unverified` ticket whose check re-runs in the background (merge-train-unverified-recheck.mts), owned by the
   * live process `pid`: it never leads a claim, so verified tickets behind it batch. Its outcome replaces the fact;
   * a dead owner reverts it to `unverified` (`diagnostic`: the fact it was re-checked from). `owner`: `pid`'s boot
   * identity (boot-safe-lock.mts), so a PID reused after a crash never keeps it pending; null on a legacy fact
   * (judged by the bare PID probe).
   */
  | {
      readonly kind: 'recheck_pending'
      readonly since: string
      readonly pid: number
      readonly owner: BootIdentity | null
      readonly diagnostic: string
    }

/** `enqueueBranch`'s admission of one branch head. */
export type PreEnqueueStanding =
  | { readonly kind: 'admitted'; readonly fact: PreEnqueueFact }
  /**
   * `cause`: `failed` = a standing FAIL against the current main (a verdict); `unreadable` = the verdict row could not
   * be read (an I/O fault, no verdict: not admitted yet, never a reason to eject an already-queued ticket).
   */
  | { readonly kind: 'refused'; readonly cause: 'failed' | 'unreadable'; readonly line: string }

/** The train's main when a verdict was ledgered / read (`trainMainAnchor`). */
type MainAnchor =
  | { readonly kind: 'main'; readonly sha: string }
  /** No train checkout resolves `refs/heads/main` (a ledger dir outside any train checkout). */
  | { readonly kind: 'unresolved' }

/** One ledger row: the latest standing verdict of `branch` @ `sha`, computed against `main`. */
interface LedgerRow {
  readonly at: string
  readonly branch: string
  readonly sha: string
  readonly main: MainAnchor
  readonly verdict: PreEnqueueVerdict
  /** When the check was asked for, before any wait for a machine; null = the writer named no time (an older row). */
  readonly askedAt: string | null
}

/** A key's ledger row as read: absent, a row, torn (read but unparseable: logged once, the key re-checks), or a
 * read error (the file could not be read: no fact about the head, the ledger is left untouched). */
type LedgerRead =
  | { readonly kind: 'absent' }
  | { readonly kind: 'row'; readonly row: LedgerRow }
  | { readonly kind: 'torn'; readonly file: string; readonly error: string }
  | { readonly kind: 'read-error'; readonly file: string; readonly error: string }

/** Ledger dir under the queue dir: one `<branch>@<sha>.json` row per head (latest only; read cost O(1) per key). */
const PRE_ENQUEUE_VERDICTS_DIR = 'pre-enqueue-verdicts'
const SHA_RE = /^[0-9a-f]{40}$/
const UNREADABLE_LINE = 'PRE_ENQUEUE_VERDICT_UNREADABLE'
/** Head of the refusal line a FAIL leaves as its ticket's reason (`preEnqueueStanding`, `refusedHeadVerdict`). */
const FAIL_REFUSAL = 'ENQUEUE_REFUSED_PRE_ENQUEUE_FAIL'
const READ_ERROR_REFUSAL = 'ENQUEUE_REFUSED_PRE_ENQUEUE_UNREADABLE'

/** The verdict a result carries; null for a plain skip (`disabled`, `no-changes`, `no-branch`): no check ran. */
export function preEnqueueVerdictOf(r: PreEnqueueResult): PreEnqueueVerdict | null {
  if (!r.ok) {
    const { reason, failedFiles, log } = r
    const [firstError, detail] = [redact(r.firstError), redact(r.detail)]
    return {
      kind: 'failed',
      reason,
      failedFiles,
      ...(log ? { log } : {}),
      firstError,
      detail,
    }
  }
  const diagnostic = preEnqueueDeferral(r)
  if (diagnostic !== null)
    return { kind: 'left' in r ? 'containers_left' : 'inconclusive', diagnostic }
  return r.skipped ? null : { kind: 'passed' }
}

const rowPath = (queueDir: string, branch: string, sha: string) =>
  join(queueDir, PRE_ENQUEUE_VERDICTS_DIR, `${encodeURIComponent(branch)}@${sha}.json`)

/** `refs/heads/main` of the checkout at `cwd`, or null (no checkout / no main). */
function mainOf(cwd: string): string | null {
  if (!existsSync(cwd)) return null
  const { GIT_DIR: _dir, GIT_WORK_TREE: _tree, ...env } = process.env // discover from `cwd`, never an inherited repo
  const r = spawnSync(
    'git',
    ['-C', cwd, 'rev-parse', '--verify', '--quiet', 'refs/heads/main^{commit}'],
    {
      encoding: 'utf8',
      env,
    },
  )
  const out = (r.stdout ?? '').trim()
  return r.status === 0 && SHA_RE.test(out) ? out : null
}

/** The `repo` of `<queueDir>/merge-train-host.json` when it names THIS host (merge-train-host.mts), else null. */
function thisHostTrainRepo(queueDir: string): string | null {
  const file = join(queueDir, 'merge-train-host.json')
  if (!existsSync(file)) return null
  let rec: { host?: unknown; repo?: unknown }
  try {
    rec = JSON.parse(readFileSync(file, 'utf8'))
  } catch (err) {
    // A malformed record: the queue CLI refuses on it (merge-train-host.mts); here the anchor names no train repo.
    process.stderr.write(
      `merge-train-queue: PRE_ENQUEUE_MAIN_ANCHOR record=${file} error=${(err as Error).message}\n`,
    )
    return null
  }
  return rec?.host === hostname() && typeof rec.repo === 'string' ? rec.repo : null
}

/**
 * The main the queue at `queueDir` trains: `refs/heads/main` of the train checkout this host's train record names,
 * else of the checkout holding `queueDir` (a state root inside the checkout), else `unresolved`. Writers and readers
 * of the ledger resolve it the same way, so a FAIL refuses exactly while this main is unchanged.
 */
function trainMainAnchor(queueDir: string): MainAnchor {
  const repo = thisHostTrainRepo(queueDir)
  const sha = (repo === null ? null : mainOf(repo)) ?? mainOf(queueDir)
  return sha === null ? { kind: 'unresolved' } : { kind: 'main', sha }
}

const sameMain = (a: MainAnchor, b: MainAnchor): boolean =>
  a.kind === 'main' ? b.kind === 'main' && a.sha === b.sha : b.kind === 'unresolved'

function parseVerdict(v: unknown): PreEnqueueVerdict {
  const o = (v ?? {}) as {
    kind?: unknown
    reason?: unknown
    failedFiles?: unknown
    log?: unknown
    firstError?: unknown
    detail?: unknown
    diagnostic?: unknown
  }
  if (o.kind === 'passed') return { kind: 'passed' }
  const files = o.failedFiles
  const isFiles = Array.isArray(files) && files.every(f => typeof f === 'string')
  if (o.kind === 'failed' && typeof o.reason === 'string' && isFiles)
    return {
      ...{ kind: 'failed', reason: o.reason, failedFiles: files as string[] },
      ...(typeof o.log === 'string' ? { log: o.log } : {}),
      ...(typeof o.firstError === 'string' ? { firstError: o.firstError } : {}),
      ...(typeof o.detail === 'string' ? { detail: o.detail } : {}),
    }
  if (
    (o.kind === 'inconclusive' || o.kind === 'containers_left') &&
    typeof o.diagnostic === 'string'
  )
    return { kind: o.kind, diagnostic: o.diagnostic }
  throw new Error(`malformed verdict ${JSON.stringify(v)}`)
}

function parseMain(v: unknown): MainAnchor {
  const o = (v ?? {}) as { kind?: unknown; sha?: unknown }
  if (o.kind === 'unresolved') return { kind: 'unresolved' }
  if (o.kind === 'main' && typeof o.sha === 'string' && SHA_RE.test(o.sha))
    return { kind: 'main', sha: o.sha }
  throw new Error(`malformed main ${JSON.stringify(v)}`)
}

function readRow(queueDir: string, branch: string, sha: string): LedgerRead {
  const file = rowPath(queueDir, branch, sha)
  let text: string
  try {
    text = readFileSync(file, 'utf8')
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return { kind: 'absent' }
    return { kind: 'read-error', file, error: (err as Error).message }
  }
  try {
    const o = JSON.parse(text) as { at?: unknown; branch?: unknown; sha?: unknown }
    if (o.branch !== branch || o.sha !== sha) throw new Error('row names another branch / head')
    const row = o as { main?: unknown; verdict?: unknown; askedAt?: unknown }
    return {
      kind: 'row',
      row: {
        at: String(o.at),
        branch,
        sha,
        main: parseMain(row.main),
        verdict: parseVerdict(row.verdict),
        askedAt: typeof row.askedAt === 'string' ? row.askedAt : null,
      },
    }
  } catch (err) {
    return { kind: 'torn', file, error: (err as Error).message }
  }
}

const readErrorText = (
  head: { readonly branch: string; readonly sha: string },
  bad: { readonly file: string; readonly error: string },
) =>
  `branch=${head.branch} sha=${head.sha.slice(0, 12)} file=${bad.file} error=${JSON.stringify(bad.error)}`

/** Atomic replace of a key's row (write a sibling, rename over): a reader never sees a torn row from this writer. */
function writeRow(queueDir: string, row: LedgerRow): void {
  const file = rowPath(queueDir, row.branch, row.sha)
  mkdirSync(dirname(file), { recursive: true })
  const tmp = `${file}.${process.pid}.${Date.now()}.tmp`
  writeFileSync(tmp, `${JSON.stringify(row)}\n`)
  renameSync(tmp, file)
}

/**
 * The main a result's verdict is anchored to: the main the check merged with (`testedMain`), never the train main
 * read at write time (main may move while the check runs: that FAIL must re-arm on the next read). A result naming
 * no tested main (a skip / deferral raised before the check resolved the refs) carries no fact about any main: it is
 * anchored to the train main at write time.
 */
function verdictAnchor(queueDir: string, r: PreEnqueueResult): MainAnchor {
  const tested = r.testedMain
  if (tested === undefined) return trainMainAnchor(queueDir)
  if (!SHA_RE.test(tested))
    throw new Error(`pre-enqueue verdict: tested main ${tested} is not a 40-hex sha`)
  return { kind: 'main', sha: tested }
}

/**
 * Ledger `verdict` on `branch` @ `sha` against `main` (the main the check tested). A re-check without a whole
 * verdict (`inconclusive`, `containers_left`) never clears a FAIL computed against the SAME main (the FAIL stands); any other verdict replaces the key's row.
 */
function ledgerVerdict(
  queueDir: string,
  head: { readonly branch: string; readonly sha: string | null },
  verdict: PreEnqueueVerdict,
  main: MainAnchor,
  askedAt: string | null,
  now: () => Date,
): void {
  const { branch, sha } = head
  if (sha === null || !SHA_RE.test(sha))
    throw new Error(`pre-enqueue verdict: ${branch} needs a 40-hex sha, got ${sha}`)
  if (verdict.kind === 'inconclusive' || verdict.kind === 'containers_left') {
    const cur = readRow(queueDir, branch, sha)
    if (cur.kind === 'read-error') {
      // The standing row is unknown (it may be a FAIL): an inconclusive check never overwrites it blind.
      const at = readErrorText({ branch, sha }, cur)
      process.stderr.write(
        `merge-train-queue: PRE_ENQUEUE_VERDICT_NOT_LEDGERED ${at} (row left untouched)\n`,
      )
      return
    }
    if (cur.kind === 'row' && cur.row.verdict.kind === 'failed' && sameMain(cur.row.main, main))
      return
  }
  writeRow(queueDir, { at: now().toISOString(), branch, sha, main, verdict, askedAt })
}

/** Move the branch's open failure records along with a check's verdict (pre-enqueue-open-failures.mts module doc). */
function settleOpenFailure(
  queueDir: string,
  head: { readonly branch: string; readonly sha: string },
  verdict: PreEnqueueVerdict,
  anchor: MainAnchor,
  at: string,
): void {
  switch (verdict.kind) {
    case 'passed':
      clearOpenCheckFailure(queueDir, 'tests', head.branch)
      return clearOpenCheckFailure(queueDir, 'containers', head.branch)
    case 'inconclusive':
    case 'containers_left': // the failure may be a container suite's
      return
    case 'failed': {
      const failedTests = ownFailedTests(queueDir, verdict)
      const main = anchor.kind === 'main' ? anchor.sha : null
      const { branch, sha } = head
      if (failedTests.length > 0)
        writeOpenCheckFailure(queueDir, 'tests', { at, branch, sha, main, failedTests })
      if (verdict.reason === 'docker-suite') {
        const suites = { at, branch, sha, main, failedTests: verdict.failedFiles }
        writeOpenCheckFailure(queueDir, 'containers', suites)
      }
      return
    }
    default:
      return assertNever(verdict)
  }
}

/** Ledger `result`'s final verdict on `branch` @ `sha` in the queue dir (a plain skip records nothing). */
export function recordPreEnqueueVerdict(
  queueDir: string,
  /**
   * `sha`: the checked head; an unresolved head (null) throws: a verdict is never ledgered on a guessed head.
   * `askedAt`: when an enqueue asked for the check; absent for a check no enqueue waits on (a recheck of a queued head).
   */
  row: {
    readonly branch: string
    readonly sha: string | null
    readonly result: PreEnqueueResult
    readonly askedAt?: string
  },
  now: () => Date = () => new Date(),
): void {
  const verdict = preEnqueueVerdictOf(row.result)
  if (verdict === null) return
  const { branch, sha } = row
  const anchor = verdictAnchor(queueDir, row.result)
  ledgerVerdict(queueDir, { branch, sha }, verdict, anchor, row.askedAt ?? null, now)
  if (sha !== null)
    settleOpenFailure(queueDir, { branch, sha }, verdict, anchor, now().toISOString())
}

/** `recordFlakeRecheckOutcome`'s outcome: the final verdict was ledgered, or the head keeps its row (`why`). */
export type FlakePassLedger =
  | { readonly kind: 'ledgered' }
  | { readonly kind: 'not-ledgered'; readonly why: string }

/**
 * The final outcome of a first-try `fast-test` FAIL's $0 flake recheck (kovo-dispatch-auto-merge.mts) replaces the
 * first-try FAIL row:
 *  - `passed`: the isolated retry RECOVERED, so the train admits the head job-done enqueues (`mergePending`);
 *  - `inconclusive` (DEVEX-FRICTION-FIX b): every failing file was a pure wall-cap timeout under measured host load
 *    (`load-flake`): no code verdict, so the head is deferred to the merge gate (an `unverified` ticket gates solo
 *    and the merge gate runs every check) instead of spending an AUTO_REPAIR session.
 * Only a row the FULL check ledgered on completion qualifies: a `fast-test` FAIL whose failing files are exactly the
 * recheck's `files`. The outcome stays anchored to that row's tested main (the main the recheck re-examined), never
 * the live train main: a main move during the minutes-long recheck never discards it (admission re-reads the row). Anything else (no row: the full check crashed or never ran; a
 * row naming other failures; an unreadable row) leaves the ledger untouched: the head never gains a verdict it was
 * not checked to.
 */
export function recordFlakeRecheckOutcome(
  queueDir: string,
  head: { readonly branch: string; readonly sha: string },
  recheck: { readonly files: readonly string[] },
  final: Extract<PreEnqueueVerdict, { kind: 'passed' | 'inconclusive' }>,
  now: () => Date = () => new Date(),
): FlakePassLedger {
  const cur = recheckedFail(queueDir, head, recheck.files)
  if (cur.kind === 'not-ledgered') return cur
  // Written directly: ledgerVerdict never lets an inconclusive check overwrite a same-main FAIL blind; this one
  // replaces exactly the FAIL it re-examined.
  writeRow(queueDir, { ...cur.row, at: now().toISOString(), verdict: final })
  // Either outcome withdraws the FAIL the record was written from. That check never came to its container suites, so a
  // record of their failure stays.
  clearOpenCheckFailure(queueDir, 'tests', head.branch)
  return { kind: 'ledgered' }
}

/**
 * A flake recheck that failed again: the FAIL row it re-examined stands and takes the retry's first error, which names
 * the assertion's values where the full check's report has one clipped line.
 */
export function recordFlakeRecheckError(
  queueDir: string,
  head: { readonly branch: string; readonly sha: string },
  recheck: { readonly files: readonly string[]; readonly firstError: string },
): FlakePassLedger {
  const cur = recheckedFail(queueDir, head, recheck.files)
  if (cur.kind === 'not-ledgered') return cur
  const verdict = { ...cur.verdict, firstError: redact(recheck.firstError) }
  writeRow(queueDir, { ...cur.row, verdict })
  return { kind: 'ledgered' }
}

/** The row a flake recheck of `files` re-examined: the full check's own `fast-test` FAIL on exactly those files. */
function recheckedFail(
  queueDir: string,
  head: { readonly branch: string; readonly sha: string },
  files: readonly string[],
):
  | { readonly kind: 'row'; readonly row: LedgerRow; readonly verdict: PreEnqueueFailedVerdict }
  | Extract<FlakePassLedger, { kind: 'not-ledgered' }> {
  const cur = readRow(queueDir, head.branch, head.sha)
  const notLedgered = (why: string) => ({ kind: 'not-ledgered', why }) as const
  switch (cur.kind) {
    case 'absent':
      return notLedgered('no-full-check-verdict')
    case 'torn':
    case 'read-error':
      return notLedgered(`verdict-row-${cur.kind} error=${JSON.stringify(cur.error)}`)
    case 'row':
      break
    default:
      return assertNever(cur)
  }
  const { verdict } = cur.row
  if (verdict.kind !== 'failed') return notLedgered(`full-check-verdict=${verdict.kind}`)
  if (verdict.reason !== 'fast-test') return notLedgered(`full-check-reason=${verdict.reason}`)
  const want = [...files].sort()
  const got = [...verdict.failedFiles].sort()
  if (want.length !== got.length || want.some((f, i) => f !== got[i]))
    return notLedgered(`full-check-failed-files=${got.join(',') || '-'}`)
  if (!SHA_RE.test(head.sha))
    throw new Error(`pre-enqueue verdict: ${head.branch} needs a 40-hex sha, got ${head.sha}`)
  return { kind: 'row', row: cur.row, verdict }
}

/** Is this ticket's reason the refusal line of a head whose pre-enqueue check failed? */
export const isFailRefusal = (reason: string | null | undefined): boolean =>
  reason?.startsWith(FAIL_REFUSAL) ?? false

/**
 * Why the train refused this ticket's head: the FAIL ledgered on exactly `branch` @ `sha`. Null for a ticket that
 * failed for another reason, a conflict (its brief lists the conflict files), or a head with no readable FAIL.
 */
export function refusedHeadVerdict(
  queueDir: string,
  ticket: { readonly branch: string; readonly sha: string; readonly reason: string },
): PreEnqueueFailedVerdict | null {
  if (!isFailRefusal(ticket.reason)) return null
  const cur = readRow(queueDir, ticket.branch, ticket.sha)
  if (cur.kind === 'torn' || cur.kind === 'read-error')
    process.stderr.write(
      `merge-train-queue: ${UNREADABLE_LINE} ${readErrorText(ticket, cur)} (repair brief without its facts)\n`,
    )
  if (cur.kind !== 'row' || cur.row.verdict.kind !== 'failed') return null
  return cur.row.verdict.reason === 'conflict' ? null : cur.row.verdict
}

/**
 * A torn / malformed row is logged once: it is replaced by an `inconclusive` row naming the error (the key re-checks
 * and gates solo; never a pass) and ledgered on the `--status` dispatch-rejection ledger. Other keys are unaffected.
 */
function settleUnreadable(
  queueDir: string,
  head: { readonly branch: string; readonly sha: string },
  bad: { readonly file: string; readonly error: string },
): PreEnqueueFact {
  const diagnostic = `verdict row unreadable: ${bad.error}`
  const line = `${UNREADABLE_LINE} branch=${head.branch} sha=${head.sha.slice(0, 12)} file=${bad.file} error=${JSON.stringify(bad.error)} (the head re-checks)`
  process.stderr.write(`merge-train-queue: ${line}\n`)
  const ts = new Date().toISOString()
  const ledgerErr = appendDispatchRejection(queueDir, {
    ts,
    kind: UNREADABLE_LINE,
    ...head,
    file: bad.file,
    error: bad.error,
  })
  if (ledgerErr)
    process.stderr.write(`merge-train-queue: ${UNREADABLE_LINE} ledger_write_failed=${ledgerErr}\n`)
  writeRow(queueDir, {
    at: ts,
    ...head,
    main: { kind: 'unresolved' },
    verdict: { kind: 'inconclusive', diagnostic },
    askedAt: null,
  })
  return { kind: 'unverified', diagnostic }
}

/**
 * Admission of `branch` @ `sha` from the ledger in `queueDir` (one O(1) row read): refused while its standing verdict
 * is a FAIL computed against the CURRENT train main; a FAIL against an older main is re-armed (`unchecked`: the head
 * re-checks); else admitted with the fact of its latest check (`containers_left` as `unverified` while a container failure
 * of the branch stands). A torn row never blocks: the key re-checks. A row that
 * could not be read is no fact: the ledger is left untouched and the head is refused until a re-enqueue reads it.
 */
export function preEnqueueStanding(
  queueDir: string,
  branch: string,
  sha: string,
): PreEnqueueStanding {
  const read = readRow(queueDir, branch, sha)
  switch (read.kind) {
    case 'absent':
      return { kind: 'admitted', fact: { kind: 'unchecked' } }
    case 'torn':
      return { kind: 'admitted', fact: settleUnreadable(queueDir, { branch, sha }, read) }
    case 'read-error':
      return {
        kind: 'refused',
        cause: 'unreadable',
        line:
          `${READ_ERROR_REFUSAL} ${readErrorText({ branch, sha }, read)} ` +
          '(verdict row could not be read; ledger untouched, re-enqueue re-checks)',
      }
    case 'row':
      break
    default:
      return assertNever(read)
  }
  const { row } = read
  if (row.verdict.kind !== 'failed') {
    const fact = factOf(row.verdict)
    return fact.kind === 'containers_left' && containerFailureStands(queueDir, branch)
      ? {
          kind: 'admitted',
          fact: notOnlyLeft(fact, 'a container suite failed in an earlier check'),
        }
      : { kind: 'admitted', fact }
  }
  const main = trainMainAnchor(queueDir)
  const log = row.verdict.log ? ` ${row.verdict.log}` : ''
  const at = `branch=${branch} sha=${sha.slice(0, 12)} reason=${row.verdict.reason} at=${row.at}${log}`
  if (sameMain(row.main, main)) {
    // A conflict names its files in the train's own wording, last on the line: every conflict reader parses them back.
    const conflict =
      row.verdict.reason === 'conflict'
        ? `: ${mainConflictMessage(anchorText(main), row.verdict.failedFiles)}`
        : ''
    return {
      kind: 'refused',
      cause: 'failed',
      line:
        `${FAIL_REFUSAL} ${at} main=${anchorText(main)} ` +
        '(the head failed its pre-enqueue check against this main; push a fix, or main moving re-arms it)' +
        conflict,
    }
  }
  process.stderr.write(
    `merge-train-queue: PRE_ENQUEUE_FAIL_REARMED ${at} failed_main=${anchorText(row.main)} main=${anchorText(main)}\n`,
  )
  return { kind: 'admitted', fact: { kind: 'unchecked' } }
}

/**
 * When the enqueue that began at `since` (a job's start, or the command's) asked for the check whose pass or "no verdict"
 * stands on `branch` @ `sha`: the time its ticket's place in line counts from. Null when it asked for none: no row, a
 * failed check, or a check somebody asked for before `since`.
 */
export function preEnqueueAskedAt(
  queueDir: string,
  head: { readonly branch: string; readonly sha: string },
  since: string,
): string | null {
  const read = readRow(queueDir, head.branch, head.sha)
  if (read.kind !== 'row' || read.row.verdict.kind === 'failed') return null // enqueueBranch reports a bad row
  const { askedAt } = read.row
  return askedAt !== null && Date.parse(askedAt) >= Date.parse(since) ? askedAt : null
}

const anchorText = (m: MainAnchor) => (m.kind === 'main' ? m.sha.slice(0, 12) : 'unresolved')

function factOf(latest: PreEnqueueVerdict): PreEnqueueFact {
  switch (latest.kind) {
    case 'passed':
      return { kind: 'verified' }
    case 'inconclusive':
      return { kind: 'unverified', diagnostic: latest.diagnostic }
    case 'containers_left':
      return { kind: 'containers_left', diagnostic: latest.diagnostic }
    case 'failed': // a failed head is refused before any fact is read
      throw new Error('pre-enqueue fact: a failed head has no admission fact')
    default:
      return assertNever(latest)
  }
}

/** `fact` of a branch with a failure on record: its container suites have yet to pass, so it lands alone. */
const notOnlyLeft = (
  fact: Extract<PreEnqueueFact, { kind: 'containers_left' }>,
  why: string,
): PreEnqueueFact => ({
  kind: 'unverified',
  diagnostic: `${why}, and its container suites have not passed since: ${fact.diagnostic}`,
})

/**
 * The fact of a new head of a branch whose last gate ended in `failed`. Nobody checked such a head when the orphan sweep
 * (or `--skip-check`) queued it, and as `unchecked` it joined a full batch, which failed with it again. As `unverified` it
 * is checked in the background while the others land (merge-train-unverified-recheck.mts), and it gates alone till then.
 * So does one whose container suites gave way: they may be what failed (which part did is only known from text).
 */
export function afterGateFailure(fact: PreEnqueueFact): PreEnqueueFact {
  if (fact.kind === 'containers_left')
    return notOnlyLeft(fact, 'the gate of an earlier head failed')
  if (fact.kind !== 'unchecked') return fact
  return { kind: 'unverified', diagnostic: 'not checked since the gate of an earlier head failed' }
}

/** Does this queue entry carry the `unverified` fact (its head's latest pre-enqueue check reached no verdict)? */
export function isUnverifiedTicket(entry: { readonly preEnqueue?: unknown }): boolean {
  const fact = entry.preEnqueue as { kind?: unknown } | null | undefined
  return fact?.kind === 'unverified'
}

/**
 * Is this ticket's check one that never ran, because no node took it (fault `unplaced`), its re-check still to come or
 * under way included? Such a fact says nothing against the branch; a check that ran and reached no verdict may have hung
 * on it. The diagnostic leads with its `InfraFault` (`deferredResult`), and this is the one reader of that tag.
 */
export function checkNeverRan(entry: { readonly preEnqueue?: unknown }): boolean {
  const fact = entry.preEnqueue as { diagnostic?: unknown } | null | undefined
  const tag: InfraFault = 'unplaced'
  const hasNoVerdict = isUnverifiedTicket(entry) || recheckPendingFact(entry) !== null
  return hasNoVerdict && String(fact?.diagnostic).split(' ', 1)[0] === tag
}

/** The `recheck_pending` fact of this queue entry (a re-check of its head is under way), else null. */
export function recheckPendingFact(entry: {
  readonly preEnqueue?: unknown
}): Extract<PreEnqueueFact, { kind: 'recheck_pending' }> | null {
  const f = entry.preEnqueue as
    | { kind?: unknown; since?: unknown; pid?: unknown; owner?: unknown; diagnostic?: unknown }
    | null
    | undefined
  if (f?.kind !== 'recheck_pending') return null
  // A malformed pending fact names no live owner: pid 0 reads as dead, so the ticket reverts to `unverified`.
  const pid = typeof f.pid === 'number' && Number.isInteger(f.pid) ? f.pid : 0
  return {
    kind: 'recheck_pending',
    since: String(f.since),
    pid,
    owner: parseBootIdentity(f.owner),
    diagnostic: typeof f.diagnostic === 'string' ? f.diagnostic : 'recheck fact malformed',
  }
}

/**
 * The fact a finished re-check leaves on its ticket, from the head's admission after the re-check's verdict was
 * ledgered: `verified` on a pass; `containers_left` when only the container suites gave way; any other no-verdict outcome stays `unverified` (it gates solo, fail closed: an
 * `unchecked` admission never promotes a ticket the check could not verify). A standing FAIL is `refused`; an
 * unreadable verdict row is no verdict (an I/O fault): the ticket stays `unverified`, never ejected.
 */
export function recheckOutcome(
  standing: PreEnqueueStanding,
  prior: { readonly diagnostic: string },
):
  | { readonly kind: 'verified'; readonly fact: PreEnqueueFact }
  | { readonly kind: 'containers_left'; readonly fact: PreEnqueueFact }
  | { readonly kind: 'still_unverified'; readonly fact: PreEnqueueFact }
  | { readonly kind: 'refused'; readonly line: string } {
  if (standing.kind === 'refused') {
    switch (standing.cause) {
      case 'failed':
        return { kind: 'refused', line: standing.line }
      case 'unreadable':
        return { kind: 'still_unverified', fact: { kind: 'unverified', diagnostic: standing.line } }
      default:
        return assertNever(standing.cause)
    }
  }
  const fact = standing.fact
  switch (fact.kind) {
    case 'verified':
      return { kind: 'verified', fact }
    case 'containers_left':
      return { kind: 'containers_left', fact }
    case 'unverified':
      return { kind: 'still_unverified', fact }
    case 'unchecked':
    case 'recheck_pending':
      return {
        kind: 'still_unverified',
        fact: { kind: 'unverified', diagnostic: prior.diagnostic },
      }
    default:
      return assertNever(fact)
  }
}
