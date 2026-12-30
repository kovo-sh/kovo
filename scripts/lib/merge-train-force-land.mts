/**
 * Operator force-land of a FAILED merge-train ticket whose failures are not its own (FORCE-LAND a):
 *
 *   node scripts/lib/merge-train-queue.mjs force-land --branch agents/x --by <name> --reason <text> [--repo <dir>]
 *
 * Lands the failed ticket's head only when ALL hold (checked in this order; the first unmet one is printed as
 * `FORCE_LAND_REFUSED branch=<b> reason=<code>: <detail>` and the command exits 1):
 *   1. the queue holds a `failed` ticket for the branch (`no_ticket`, `not_failed`), whose head is a commit here
 *      (`head_missing`);
 *   2. its diff vs main (merge-base) is non-empty and touches only `scripts/**` and `tests/**`, no kernel-lane path
 *      (`src/server/kernel/**`, the kernel manifest or a manifest-listed file) (`diff_unreadable`, `empty_diff`,
 *      `kernel_path`, `outside_scripts_tests`);
 *   3. the head has a passing pre-enqueue receipt: its standing verdict row (pre-enqueue-deferral.mts
 *      `preEnqueueStanding`) is `passed`, and by ordinary nodes alone (`no_passing_receipt`);
 *   4. every failure of its last gate log is attributable (`no_gate_log`, `unattributable_phase`,
 *      `unattributable_failure`, `unattributable_test`, `no_failing_test`): no failure line names no test file
 *      (merge-batch-flake-attribution `unnamedGateFailures`) and each failing test either
 *        - `base_red`: merge-batch classed it red on the base re-run (absent from the ticket's failure record's
 *          `failedTests`, which excludes base-red tests, for the same gate log),
 *        - `base_flaky`: the base re-run of that gate ledgered it FLAKY (a `flaky_test` row of that gate log), or
 *        - `flaky_unreachable`: merge-batch-flake-attribution.mts (open FLAKY record, the branch's import-graph
 *          closure never reaches it);
 *      or the gate returned no verdict (an infra fault on the ticket's LAST attempt: a real verdict clears
 *      `infraFaults` and the gate log, merge-train-settlement.mts `markFailed` / `verdictPatch`) with zero failing tests, no
 *      FAIL phase and no unnamed failure (`no_verdict`). Any failed gate phase other than the fast-test phase is
 *      unattributable.
 * A head that holds code of an upstream that has not landed is refused too (`unlanded_upstream`,
 * unlanded-upstream-guard.mts).
 * The compose takes a while, so right before the publish the ticket is read again under a short queue lock: a ticket that
 * was dropped, superseded, held, re-queued, given a new head or changed in any other way since the checks read it lands
 * nothing (`TicketMoved`). In that same step the ticket is noted as being landed by this process
 * (merge-train-noted-landing.mts, shared with merge-batch); a queue that cannot be locked, read or written then lands
 * nothing either (`queue_lock_busy`, `queue_unreadable`: exit 75). The push and the review start run without the lock, so
 * other queue writers never wait for them. Until the note ends, a drop, a hold or a new head of this ticket is refused
 * with the reason (exit 75, ask again): it could no longer stop the landing. The note ends with the settle, with a landing
 * that did not happen (the ticket is `failed` again as it was), or with this process: a dead one's ticket reads `failed`.
 * The landing takes merge-batch's own path: `buildTip` (main + head), the landing publisher (flocked
 * `fastForward` with the main-red.lock check, plain non-force push when the train pushes) settling the ticket `landed`
 * with its `landedSha` under a second short lock inside `onLanded`, the moment the landing is final (the landing record
 * red-revert bisects: the red-revert guard stays armed; a settle error is `FORCE_LAND_SETTLE_DEFERRED`, never thrown past
 * a pushed landing), then the main-landing bus. The post-merge review of the landed range starts right before the settle, by the step every
 * batch landing takes (merge-train-force-land-review.mts: started, skipped or failed to start, the range has its row in
 * the review ledger) and only when that ledger has no row for the landing yet: a run that dies between the two leaves a
 * `failed` ticket, so its re-run finds what is still owed. One `<gate state>/force-land.jsonl` row (branch, sha, tip, by,
 * reason, attribution per test) is appended and `merge-queue-daemon.mjs --status` reports it (`forceLandStatusLines`; a
 * torn or malformed row is reported as such, never fatal to `--status`). A ledger / bus write or a review start failing
 * after the landing warns, exit 0: the landing stands. A landing the publisher refuses is a refusal too (`conflict`,
 * `tip_infra`, `landing_<kind>`), with
 * nothing ledgered; an origin outage or a compose git fault exits 75 (retriable, merge-infra-verdict
 * `outcomeExitCode`), every other refusal 1.
 *
 * A `failed` ticket whose head is already in main is one of two facts (`HeadOnMain`), never inferred from ancestry
 * alone: an unsettled landing (a run that died, or whose settle failed, after its push) is reconciled, the ticket
 * settled `landed` with the first-parent landing commit (`FORCE_LAND_RECONCILED`, exit 0) and its range reviewed if no
 * review of it is ledgered, never refused as an empty diff; a reverted landing (the ticket is `REVERTED_RED`, or a commit
 * after the landing on main names it in `Revert-of:` / `This reverts commit`, stale-revert-guard `landingRevertedOn`) is
 * refused (`reverted_landing`): its change is not on main and the revert record stands. Unreadable ancestry or revert
 * history refuses (`diff_unreadable`).
 */
import { appendFileSync, existsSync, mkdirSync, readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { isDeepStrictEqual } from 'node:util'
import { isKernelOrCriticalTestFileWithTags } from '../test-tiers.ts'
import { readFlakyRows } from './flaky-test-ledger.mts'
import { resolveKovoStatePath } from './kovo-state-dir.mts'
import { mainLandingPathsIn } from './main-landing-bus.mts'
import {
  FLAKY_UNREACHABLE_QUARANTINE,
  attributeTests,
  defaultFlakeAttributionIo,
  describeAttribution,
  kernelLanePaths,
  memberDiff,
  nonTestGatePhases,
  testReachIn,
  unnamedGateFailures,
} from './merge-batch-flake-attribution.mts'
import { type PostMergeReview, landedReviewSettings } from './merge-batch-finish.mts'
import { announceMainLanding, fastForward } from './merge-batch-landing.mts'
import { MAIN_RED_UNKNOWN, failingTestFilesFromGateLog } from './merge-batch-main-red.mts'
import {
  type LandOutcome,
  LANDING_GIT_TIMEOUT_MS,
  createLandingPublisher,
  defaultRunHook,
  spawnRemoteSync,
} from './merge-batch-publish.mts'
import { git } from './merge-batch-git.mts'
import { assertNever, type InfraFault, outcomeExitCode } from './merge-infra-verdict.mts'
import { preEnqueueStanding } from './pre-enqueue-deferral.mts'
import { type LandedBase, reviewLanding } from './merge-train-force-land-review.mts'
import { landingLine, landingNoteOf } from './merge-train-landing-note.mts'
import { beginLanding } from './merge-train-noted-landing.mts'
import { type HoldFacts, hostHoldFacts, landingHold } from './merge-train-hold-sweep.mts'
import { heldLine } from './merge-train-operator.mts'
import { QUEUE_LOCK_BUSY, type TrainQueue } from './merge-train-queue-store.mts'
import { REVERTED_RED_STATUS } from './merge-train-red-revert.mts'
import type { markLandedIn } from './merge-train-settlement.mts'
import { landingRevertedOn } from './stale-revert-guard.mts'
import { findUnlandedUpstreams, formatUnlandedUpstream } from './unlanded-upstream-guard.mts'

export const FORCE_LAND_LEDGER_FILE = 'force-land.jsonl'
const BASE = 'main'
const ALLOWED_ROOTS = ['scripts/', 'tests/'] as const

export type ForceLandAttributionKind =
  | 'base_red'
  | 'base_flaky'
  | 'flaky_unreachable'
  | 'no_verdict'

export interface ForceLandRow {
  readonly kind: 'force_land'
  readonly ts: string
  readonly branch: string
  readonly sha: string
  readonly tip: string
  readonly by: string
  readonly reason: string
  readonly logPath: string | null
  /** One entry per failing test of the last gate; `no_verdict` (test `-`) when the gate named none. */
  readonly attribution: readonly {
    readonly test: string
    readonly kind: ForceLandAttributionKind
  }[]
}

/** The queue-entry fields force-land reads (merge-train-queue.mjs ticket). */
export interface ForceLandTicket {
  readonly branch: string
  readonly sha: string
  readonly state: string
  /** Queue status (`GATE_FAILED`, red-revert's `REVERTED_RED`, ...; null while live). */
  readonly status: string | null
  readonly logPath?: string | null
  readonly infraFaults?: number
  readonly mainRed?: string | null
  readonly failure?: { readonly logPath?: string | null; readonly failedTests?: unknown } | null
}

export type ForceLandCheck =
  | { readonly kind: 'refused'; readonly code: string; readonly detail: string }
  | {
      readonly kind: 'eligible'
      readonly ticket: ForceLandTicket
      readonly attribution: ForceLandRow['attribution']
    }
  /** The failed ticket's head is already in main: settle it `landed` at `landedSha` (module doc). */
  | { readonly kind: 'on_main'; readonly ticket: ForceLandTicket; readonly landedSha: string }

export interface ForceLandEnv {
  readonly repo: string
  /** Merge-train queue dir (pre-enqueue verdict rows, the main-landing bus). */
  readonly queueDir: string
  /** Gate state dir (`flaky-tests.jsonl`, `main-red.lock`, `force-land.jsonl`). */
  readonly stateDir: string
  readonly tickets: readonly ForceLandTicket[]
}

const refused = (code: string, detail: string): ForceLandCheck => ({
  kind: 'refused',
  code,
  detail,
})

const gitIn = (repo: string, args: string[]) => git(repo, args, { allowFail: true })

/** Per failing test of the gate log at `logPath`: its attribution, or the first unattributable fact. */
function attributeGate(env: ForceLandEnv, t: ForceLandTicket, baseSha: string): ForceLandCheck {
  const logPath = t.logPath ?? null
  const infra = (t.infraFaults ?? 0) > 0 || t.mainRed === MAIN_RED_UNKNOWN
  const log = logPath && existsSync(logPath) ? readFileSync(logPath, 'utf8') : null
  if (log === null && !infra)
    return refused('no_gate_log', `failed gate log ${logPath ?? '-'} unreadable`)
  const text = log ?? ''
  const failing = failingTestFilesFromGateLog(text) // what the failure record's `failedTests` was read with
  const phases = nonTestGatePhases(text)
  const unnamed = unnamedGateFailures(text) // a STALE entry / runner `FAIL:` no failing test accounts for
  if (!failing.length) {
    const failPhase = phases.find(p => p.startsWith('FAIL ')) ?? unnamed[0]
    if (infra && !failPhase)
      return { kind: 'eligible', ticket: t, attribution: [{ test: '-', kind: 'no_verdict' }] }
    return refused(
      'no_failing_test',
      `the last gate names no failing test${failPhase ? ` (${failPhase})` : ''} and returned a verdict`,
    )
  }
  if (phases.length) return refused('unattributable_phase', phases.join(' | '))
  if (unnamed.length) return refused('unattributable_failure', unnamed.join(' | '))
  const f = t.failure
  const branchCaused =
    f && f.logPath === logPath && Array.isArray(f.failedTests)
      ? new Set(f.failedTests as string[])
      : null
  const ledger = readFlakyRows(env.stateDir)
  const baseFlaky = (test: string) =>
    ledger.some(
      r =>
        r.kind === 'flaky_test' &&
        r.test === test &&
        r.log === logPath &&
        r.quarantine !== FLAKY_UNREACHABLE_QUARANTINE,
    )
  const out: { test: string; kind: ForceLandAttributionKind }[] = []
  const rest: string[] = []
  for (const test of failing) {
    if (branchCaused && !branchCaused.has(test)) out.push({ test, kind: 'base_red' })
    else if (baseFlaky(test)) out.push({ test, kind: 'base_flaky' })
    else rest.push(test)
  }
  if (rest.length) {
    const isKernelTest = (file: string) => isKernelOrCriticalTestFileWithTags(file, env.repo)
    const io = defaultFlakeAttributionIo({
      ...env,
      baseSha,
      isKernelTest,
      reach: testReachIn(env.repo),
    })
    const verdicts = attributeTests(rest, [{ name: t.branch, sha: t.sha }], io)
    for (const test of rest) {
      const v = verdicts.get(test)
      if (v?.kind !== 'flaky_unreachable')
        return refused(
          'unattributable_test',
          `${test}: ${v ? describeAttribution(v) : 'no verdict'}`,
        )
      out.push({ test, kind: 'flaky_unreachable' })
    }
  }
  return {
    kind: 'eligible',
    ticket: t,
    attribution: out.sort((a, b) => a.test.localeCompare(b.test)),
  }
}

/** Conditions 1-4 of the module doc, in order: the first unmet one, or the per-test attribution. */
export function checkForceLand(env: ForceLandEnv, branch: string): ForceLandCheck {
  const t = env.tickets.find(e => e.branch === branch)
  if (!t) return refused('no_ticket', `no merge-train ticket for ${branch}`)
  if (t.state !== 'failed')
    return refused('not_failed', `ticket state=${t.state} (only a failed ticket force-lands)`)
  if (!gitIn(env.repo, ['cat-file', '-e', `${t.sha}^{commit}`]).ok)
    return refused('head_missing', `head ${t.sha} is not a commit of ${env.repo}`)
  const baseSha = gitIn(env.repo, ['rev-parse', '--verify', `refs/heads/${BASE}^{commit}`])
  if (!baseSha.ok) return refused('diff_unreadable', `${BASE} does not resolve in ${env.repo}`)
  const onMain = gitIn(env.repo, ['merge-base', '--is-ancestor', t.sha, baseSha.out])
  if (onMain.ok) {
    const h = headOnMain(env.repo, t, baseSha.out)
    switch (h.kind) {
      case 'unsettled_landing':
        return { kind: 'on_main', ticket: t, landedSha: h.landedSha }
      case 'reverted':
        return refused('reverted_landing', h.detail)
      case 'unreadable':
        return refused('diff_unreadable', h.detail)
      default:
        return assertNever(h)
    }
  }
  if (onMain.status !== 1)
    return refused('diff_unreadable', `ancestry of ${t.sha.slice(0, 12)} in ${BASE} unreadable`)
  const d = memberDiff(env.repo, baseSha.out, t.sha)
  if (d.kind === 'unreadable') return refused('diff_unreadable', d.reason)
  if (!d.files.length)
    return refused('empty_diff', `${t.sha.slice(0, 12)} changes nothing against ${BASE}`)
  const kernel = kernelLanePaths(env.repo, d.files)
  if (kernel.length) return refused('kernel_path', `touches kernel path(s) ${kernel.join(',')}`)
  const outside = d.files.filter(p => !ALLOWED_ROOTS.some(r => p.startsWith(r)))
  if (outside.length)
    return refused(
      'outside_scripts_tests',
      `touches ${outside.join(',')} (only scripts/** and tests/** force-land)`,
    )
  const standing = preEnqueueStanding(env.queueDir, t.branch, t.sha)
  if (standing.kind === 'refused') return refused('no_passing_receipt', standing.line)
  if (standing.fact.kind !== 'verified')
    return refused(
      'no_passing_receipt',
      `pre-enqueue fact=${standing.fact.kind} for ${t.sha.slice(0, 12)} (needs a passed verdict)`,
    )
  // A tests-only machine's word is no proof: nothing else would test the head before it lands (tests-only-trust.mts).
  if (standing.fact.testsOnly)
    return refused(
      'no_passing_receipt',
      `the pre-enqueue pass of ${t.sha.slice(0, 12)} rests on a tests-only machine for some files`,
    )
  return attributeGate(env, t, baseSha.out)
}

/**
 * Why a failed ticket's head is an ancestor of main: a landing pushed but never settled (reconcile it), or a landing
 * reverted off main (red-revert or any explicit revert: refuse, the revert record stands), or unreadable history.
 */
type HeadOnMain =
  | { readonly kind: 'unsettled_landing'; readonly landedSha: string }
  | { readonly kind: 'reverted'; readonly detail: string }
  | { readonly kind: 'unreadable'; readonly detail: string }

function headOnMain(repo: string, t: ForceLandTicket, main: string): HeadOnMain {
  const head = t.sha.slice(0, 12)
  if (t.status === REVERTED_RED_STATUS)
    return {
      kind: 'reverted',
      detail: `ticket ${head} is ${REVERTED_RED_STATUS} (its landing was reverted)`,
    }
  const landedSha = landingCommitOf(repo, t.sha, main)
  if (landedSha === null)
    return { kind: 'unreadable', detail: `landing commit of ${head} in ${BASE} unreadable` }
  const parent = gitIn(repo, ['rev-list', '--max-count=1', '--parents', landedSha])
  if (!parent.ok)
    return { kind: 'unreadable', detail: `parent of ${landedSha.slice(0, 12)} unreadable` }
  const r = landingRevertedOn({
    repo,
    landing: landedSha,
    parent: parent.out.split(' ')[1] ?? '',
    target: main,
  })
  if (r.kind === 'inconclusive')
    return {
      kind: 'unreadable',
      detail: `revert history of ${landedSha.slice(0, 12)}: ${r.detail}`,
    }
  if (r.value)
    return {
      kind: 'reverted',
      detail: `landing ${landedSha.slice(0, 12)} of ${head} is reverted on ${BASE} (it is not landed)`,
    }
  return { kind: 'unsettled_landing', landedSha }
}

/** The first-parent commit of `ref` that brought `sha` in (`sha` itself when it is on that chain); null = git error. */
function landingCommitOf(repo: string, sha: string, ref: string): string | null {
  if (sha === ref) return sha
  const path = gitIn(repo, [
    'rev-list',
    '--first-parent',
    '--ancestry-path',
    '--reverse',
    `${sha}..${ref}`,
  ])
  const first = path.ok ? path.out.split('\n').find(Boolean) : undefined
  if (!first) return null
  const parent = gitIn(repo, ['rev-parse', '--verify', `${first}^1`])
  if (!parent.ok) return null
  return parent.out === sha ? sha : first
}

/** What happened to the ticket between the checks and the publish. */
interface TicketMoved {
  readonly code:
    | 'ticket_gone'
    | 'ticket_dropped'
    | 'ticket_superseded'
    | 'ticket_reheaded'
    | 'ticket_requeued'
    | 'ticket_landed'
    | 'ticket_changed'
    | 'ticket_held'
    | 'ticket_landing'
  readonly detail: string
}

/** How the queue's ticket differs from the one the checks `read` (null: not at all). `q` is read under the flock. */
function ticketMoved(q: TrainQueue, read: ForceLandTicket): TicketMoved | null {
  const now = q.entries.find(e => e.branch === read.branch)
  if (!now) return { code: 'ticket_gone', detail: 'the queue holds no ticket for it any more' }
  if (isDeepStrictEqual(now, read)) return null
  const note = landingNoteOf(now)
  if (note) return { code: 'ticket_landing', detail: landingLine(now, note) }
  const detail =
    `checked ${read.sha.slice(0, 12)} state=${read.state} status=${read.status}, ` +
    `now ${now.sha.slice(0, 12)} state=${now.state} status=${now.status}`
  const moved = (code: TicketMoved['code']) => ({ code, detail })
  if (now.state === 'superseded')
    return moved(now.status === 'DROPPED' ? 'ticket_dropped' : 'ticket_superseded')
  if (now.sha !== read.sha) return moved('ticket_reheaded')
  if (now.state === 'landed') return moved('ticket_landed')
  // Same head, failed again: another verdict than the one the checks attributed.
  return moved(now.state === 'failed' ? 'ticket_changed' : 'ticket_requeued')
}

/** Why the checked ticket may not publish now: it moved, or an operator holds its branch. */
function publishBlock(
  q: TrainQueue,
  read: ForceLandTicket,
  holdFacts: HoldFacts,
): TicketMoved | null {
  const moved = ticketMoved(q, read)
  if (moved) return moved
  const hold = landingHold(q, read.branch, holdFacts)
  return hold && { code: 'ticket_held', detail: heldLine(hold) }
}

export const forceLandLedgerPath = (stateDir: string): string =>
  join(stateDir, FORCE_LAND_LEDGER_FILE)

/** The append-only ledger read whole: its well-formed rows, and each torn / malformed line (1-based) with why. */
export interface ForceLandLedger {
  readonly rows: readonly ForceLandRow[]
  readonly torn: readonly { readonly line: number; readonly why: string }[]
}

const ATTRIBUTION_KINDS: readonly string[] = [
  'base_red',
  'base_flaky',
  'flaky_unreachable',
  'no_verdict',
] satisfies readonly ForceLandAttributionKind[]

/** Why `v` is not a ForceLandRow (null = it is one). */
function rowDefect(v: unknown): string | null {
  if (typeof v !== 'object' || v === null) return 'not an object'
  const r = v as Record<string, unknown>
  if (r.kind !== 'force_land') return `kind=${JSON.stringify(r.kind)}`
  for (const k of ['ts', 'branch', 'sha', 'tip', 'by', 'reason'] as const)
    if (typeof r[k] !== 'string') return `${k} is not a string`
  if (r.logPath !== null && typeof r.logPath !== 'string') return 'logPath is not a string|null'
  const att = r.attribution
  if (!Array.isArray(att)) return 'attribution is not an array'
  const bad = att.find(
    (a: unknown) =>
      typeof a !== 'object' ||
      a === null ||
      typeof (a as { test?: unknown }).test !== 'string' ||
      !ATTRIBUTION_KINDS.includes(String((a as { kind?: unknown }).kind)),
  )
  return bad === undefined ? null : `attribution entry ${JSON.stringify(bad)}`
}

export function readForceLandRows(stateDir: string): ForceLandLedger {
  const file = forceLandLedgerPath(stateDir)
  if (!existsSync(file)) return { rows: [], torn: [] }
  const rows: ForceLandRow[] = []
  const torn: { line: number; why: string }[] = []
  readFileSync(file, 'utf8')
    .split('\n')
    .forEach((l, i) => {
      if (!l.trim()) return
      let v: unknown
      try {
        v = JSON.parse(l)
      } catch (err) {
        torn.push({
          line: i + 1,
          why: `unparseable: ${err instanceof Error ? err.message : String(err)}`,
        })
        return
      }
      const defect = rowDefect(v)
      if (defect === null) rows.push(v as ForceLandRow)
      else torn.push({ line: i + 1, why: defect })
    })
  return { rows, torn }
}

/** `merge-queue-daemon.mjs --status`: the ledger's size, its latest force-landing, and any torn / malformed row. */
export function forceLandStatusLines(ledger: ForceLandLedger): string[] {
  const { rows, torn } = ledger
  const out: string[] = []
  const last = rows.at(-1)
  if (last) {
    const att = last.attribution.map(a => `${a.test}:${a.kind}`).join(',')
    out.push(
      `  force_land:          ${rows.length} landing(s); last ${last.branch}@${last.sha.slice(0, 8)} tip=${last.tip.slice(0, 8)} ` +
        `by=${last.by} at=${last.ts} reason=${JSON.stringify(last.reason)} attribution=${att}`,
    )
  }
  if (torn.length)
    out.push(
      `  force_land_torn:     ${torn.length} unreadable row(s) in ${FORCE_LAND_LEDGER_FILE}: ` +
        torn.map(x => `line ${x.line}: ${x.why}`).join('; '),
    )
  return out
}

export interface ForceLandDeps {
  readonly queueFile: string
  readonly queueDir: string
  readonly readQueue: (file: string) => { readonly entries: readonly ForceLandTicket[] }
  /** Settles the noted ticket landed with its pushed landing tip, under the held queue flock. */
  readonly markLanded: typeof markLandedIn
  /** Whether the train pushes landings to origin (merge-train-git-facts.mts `trainPush`). */
  readonly push: (o: { readonly push: null; readonly repo: string }) => boolean
  /** merge-batch's `buildTip`, loaded only once every check passed (refusals never load it). */
  readonly loadBuildTip: () => Promise<BuildTip>
  /** Starts the review of a landed range (post-merge-review.mts `startPostMergeReview`, as merge-batch does). */
  readonly postMergeReview: PostMergeReview
}

type BuildTip = (
  repo: string,
  baseSha: string,
  branches: readonly { readonly name: string; readonly sha: string }[],
) => {
  readonly tip: string
  readonly generatedReset: { readonly kind: string; readonly line?: string }
  readonly conflicts: readonly { readonly name: string; readonly reason: string }[]
  /** Members whose compose step named no git verdict (merge-batch-git-verdict.mts): retriable, never a conflict. */
  readonly faults: readonly {
    readonly name: string
    readonly fault: InfraFault
    readonly detail: string
  }[]
}

const USAGE =
  'usage: merge-train-queue.mjs force-land --branch <b> --by <name> --reason <text> [--repo <dir>]'

/** The `force-land` verb: check, land through the publisher, ledger, settle. Exit 0 landed, 1 refused, 2 usage. */
export async function forceLandCli(
  o: Record<string, unknown>,
  deps: ForceLandDeps,
): Promise<number> {
  const say = (line: string) => process.stderr.write(`${line}\n`)
  const branch = typeof o.branch === 'string' ? o.branch : ''
  const by = typeof o.by === 'string' ? o.by.trim() : ''
  const reason = typeof o.reason === 'string' ? o.reason.trim() : ''
  if (!branch || !by || !reason) return (say(USAGE), 2)
  const repo = resolve(typeof o.repo === 'string' ? o.repo : process.cwd())
  const stateDir = resolveKovoStatePath('gate')
  const refuse = (code: string, detail: string, exit = 1) => (
    say(`FORCE_LAND_REFUSED branch=${branch} reason=${code}: ${detail}`),
    exit
  )
  const env: ForceLandEnv = {
    repo,
    queueDir: deps.queueDir,
    stateDir,
    tickets: deps.readQueue(deps.queueFile).entries,
  }
  const check = checkForceLand(env, branch)
  if (check.kind === 'refused') return refuse(check.code, check.detail)
  const message = (err: unknown) => (err instanceof Error ? err.message : String(err))
  const warn = (m: string) => say(`force-land: warning: ${m}`)
  /** Note the checked ticket as being landed by this process, unless it `moved` since (module doc). */
  const begin = (t: ForceLandTicket, moved: typeof ticketMoved) =>
    beginLanding({
      file: deps.queueFile,
      heads: [t],
      from: ['failed'],
      block: q => {
        const why = moved(q, t)
        return new Map(why ? [[branch, why]] : [])
      },
      markLanded: deps.markLanded,
    })
  type Landing = Extract<ReturnType<typeof begin>, { kind: 'noted' }>['landing']
  /** The ticket is `failed` again as it was: a re-run starts from there. */
  const release = (landing: Landing) => {
    const kept = landing.release()
    if (kept !== null) warn(`the ticket reads as being landed until this process ends: ${kept}`)
  }
  /** Settles the ticket landed; why it did not (it is `failed` again then), or null. */
  const settle = (landing: Landing, landedSha: string): string | null => {
    const why = landing.settle(landedSha).get(branch) ?? null
    if (why !== null) release(landing)
    return why
  }
  const { opusReview, queueFile: reviewQueue } = landedReviewSettings(process.env, stateDir)
  /** Right before the settle, without the queue lock (module doc); how the review ended, for the outcome line. */
  const review = (head: string, base: LandedBase): string =>
    reviewLanding(
      { repo, stateDir, queueFile: reviewQueue, branch, sha: check.ticket.sha, head, base },
      opusReview ? null : 'opus_disabled',
      deps.postMergeReview,
      say,
    )
  if (check.kind === 'on_main') {
    const { ticket, landedSha } = check
    let reviewed = ''
    let why: string | null
    try {
      const begun = begin(ticket, ticketMoved)
      if (begun.kind === 'blocked') {
        const moved = begun.blocked.get(branch)
        why = `${moved?.code}: ${moved?.detail}`
      } else {
        reviewed = review(landedSha, { kind: 'from_history', main: `refs/heads/${BASE}` })
        why = settle(begun.landing, landedSha)
      }
    } catch (err) {
      why = message(err)
    }
    if (why !== null)
      return refuse('settle_failed', `head already in ${BASE}; ticket not settled: ${why}`)
    say(
      `FORCE_LAND_RECONCILED branch=${branch} sha=${ticket.sha.slice(0, 12)} ` +
        `landed=${landedSha.slice(0, 12)} review=${reviewed} (head already in ${BASE}; ticket settled landed)`,
    )
    return 0
  }
  const t = check.ticket
  const baseSha = gitIn(repo, ['rev-parse', '--verify', `refs/heads/${BASE}^{commit}`]).out
  const upstreams = findUnlandedUpstreams({ repo, base: BASE, target: baseSha, branch, tip: t.sha })
  if (upstreams.kind === 'inconclusive')
    return refuse(
      'unlanded_upstream',
      upstreams.detail,
      outcomeExitCode({
        kind: 'infra_fault',
        fault: upstreams.fault,
        detail: upstreams.detail,
      }),
    )
  if (upstreams.value.length)
    return refuse('unlanded_upstream', upstreams.value.map(formatUnlandedUpstream).join('; '))
  const built = (await deps.loadBuildTip())(repo, baseSha, [{ name: branch, sha: t.sha }])
  // A compose git that named no verdict refuses retriably (exit 75), before any conflict verdict is read.
  const [f] = built.faults
  if (f)
    return refuse(
      'tip_infra',
      `${f.name}: ${f.fault}: ${f.detail}`,
      outcomeExitCode({ kind: 'infra_fault', fault: f.fault, detail: f.detail }),
    )
  if (built.conflicts.length)
    return refuse('conflict', built.conflicts.map(c => `${c.name}: ${c.reason}`).join('; '))
  // Fail closed on every non-normalized tip: an infra fault, or the branch's own generated-JSON defect.
  if (built.generatedReset.kind !== 'normalized') {
    const code = built.generatedReset.kind === 'branch_defect' ? 'branch_defect' : 'tip_infra'
    return refuse(code, built.generatedReset.line ?? 'generated reset')
  }
  const tip = built.tip
  const lockFile = join(stateDir, 'main-red.lock')
  const landing = { group: 1, sha: tip, branches: [branch], passedAt: Date.now() }
  let begun: ReturnType<typeof begin>
  try {
    const holdFacts = hostHoldFacts(repo, process.env, Date.now())
    begun = begin(t, (q, read) => publishBlock(q, read, holdFacts))
  } catch (err) {
    const busy = (err as { readonly code?: unknown }).code === QUEUE_LOCK_BUSY
    const fault = { kind: 'infra_fault', fault: 'no_verdict', detail: message(err) } as const
    const code = busy ? 'queue_lock_busy' : 'queue_unreadable'
    return refuse(code, fault.detail, outcomeExitCode(fault))
  }
  if (begun.kind === 'blocked') {
    const moved = begun.blocked.get(branch)
    return refuse(moved?.code ?? 'ticket_changed', moved?.detail ?? 'it moved')
  }
  const noted = begun.landing
  let unsettled: string | null = null
  let reviewed = ''
  let final = false
  const publisher = createLandingPublisher({
    repo,
    stateDir,
    base: BASE,
    push: deps.push({ push: null, repo }),
    now: Date.now,
    say,
    warn,
    startSync: () => spawnRemoteSync(repo, warn),
    // Settled the moment the landing is final, as merge-batch does: never thrown past a pushed landing.
    onLanded: l => {
      final = true
      reviewed = review(l.sha, { kind: 'known', sha: baseSha })
      unsettled = settle(noted, l.sha)
    },
    run: defaultRunHook,
    timeoutMs: LANDING_GIT_TIMEOUT_MS,
    revParse: ref => gitIn(repo, ['rev-parse', '--verify', '--quiet', ref]).out,
    isAncestor: (a, b) => gitIn(repo, ['merge-base', '--is-ancestor', a, b]).ok,
  })
  const label = `force-land [${branch}]`
  let out: LandOutcome
  try {
    out = publisher.land(landing, stage =>
      fastForward(repo, BASE, baseSha, tip, label, lockFile, null, stage),
    )
  } finally {
    if (!final) release(noted)
  }
  switch (out.kind) {
    case 'landed':
      if (unsettled !== null)
        say(
          `FORCE_LAND_SETTLE_DEFERRED branch=${branch} sha=${t.sha.slice(0, 12)} landed=${tip.slice(0, 12)} ` +
            `err=${JSON.stringify(unsettled)} (re-run force-land to reconcile)`,
        )
      break
    case 'refused':
      return refuse(
        `landing_${out.ff.status}`,
        'reason' in out.ff ? out.ff.reason : `${BASE} moved to ${out.ff.current}`,
      )
    case 'rejected':
      return refuse('landing_rejected', `origin/${BASE} moved to ${out.originTip}`)
    case 'content_refused':
      return refuse('landing_content_refused', out.note)
    case 'not_published':
      // An origin outage is retriable (exit 75, merge-infra-verdict outcomeExitCode); a violation exits 1.
      return refuse(
        'landing_not_published',
        out.outcome.kind === 'violation' ? out.outcome.note : out.outcome.detail,
        outcomeExitCode(out.outcome),
      )
    default:
      return assertNever(out)
  }
  const ts = new Date().toISOString()
  const row: ForceLandRow = {
    kind: 'force_land',
    ts,
    branch,
    sha: t.sha,
    tip,
    by,
    reason,
    logPath: t.logPath ?? null,
    attribution: check.attribution,
  }
  // The landing stands: a write failing after it warns, never unwinds or hides it.
  const afterLanding = (what: string, write: () => void) => {
    try {
      write()
    } catch (err) {
      warn(`landed ${tip.slice(0, 12)} but ${what} failed: ${message(err)}`)
    }
  }
  afterLanding(`${FORCE_LAND_LEDGER_FILE} append`, () => {
    mkdirSync(dirname(forceLandLedgerPath(stateDir)), { recursive: true })
    appendFileSync(forceLandLedgerPath(stateDir), `${JSON.stringify(row)}\n`)
  })
  afterLanding('main-landing bus announce', () =>
    announceMainLanding(
      {
        repo,
        base: BASE,
        oldSha: baseSha,
        newSha: tip,
        tickets: [{ name: branch, sha: t.sha, priority: 'normal' }],
        mergedAt: ts,
      },
      mainLandingPathsIn(deps.queueDir),
    ),
  )
  say(
    `FORCE_LANDED branch=${branch} sha=${t.sha.slice(0, 12)} tip=${tip.slice(0, 12)} by=${by} ` +
      `attribution=${check.attribution.map(a => `${a.test}:${a.kind}`).join(',')} ` +
      `review=${reviewed}` +
      `${out.localLag ? ` local_lag=${out.localLag}` : ''}`,
  )
  return 0
}
