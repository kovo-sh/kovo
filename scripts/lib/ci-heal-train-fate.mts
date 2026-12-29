/**
 * What became of a red run's handed-off heal. `enqueued` only hands the heal branch to the merge train: the train may
 * still reject it (gate FAIL -> ticket `failed`, operator drop -> `superseded`). Counting `enqueued` as landed made a
 * rejected heal short-circuit every later tick to NOOP_HEAL_LANDED, so red main was never re-healed or escalated.
 *
 * Landed means the heal branch landed on `origin/<branch>` past the failed head (`landedOnMain`, the one landing
 * primitive: own commits, revert-aware, or the train's MERGED record of that exact tip). Otherwise the train's ticket
 * for the heal branch decides, at whatever head it stands: the enqueue's formatting commit and the train's sibling
 * rebase both move a ticket past the head that was handed over (2026-12-29). A live ticket (queued / in_flight, or
 * `landed` on the train with the push not fetched yet) is still in flight; so is a `failed` one whose branch a live
 * repair owner holds (`readRepairOwner`, the claim the orphan sweep and every repair dispatch take): the repair pushes a
 * new head under the same ticket. An owner that cannot be read counts as live, one HEAL_REPAIR_OWNER_UNREADABLE line per
 * tick, until the ticket stood for the repair waiters' own deadline (MERGE_LOCK_TIMEOUT_MS). Any other state, or no
 * ticket at all, is rejected and the run heals on. Every move takes the branch ref along, so a `landed` ticket at another head than the
 * branch's tip is an earlier handoff of a reused branch: no ticket of this one. An unreadable queue is a fault: no
 * verdict, never a second dispatch over a heal that may still land.
 */
import { MERGE_TRAIN_QUEUE_CLI } from './ci-heal-enqueue.mts'
import { HEAL_ALREADY_ON_MAIN } from './ci-heal-state.mts'
import { MERGE_LOCK_TIMEOUT_MS } from './kovo-dispatch-merge-lock.mjs'
import { type RepairOwner, readRepairOwner } from './kovo-dispatch-repair-claim.mts'
import { type LandingRecord, landedOnMain, spawnGitRun } from './landed-on-main.mts'
import { assertNever } from './merge-infra-verdict.mts'
import { streamKeyOf } from './merge-train-stream-key.mts'

interface ExecResult {
  readonly code: number
  readonly stdout: string
  readonly stderr?: string
}
type Exec = (cmd: string, args: string[], opts?: { cwd: string; maxBuffer?: number }) => ExecResult

interface HandedAttempt {
  readonly outcome: string
  readonly stream?: unknown
}
interface HandedRun {
  readonly attempts?: readonly HandedAttempt[]
  readonly ownedFix?: { readonly status: string; readonly stream: string }
}

export interface TrainTicketFate {
  readonly branch: string
  /** The head the train's ticket stands at now; null: no ticket. */
  readonly sha: string | null
  readonly state: string | null
  readonly status: string | null
  readonly updatedAt: string | null
}

export type HealHandoffFate =
  | { readonly kind: 'none' }
  | { readonly kind: 'landed'; readonly via: string; readonly branch: string }
  /** `repair`: the owner repairing a `failed` ticket's branch; null: the train itself still holds the ticket. */
  | {
      readonly kind: 'in_train'
      readonly ticket: TrainTicketFate
      readonly repair: RepairOwner | null
    }
  | { readonly kind: 'rejected'; readonly tickets: readonly TrainTicketFate[] }
  | { readonly kind: 'fault'; readonly detail: string }

const SHA_RE = /^[0-9a-f]{40}$/
const IN_TRAIN = new Set(['queued', 'in_flight', 'landed'])
/** A `landed` / `NOOP` ticket was already in base: an empty heal, never a fix still in flight. */
const inTrain = (t: TrainTicketFate): boolean =>
  t.state !== null && IN_TRAIN.has(t.state) && !(t.state === 'landed' && t.status === 'NOOP')

const shaOf = (v: unknown): string | null => (typeof v === 'string' && SHA_RE.test(v) ? v : null)

/** The branch a heal of `rs` merged, if any, and every branch one handed to the train. */
function handoffsOf(rs: HandedRun | undefined): {
  readonly merged: string | null
  readonly enqueued: ReadonlySet<string>
} {
  let merged: string | null = null
  const enqueued = new Set<string>()
  const add = (outcome: string, stream: unknown) => {
    if (typeof stream !== 'string' || !stream) return
    const branch = `agents/${stream}`
    if (outcome === 'merged' || outcome === HEAL_ALREADY_ON_MAIN) merged ??= branch
    else if (outcome === 'enqueued') enqueued.add(branch)
  }
  for (const a of rs?.attempts ?? []) add(a.outcome, a.stream)
  if (rs?.ownedFix) add(rs.ownedFix.status, rs.ownedFix.stream)
  return { merged, enqueued }
}

interface QueueEntry {
  readonly branch?: unknown
  readonly sha?: unknown
  readonly state?: unknown
  readonly status?: unknown
  readonly updatedAt?: unknown
}

/** The queue `status` CLI's last stdout line is the queue JSON document (`{ schema, entries }`). */
function readEntries(r: ExecResult): QueueEntry[] | string {
  if (r.code !== 0) {
    const tail = `${r.stderr ?? ''}`.trim().split('\n').at(-1) ?? ''
    return `merge-train status exit ${r.code}${tail ? `: ${tail}` : ''}`
  }
  const last = r.stdout.trim().split('\n').at(-1) ?? ''
  let doc: unknown
  try {
    doc = JSON.parse(last)
  } catch (err) {
    return `merge-train status: unparsable queue document (${(err as Error).message})`
  }
  const entries = (doc as { entries?: unknown } | null)?.entries
  return Array.isArray(entries)
    ? (entries as QueueEntry[])
    : 'merge-train status: queue document has no entries array'
}

/** Train-recorded MERGED landings (`readTrainLandingRecords` semantics, read through the `status` CLI). */
const landingRecordsOf = (entries: readonly QueueEntry[]): LandingRecord[] =>
  entries.flatMap(e =>
    e?.state === 'landed' && e.status === 'MERGED' && typeof e.branch === 'string' && shaOf(e.sha)
      ? [{ branch: e.branch, sha: e.sha as string }]
      : [],
  )

/**
 * The train holds one ticket per branch: the newest entry is the heal's, wherever its head moved since, unless it
 * landed an earlier head than the branch's `tip` (undefined: the branch resolves to none, so nothing contradicts it).
 */
function ticketFor(
  entries: readonly QueueEntry[],
  branch: string,
  tip: string | undefined,
): TrainTicketFate {
  const newest = entries.findLast(x => x?.branch === branch)
  const earlier = newest?.state === 'landed' && tip !== undefined && newest.sha !== tip
  const e = earlier ? undefined : newest
  const str = (v: unknown) => (typeof v === 'string' ? v : null)
  return {
    branch,
    sha: shaOf(e?.sha),
    state: str(e?.state),
    status: str(e?.status),
    updatedAt: str(e?.updatedAt),
  }
}

/** The live (or, within the deadline, unreadable) owner repairing a `failed` ticket's branch; null: nobody does. */
function repairOwnerOf(
  t: TrainTicketFate,
  env: NodeJS.ProcessEnv,
  say: (line: string) => void,
): RepairOwner | null {
  if (t.state !== 'failed') return null
  const owner = readRepairOwner(streamKeyOf(t.branch), env)
  switch (owner.kind) {
    case 'holding':
    case 'between_passes':
      return owner
    case 'ended':
    case 'unclaimed':
      return null
    case 'unreadable': {
      // A ticket without a readable clock is past it: a wait is never unbounded.
      const pending = Date.now() - Date.parse(t.updatedAt ?? '') < MERGE_LOCK_TIMEOUT_MS
      say(
        `HEAL_REPAIR_OWNER_UNREADABLE branch=${t.branch} failed_at=${t.updatedAt ?? '-'} ` +
          `deadline_h=${MERGE_LOCK_TIMEOUT_MS / 3_600_000} verdict=${pending ? 'pending' : 'rejected'} ${owner.detail}`,
      )
      return pending ? owner : null
    }
    default:
      return assertNever(owner)
  }
}

/**
 * Resolve the fate of `rs`'s handed-off heals. `failedHead` is the red run's head sha, the heal branches' launch base:
 * a tip it already contains never counts as landed (an empty heal branch is not a fix).
 */
export function healHandoffFate({
  exec,
  env,
  say,
  root,
  branch,
  failedHead,
  rs,
}: {
  exec: Exec
  /** Names the state dir of the repair claims. */
  env: NodeJS.ProcessEnv
  say: (line: string) => void
  root: string
  branch: string
  failedHead: string
  rs: HandedRun | undefined
}): HealHandoffFate {
  const { merged, enqueued } = handoffsOf(rs)
  if (merged) return { kind: 'landed', via: 'merged', branch: merged }
  if (enqueued.size === 0) return { kind: 'none' }
  // The train's own document, unbounded: it grows with every ticket, and past 8 MiB a cut read made every tick a fault.
  const read = readEntries(
    exec('node', [MERGE_TRAIN_QUEUE_CLI, 'status'], { cwd: root, maxBuffer: Infinity }),
  )
  if (typeof read === 'string') return { kind: 'fault', detail: read }
  const tips = new Map<string, string>()
  if (SHA_RE.test(failedHead)) {
    const landingRecords = landingRecordsOf(read)
    for (const b of enqueued) {
      let v: ReturnType<typeof landedOnMain>
      try {
        v = landedOnMain(
          {
            branch: b,
            tipRefs: [`refs/heads/${b}`],
            mainRefs: [`refs/remotes/origin/${branch}`],
            landingRecords,
            witnessedTip: null,
            freshness: { kind: 'past-base', base: failedHead },
          },
          spawnGitRun(root),
        )
      } catch (err) {
        return { kind: 'fault', detail: `landedOnMain ${b}: ${(err as Error).message}` }
      }
      // `main_absent` (origin/<branch> unresolvable) judges nothing landed: the ticket decides.
      if (v.kind === 'landed') return { kind: 'landed', via: v.via, branch: b }
      if ('tip' in v) tips.set(b, v.tip)
    }
  }
  const tickets = [...enqueued].map(b => ticketFor(read, b, tips.get(b)))
  const live = tickets.find(inTrain)
  if (live) return { kind: 'in_train', ticket: live, repair: null }
  for (const ticket of tickets) {
    const repair = repairOwnerOf(ticket, env, say)
    if (repair) return { kind: 'in_train', ticket, repair }
  }
  return { kind: 'rejected', tickets }
}

export type HandFixes =
  | { readonly kind: 'files'; readonly files: readonly string[] }
  | { readonly kind: 'fault'; readonly detail: string }

/**
 * Which of `files` (a red run's failing tests) somebody else is already fixing: main changed one past the failed head,
 * whose CI has not judged it yet, or a queued / in-flight ticket of any branch changes it. A person's fix has no heal
 * record, so a worker used to start beside it (2026-12-26). It holds the red only until that fix is judged: a later
 * run that is still red has the fix in its own head and heals.
 */
export function handFixedFiles(o: {
  readonly exec: Exec
  readonly root: string
  readonly branch: string
  readonly failedHead: string
  readonly files: readonly string[]
}): HandFixes {
  const { exec, root, files } = o
  if (files.length === 0) return { kind: 'files', files: [] }
  const read = readEntries(
    exec('node', [MERGE_TRAIN_QUEUE_CLI, 'status'], { cwd: root, maxBuffer: Infinity }),
  )
  if (typeof read === 'string') return { kind: 'fault', detail: read }
  const main = `origin/${o.branch}`
  const live = read.flatMap(e =>
    e?.state === 'queued' || e?.state === 'in_flight' ? (shaOf(e.sha) ?? []) : [],
  )
  // An unreadable range names no fix: the red heals as before.
  const changedIn = (range: string): string[] => {
    const args = ['-C', root, 'diff', '--name-only', '--no-renames', range, '--', ...files]
    const r = exec('git', args)
    return r.code === 0 ? r.stdout.split('\n').filter(Boolean) : []
  }
  const ranges = [`${o.failedHead}..${main}`, ...live.map(sha => `${main}...${sha}`)]
  return { kind: 'files', files: [...new Set(ranges.flatMap(changedIn))].sort() }
}

interface FailedJob {
  readonly failedSteps: readonly string[]
  readonly failingTests: readonly string[]
}

/** `tests/x.test.ts :: case` or a bare file -> its test file; null when the entry names no file. */
const testFileOf = (entry: string): string | null =>
  /^(tests\/\S+\.test\.tsx?)(?: :: |$)/.exec(entry)?.[1] ?? null

/** The test files `jobs` failed on: what a heal dispatched for them fixes (stored as `runs[<id>].failingFiles`). */
export const failingFilesOf = (jobs: readonly FailedJob[]): string[] =>
  [...new Set(jobs.flatMap(j => j.failingTests.flatMap(t => testFileOf(t) ?? [])))].sort()

/**
 * The failed jobs no fix in the merge train covers yet. Two red runs of one breakage each got a worker, the second while
 * the first one's fix was queued (2026-12-26). `queued` names the test files other runs' in-train heals fix; a job is
 * covered when every test it names is in one of them, and an aggregator job (`aggregates`) when all others are. A job
 * that names no test, or as many as the log reader keeps (`maxTests`: there may be more), is never covered.
 */
export function uncoveredJobs<J extends FailedJob>(
  jobs: readonly J[],
  queued: ReadonlySet<string>,
  o: { readonly aggregates: (job: J) => boolean; readonly maxTests: number },
): readonly J[] {
  const covered = (j: J) =>
    j.failingTests.length > 0 &&
    j.failingTests.length < o.maxTests &&
    j.failingTests.every(t => queued.has(testFileOf(t) ?? ''))
  const open = jobs.filter(j => !covered(j))
  return open.every(o.aggregates) && open.length < jobs.length ? [] : open
}
