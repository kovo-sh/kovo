import { spawnSync } from 'node:child_process'
import { existsSync, readFileSync } from 'node:fs'
import { basename, join, resolve } from 'node:path'
import { isOk, tryResult } from '../../src/server/core/fx/result.ts'
import { resolveFleetPaths } from '../fleet-snapshot.mts'
import {
  claimItems,
  compileDag,
  doneItems,
  mutateBacklog,
  rankNext,
  readBacklog,
  releaseItems,
  writeFileAtomic,
} from './coord-backlog.mts'
import type { BacklogItem, DagJob } from './coord-backlog.mts'
import { shouldRelayDispatchToHost } from './dispatch-from-node.mts'
import { readQueue } from './merge-train-queue-store.mts'
import {
  type LandingRecord,
  landedOnMain,
  readTrainLandingRecords,
  spawnGitRun,
} from './landed-on-main.mts'
import { parseGateDemand } from './pool-gate-demand.mts'
import { leasesDisabled, type LeaseSnapshot, type MemoryLeaseStore } from './pool-leases.mjs'
import { escalatedBranch } from './merge-train-orphan-escalation-row.mts'
import { KovoDispatchUsageError } from './kovo-dispatch-results.mjs'
import { heldBranches } from './merge-train-operator.mts'
import { planRingFence, ringFenceAdmitted, workLaneOfItem } from './proof-gt-ringfence.mts'
import { collectTrainStall } from './merge-train-stall.mts'
import type { StallEntry, TrainStall } from './merge-train-stall.mts'
import {
  admitByHeadroom,
  canHost,
  isPriorityZeroRecall,
  LOCAL_DEMAND,
  recallReserveOrder,
  REMOTE_DEMAND,
} from './coord-backlog-drainer-capacity.mts'
import type { PoolTarget, ProbedNode } from './coord-backlog-drainer-capacity.mts'
import { activeP0Streams, p0YieldSkip, type ActiveP0 } from './coord-backlog-drainer-p0-yield.mts'
import { liveTicketStreams } from './coord-backlog-drainer-p0-yield.mts'
import { qaInFlight, qaSerialSkip } from './coord-backlog-drainer-qa-serial.mts'
import {
  readRecallSprintLock,
  sprintLockSkip,
  type RecallSprintLock,
} from './coord-backlog-drainer-sprint-lock.mts'
import { briefItem, briefLintSkip, type BriefLintSkip } from './coord-backlog-drainer-brief.mts'
import { repeatPatchSkipOf, summarizeRepeatPatchSkips } from './coord-backlog-drainer-brief.mts'
import type { RepeatPatchSkipped } from './coord-backlog-drainer-brief.mts'
import { failingTestNote, failingTestOf } from './coord-backlog-drainer-failing-test.mts'
import type { FailingTest } from './coord-backlog-drainer-failing-test.mts'
import { backlogLane, FEED_LANES, route } from './coord-backlog-drainer-route.mts'
import { startsByItself, type FeedLane } from './coord-backlog-drainer-route.mts'
import { missing, pathPresent, readLiveDag } from './coord-backlog-drainer-live-dag.mts'
import type { BusyJob, Reservation, StartingWave } from './coord-backlog-drainer-live-dag.mts'
import {
  drainerLocks,
  lockWaveItems,
  subsystemLockSkip,
  type DrainerLocks,
  type WaveSubsystemLock,
} from './coord-backlog-drainer-subsystem-lock.mts'
import { loadLedger, plansStand } from '../wave-ledger.mts'
import type { WaveReadyJob } from '../wave-ledger.mts'
import { waveJobDagFields } from './wave-launch-job.mts'
import { kernelLeaseOf, leaseEntryOverlaps as overlaps } from './coord-backlog-drainer-kernel.mts'
import { writeGeneratedBrief } from './log-redact.mts'

const { leaseGlobsOverlap } = (await import(
  new URL('./kovo-dispatch-greening.mjs', import.meta.url).href
)) as { leaseGlobsOverlap(a: string, b: string): boolean }
const { parseDispatchArgs } = (await import(
  new URL('../kovo-dispatch.mjs', import.meta.url).href
)) as {
  parseDispatchArgs(
    argv: string[],
    options: { env: Env; cwd: string; readFile: (path: string) => string },
  ): { jobs: { promptFile: string; stream: string }[] }
}
type PoolLeaseRow = { id: string; node: string; expiresAt: number; pid: number }
type SnapshotStore = MemoryLeaseStore & {
  ledger: { leases: PoolLeaseRow[]; lastPlacedAt: unknown; gateDemand: unknown }
}
const { createMemoryLeaseStore, readLeaseSnapshot } = (await import(
  new URL('./pool-leases.mjs', import.meta.url).href
)) as {
  createMemoryLeaseStore(): SnapshotStore
  readLeaseSnapshot(opts: { store: SnapshotStore }): LeaseSnapshot
}

const TRAIN_STATES = new Set(['queued', 'in_flight', 'landed', 'failed', 'superseded'])
export const CLAIMED_BY = 'coord-backlog-drainer'
/**
 * `<state>/<WAVES_DIR>/<first row>/` holds a wave's manifest, its briefs and the log of its dispatch. The manifest is the
 * only record that its streams have started.
 */
export const WAVES_DIR = 'coord-backlog-drainer'
export const WAVE_MANIFEST = 'wave.dag.json'
export const WAVE_LOG = 'dispatch.stdout.log'
const CODING_JOB_KINDS = new Set([REMOTE_DEMAND.jobKind, LOCAL_DEMAND.jobKind])
/** Coding WIP is only the drainer's two dispatch kinds: never merge-gate / pre-enqueue-check / kernel-review leases. */
export const isCodingLease = (lease: { jobKind: string }) => CODING_JOB_KINDS.has(lease.jobKind)
type Env = Record<string, string | undefined>
export type { StartingWave }
interface FleetState {
  red: boolean
  /** merge-train-stall `evaluateTrainStall` over the live queue + merge lock (the `--status` TRAIN_STALL facts). */
  trainStall: Pick<TrainStall, 'stalled' | 'reasons'>
  liveWip: number // Coding WIP only: DAG jobs, starting jobs, other `isCodingLease` leases (C89 W1-S2a).
  busyJobs: BusyJob[]
  starting: Reservation[]
  /** Starting jobs whose dispatcher has not recorded a placement lease yet (their headroom is reserved here). */
  unleased: Reservation[]
  pool: LeaseSnapshot
  /** Unlanded P0 streams that p1/p2/p3 rows yield to (coord-backlog-drainer-p0-yield.mts). */
  p0Streams: readonly ActiveP0[]
  /** QA-room tickets in work or waiting to land (coord-backlog-drainer-qa-serial.mts). */
  qaInFlight: readonly string[]
  /** `<state>/recall-sprint-lock.json`: while active only P0 / recall / sprint-stream rows are pulled. */
  sprintLock: RecallSprintLock
  /** Shared cross-bot subsystem locks and this drainer's holder identity in them. */
  subsystemLocks: DrainerLocks
}
type RoutedJob = Omit<DagJob, 'allowKernel' | 'kernelReview'> & { extraRef?: string[] } & (
    | { model: 'opus'; allowKernel: true; kernelReview: true; effort?: 'medium' }
    | { model: 'opus' | 'sol-fast'; allowKernel: false; kernelReview: false }
    | ReturnType<typeof waveJobDagFields>
  )
/** Approved wave-ledger jobs ready to launch, and the ledger with their plans. */
export interface WaveFeed {
  readonly ledgerPath: string
  readonly ready: readonly WaveReadyJob[]
}
/** The wave-ledger jobs of a planned wave (null: it carries none). */
type WaveLaunchClaims = { ledgerPath: string; claims: WaveReadyJob[] } | null
interface Wave {
  items: BacklogItem[]
  /** Each selected stream's feeder lane, in `items` order. */
  lanes: FeedLane[]
  launches: WaveLaunchClaims
  skippedBriefLint: BriefLintSkip[]
  repeatPatchSkipped: RepeatPatchSkipped
  placements: (Reservation & { node: string })[]
  manifest: { title: string; jobs: RoutedJob[] }
  manifestPath: string
  briefs: { path: string; text: string }[]
  command: string[]
  subsystemLocks: DrainerLocks
}
type BlockReason = 'red-lock' | 'train-stalled' | 'max-wip' | 'no-eligible-items' | 'no-headroom'
type Decision =
  | {
      status: 'blocked'
      reason: Exclude<BlockReason, 'train-stalled' | 'no-headroom' | 'no-eligible-items'>
    }
  | {
      status: 'blocked'
      reason: 'no-eligible-items'
      skippedBriefLint?: BriefLintSkip[]
      repeatPatchSkipped?: RepeatPatchSkipped
      /** Ready streams held back only because a live job of the same stream has no resolvable lease. */
      blockedByLeaselessStream?: string[]
    }
  | { status: 'blocked'; reason: 'train-stalled'; stall: string[] }
  | {
      status: 'blocked'
      reason: 'no-headroom'
      waits: Partial<Record<PoolTarget, string>>
      repeatPatchSkipped?: RepeatPatchSkipped
    }
  | { status: 'planned'; wave: Wave }

function optionalFile(path: string): string | null {
  try {
    return readFileSync(path, 'utf8')
  } catch (err) {
    if (!missing(err)) throw err
    return null
  }
}

/** `{ [node]: finite epoch ms }`: the only lastPlacedAt shape the scheduler records. */
const placedAtMap = (raw: unknown) =>
  typeof raw === 'object' &&
  raw !== null &&
  !Array.isArray(raw) &&
  Object.values(raw).every(ts => typeof ts === 'number' && Number.isFinite(ts))

/** The scheduler can recover a corrupt advisory ledger as empty. Admission requires readable evidence. */
function readPool(env: Env, leasePath: string) {
  if (leasesDisabled(env)) throw new Error('pool lease accounting is disabled')
  const store = createMemoryLeaseStore()
  const text = optionalFile(leasePath)
  if (text !== null) {
    let ledger: { leases?: PoolLeaseRow[] } | null
    try {
      ledger = JSON.parse(text)
    } catch (err) {
      throw new Error(`${leasePath}: ${(err as Error).message}`, { cause: err })
    }
    if (
      !Array.isArray(ledger?.leases) ||
      ledger.leases.some(
        lease =>
          typeof lease?.id !== 'string' ||
          typeof lease.node !== 'string' ||
          !Number.isFinite(lease.expiresAt) ||
          !Number.isSafeInteger(lease.pid) ||
          lease.pid <= 0,
      )
    )
      throw new Error(`${leasePath}: malformed pool lease ledger`)
    store.ledger.leases = ledger.leases
    const { lastPlacedAt, gateDemand } = ledger as { lastPlacedAt?: unknown; gateDemand?: unknown }
    // A malformed gate demand would read as "no merge gate waiting" and admit workers past gate priority.
    if (gateDemand !== undefined && gateDemand !== null && parseGateDemand(gateDemand) === null)
      throw new Error(`${leasePath}: malformed pool lease gateDemand`)
    if (lastPlacedAt !== undefined && !placedAtMap(lastPlacedAt))
      throw new Error(`${leasePath}: malformed pool lease lastPlacedAt`)
    if (lastPlacedAt !== undefined) store.ledger.lastPlacedAt = lastPlacedAt
    if (gateDemand !== undefined) store.ledger.gateDemand = gateDemand
  }
  // The ledger is published by rename. Apply the scheduler's liveness rules to those exact bytes
  // using its memory backend, keeping this observer read-only even when expired rows are present.
  return readLeaseSnapshot({ store })
}

function stallEntry(ticket: object): StallEntry {
  const row = ticket as Record<keyof StallEntry, unknown>
  const text = (value: unknown) => (typeof value === 'string' ? value : undefined)
  const claimedBy = row.claimedBy
  return {
    branch: String(row.branch),
    state: String(row.state),
    priority: text(row.priority),
    enqueuedAt: text(row.enqueuedAt),
    updatedAt: text(row.updatedAt),
    claimedBy: typeof claimedBy === 'number' ? claimedBy : null,
    claimedAt: text(row.claimedAt) ?? null,
    claimOwner: row.claimOwner,
  }
}

export function readDrainerFleet(
  env: Env,
  waves: readonly StartingWave[] = [],
  repoDir: string,
  startedThisTick: ReadonlySet<string> = new Set(),
): FleetState {
  if (shouldRelayDispatchToHost(env))
    throw new Error('run the backlog drainer on the dispatcher host')
  const paths = resolveFleetPaths({ env })
  const red = pathPresent(paths.redLock)
  const queueDoc = readQueue(paths.queue)
  const tickets = queueDoc.entries
  if (tickets.some(ticket => !TRAIN_STATES.has(ticket?.state)))
    throw new Error(`${paths.queue}: invalid train ticket state`)
  const pool = readPool(env, paths.leases ?? join(paths.stateDir, 'pool-leases.json'))
  const { leases } = pool
  const backlog = readBacklog(paths.backlog)
  const claimed = new Map(
    backlog.flatMap(row => (row.status === 'claimed' ? [[row.id, row.files]] : [])),
  )
  const { busyJobs, starting } = readLiveDag(paths.dagRuns, waves, claimed)
  // run-batch leases use the dispatcher PID and job name (the stream); count all other leases separately.
  const key = (job: { pid: number; stream: string | null }) => `${job.pid}:run-batch:${job.stream}`
  const seen = new Set([...busyJobs, ...starting].filter(job => job.stream !== null).map(key))
  const leased = new Set(leases.map(lease => `${lease.pid}:${lease.caller}`))
  const unseen = leases.filter(lease => !seen.has(`${lease.pid}:${lease.caller}`))
  // The typed ticket surface omits the claim fields; merge-queue-daemon `--status` feeds the same raw rows.
  const held = heldBranches(queueDoc)
  const { stalled, reasons } = collectTrainStall(repoDir, tickets.map(stallEntry), held)
  const liveOrStartingStreams = new Set([...busyJobs, ...starting].flatMap(job => job.stream ?? []))
  return {
    red,
    trainStall: { stalled, reasons },
    liveWip: busyJobs.length + starting.length + unseen.filter(isCodingLease).length,
    busyJobs,
    starting,
    unleased: starting.filter(job => !leased.has(key(job))),
    pool,
    p0Streams: activeP0Streams(backlog, tickets, liveOrStartingStreams),
    qaInFlight: qaInFlight(
      backlog,
      new Set([...liveOrStartingStreams, ...startedThisTick]),
      liveTicketStreams(tickets),
    ),
    sprintLock: readRecallSprintLock(paths.stateDir),
    subsystemLocks: drainerLocks(env, CLAIMED_BY),
  }
}

const leasesMeet = (a: readonly string[], b: readonly string[]) =>
  a.some(x => b.some(y => overlaps(x, y) || overlaps(y, x) || leaseGlobsOverlap(x, y)))

/** An approved wave-ledger job as a dispatchable row (its own brief and lease; claimed in the ledger, not backlog). */
export function waveItem(ready: WaveReadyJob, repoDir: string): BacklogItem {
  const { wave, stream, approvedAt, job } = ready
  return {
    id: stream,
    source: `wave-ledger:${wave}`,
    track: 'wave',
    priority: 'p0',
    urgency: 'pull',
    files: [...job.lease],
    summary: `Wave ${wave} stream ${stream}`,
    briefPath: resolve(repoDir, job.brief),
    ...(job.allowKernel ? { allowKernel: true } : {}),
    status: 'open',
    createdAt: approvedAt,
    updatedAt: approvedAt,
  }
}

/**
 * Per-lane rank, then cross-lane passes keeping only candidates lease-disjoint from every higher-ranked pick. P0 recall
 * rows pass first (SYSTEMATIC-RECALL-10X-OPS: b), so a hygiene row never shadows a recall row's lease. Inside a lane,
 * rows with a failing test rank before the others.
 */
function rankLanes(
  byLane: ReadonlyMap<FeedLane, BacklogItem[]>,
  proven: ReadonlyMap<string, FailingTest>,
): BacklogItem[] {
  const picked: BacklogItem[] = []
  for (const recall of [true, false])
    for (const lane of FEED_LANES) {
      const rows = (byLane.get(lane) ?? []).filter(item => isPriorityZeroRecall(item) === recall)
      const tested = rankNext(rows.filter(item => proven.has(item.id)))
      for (const item of [...tested, ...rankNext(rows.filter(item => !proven.has(item.id)))])
        if (!picked.some(p => p.id === item.id || leasesMeet(p.files, item.files)))
          picked.push(item)
    }
  return picked
}

/** The streams of a wave, by its manifest. */
export const listedStreams = (manifest: string): string[] =>
  (JSON.parse(readFileSync(manifest, 'utf8')) as { jobs: { stream: string }[] }).jobs.map(
    job => job.stream,
  )

/**
 * The folder for a new wave. A folder says how each of its streams ended, so it is used again only when all of them are
 * in the new wave; one that cannot be read is left alone.
 */
function waveFolder(root: string, streams: readonly string[]): string {
  for (let n = 1; ; n++) {
    const dir = join(root, n === 1 ? streams[0]! : `${streams[0]}.${n}`)
    const manifest = join(dir, WAVE_MANIFEST)
    if (!existsSync(manifest)) return dir
    const listed = tryResult(() => listedStreams(manifest), String)
    if (isOk(listed) && listed.value.every(stream => streams.includes(stream))) return dir
  }
}

export async function planWave(
  items: readonly BacklogItem[],
  fleet: FleetState,
  {
    maxWip,
    stateDir,
    repoDir,
    probe,
    now = Date.now(),
    waveFeed = null,
    kernelStreams = Infinity,
  }: {
    maxWip: number
    stateDir: string
    repoDir: string
    probe: () => Promise<readonly ProbedNode[]>
    now?: number
    /** Lane 1: approved wave-ledger jobs ready to launch (null: no ledger feed). */
    waveFeed?: WaveFeed | null
    /** Target concurrent kernel streams (live kernel-leased jobs + this wave); Infinity = lease disjointness only. */
    kernelStreams?: number
  },
): Promise<Decision> {
  if (fleet.red) return { status: 'blocked', reason: 'red-lock' }
  if (fleet.trainStall.stalled)
    return { status: 'blocked', reason: 'train-stalled', stall: fleet.trainStall.reasons }
  const wip = fleet.liveWip
  if (wip >= maxWip) return { status: 'blocked', reason: 'max-wip' }

  const occupied = [
    ...fleet.busyJobs,
    ...fleet.starting.map(job => ({ stream: job.stream, lease: job.files })),
  ]
  const kernelLease = kernelLeaseOf(repoDir)
  const isKernel = (item: BacklogItem) => item.allowKernel === true || kernelLease(item.files)
  const waves = new Map((waveFeed?.ready ?? []).map(ready => [ready.stream, ready]))
  // Routing reads the probe through selectNode's own permanent refusals (lifecycle, probe, codex capability): with no
  // `local` node able to host a Codex job, local-bound rows go to remote Opus, never parked.
  const nodes = await probe()
  const localHosts = nodes.some(node => canHost(node, LOCAL_DEMAND))
  const demandOf = (item: BacklogItem) =>
    route(item, isKernel(item), waves.get(item.id), localHosts)
  const skippedBriefLint: BriefLintSkip[] = []
  const lintClean = (item: BacklogItem) => {
    const skip = briefLintSkip(item, demandOf(item).pool === 'remote')
    if (skip) skippedBriefLint.push(skip)
    return skip === null
  }
  const repeatPatchSkip = repeatPatchSkipOf(repoDir)
  const patchSkips: RepeatPatchSkipped['items'] = []
  const patchClear = (item: BacklogItem) => {
    const skip = repeatPatchSkip(item)
    if (skip) patchSkips.push(skip)
    return skip === null
  }
  const p0Clear = (item: BacklogItem) => {
    const skip = p0YieldSkip(item, fleet.p0Streams, { meet: leasesMeet, kernelLease })
    if (skip) skippedBriefLint.push(skip)
    return skip === null
  }
  const qaClear = (item: BacklogItem) => {
    const skip = qaSerialSkip(item, fleet.qaInFlight)
    if (skip) skippedBriefLint.push(skip)
    return skip === null
  }
  const sprintClear = (item: BacklogItem) => {
    const skip = sprintLockSkip(item, fleet.sprintLock)
    if (skip) skippedBriefLint.push(skip)
    return skip === null
  }
  const subsystemClear = (item: BacklogItem) => {
    const skip = subsystemLockSkip(item, fleet.subsystemLocks)
    if (skip) skippedBriefLint.push(skip)
    return skip === null
  }
  const leaselessHolds = new Set<string>()
  const free = (item: BacklogItem) =>
    !occupied.some(job => {
      if (job.stream === item.id) {
        if (job.lease === null) leaselessHolds.add(item.id)
        return true
      }
      // A live job with no resolvable lease (DAG entry and claimed backlog row both lack one) fails closed against
      // its own stream only: one lease-less repair job never freezes every unrelated wave/backlog stream.
      if (job.lease === null) return false
      return job.lease.some(lease => item.files.some(file => overlaps(file, lease)))
    })
  // An approved wave job never leases kernel files its plan did not approve (fail closed: never launched).
  const kernelApproved = (ready: WaveReadyJob) => {
    if (ready.job.allowKernel || !kernelLease(ready.job.lease)) return true
    const reason = `wave_plan: ${ready.wave} leases kernel files without allowKernel`
    skippedBriefLint.push({ id: ready.stream, file: ready.job.brief, reason })
    return false
  }
  const failingTest = failingTestOf(repoDir)
  const proven = new Map<string, FailingTest>()
  const byLane = new Map<FeedLane, BacklogItem[]>([['wave', []]])
  for (const ready of waves.values()) {
    const row = waveItem(ready, repoDir)
    if (
      free(row) &&
      kernelApproved(ready) &&
      subsystemClear(row) &&
      patchClear(row) &&
      lintClean(row)
    )
      byLane.get('wave')!.push(row)
  }
  // Lint before ranking: a skipped item never displaces a file-overlapping healthy sibling from the wave.
  for (const item of items) {
    if (
      !startsByItself(item) ||
      waves.has(item.id) ||
      !sprintClear(item) ||
      !free(item) ||
      !qaClear(item) ||
      !p0Clear(item) ||
      !subsystemClear(item) ||
      !patchClear(item) ||
      !lintClean(item)
    )
      continue
    const test = failingTest(item)
    if (test) proven.set(item.id, test)
    const lane = backlogLane(item)
    byLane.set(lane, [...(byLane.get(lane) ?? []), item])
  }
  const repeatPatchSkipped = summarizeRepeatPatchSkips(patchSkips)
  const patchDetail = patchSkips.length ? { repeatPatchSkipped } : {}
  // Kernel streams beyond the target wait for a later tick. Live kernel-leased jobs hold their share.
  let kernelRoom =
    kernelStreams - occupied.filter(job => job.lease !== null && kernelLease(job.lease)).length
  const laneOf = new Map([...byLane].flatMap(([lane, rows]) => rows.map(row => [row.id, lane])))
  const eligible = rankLanes(byLane, proven).filter(item => !isKernel(item) || kernelRoom-- > 0)
  // >= 50% of each pool's admitted slots go to open P0 recall rows; identity order when none is open.
  const reserve = eligible.map(item => ({
    pool: demandOf(item).pool,
    recall: isPriorityZeroRecall(item),
  }))
  const reserved = recallReserveOrder(reserve).map(index => eligible[index]!)
  // Proof-GT ring-fence: while proof_gt work is live or dispatchable, non-background rows place first and background
  // holds <= 30% of coding slots (proof-gt-ringfence.mts; work-conserving when no proof_gt work exists).
  const liveStreams = [...fleet.busyJobs, ...fleet.starting].map(job => job.stream)
  const fence = planRingFence(reserved.map(workLaneOfItem), liveStreams)
  const ranked = fence.order.map(index => reserved[index]!)
  if (ranked.length === 0)
    return {
      status: 'blocked',
      reason: 'no-eligible-items',
      ...(skippedBriefLint.length ? { skippedBriefLint } : {}),
      ...patchDetail,
      ...(leaselessHolds.size ? { blockedByLeaselessStream: [...leaselessHolds] } : {}),
    }
  const demands = ranked.map(demandOf)
  const { placed, waits } = admitByHeadroom(demands, {
    nodes,
    snapshot: fleet.pool,
    reserved: fleet.unleased.map(job => job.demand),
    room: maxWip - wip,
    now,
  })
  const admitted = ringFenceAdmitted(
    [...placed.keys()].sort((a, b) => a - b),
    {
      lanes: fence.order.map(index => workLaneOfItem(reserved[index]!)),
      liveWip: wip,
      liveStreams,
      active: fence.active,
    },
  )
  const selected = admitted.map(index => ranked[index]!)
  const first = selected[0]
  if (!first) return { status: 'blocked', reason: 'no-headroom', waits, ...patchDetail }
  const claims = selected.flatMap(item => waves.get(item.id) ?? [])

  const dir = waveFolder(
    join(stateDir, WAVES_DIR),
    selected.map(item => item.id),
  )
  const manifestPath = join(dir, WAVE_MANIFEST)
  const { manifest, briefs } = compileDag(selected.map(briefItem), {
    out: manifestPath,
    briefDir: dir,
    title: `coord-backlog auto-drain (${selected.length} jobs)`,
    model: 'opus',
  })
  const jobs = manifest.jobs.map((job, index): RoutedJob => {
    const item = selected[index]!
    const ready = waves.get(item.id) // an approved wave job launches exactly as its plan says
    if (ready) return { ...job, ...waveJobDagFields(ready.job) }
    if (isKernel(item))
      return {
        ...job,
        model: 'opus',
        allowKernel: true,
        kernelReview: true,
        ...(item.track === 'c60' ? { effort: 'medium' } : {}),
      }
    const model = demands[admitted[index]!]!.pool === 'local' ? 'sol-fast' : 'opus'
    return { ...job, model, allowKernel: false, kernelReview: false }
  })
  const extraKernelBriefs = new Set(
    jobs
      .filter(
        job =>
          job.kernelReview && !job.lease.some(file => /^src\/server\/(proof-)?kernel\//.test(file)),
      )
      .map(job => job.stream),
  )
  const placements = admitted.map(index => ({
    stream: ranked[index]!.id,
    files: ranked[index]!.files,
    demand: demands[index]!,
    node: placed.get(index)!,
  }))
  // Codex jobs run on the dispatcher host under any --pool (CODEX-LOCAL-ONLY), so `remote` keeps every Opus job
  // (kernel ones included) off `local` while mixed waves still launch their Codex jobs locally.
  const pool = placements.every(job => job.demand.pool === 'local') ? 'local' : 'remote'
  return {
    status: 'planned',
    wave: {
      items: selected,
      lanes: selected.map(item => laneOf.get(item.id)!),
      launches:
        claims.length && waveFeed !== null ? { ledgerPath: waveFeed.ledgerPath, claims } : null,
      skippedBriefLint,
      repeatPatchSkipped,
      placements,
      manifest: {
        ...manifest,
        jobs: jobs.map(job => {
          const test = proven.get(job.stream)
          return test ? { ...job, extraRef: [test.sha] } : job
        }),
      },
      manifestPath,
      briefs: briefs.map(({ path, text }) => {
        const stream = basename(path, '.md')
        const test = proven.get(stream)
        const kernelNote = extraKernelBriefs.has(stream)
          ? '\nKernel changes require a `Fixes:` trailer naming its ticket ID (R3-05 review).\n'
          : ''
        return { path, text: text + kernelNote + (test ? failingTestNote(test) : '') }
      }),
      command: [
        process.execPath,
        join(repoDir, 'scripts/kovo-dispatch.mjs'),
        '--dag',
        manifestPath,
        '--pool',
        pool,
        '--auto-merge',
      ],
      subsystemLocks: fleet.subsystemLocks,
    },
  }
}

/** All-or-none cross-bot subsystem locks for a planned wave (each stream's held until its DAG node finishes). */
export const lockWave = (wave: Wave): WaveSubsystemLock =>
  lockWaveItems(wave.items, wave.subsystemLocks)

/** The dispatcher's own parser over the planned wave, before any claim. A refusal throws `KovoDispatchUsageError`. */
export function checkWave(wave: Wave, env: Env, repoDir: string): void {
  const { jobs } = parseDispatchArgs(wave.command.slice(2), {
    env,
    cwd: repoDir,
    readFile: path => {
      if (path !== wave.manifestPath) throw new Error(`unexpected dispatch manifest path ${path}`)
      return JSON.stringify(wave.manifest)
    },
  })
  const generated = new Map(wave.briefs.map(brief => [brief.path, brief.text]))
  for (const job of jobs) {
    const text = tryResult(
      () => generated.get(job.promptFile) ?? readFileSync(job.promptFile, 'utf8'),
      String,
    )
    if (!isOk(text)) throw new KovoDispatchUsageError(`${job.stream}: ${text.error}`)
    if (!text.value.trim())
      throw new KovoDispatchUsageError(`${job.stream}: empty brief ${job.promptFile}`)
  }
}

/**
 * Use the backlog CLI's transaction and claim transition, with a compare before any mutation: nothing is written when a
 * row or the plan of a wave-ledger job changed meanwhile. The manifest comes first and starts nothing by itself.
 */
export function publishAndClaim(file: string, wave: Wave): boolean {
  const { launches } = wave
  const waveStreams = new Set(launches?.claims.map(claim => claim.stream))
  const rows = wave.items.filter(item => !waveStreams.has(item.id))
  return mutateBacklog(file, items => {
    const current = new Map(items.map(item => [item.id, item]))
    if (
      rows.some(item => JSON.stringify(current.get(item.id)) !== JSON.stringify(item)) ||
      (launches !== null && !plansStand(loadLedger(launches.ledgerPath), launches.claims))
    )
      return { items: null, result: false }
    const ids = rows.map(item => item.id)
    const claimed = ids.length
      ? claimItems(items, ids, CLAIMED_BY, new Date().toISOString()).items
      : null
    for (const brief of wave.briefs) writeGeneratedBrief(brief.path, brief.text)
    writeFileAtomic(wave.manifestPath, `${JSON.stringify(wave.manifest, null, 2)}\n`)
    return { items: claimed, result: true }
  })
}

function git(repoDir: string, args: string[]) {
  const result = spawnSync('git', ['-C', repoDir, ...args], {
    encoding: 'utf8',
    maxBuffer: Infinity,
  })
  if (result.error) throw new Error(`git ${args.join(' ')}: ${result.error.message}`)
  return result
}

/** 0 = yes, 1 = no; anything else (missing repo, bad ref syntax) fails the tick loudly. */
function gitYes(repoDir: string, args: string[]): boolean {
  const { status, stderr } = git(repoDir, args)
  if (status === 0 || status === 1) return status === 0
  throw new Error(`git ${args.join(' ')} exited ${status}: ${stderr.trim()}`)
}

const branchRef = (id: string) => `refs/heads/agents/${id}`
const branchExists = (repoDir: string, id: string) =>
  gitYes(repoDir, ['show-ref', '--verify', '--quiet', branchRef(id)])

/**
 * A dispatch exit 2 is kovo-dispatch's pre-spawn usage/brief-lint rejection. Hand those claims back to `open` unless
 * the stream left an `agents/<id>` branch (it started after all), so a rejected wave never strands its items.
 */
export function releaseUnstartedClaims(
  file: string,
  ids: readonly string[],
  repoDir: string,
): string[] {
  return releaseClaims(
    file,
    ids.filter(id => !branchExists(repoDir, id)),
  )
}

/** The rows with the drainer's own claims among `ids` open again, started or not (`items` is null when there is none). */
export function releaseRows(
  items: readonly BacklogItem[],
  ids: readonly string[],
): { items: BacklogItem[] | null; result: string[] } {
  const release = items
    .filter(i => ids.includes(i.id) && i.status === 'claimed' && i.claimedBy === CLAIMED_BY)
    .map(i => i.id)
  if (release.length === 0) return { items: null, result: [] }
  const now = new Date().toISOString()
  return { items: releaseItems(items, release, CLAIMED_BY, now).items, result: release }
}
export const releaseClaims = (file: string, ids: readonly string[]): string[] =>
  mutateBacklog(file, items => releaseRows(items, ids))

/**
 * Lane-1 feed: an approved wave job whose `agents/<stream>` branch already exists started outside this drainer
 * (a manual dispatch), so it is never launched twice.
 */
export function unstartedWaveJobs(ready: readonly WaveReadyJob[], repoDir: string): WaveReadyJob[] {
  return ready.filter(job => !branchExists(repoDir, job.stream))
}

/**
 * Landed claims, judged by the ONE landed-on-main primitive (landed-on-main.mts, QA 77b38ef76): merge, fast-forward,
 * or a merge-train MERGED record naming `agents/<id>` and its tip; a zero-commit branch never counts. An absent ref
 * falls back to the train's recorded tips for that branch (the merge daemon deletes landed branches): backlog ids are
 * single-use (`done` is terminal; a claim is released only while no branch exists), so such a record is this claim's.
 *
 * An open escalation row (merge-train-orphan-escalation-row.mts) is judged by the branch its `ref` names, which predates
 * the row: only a tip committed after the row was written counts. Git is asked for no other open row.
 * The value is the landed tip, and the status the row was judged in.
 */
function mergedClaims(
  items: readonly BacklogItem[],
  repoDir: string,
  landingRecords: readonly LandingRecord[],
): Map<string, { sha: string; was: BacklogItem['status'] }> {
  const merged = new Map<string, { sha: string; was: BacklogItem['status'] }>()
  const run = spawnGitRun(repoDir)
  for (const { id, status, createdAt, ref } of items) {
    const escalated = status === 'open' ? escalatedBranch(ref) : null
    const branch = status === 'claimed' ? `agents/${id}` : escalated
    if (branch === null) continue
    const recorded = landingRecords.filter(r => r.branch === branch).map(r => r.sha)
    const v = landedOnMain(
      {
        branch,
        tipRefs: [`refs/heads/${branch}`, ...recorded],
        mainRefs: ['refs/heads/main'],
        landingRecords,
        witnessedTip: null,
        // A claimed item predates its `agents/<id>` branch: an older tip is a reused name's old landing.
        freshness: { kind: 'committed-since', since: createdAt },
      },
      run,
    )
    if (v.kind === 'landed') merged.set(id, { sha: v.tip, was: status })
    else if (v.kind === 'main_absent')
      throw new Error(`${repoDir}: refs/heads/main does not resolve`)
  }
  return merged
}

/**
 * Mark every `claimed` item whose `agents/<id>` already landed on `main` as `done` (landedSha = the landed tip), so
 * landed work never keeps shadowing the file leases of open items, and every open escalation row whose branch landed.
 * `write: false` (dry-run) applies it in memory only.
 */
export function reconcileMergedClaims(
  file: string,
  repoDir: string,
  { write, trainQueue }: { write: boolean; trainQueue: string },
): { items: BacklogItem[]; reconciled: { id: string; sha: string }[] } {
  // Git evidence is read before the backlog lock; only the transition (rows whose status still stands) runs under it.
  const merged = mergedClaims(readBacklog(file), repoDir, readTrainLandingRecords(trainQueue))
  const apply = (items: BacklogItem[]) => {
    const now = new Date().toISOString()
    let next = items
    const reconciled: { id: string; sha: string }[] = []
    for (const [id, { sha, was }] of merged) {
      if (next.find(i => i.id === id)?.status !== was) continue
      next = doneItems(next, [id], sha, now).items
      reconciled.push({ id, sha })
    }
    return { items: next, reconciled }
  }
  if (!write || merged.size === 0) return apply(readBacklog(file))
  return mutateBacklog(file, items => {
    const result = apply(items)
    return { items: result.reconciled.length ? result.items : null, result }
  })
}
