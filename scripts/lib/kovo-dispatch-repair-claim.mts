/**
 * kovo-dispatch single repair owner per stream + per-row repair pipelining.
 *
 * Claim: an exclusive `flock` on `<state>/repair-claims/<stream>.lock` (the merge-train queue's
 * `acquireQueueLock`; `<state>` = KOVO_STATE_DIR or ~/.config/kovo). Every repair (DAG/--batch
 * auto-repair) and every implement dispatch (fresh or resuming `agents/<stream>`) takes it first; a claim held
 * by another live process logs `REPAIR_SKIPPED_OWNED stream=<s> owner=<pid>` and nothing is dispatched.
 * The flock dies with its process, so a crashed dispatcher never wedges a stream. Claims are
 * re-entrant inside one process (a resume dispatch that bounces may still auto-repair its own row).
 *
 * Pipelining: each job row is repaired the moment its own merge result is `merge-failed`, never after
 * the slowest sibling settles. Concurrency stays bounded by the pool scheduler admission in runBatch.
 *
 * Holder record: a fresh claim writes `<lock>.holder` (`pid=<n>`), which outlives the in-process release. One
 * owner process releases and re-takes the claim between its passes (timeout -> auto-resume, escalation hops), so a
 * free flock alone is NOT "owner done": only a free flock whose recorded holder process has ended is (that process
 * can run no further pass). A free flock with a live or unrecorded holder is inconclusive (merge-infra-verdict.mts).
 *
 * Auto-salvage (`attachAutoSalvage`): before a merge-failed row is repaired, its full merge-gate log is planned by
 * repair-brief `planAutoSalvage`. A salvaged row carries `autoSalvage` (the 1..3 failing unleased test files appended
 * to the repair lease, rendered by `buildRepairPrompt`); an `unknown` bounce additionally gets the gate log's failing
 * test lines restored into its merge summary, and is salvaged only when the dispatcher's own classifier then reads it
 * as repairable (no hard stop, no red main). Every other outcome logs AUTO_SALVAGE_REFUSED and keeps today's path.
 */
import { spawnSync } from 'node:child_process'
import { existsSync, readdirSync, readFileSync, statSync, unlinkSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  type AutoSalvageLease,
  type AutoSalvagePlan,
  type LeaseHolders,
  AUTO_SALVAGE_REFUSAL,
  autoSalvageLogLine,
  planAutoSalvage,
} from './kovo-dispatch-repair-brief.mts'
import {
  type InfraVerdict,
  conclusive,
  foldInfraVerdict,
  inconclusive,
} from './merge-infra-verdict.mts'
import {
  type BootIdentity,
  bootIdentity,
  ownerAlive,
  parseBootIdentity,
} from './boot-safe-lock.mts'
import type { WaitTicket } from './merge-train-dag-wait.mts'
import { followFreshMergeWait } from './merge-train-fresh-wait.mts'

type Env = Record<string, string | undefined>
type Say = (line: string) => void
interface QueueLock {
  release(): void
}
type AcquireLock = (lockPath: string, waitSeconds: number) => QueueLock | null
const sibling = (rel: string) => new URL(rel, import.meta.url).href
const { acquireQueueLock, queueStateDir, queuePath, readQueue } = (await import(
  sibling('./merge-train-queue.mjs')
)) as {
  acquireQueueLock: AcquireLock
  queueStateDir(env: Env): string
  queuePath(env: Env): string
  readQueue(file: string): { entries: readonly (WaitTicket & { readonly branch: string })[] }
}
const { WAIT_EXIT_CODE } = (await import(sibling('../pool-scheduler.mjs'))) as {
  WAIT_EXIT_CODE: number
}

export const REPAIR_OWNED_DETAIL = 'repair-owned'
/** A repair-owned node whose owner process ended without a merge-train ticket for the branch tip. */
export const REPAIR_NO_LANDING_DETAIL = 'repair-owned-no-landing'

export interface ClaimDeps {
  readonly env?: Env
  readonly say?: Say
  readonly acquire?: AcquireLock
}
export interface RepairClaim {
  readonly stream: string
  release(): void
}
export interface RepairRow {
  readonly stream: string
  readonly mode: string
  readonly detail: string | null
  readonly [k: string]: unknown
}

/** This process's live claims: stream -> { count, lock } (released at count 0; process exit drops all). */
const held = new Map<string, { count: number; lock: QueueLock }>()

export function repairClaimPath(stream: string, env: Env = process.env): string {
  return join(queueStateDir(env), 'repair-claims', `${stream}.lock`)
}

/** Owner pid from the lock's `.owner` sidecar (written by acquireQueueLock); a missing sidecar is `unknown`. */
export function repairClaimOwner(lockPath: string): string {
  let text
  try {
    text = readFileSync(`${lockPath}.owner`, 'utf8')
  } catch (err) {
    const e = err as NodeJS.ErrnoException
    if (e.code === 'ENOENT') return 'unknown'
    return `unknown(${e.code ?? e.message})`
  }
  return /^pid=(\d+)$/m.exec(text)?.[1] ?? 'unknown'
}

/**
 * Persist this process as the claim's holder (`pid=` + boot-safe `owner=` identity; read by `repairOwnerDone`).
 * Removed on release (`dropHolder`), so a surviving record names an owner that never released (ended or still live).
 */
function recordHolder(lockPath: string, say: Say): void {
  try {
    const owner = JSON.stringify(bootIdentity(process.pid))
    writeFileSync(`${lockPath}.holder`, `pid=${process.pid}\nowner=${owner}\n`)
  } catch (err) {
    // No record: a later release reads as a clean one (the free flock stays the authoritative "not held" fact).
    say(
      `[kovo-dispatch] notice — repair claim holder record not written: ${(err as Error).message}`,
    )
  }
}

/** Remove this process's holder record on release (before the flock drops, so no later holder's record is lost). */
function dropHolder(lockPath: string, say: Say): void {
  try {
    unlinkSync(`${lockPath}.holder`)
  } catch (err) {
    const e = err as NodeJS.ErrnoException
    if (e.code === 'ENOENT') return
    // A stale record of this (live, then ended) process: waiters judge it by its boot-safe owner identity.
    say(`[kovo-dispatch] notice — repair claim holder record not removed: ${e.code ?? e.message}`)
  }
}

interface HolderRecord {
  readonly pid: number
  /** null = a record written before boot identities (judged by the PID probe alone). */
  readonly owner: BootIdentity | null
}

/** The recorded holder -> conclusive(null) when there is none (released cleanly); unreadable / malformed: inconclusive. */
function recordedHolder(lockPath: string): InfraVerdict<HolderRecord | null> {
  let text
  try {
    text = readFileSync(`${lockPath}.holder`, 'utf8')
  } catch (err) {
    const e = err as NodeJS.ErrnoException
    if (e.code === 'ENOENT') return conclusive(null)
    return inconclusive('no_verdict', `claim holder record unreadable (${e.code ?? e.message})`)
  }
  const pid = Number(/^pid=(\d+)$/m.exec(text)?.[1])
  if (!Number.isSafeInteger(pid) || pid <= 0)
    return inconclusive('no_verdict', 'claim released with a malformed holder record')
  const ownerText = /^owner=(.*)$/m.exec(text)?.[1]
  if (ownerText === undefined) return conclusive({ pid, owner: null })
  let owner: BootIdentity | null
  try {
    owner = parseBootIdentity(JSON.parse(ownerText))
  } catch (err) {
    return inconclusive(
      'no_verdict',
      `claim holder owner identity unparsable (${(err as Error).message})`,
    )
  }
  return owner === null
    ? inconclusive('no_verdict', 'claim released with a malformed holder owner identity')
    : conclusive({ pid, owner })
}

/** The stream claim's recorded holder pid (`<claim>.holder`), or null when none (released) / malformed. */
export function repairClaimLastHolder(stream: string, env: Env = process.env): number | null {
  return foldInfraVerdict(recordedHolder(repairClaimPath(stream, env)), {
    conclusive: (rec: HolderRecord | null): number | null => rec?.pid ?? null,
    inconclusive: () => null,
  })
}

/**
 * Read-only flock probe: is an exclusive `flock` held on `lockPath` right now? Reads the kernel lock table
 * (`/proc/locks`) and never takes the lock, so an owner re-claiming with wait=0 is never refused by a waiter's probe.
 * Matched on inode alone: on btrfs the table's device differs from `stat`'s, and a foreign inode collision only reads
 * as "held" (the waiter keeps waiting: fail closed). An unreadable table is inconclusive, never "free".
 */
export function flockHeld(lockPath: string): InfraVerdict<boolean> {
  let ino: bigint
  try {
    ino = statSync(lockPath, { bigint: true }).ino
  } catch (err) {
    const e = err as NodeJS.ErrnoException
    if (e.code === 'ENOENT') return conclusive(false) // never claimed
    return inconclusive('no_verdict', `claim lock unreadable (${e.code ?? e.message})`)
  }
  let table: string
  try {
    table = readFileSync('/proc/locks', 'utf8')
  } catch (err) {
    const e = err as NodeJS.ErrnoException
    return inconclusive('no_verdict', `kernel lock table unreadable (${e.code ?? e.message})`)
  }
  for (const line of table.split('\n')) {
    const f = line.trim().split(/\s+/)
    // `<n>: FLOCK ADVISORY WRITE <pid> <maj>:<min>:<ino> 0 EOF`; blocked waiters carry `->` and hold nothing.
    if (f[1] !== 'FLOCK') continue
    const id = f[5]?.split(':')[2]
    if (id && /^\d+$/.test(id) && BigInt(id) === ino) return conclusive(true)
  }
  return conclusive(false)
}

/**
 * Waiter-side owner probe (never records a holder, never takes the claim) -> conclusive(false) while the claim is
 * held, conclusive(true) once it is free AND either released cleanly (no holder record) or its recorded holder is
 * proven ended (boot-safe: a reused PID or another boot is not the owner), else inconclusive (a live holder whose flock
 * dropped without a release, an unreadable lock table / record).
 */
function repairOwnerDone(stream: string, env: Env): InfraVerdict<boolean> {
  if (held.has(stream)) return conclusive(false)
  const path = repairClaimPath(stream, env)
  return foldInfraVerdict(flockHeld(path), {
    conclusive: (busy: boolean): InfraVerdict<boolean> =>
      busy
        ? conclusive(false)
        : foldInfraVerdict(recordedHolder(path), {
            conclusive: rec =>
              rec !== null && ownerAlive(rec.pid, rec.owner)
                ? inconclusive(
                    'no_verdict',
                    `claim flock free under live owner pid=${rec.pid} (no release)`,
                  )
                : conclusive(true),
            inconclusive,
          }),
    inconclusive,
  })
}

function claimHandle(stream: string, env: Env, say: Say): RepairClaim {
  let released = false
  return {
    stream,
    release() {
      if (released) return
      released = true
      const h = held.get(stream)
      if (!h) return
      h.count -= 1
      if (h.count > 0) return
      held.delete(stream)
      dropHolder(repairClaimPath(stream, env), say)
      h.lock.release()
    },
  }
}

/**
 * Take the exclusive repair claim on `stream` -> `{ stream, release }`, or null (logged
 * REPAIR_SKIPPED_OWNED) when another live process holds it.
 */
export function acquireRepairClaim(stream: string, deps: ClaimDeps = {}): RepairClaim | null {
  const { env = process.env, say = () => {}, acquire = acquireQueueLock } = deps
  const own = held.get(stream)
  if (own) {
    own.count += 1
    return claimHandle(stream, env, say)
  }
  const path = repairClaimPath(stream, env)
  const lock = acquire(path, 0)
  if (!lock) {
    say(`[kovo-dispatch] REPAIR_SKIPPED_OWNED stream=${stream} owner=${repairClaimOwner(path)}`)
    return null
  }
  held.set(stream, { count: 1, lock })
  recordHolder(path, say)
  return claimHandle(stream, env, say)
}

/**
 * Silent claim probe -> `{ claim }` when taken (re-entrant), else `{ owner }` (the live holder's pid). Used by
 * the pre-placement resume checkpoint so it never commits into a worktree another live session owns.
 */
export function probeRepairClaim(
  stream: string,
  deps: Omit<ClaimDeps, 'say'> = {},
): { readonly claim: RepairClaim } | { readonly owner: string } {
  const claim = acquireRepairClaim(stream, { ...deps, say: () => {} })
  if (claim) return { claim }
  return { owner: repairClaimOwner(repairClaimPath(stream, deps.env ?? process.env)) }
}

/** Run `fn` under the stream's claim -> `{ owned: true }` (skipped) or `{ owned: false, value }`. */
export async function withRepairClaim<T>(
  stream: string,
  fn: () => Promise<T>,
  deps: ClaimDeps = {},
): Promise<{ owned: true } | { owned: false; value: T }> {
  const claim = acquireRepairClaim(stream, deps)
  if (!claim) return { owned: true }
  try {
    return { owned: false, value: await fn() }
  } finally {
    claim.release()
  }
}

/** `--auto-repair` eligibility: an implement row whose own merge gate bounced, with budget left. */
export function needsMergeRepair(row: RepairRow, attempts: number): boolean {
  return row.detail === 'merge-failed' && row.mode === 'implement' && attempts > 0
}

/** The dispatcher checkout (this module lives at `<repo>/scripts/lib/`): the repo the registry holds are read for. */
const REPO_ROOT = fileURLToPath(new URL('../..', import.meta.url))
const LIVE_DAG_NODE_STATUSES: ReadonlySet<string> = new Set(['pending', 'active'])

interface DagRunNode {
  readonly stream: string | null
  readonly status: string
  readonly lease: readonly string[] | null
}
type DagRunRead =
  | {
      ok: true
      meta: {
        closed: boolean
        pid: number
        owner: BootIdentity | null
        runId: string
        nodes: DagRunNode[]
      }
    }
  | { ok: false; why: string }

/**
 * Production LeaseHolders for `self`: every pending / active node of a live (unclosed, boot-safe owner alive) `--dag` run
 * whose declared lease matches the file, plus the files other running registry workers hold in their worktrees
 * (`activeRegistryHolds`). Rows of `self.stream` never count. Any unreadable run descriptor or registry -> null.
 */
function liveLeaseHolders(
  env: Env,
  self: { readonly stream: string; readonly branch: string | null },
): LeaseHolders {
  return async files => {
    const lib = (rel: string) => import(sibling(rel))
    const { dagRunsDir, readDagRunMeta } = (await lib('./kovo-dispatch-dag-inbox.mts')) as {
      dagRunsDir(env: Env): string
      readDagRunMeta(dir: string): DagRunRead
    }
    const { fileInLease } = (await lib('./kovo-dispatch-greening.mjs')) as {
      fileInLease(file: string, lease: readonly string[]): boolean
    }
    const { activeRegistryHolds } = (await lib('./kovo-dispatch-dag-lease.mjs')) as {
      activeRegistryHolds(o: {
        repoRoot: string
        env: Env
        self: { stream: string; branch: string | null }
        targetRef: string
      }): Map<string, string[]> | null
    }
    const registry = activeRegistryHolds({ repoRoot: REPO_ROOT, env, self, targetRef: 'main' })
    if (registry === null) return null
    const held = new Map<string, string[]>(files.map(f => [f, [...(registry.get(f) ?? [])]]))
    const root = dagRunsDir(env)
    for (const name of existsSync(root) ? readdirSync(root).sort() : []) {
      if (name.startsWith('.')) continue
      const read = readDagRunMeta(join(root, name))
      if (!read.ok) return null
      const { meta } = read
      if (meta.closed || !ownerAlive(meta.pid, meta.owner)) continue
      for (const n of meta.nodes) {
        if (!LIVE_DAG_NODE_STATUSES.has(n.status) || !n.lease || n.stream === self.stream) continue
        for (const f of files) {
          if (fileInLease(f, n.lease)) held.get(f)?.push(`${meta.runId}:${n.stream ?? '-'}`)
        }
      }
    }
    return held
  }
}

interface SalvageMerge {
  readonly line?: string
  readonly summary?: string
  readonly logPath?: string | null
}
type ClassifyMerge = (merge: SalvageMerge) => { repairable: boolean; reason: string }
/** Verdicts a salvage may follow: `unknown` (would AUTO_REPAIR_STOP) and `fast-test` (repaired, lease widened). */
const SALVAGE_VERDICTS: ReadonlySet<string> = new Set(['unknown', 'fast-test'])

/** The full merge-gate log, or null (logged AUTO_SALVAGE_LOG_UNREADABLE with its error code when a path was given). */
function readGateLog(stream: string, logPath: string | null | undefined, say: Say): string | null {
  if (!logPath) return null
  try {
    return readFileSync(logPath, 'utf8')
  } catch (err) {
    const e = err as NodeJS.ErrnoException
    say(
      `[kovo-dispatch] AUTO_SALVAGE_LOG_UNREADABLE job=${stream} log=${logPath} error=${e.code ?? e.message}`,
    )
    return null
  }
}

/**
 * The row to repair, salvaged when its bounce qualifies (see module doc): `autoSalvage` attached and, for an
 * `unknown` bounce, the failing-test evidence restored into `merge.summary`. Verdicts come from the dispatcher's own
 * `classifyMergeResult` with the kernel scope unknown (every hard stop stays armed).
 */
async function attachAutoSalvage<R extends RepairRow>(
  row: R,
  deps: { readonly say: Say; readonly holders: LeaseHolders },
): Promise<R | (R & { readonly autoSalvage: AutoSalvageLease })> {
  const { classifyMergeResult } = (await import(sibling('./kovo-dispatch-results.mjs'))) as {
    classifyMergeResult: ClassifyMerge
  }
  const merge = (row.merge ?? null) as SalvageMerge | null
  if (!merge || !SALVAGE_VERDICTS.has(classifyMergeResult(merge).reason)) return row
  const log = readGateLog(row.stream, merge.logPath, deps.say)
  const planned = await planAutoSalvage(log, deps.holders)
  const { plan, salvaged } = restoreSalvageEvidence(merge, planned, classifyMergeResult)
  deps.say(autoSalvageLogLine(row.stream, plan))
  return plan.kind === 'salvage' ? { ...row, merge: salvaged, autoSalvage: plan.lease } : row
}

/** An `unknown` bounce gets its failing-test lines back; still unrepairable -> refused `not_reclassified`. */
function restoreSalvageEvidence(
  merge: SalvageMerge,
  plan: AutoSalvagePlan,
  classify: ClassifyMerge,
): { plan: AutoSalvagePlan; salvaged: SalvageMerge } {
  if (plan.kind !== 'salvage' || classify(merge).repairable) return { plan, salvaged: merge }
  const { files } = plan.lease
  // merge-stream.sh's failure_digest shape (`first-failing-test: <file>`) plus every salvaged file.
  const evidence = [
    `[kovo-dispatch] AUTO_SALVAGE_TESTS files=${files.join(',')}`,
    `  first-failing-test: ${files[0]}`,
  ]
  const base = merge.summary || merge.line || ''
  const salvaged = { ...merge, summary: [base, ...evidence].filter(Boolean).join('\n') }
  if (classify(salvaged).repairable) return { plan, salvaged }
  return {
    plan: { kind: 'refused', reason: AUTO_SALVAGE_REFUSAL.notReclassified, files },
    salvaged: merge,
  }
}

/**
 * Settle every job row and repair each merge-failed one as soon as IT settles. `settle(job)` -> row;
 * `repairRow(row)` -> the repair result merged over the row (after `attachAutoSalvage` under the stream's claim).
 * Rows keep `jobs` order.
 */
export function settleAndRepairRows<J, R extends RepairRow>(
  jobs: readonly J[],
  deps: ClaimDeps & {
    readonly settle: (job: J) => Promise<R>
    readonly attempts: number
    readonly repairRow: (row: R) => Promise<Record<string, unknown>>
  },
): Promise<R[]> {
  const { settle, attempts, repairRow, env = process.env, say = () => {} } = deps
  const salvageThenRepair = async (row: R) => {
    const holders = liveLeaseHolders(env, { stream: row.stream, branch: branchOf(row) })
    return repairRow(await attachAutoSalvage(row, { say, holders }))
  }
  return Promise.all(
    jobs.map(async job => {
      const row = await settle(job)
      if (!needsMergeRepair(row, attempts)) return row
      const r = await withRepairClaim(row.stream, () => salvageThenRepair(row), deps)
      return r.owned ? { ...row, repairSkipped: REPAIR_OWNED_DETAIL } : { ...row, ...r.value }
    }),
  )
}

const branchOf = (row: RepairRow): string | null =>
  typeof row.branch === 'string' && row.branch ? row.branch : null

interface PlanJob {
  readonly stream: string
  readonly mode: string
  readonly model: string
  readonly branch: string | null
}
interface PlanLike {
  readonly jobs: readonly PlanJob[]
}
interface OptsLike {
  readonly jobs: readonly { readonly stream: string }[]
}

/**
 * Claim every implement job's stream before dispatch: fresh (no `agents/<stream>` yet), resume and repair alike, so
 * a concurrent dispatcher for the same stream sees the worktree as owned from before wt-new.sh creates it. Jobs owned
 * elsewhere become `repair-owned` rows (exit WAIT_EXIT_CODE, never spawned); the rest are re-planned via `planFor`
 * when anything was dropped. Call `release()` once the dispatch is done.
 */
export function claimStreamJobs<P extends PlanLike, O extends OptsLike>(
  plan: P,
  opts: O,
  deps: ClaimDeps & {
    readonly planFor: (o: O) => P
  },
) {
  const claims: RepairClaim[] = []
  const refused: PlanJob[] = []
  for (const j of plan.jobs) {
    if (j.mode !== 'implement') continue
    const claim = acquireRepairClaim(j.stream, deps)
    if (claim) claims.push(claim)
    else refused.push(j)
  }
  const release = () => {
    for (const c of claims) c.release()
  }
  if (refused.length === 0) return { plan: plan as P | null, opts, rows: [], release }
  const rows = refused.map(j => ({
    stream: j.stream,
    mode: j.mode,
    model: j.model,
    branch: j.branch,
    node: null,
    exit: WAIT_EXIT_CODE,
    detail: REPAIR_OWNED_DETAIL,
    merge: null,
    out: null,
    worktree: null,
    log: null,
    tail: '',
  }))
  const keep: O = {
    ...opts,
    jobs: opts.jobs.filter(j => !refused.some(r => r.stream === j.stream)),
  }
  try {
    return { plan: keep.jobs.length ? deps.planFor(keep) : null, opts: keep, rows, release }
  } catch (err) {
    release()
    throw err
  }
}

/** Final DAG status of a repair-owned node once the owner's landing settles. */
export type RepairLanding =
  | { readonly status: 'ok'; readonly exit: 0; readonly detail: string }
  | { readonly status: 'failed'; readonly exit: 1; readonly detail: string }

export interface RepairLandingDeps {
  readonly repoRoot: string
  readonly env: Env
  readonly say: Say
  readonly now: () => number
  readonly sleep: (ms: number) => Promise<unknown>
  /** The dispatcher's merge-wait deadline (MERGE_LOCK_TIMEOUT_MS) and poll interval. */
  readonly lockTimeoutMs: number
  readonly lockPollMs: number
}

/**
 * A `repair-owned` DAG node is a pending handoff, not a failure: wait (merge-train-dag-wait.mts
 * waitForRepairLanding) until the owner's merge-train ticket for `branch` settles. Landed / superseded fix-p0 -> ok;
 * failed, dropped, an ended owner with no ticket (REPAIR_NO_LANDING_DETAIL) or the deadline -> failed with that reason.
 * Passive: the owner's own ticket waiter and the merge-queue daemon drive the sweeps.
 */
export async function awaitRepairOwnedLanding(
  id: string,
  row: { readonly stream: string; readonly branch: string | null },
  deps: RepairLandingDeps,
): Promise<RepairLanding> {
  const { repoRoot, env, say } = deps
  const { branch, stream } = row
  if (!branch) return { status: 'failed', exit: 1, detail: REPAIR_OWNED_DETAIL }
  say(`[kovo-dispatch] DAG_WAIT_REPAIR id=${id} branch=${branch}`)
  const file = queuePath(env)
  const ctx = { lockTimeoutMs: deps.lockTimeoutMs, now: deps.now, say }
  let lastInconclusive = ''
  const result = await followFreshMergeWait(ctx, step =>
    step.impl.waitForRepairLanding<RepairLanding>(branch, REPAIR_NO_LANDING_DETAIL, {
      ...deps,
      lockTimeoutMs: step.lockTimeoutMs,
      checkCode: step.checkCode,
      readTicket: b => readQueue(file).entries.find(e => e.branch === b),
      kick: async () => ({ status: 'IDLE' }),
      redLock: () => null,
      // passive: the owner's ticket waiter / standing consumer sweep, so this never kicks
      sweepDriver: () => `repair owner of ${stream}`,
      backoffCapMs: deps.lockPollMs,
      outcome: (b, status, exit, note = '') => {
        if (exit === 0) return { status: 'ok', exit: 0, detail: `merge-train: ${status} ${b}` }
        if (status === REPAIR_NO_LANDING_DETAIL)
          return { status: 'failed', exit: 1, detail: status }
        return {
          status: 'failed',
          exit: 1,
          detail: `merge-train: ${status} ${b}${note ? ` — ${note}` : ''}`,
        }
      },
      tip: b => {
        const r = spawnSync('git', ['rev-parse', '--verify', '-q', `refs/heads/${b}^{commit}`], {
          cwd: repoRoot,
          encoding: 'utf8',
        })
        return r.status === 0 ? r.stdout.trim() : null
      },
      // Owner done only with a recorded final outcome (holder process ended); a release between the owner's
      // passes is inconclusive: keep waiting to the existing deadline (STILL_QUEUED), never REPAIR_NO_LANDING.
      claimReleased: () =>
        foldInfraVerdict(repairOwnerDone(stream, env), {
          conclusive: done => done,
          inconclusive: (_fault, detail) => {
            if (detail !== lastInconclusive)
              say(`[kovo-dispatch] DAG_WAIT_REPAIR id=${id} owner ${detail}`)
            lastInconclusive = detail
            return false
          },
        }),
    }),
  )
  say(
    `[kovo-dispatch] DAG_REPAIR_RESOLVED id=${id} status=${result.status} detail=${result.detail}`,
  )
  return result
}
