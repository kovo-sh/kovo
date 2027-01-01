/**
 * Standing merge-train consumer liveness (`merge-queue-daemon.mjs --daemon`, merge-queue-consumer.mts).
 *
 * The standing consumer registers `{ pid, owner, host, at }` in `<queue state dir>/merge-queue-standing-consumer.json`
 * (merge-train-dag-train.mts queueStandingConsumerPath: beside the queue file it drains, not the gate dir)
 * for its whole lifetime and removes it on exit. Ticket waiters (merge-train-dag-wait.mts via
 * createDagMergeTrain: kovo-dispatch DAG waits and merge-train-land) read it: while a consumer is live it wakes
 * on every queue-file change and drains claimable tickets, so a waiter only re-reads its ticket and never kicks a
 * redundant one-shot sweep (each one costs a node process only to report LOCK_BUSY). `--status` reports it too.
 *
 * Live <=> the record parses, names this host, its pid is alive as the process recorded in `owner` (boot-safe-lock.mts
 * `ownerAlive`: same boot, same start time; a record without `owner` is judged by the PID probe alone), and (where
 * /proc is readable) that pid still runs `merge-queue-daemon.mjs --daemon` (pid reuse). Anything else is "no live consumer": waiters fall back to
 * kicking sweeps, which is always safe.
 */
import { mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import { hostname } from 'node:os'
import { dirname, join } from 'node:path'
import {
  type BootIdentity,
  bootIdentity,
  ownerAlive,
  parseBootIdentity,
} from './boot-safe-lock.mts'
import { readProcCmdline } from './merge-train-stall.mts'
import { awaitsRecheck } from './merge-train-batch-size.mts'
import { createRecheckPass } from './merge-train-recheck-pass.mts'
import type { ScopedSpawnSeams } from './post-merge-review-spawn.mts'
import { recheckPendingFact } from './pre-enqueue-deferral.mts'

export const STANDING_CONSUMER_FILE = 'merge-queue-standing-consumer.json'

export interface StandingConsumerRecord {
  readonly pid: number
  /** Boot identity of `pid` at registration (null on a record written before it was recorded). */
  readonly owner: BootIdentity | null
  readonly host: string
  readonly at: string
}

export interface StandingProbe {
  readonly host: string
  readonly pidAlive: (pid: number, owner: BootIdentity | null) => boolean
  /** `/proc/<pid>/cmdline` argv, null when unreadable (no procfs / another user). */
  readonly cmdline: (pid: number) => string[] | null
}

/** Record path inside a queue state dir (production callers: merge-train-dag-train.mts queueStandingConsumerPath). */
export function standingConsumerPath(stateDir: string): string {
  return join(stateDir, STANDING_CONSUMER_FILE)
}

const DEFAULT_PROBE: StandingProbe = {
  host: hostname(),
  pidAlive: ownerAlive,
  cmdline: readProcCmdline,
}

function readRecord(file: string): StandingConsumerRecord | null {
  let raw: { pid?: unknown; owner?: unknown; host?: unknown; at?: unknown }
  try {
    raw = JSON.parse(readFileSync(file, 'utf8'))
  } catch (err) {
    // absent = no consumer; torn = treat as absent (waiters then kick, the pre-registry behavior)
    if (err instanceof SyntaxError || (err as NodeJS.ErrnoException).code === 'ENOENT') return null
    throw err
  }
  const { pid, owner, host, at } = raw ?? {}
  if (!Number.isSafeInteger(pid) || (pid as number) <= 0 || typeof host !== 'string') return null
  return {
    pid: pid as number,
    owner: parseBootIdentity(owner),
    host,
    at: typeof at === 'string' ? at : '',
  }
}

function runsStandingDaemon(argv: readonly string[]): boolean {
  return argv.some(a => a.endsWith('merge-queue-daemon.mjs')) && argv.includes('--daemon')
}

/** The live standing consumer's record, else null. */
export function liveStandingConsumer(
  file: string,
  probe: StandingProbe = DEFAULT_PROBE,
): StandingConsumerRecord | null {
  const rec = readRecord(file)
  if (!rec || rec.host !== probe.host || !probe.pidAlive(rec.pid, rec.owner)) return null
  const argv = probe.cmdline(rec.pid)
  return argv === null || runsStandingDaemon(argv) ? rec : null
}

/** One-line description of the live standing consumer (waiter progress lines), else null. */
export function describeStandingConsumer(file: string, probe?: StandingProbe): string | null {
  const rec = liveStandingConsumer(file, probe)
  return rec ? `standing consumer pid=${rec.pid} since ${rec.at || 'unknown'}` : null
}

/** Register this process as the standing consumer; the returned release removes the record if still ours. */
export function registerStandingConsumer(file: string, pid = process.pid): () => void {
  const rec: StandingConsumerRecord = {
    pid,
    owner: bootIdentity(pid),
    host: hostname(),
    at: new Date().toISOString(),
  }
  mkdirSync(dirname(file), { recursive: true })
  const tmp = `${file}.${pid}.tmp`
  writeFileSync(tmp, `${JSON.stringify(rec)}\n`)
  renameSync(tmp, file)
  return () => {
    if (readRecord(file)?.pid === pid) rmSync(file, { force: true })
  }
}

/**
 * Background queued rechecks of the standing consumer, each in a background child so the next gate never waits on it:
 *   - `afterCycle`: after a consume cycle that landed (`landings > 0`), recheck every still-queued ticket against the
 *     new <base> tip (the `all` pass);
 *   - `onQueue`: as soon as the queue holds a queued `unverified` head (merge-train-batch-size.mts `awaitsRecheck`)
 *     no pass was started for yet, re-run its pre-enqueue check (the `unverified` pass) before it leads a claim,
 *     with no landing in between. A head is started once per consumer (a re-check that found no verdict again
 *     leaves it to gate solo when it leads; the next landing's `all` pass re-checks it again).
 * Each pass is single-flight: a request during its run schedules exactly one more run (on the newest tip). The two
 * passes may overlap: a re-check marks its tickets `recheck_pending` under the queue lock, so the other skips them.
 * A pass outlives this daemon, and the next one takes it over (merge-train-recheck-pass.mts). Child output and exit
 * status go to `log`; a failure never touches the train.
 */
export function createPostLandingRecheck(
  o: {
    readonly repo: string
    readonly base: string
    readonly file: string
    readonly log: (msg: string) => void
  },
  seams: ScopedSpawnSeams = {},
) {
  /** `branch@sha` of the heads seen while a live pass re-checked them, whichever daemon started it: what it leaves
   *  `unverified` was checked. A pass that died checked nothing, so its heads count as new again. */
  const rechecking = new Set<string>()
  const passDeps = { ...o, seams, onDied: () => rechecking.clear() }
  const all = createRecheckPass('all', passDeps)
  const unverified = createRecheckPass('unverified', passDeps)
  /** `branch@sha` of the unverified heads a pass was started for, pruned to the queued heads (`recheck_pending`
   *  included: a re-check that leaves its head `unverified` never starts another pass for it). */
  const started = new Set<string>()
  const keyOf = (e: UnverifiedCandidate) => `${e.branch}@${e.sha}`
  return {
    /** Feed one consume cycle's result; starts (or schedules) a recheck when it landed anything. */
    afterCycle(r: { readonly [k: string]: unknown }): void {
      if (Number(r.landings) > 0) all()
    },
    /** Feed the queue's entries; starts (or schedules) the unverified re-check for a head no pass was started for. */
    onQueue(entries: readonly UnverifiedCandidate[]): void {
      const queued = new Set(entries.filter(e => e.state === 'queued').map(keyOf))
      for (const keys of [started, rechecking])
        for (const key of keys) if (!queued.has(key)) keys.delete(key)
      for (const e of entries) {
        const fact = e.state === 'queued' ? recheckPendingFact(e) : null
        if (fact === null) continue
        if (ownerAlive(fact.pid, fact.owner)) rechecking.add(keyOf(e))
        else rechecking.delete(keyOf(e))
      }
      const fresh = entries
        .filter(awaitsRecheck)
        .map(keyOf)
        .filter(key => !started.has(key) && !rechecking.has(key))
      if (fresh.length === 0) return
      for (const key of fresh) started.add(key)
      unverified()
    },
  }
}

/** The queue-entry fields `onQueue` reads. */
type UnverifiedCandidate = Parameters<typeof awaitsRecheck>[0] & {
  readonly branch: string
  readonly sha: string
}
