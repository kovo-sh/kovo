/**
 * Critical lane for the merge-train consumer (TRAIN-SPEED-2: b): an EMERGENCY `critical` ticket (a red-main
 * fix-forward only; merge-train-critical-scope.mts) never waits behind a running normal batch to START gating, and never
 * forces that batch to re-gate. Its landing does discard a speculative gate stacked on the same head, so a
 * non-emergency critical ticket never takes this lane: it chains onto the next speculative tip instead
 * (merge-train-speculative.mts critical waves, LAST-DATA-BACKED-FRUITS: a).
 *
 * While a head pass WITHOUT a critical ticket runs (merge-train-speculative.mts starts the lane at the head's first
 * gate, so the head already holds the merge lock this pass inherits in-process), the lane polls the queue. A
 * claimable critical ticket is claimed ALONE (`dequeueReadyBatch({ criticalOnly, max: 1 })`) and gated STACKED on
 * the head's composed candidate C_N (`stack`: the speculative module's candidate gate, same placement), in parallel
 * with the head. No critical ticket -> nothing is claimed or gated.
 *
 * Landing order (one order, the train's): the head lands first, untouched (no external base move, no re-gate); the
 * critical ticket's own merge-batch pass (R3-05, MAIN_RED classifier, solo landing, CAS fast-forward) runs right
 * after the head settled and reuses the stacked verdict when main is exactly C_N with the identical tree. Otherwise
 * (head failed / landed another tip / dry run) that pass gates it ALONE on the actual main: one solo re-gate. A
 * head pass with no lane-time critical ticket and no head in flight gates critical tickets solo on main as before.
 *
 * Telemetry: `CRITICAL_LANE start|land|skip|fault ...` stderr lines (`land ... gate=stacked|solo`), and the
 * last lane run in `<state>/critical-lane.json` for `merge-queue-daemon.mjs --status`.
 */
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'

const RECORD_FILE = 'critical-lane.json'
const RECORD_SCHEMA = 'kovo.merge-train.critical-lane/v2'

export interface CriticalLaneStart {
  readonly branch: string
  readonly sha: string
  /** Branches of the running normal head pass the critical ticket did not wait for. */
  readonly behind: readonly string[]
  readonly at: string
}
export interface CriticalLaneLand {
  readonly status: string
  readonly landedSha: string
  readonly waitMs: number
  /** `stacked`: landed on the head's verdict-reused stacked gate; `solo`: re-gated alone on the actual main. */
  readonly gate: CriticalGate
  readonly at: string
}
/** A lane run that ended at the lane boundary (`CriticalLaneEnd` fault), persisted for `--status`. */
export interface CriticalLaneFault {
  readonly branch: string
  readonly error: string
  readonly released: number
  readonly at: string
}
/** The last lane run: a start (+ land once settled), or a fault (start null when it faulted before a claim). */
export type CriticalLaneRecord =
  | {
      readonly schema: typeof RECORD_SCHEMA
      readonly start: CriticalLaneStart
      readonly land: CriticalLaneLand | null
      readonly fault: null
    }
  | {
      readonly schema: typeof RECORD_SCHEMA
      readonly start: null
      readonly land: null
      readonly fault: CriticalLaneFault
    }

export type CriticalGate = 'stacked' | 'solo'

interface Claim {
  readonly branch: string
  readonly sha: string
  readonly priority?: unknown
}
interface PassSummary {
  readonly results: readonly {
    readonly branch: string
    readonly status: string
    readonly sha?: string
  }[]
}

export interface CriticalLaneIo<C extends Claim, S extends PassSummary, K> {
  /** Is an emergency `critical` ticket claimable (merge-train-queue.mjs `criticalClaimable(file, 'emergency')`)? */
  readonly criticalClaimable: () => boolean
  /** Claim exactly one emergency critical ticket (`dequeueReadyBatch({ criticalOnly: 'emergency', max: 1 })`). */
  readonly claimCritical: () => readonly C[]
  /** Start the claims' gate stacked on the head's composed candidate (runs beside the head's gate). */
  readonly stack: (claims: readonly C[]) => K | Promise<K>
  /**
   * One merge-batch pass pinned to the claims (the head pass's own `runMergeBatch`), run after the head settled;
   * it reuses the `stacked` verdict for an exact base + tree match, else gates the claims solo on the actual main.
   */
  readonly runPass: (
    claims: readonly C[],
    stacked: K,
  ) => Promise<{ readonly s: S; readonly gate: CriticalGate }>
  /** Settle the claims from the pass verdicts; called once per pass, in settle order with the head pass. */
  readonly settle: (claims: readonly C[], s: S) => void
  readonly release: (claims: readonly C[]) => unknown
  readonly redLocked: () => boolean
  readonly record: (rec: CriticalLaneRecord) => void
  readonly now: () => number
  readonly pollMs: number
  readonly log: (line: string) => void
}

const short = (sha: string) => sha.slice(0, 12)
const errText = (err: unknown) => (err instanceof Error ? err.message : String(err))
const isCritical = (c: Claim) => c.priority === 'critical'

/** How the lane ended: normally (head settled / red lock / skip), or an io fault converted at the lane boundary. */
export type CriticalLaneEnd =
  | { readonly kind: 'ended' }
  | {
      readonly kind: 'fault'
      readonly branch: string
      readonly error: string
      readonly released: number
    }
const ENDED: CriticalLaneEnd = { kind: 'ended' }

/**
 * Run the critical lane beside `head` until `headSettled` resolves: the first claimable critical ticket is gated
 * stacked on the head's candidate, then (after the head settled) landed by its own pass; the lane then ends (one
 * reserved slot: a later critical ticket is the next cycle's head). A head that already carries a critical ticket
 * gets no lane. `seen` holds the branches of this consume cycle (a branch is never in two passes of it).
 * Never rejects (structural: one try boundary around the whole lane body): any io throw (poll, claim, record,
 * pass, settle, release, log) ends the lane as a logged `CRITICAL_LANE fault` with the claims it still held
 * released (fail closed: the ticket stays queued for the next cycle, never landed or marked failed by the lane).
 */
export async function runCriticalLane<C extends Claim, S extends PassSummary, K>(
  head: readonly C[],
  headSettled: Promise<unknown>,
  seen: Set<string>,
  io: CriticalLaneIo<C, S, K>,
): Promise<CriticalLaneEnd> {
  if (head.some(isCritical)) return ENDED
  const held: { claims: readonly C[] } = { claims: [] }
  try {
    await laneLoop(head, headSettled, seen, io, held)
    return ENDED
  } catch (err) {
    return laneFault(io, held.claims, err)
  }
}

async function laneLoop<C extends Claim, S extends PassSummary, K>(
  head: readonly C[],
  headSettled: Promise<unknown>,
  seen: Set<string>,
  io: CriticalLaneIo<C, S, K>,
  held: { claims: readonly C[] },
): Promise<void> {
  let done = false
  const ended = headSettled.then(
    () => (done = true),
    () => (done = true),
  )
  const behind = head.map(c => c.branch)
  for (;;) {
    // A real (unref'd) timer per poll: the lane never starves the head pass of the event loop.
    await Promise.race([delay(io.pollMs, undefined, { ref: false }), ended])
    if (done || io.redLocked()) return
    if (!io.criticalClaimable()) continue
    const claims = io.claimCritical()
    if (!claims.length) continue
    held.claims = claims
    const busy = claims.filter(c => seen.has(c.branch)).map(c => c.branch)
    if (busy.length) {
      io.release(claims)
      held.claims = []
      io.log(`CRITICAL_LANE skip reason=branch_in_cycle:${busy.join(',')}`)
      return
    }
    for (const c of claims) seen.add(c.branch)
    const [claim] = claims
    const t0 = io.now()
    const start = { branch: claim.branch, sha: claim.sha, behind, at: new Date(t0).toISOString() }
    io.log(criticalLaneStartLine(start))
    io.record({ schema: RECORD_SCHEMA, start, land: null, fault: null })
    const stacked = await io.stack(claims) // gates beside the head on its candidate
    await ended // land strictly after the head: it never sees this landing as an external base move
    const { s, gate } = await io.runPass(claims, stacked)
    io.settle(claims, s)
    held.claims = []
    const row = s.results.find(r => r.branch === claim.branch)
    const landed = row?.status === 'MERGED' || row?.status === 'WOULD_MERGE'
    const land = {
      status: row?.status ?? 'UNRESOLVED',
      landedSha: landed ? (row?.sha ?? '') : '',
      waitMs: io.now() - t0,
      gate,
      at: new Date(io.now()).toISOString(),
    }
    io.log(criticalLaneLandLine(claim.branch, land))
    io.record({ schema: RECORD_SCHEMA, start, land, fault: null })
    return
  }
}

/** The lane boundary: release what the lane still held (queue CAS: in_flight -> queued only), log, typed fault. */
function laneFault<C extends Claim, S extends PassSummary, K>(
  io: CriticalLaneIo<C, S, K>,
  claims: readonly C[],
  err: unknown,
): CriticalLaneEnd {
  const branch = claims.map(c => c.branch).join(',') || '-'
  const reasons = [errText(err)]
  let released = 0
  if (claims.length) {
    try {
      io.release(claims)
      released = claims.length
    } catch (releaseErr) {
      reasons.push(`release: ${errText(releaseErr)}`)
    }
  }
  const error = reasons.join('; ')
  const line = `CRITICAL_LANE fault branch=${branch} released=${released} reason=${JSON.stringify(error)}`
  try {
    io.log(line)
  } catch (logErr) {
    process.stderr.write(
      `${line}\nCRITICAL_LANE fault log_error=${JSON.stringify(errText(logErr))}\n`,
    )
  }
  return { kind: 'fault', branch, error, released }
}

export function criticalLaneStartLine(s: CriticalLaneStart): string {
  return `CRITICAL_LANE start branch=${s.branch} sha=${short(s.sha)} behind=${s.behind.join(',') || '-'} at=${s.at}`
}

export function criticalLaneLandLine(branch: string, l: CriticalLaneLand): string {
  return (
    `CRITICAL_LANE land branch=${branch} status=${l.status} landed=${l.landedSha ? short(l.landedSha) : '-'} ` +
    `wait_ms=${l.waitMs} gate=${l.gate} at=${l.at}`
  )
}

/** Persist the last lane run (tmp + rename: `--status` never reads a torn record). */
export function writeCriticalLaneRecord(stateDir: string, rec: CriticalLaneRecord): void {
  const file = join(stateDir, RECORD_FILE)
  mkdirSync(dirname(file), { recursive: true })
  const tmp = `${file}.${process.pid}.tmp`
  writeFileSync(tmp, `${JSON.stringify(rec)}\n`)
  renameSync(tmp, file)
}

export function readCriticalLaneRecord(stateDir: string): CriticalLaneRecord | null {
  const file = join(stateDir, RECORD_FILE)
  if (!existsSync(file)) return null
  const rec = JSON.parse(readFileSync(file, 'utf8')) as CriticalLaneRecord | null
  return rec?.schema === RECORD_SCHEMA ? rec : null
}

/** The `--status` record of a lane that ended in a fault (the runner persists it: the fault is never dropped). */
export function criticalLaneFaultRecord(
  end: Extract<CriticalLaneEnd, { kind: 'fault' }>,
  at: string,
): CriticalLaneRecord {
  const { branch, error, released } = end
  return { schema: RECORD_SCHEMA, start: null, land: null, fault: { branch, error, released, at } }
}

/** `--status` lines for the last lane run (none when the lane never ran). */
export function criticalLaneStatusLines(rec: CriticalLaneRecord | null): string[] {
  if (!rec) return []
  if (rec.start === null) {
    const f = rec.fault
    return [
      `  CRITICAL_LANE fault branch=${f.branch} released=${f.released} at=${f.at} reason=${JSON.stringify(f.error)}`,
    ]
  }
  const lines = [`  ${criticalLaneStartLine(rec.start)}`]
  if (rec.land) lines.push(`  ${criticalLaneLandLine(rec.start.branch, rec.land)}`)
  return lines
}
