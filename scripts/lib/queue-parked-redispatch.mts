/**
 * Parked re-dispatch registry for the dispatch queue's `stale_tip` reap (QA bug hunt 6ade5bfd5, kovo-dispatch-lease-
 * queue.mts). A dispatcher parked in `awaitDispatchQueue` (`--after-branch` / `--wait-leases`) has not reached
 * `claimStreamJobs` yet: it holds no stream dispatch claim and runs no DAG node, so a waiter judging an after-branch
 * of the same stream saw a quiet stream and, with the stream's last claim holder dead, reaped the `stale_tip` park and
 * admitted the OLD landed tip although a newer dispatch of that stream was already queued.
 *
 * While parked (and until it exits: the go-claim, then the stream claim, cover the same streams from there on) the
 * dispatcher publishes `<runs>/.queue-parked/<pid>.json` `{ pid, streams }`. The reap counts a live foreign entry
 * naming the stream as live work and keeps the park. A dead pid's entry is pruned on sight (stale-lock safe), so a
 * crashed dispatcher never holds a waiter. The `.`-prefixed directory is skipped by the run-descriptor scan. The
 * prune (on the file-name pid, judged with the entry's recorded owner: a reused PID is dead) and the stream filter run
 * before an entry is validated, so a bad entry of another stream never blocks this wait. A LIVE entry that names the stream but cannot take part in the mutual-park order
 * (legacy `{ pid, streams }`, pid not matching its file) or whose streams cannot be read at all (unreadable,
 * unparseable, no streams list) fails closed (pmr-674c1670ea35): it is reported and holds as non-mutual live work
 * until its pid exits and the prune removes it.
 *
 * Mutual parks (QA bug hunt 804c16c7d): two dispatchers of stream S that BOTH wait `--after-branch S` would each count
 * the other as live work for S and deadlock. Between two such entries only the one parked first (`parkedAt`, then
 * pid: a total, deterministic order) counts as live work, so exactly one proceeds and the later one keeps waiting
 * behind it. Every other foreign entry naming S (it does not wait on S, or the waiter is not itself a parked
 * re-dispatch of S waiting on S) still counts.
 */
import { mkdirSync, readdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import {
  type BootIdentity,
  bootIdentity,
  type OwnerAlive,
  parseBootIdentity,
} from './boot-safe-lock.mts'
import { streamKeyOf } from './merge-train-stream-key.mts'

interface ParkedEntry {
  readonly pid: number
  /** The streams this dispatcher will dispatch. */
  readonly streams: readonly string[]
  /** Its `--after-branch` waits (branch or stream names). */
  readonly waitsOn: readonly string[]
  /** Epoch ms of the park (the mutual-park order). */
  readonly parkedAt: number
  /** bootIdentity(pid), stamped at registration; null = a pre-boot-id entry (PID probe only). */
  readonly owner: BootIdentity | null
}

const parkedDir = (stateDir: string) => join(stateDir, '.queue-parked')

/** One `.queue-parked/<pid>.json` read, already filtered by stream: only `entry` can hold a waiter. */
type EntryRead =
  | { readonly kind: 'gone' } // released between readdir and read
  | { readonly kind: 'other-streams' } // names none of the judged stream: irrelevant, never validated further
  | { readonly kind: 'entry'; readonly entry: ParkedEntry }
  // live but undecodable (unreadable / unparseable / no streams / pid mismatch / legacy) and possibly naming the
  // stream: reported, never thrown, and held as non-mutual live work (fail closed)
  | { readonly kind: 'undecodable'; readonly why: string }

const isStrings = (v: unknown): v is string[] =>
  Array.isArray(v) && v.every(s => typeof s === 'string')

/**
 * Decode one entry for stream key `key`. The stream filter runs before the full shape check, so a legacy or malformed
 * entry of another stream is never even reported; one naming `key` (or whose streams are unreadable) is undecodable.
 */
function readEntry(file: string, pid: number, key: string): EntryRead {
  let raw: string
  try {
    raw = readFileSync(file, 'utf8')
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code === 'ENOENT') return { kind: 'gone' }
    return { kind: 'undecodable', why: `unreadable: ${String((err as Error)?.message ?? err)}` }
  }
  let r: Partial<Record<keyof ParkedEntry, unknown>> | null
  try {
    r = JSON.parse(raw) as typeof r
  } catch (err) {
    return { kind: 'undecodable', why: `unparseable: ${String((err as Error)?.message ?? err)}` }
  }
  if (r === null || typeof r !== 'object' || !isStrings(r.streams))
    return { kind: 'undecodable', why: 'no streams list' }
  if (!r.streams.some(s => streamKeyOf(s) === key)) return { kind: 'other-streams' }
  if (r.pid !== pid)
    return { kind: 'undecodable', why: `pid ${String(r.pid)} does not match its file` }
  if (!isStrings(r.waitsOn) || typeof r.parkedAt !== 'number' || !Number.isFinite(r.parkedAt))
    return { kind: 'undecodable', why: 'legacy or malformed entry (no waitsOn / parkedAt)' }
  return {
    kind: 'entry',
    entry: {
      ...{ pid, streams: r.streams, waitsOn: r.waitsOn, parkedAt: r.parkedAt },
      owner: parseBootIdentity(r.owner),
    },
  }
}

/** `<pid>.json` -> pid (the prune runs on the file-name pid, before the entry is validated); null for any other name. */
function entryPid(name: string): number | null {
  const stem = name.slice(0, -'.json'.length)
  const pid = Number(stem)
  return Number.isInteger(pid) && pid > 0 && String(pid) === stem ? pid : null
}

/** Whether `a` parked strictly before `b` (ties broken by pid). */
const parkedBefore = (a: ParkedEntry, b: ParkedEntry) =>
  a.parkedAt !== b.parkedAt ? a.parkedAt < b.parkedAt : a.pid < b.pid

/** `entry` dispatches stream key `key` and waits on it. */
const mutualPark = (entry: ParkedEntry, key: string) =>
  entry.streams.some(s => streamKeyOf(s) === key) && entry.waitsOn.some(s => streamKeyOf(s) === key)

/** Publish this dispatcher's parked streams (stamped with its boot-safe owner); the release removes it (idempotent). */
export function registerParkedRedispatch(
  stateDir: string,
  entry: Omit<ParkedEntry, 'owner'>,
): { release: () => void } {
  if (!entry.streams.length) return { release: () => {} }
  const dir = parkedDir(stateDir)
  mkdirSync(dir, { recursive: true, mode: 0o700 })
  const own = join(dir, `${entry.pid}.json`)
  const tmp = `${own}.tmp`
  const { pid, streams, waitsOn, parkedAt } = entry
  const owner = bootIdentity(pid)
  writeFileSync(tmp, JSON.stringify({ pid, streams, waitsOn, parkedAt, owner }), { mode: 0o600 })
  renameSync(tmp, own)
  return { release: () => rmSync(own, { force: true }) }
}

/** The release of an entry this same process published before it started itself again (same pid, same file). */
export const heldParkedRelease =
  (stateDir: string, pid: number): (() => void) =>
  () =>
    rmSync(join(parkedDir(stateDir), `${pid}.json`), { force: true })

/**
 * Pid of a live OTHER dispatcher parked (or past its park) for `stream` that holds this waiter, else null. Per entry, in
 * order: a dead pid (from the file name) is pruned unread, a decoded entry whose boot-safe owner proves its pid reused
 * is pruned; an entry naming another stream is ignored; a live
 * unreadable, unparseable, pid-mismatched or legacy entry is reported through `onUndecodable` and holds (fail closed:
 * it cannot be proven not to be a re-dispatch of `stream`). A file not named `<pid>.json` is never written by
 * `registerParkedRedispatch` and has no pid to check: it is reported only. A decoded mutual park holds only when it
 * parked before this waiter's own entry (see the module doc).
 */
export function parkedRedispatchPid(
  stateDir: string,
  stream: string,
  {
    selfPid,
    isPidAlive,
    onUndecodable,
  }: {
    selfPid: number
    isPidAlive: OwnerAlive
    onUndecodable: (file: string, why: string) => void
  },
): number | null {
  let names: string[]
  try {
    names = readdirSync(parkedDir(stateDir))
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code === 'ENOENT') return null
    throw err
  }
  const key = streamKeyOf(stream)
  // `tie: null` = an undecodable live entry: it holds regardless of the mutual-park order.
  const foreign: { readonly pid: number; readonly tie: ParkedEntry | null }[] = []
  let self: ParkedEntry | null = null
  for (const name of names) {
    if (!name.endsWith('.json')) continue // `<pid>.json.tmp`: a registration mid-rename
    const file = join(parkedDir(stateDir), name)
    const pid = entryPid(name)
    if (pid === null) {
      onUndecodable(file, 'file name is not <pid>.json')
      continue
    }
    const read = readEntry(file, pid, key)
    // A dead pid, or a live one whose recorded owner proves it reused (another boot, another start time): a dead entry.
    if (pid !== selfPid && !isPidAlive(pid, read.kind === 'entry' ? read.entry.owner : null)) {
      rmSync(file, { force: true })
      continue
    }
    switch (read.kind) {
      case 'gone':
      case 'other-streams':
        continue
      case 'undecodable':
        onUndecodable(file, read.why)
        // An undecodable own entry leaves `self` null: the waiter is then non-mutual and every foreign entry holds.
        if (pid !== selfPid) foreign.push({ pid, tie: null })
        continue
      case 'entry':
        if (pid === selfPid) self = read.entry
        else foreign.push({ pid, tie: read.entry })
        continue
      default:
        return assertNeverRead(read)
    }
  }
  // A mutual park (self and the entry both dispatch S and wait on S) holds only when the entry parked first.
  const selfMutual = self !== null && mutualPark(self, key) ? self : null
  const holds = ({ tie }: { readonly tie: ParkedEntry | null }) =>
    tie === null || selfMutual === null || !mutualPark(tie, key) || parkedBefore(tie, selfMutual)
  return foreign.find(holds)?.pid ?? null
}

function assertNeverRead(read: never): never {
  throw new Error(`unhandled parked entry read ${JSON.stringify(read)}`)
}
