/**
 * Boot-safe process ownership for script-side locks, claims and registry rows (power-cut recovery G9).
 *
 * A bare PID is no owner identity: after a node reboot (power cut) the kernel recycles PIDs, so a lock, a queue claim
 * or a worker row naming PID 4242 is "held" by whatever unrelated process got 4242 on the new boot. Every owner record
 * therefore carries a `BootIdentity` `{ host, bootId, pidStart }`:
 *   - `bootId`: `/proc/sys/kernel/random/boot_id` (fresh per boot);
 *   - `pidStart`: field 22 (`starttime`, clock ticks since boot) of `/proc/<pid>/stat`, which differs for a PID reused
 *     on the same boot.
 * `ownerAlive` proves an owner dead when its PID is gone, its boot is not the current one, or the PID now names a
 * process with another start time. Off Linux (no `/proc`) both facts read null and the check is the PID probe alone;
 * a record without an identity (written before this module) is judged by the PID probe as before.
 *
 * `acquireRunLock` is the heartbeat run lock (`post-land-orchestrator.lock`): its holder refreshes the lock's mtime
 * every `heartbeatMs`, so a lock whose owner is proven dead OR whose mtime is older than `staleMs` (a frozen holder,
 * an owner on an unreadable record) is reclaimed, and a waiter gives up loudly after `waitMs` instead of wedging.
 */
import { randomBytes } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { hostname } from 'node:os'
import { createLockFile, readLockFile, removeLockIf, replaceLockIf } from './file-lock.mts'

/** Where (host), on which boot, and with which start time an owner PID was recorded. */
export interface BootIdentity {
  readonly host: string
  readonly bootId: string | null
  readonly pidStart: string | null
}

const BOOT_ID_PATH = '/proc/sys/kernel/random/boot_id'
/** `/proc/<pid>/stat` fields after `(comm)` start at field 3 (`state`); `starttime` is field 22. */
const STAT_STARTTIME_INDEX = 22 - 3

/** One `/proc` read; null when the entry does not exist here (non-Linux, a gone PID). Other errors propagate. */
function readProcText(path: string): string | null {
  try {
    return readFileSync(path, 'utf8')
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code
    if (code === 'ENOENT' || code === 'ENOTDIR' || code === 'ESRCH') return null
    throw err
  }
}

function currentBootId(): string | null {
  return readProcText(BOOT_ID_PATH)?.trim() || null
}

/** `pid`'s start time (clock ticks since boot) or null when unreadable. `comm` may hold spaces / parens. */
function pidStartTime(pid: number): string | null {
  const stat = readProcText(`/proc/${pid}/stat`)
  if (stat === null) return null
  const start = stat.slice(stat.lastIndexOf(')') + 2).split(' ')[STAT_STARTTIME_INDEX]
  return start && /^\d+$/.test(start) ? start : null
}

/** The boot identity of the live process `pid` on this host (record it next to the PID it describes). */
export function bootIdentity(pid: number): BootIdentity {
  return { host: hostname(), bootId: currentBootId(), pidStart: pidStartTime(pid) }
}

/** This process's boot identity: stamp it as `owner` on every lock / claim / status record naming `process.pid`. */
export function currentOwner(): BootIdentity {
  return bootIdentity(process.pid)
}

/** The injectable shape of `ownerAlive` for callers judging recorded owners (production: `ownerAlive`). */
export type OwnerAlive = (pid: number, id: BootIdentity | null) => boolean

const nullableString = (v: unknown): v is string | null => v === null || typeof v === 'string'

/** A stored identity (a JSON field of a lock / claim / row), or null when absent or malformed (PID probe only). */
export function parseBootIdentity(v: unknown): BootIdentity | null {
  if (typeof v !== 'object' || v === null) return null
  const o = v as Record<string, unknown>
  if (typeof o.host !== 'string' || !nullableString(o.bootId) || !nullableString(o.pidStart))
    return null
  return { host: o.host, bootId: o.bootId, pidStart: o.pidStart }
}

/** A stored identity serialized as JSON text (one field of a text owner record); null when absent or malformed. */
export function parseBootIdentityText(text: string | undefined): BootIdentity | null {
  if (text === undefined) return null
  try {
    return parseBootIdentity(JSON.parse(text))
  } catch (err) {
    if (!(err instanceof SyntaxError)) throw err
    return null
  }
}

/**
 * `process.kill(target, 0)` succeeds or reports EPERM (exists, owned by someone else); a negative target probes the
 * process group `-target`. Module-private: a bare PID is no owner identity, so callers judge PIDs by `ownerAlive`.
 */
function signalable(target: number): boolean {
  try {
    process.kill(target, 0)
    return true
  } catch (err) {
    return (err as NodeJS.ErrnoException)?.code !== 'ESRCH'
  }
}

/**
 * Does the process group `pgid` still have a member (`kill(-pgid, 0)`)? A group carries no start time to pin, so a
 * record's `pgid` is judged by this group probe alone; its owner PID goes through `ownerAlive`.
 */
export function processGroupAlive(pgid: number): boolean {
  return Number.isSafeInteger(pgid) && pgid > 1 && signalable(-pgid)
}

/**
 * Is the owner `pid` (recorded with `id`) still the live process it was? False when the PID is gone, the record
 * names another boot of this host, or the PID now carries another start time (reused). A record of another host
 * cannot be judged from here: it keeps the local PID probe (the pre-boot-id behaviour; callers that must never take over
 * a foreign lock check the host first).
 */
export function ownerAlive(pid: unknown, id: BootIdentity | null): boolean {
  if (typeof pid !== 'number' || !Number.isSafeInteger(pid) || pid <= 0) return false
  return signalable(pid) && sameOwner(pid, id)
}

/**
 * The PID probe of a legacy record that carries no owner identity at all (a bare `<pid>` file, a `pid-only` holder):
 * a reused PID reads alive, so callers treat alive as "keep waiting / never take over" (fail closed). The ONE way to
 * probe a record pid without its owner: `no-bare-pid-liveness` honours only a direct call of this export.
 */
export function legacyPidOnlyAlive(pid: number): boolean {
  return ownerAlive(pid, null)
}

/**
 * The identity half of `ownerAlive` for a holder whose PID probe is injected (`acquirePidLock`'s `isAlive`): false
 * only when `id` proves the PID now names another process (another boot of this host, another start time); true when
 * it matches or cannot be judged here (no identity, another host, unreadable `/proc`).
 */
export function sameOwner(pid: number, id: BootIdentity | null): boolean {
  if (id === null || id.host !== hostname()) return true
  const boot = currentBootId()
  if (id.bootId !== null && boot !== null && id.bootId !== boot) return false
  const start = pidStartTime(pid)
  return id.pidStart === null || start === null || id.pidStart === start
}

/** An owner-stamped lock record: `{ pid, owner }` plus whatever token fields its writer adds. */
export interface OwnerRecord {
  readonly pid: number
  readonly owner: BootIdentity | null
}

const POSITIVE_PID_RE = /^[1-9]\d*$/
const toPid = (text: string): number | null => {
  const pid = Number(text)
  return POSITIVE_PID_RE.test(text) && Number.isSafeInteger(pid) ? pid : null
}

/**
 * The legacy (pre-owner) lock texts this module's writers replaced: `<pid>` (gate-unit maintain lock),
 * `<pid>:<nonce|at>` (bundle / review locks) and `<host>:<pid>` (fuzzer lock). They name a PID without an identity,
 * so the module-header promise holds: such an owner keeps the PID probe (an older-version writer may still hold it).
 */
function parseLegacyOwnerRecord(text: string): OwnerRecord | null {
  const parts = text.split(':')
  if (parts.length > 2) return null
  const [first = '', second] = parts
  const leading = toPid(first)
  if (leading !== null) return { pid: leading, owner: null }
  const trailing = second === undefined ? null : toPid(second)
  if (first === '' || trailing === null) return null
  return { pid: trailing, owner: { host: first, bootId: null, pidStart: null } }
}

/**
 * A lock text written as JSON `{ pid, owner, ... }`, or a legacy pre-owner text (`parseLegacyOwnerRecord`: PID
 * probe only); null only for text that names no positive PID at all (no writer of this repo publishes one).
 */
export function parseOwnerRecord(text: string): OwnerRecord | null {
  const legacy = parseLegacyOwnerRecord(text)
  if (legacy !== null) return legacy
  let rec: unknown
  try {
    rec = JSON.parse(text)
  } catch (err) {
    if (!(err instanceof SyntaxError)) throw err
    return null
  }
  if (typeof rec !== 'object' || rec === null) return null
  const { pid, owner } = rec as { pid?: unknown; owner?: unknown }
  if (typeof pid !== 'number' || !Number.isSafeInteger(pid) || pid <= 0) return null
  return { pid, owner: parseBootIdentity(owner) }
}

/**
 * A dot-free file-name token `<pid>-<pidStart|x>` naming this process (tmp files whose name is their only record).
 * `ownerTagDead` judges it on this host: a reused PID (another start time) reads dead.
 */
export function ownerTag(): string {
  return `${process.pid}-${currentOwner().pidStart ?? 'x'}`
}

const OWNER_TAG_RE = /^(\d+)(?:-(\d+|x))?$/

/**
 * Is the writer named by a tmp-name tag proven dead here? Fail closed: true only for an `ownerTag` token or a legacy
 * bare `<pid>` tag (pre-owner writers; PID probe only) whose owner `ownerAlive` rejects. A tag that names no PID
 * proves nothing, so its file is kept.
 */
export function ownerTagDead(tag: string): boolean {
  const m = OWNER_TAG_RE.exec(tag)
  const pid = m ? toPid(m[1]!) : null
  if (m === null || pid === null) return false
  const start = m[2]
  const id: BootIdentity | null =
    start === undefined
      ? null
      : { host: hostname(), bootId: null, pidStart: start === 'x' ? null : start }
  return !ownerAlive(pid, id)
}

// ── Heartbeat run lock ──────────────────────────────────────────────────────────────────────────────────────────

export interface RunLockOptions {
  /** A lock whose mtime is older than this is reclaimed even when its owner looks alive (no heartbeat). */
  readonly staleMs: number
  /** How often the holder refreshes the lock's mtime (well under `staleMs`). */
  readonly heartbeatMs: number
  /** Total wait for a live holder before giving up with an error. */
  readonly waitMs: number
  readonly pollMs: number
  /** True once the caller was told to stop (SIGTERM): a waiter stops waiting. */
  readonly aborted: () => boolean
  readonly log: (line: string) => void
}

export interface RunLockLease {
  /** The lock's exact text while this lease holds it. */
  readonly token: string
  /**
   * Aborted once a heartbeat finds the lock no longer this lease's (e.g. reclaimed past `staleMs` after a host
   * suspend): another run may now hold it, so the caller must stop mutating what the lock guards.
   */
  readonly lost: AbortSignal
  /** Stop the heartbeat and remove the lock if it is still this lease's. */
  release(): void
}

const sleep = (ms: number) => new Promise(r => setTimeout(r, ms))

/** Why the lock on disk may be reclaimed (null: a live, heartbeating holder). */
function staleReason(text: string, mtimeMs: number, staleMs: number): string | null {
  let owner: { pid?: unknown; id: BootIdentity | null } | null = null
  try {
    const v = JSON.parse(text) as Record<string, unknown> | null
    if (v && typeof v === 'object') owner = { pid: v.pid, id: parseBootIdentity(v) }
  } catch (err) {
    if (!(err instanceof SyntaxError)) throw err
  }
  if (owner && !ownerAlive(owner.pid, owner.id)) return `dead_owner pid=${String(owner.pid)}`
  const age = Date.now() - mtimeMs
  return age > staleMs ? `mtime_ttl age_ms=${Math.round(age)}` : null
}

/** Hold `lock` (create-only, JSON `{ pid, nonce, host, bootId, pidStart }`) with an mtime heartbeat. */
export async function acquireRunLock(lock: string, opts: RunLockOptions): Promise<RunLockLease> {
  const token = JSON.stringify({
    pid: process.pid,
    nonce: randomBytes(6).toString('hex'),
    ...bootIdentity(process.pid),
  })
  const startedAt = Date.now()
  while (!createLockFile(lock, token)) {
    const cur = readLockFile(lock)
    if (cur === null) continue
    const why = staleReason(cur.text, cur.mtimeMs, opts.staleMs)
    if (why !== null) {
      // Only the exact lock judged above (same text and mtime: no heartbeat since) is removed.
      if (removeLockIf(lock, c => c.text === cur.text && c.mtimeMs === cur.mtimeMs))
        opts.log(`RUN_LOCK_RECLAIMED lock=${lock} ${why}`)
      continue
    }
    if (opts.aborted()) throw new Error(`SIGTERM while waiting for the run lock ${lock}`)
    if (Date.now() - startedAt > opts.waitMs)
      throw new Error(
        `run lock ${lock} still held by a live heartbeating owner after ${opts.waitMs}ms: ${cur.text}`,
      )
    await sleep(opts.pollMs)
  }
  const lost = new AbortController()
  const heartbeat = setInterval(() => {
    try {
      if (replaceLockIf(lock, c => c.text === token, token)) return
      // Never ours again: stop heartbeating (a later refresh must not touch another run's lock) and raise `lost`.
      clearInterval(heartbeat)
      const detail = `run lock ${lock} reclaimed by another run`
      opts.log(`RUN_LOCK_LOST lock=${lock} (reclaimed by another run)`)
      lost.abort(new Error(detail))
    } catch (err) {
      opts.log(`RUN_LOCK_HEARTBEAT_FAILED lock=${lock} error=${(err as Error).message}`)
    }
  }, opts.heartbeatMs)
  heartbeat.unref()
  return {
    token,
    lost: lost.signal,
    release() {
      clearInterval(heartbeat)
      removeLockIf(lock, c => c.text === token)
    },
  }
}
