// Shared cross-bot subsystem lock + ticket coalescer (Generalized Guard D). Zero-dependency ESM: node strips the
// types, so `.mjs` callers import it directly.
//
// Layout under `lockDir` (default `<state root>/subsystem-locks`, i.e. `$HOME/.config/kovo/subsystem-locks`;
// `KOVO_SUBSYSTEM_LOCK_DIR` overrides):
//   k-<sha(key)>/holder.json          { key, owner, botKind, pid, boot, acquiredAt }
//   k-<sha(key)>/t-<sha(ticket)>.json { ticketId, files, acquiredAt, expiresAt|null }
// A key directory is born complete (populated temp dir + atomic rename) and dies by an atomic rename to a tombstone, so
// readers never observe a half-written holder. The same owner+pid re-enters a held key with another ticket file (a
// bot's own concurrent tickets never block each other); any other owner conflicts. A holder whose pid is dead (or names
// another process than `boot`, its boot-safe-lock.mts identity: a reboot or pid reuse), or whose every ticket has expired (caller-chosen TTL; null = PID liveness only), is stale and reclaimed by whoever sees it.
// Holder and ticket records go through the shared state-record reader (state-record-read.mts): a dead holder is
// reclaimed before its tickets are read, so a torn ticket (tmp + rename without fsync, then a host crash) never wedges
// the key; under a live holder a torn ticket still holds.
// The holder's owner identity (pid + boot identity) is also published as the NAME of an empty marker file
// (`o-<base64url {pid, boot}>`), staged with holder.json and fsynced before the key directory is renamed into place
// (atomic-write.mts `writeFileDurable` / `renameDurable`). A name cannot be torn, so a torn holder.json is judged by its
// markers: every marker owner dead = reclaimed, any live = holds, no (or an undecodable) marker = fails closed (throws).
import { createHash, randomBytes } from 'node:crypto'
import {
  mkdirSync,
  readdirSync,
  readFileSync,
  renameSync,
  rmSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs'
import { dirname, join, posix } from 'node:path'
import { renameDurable, writeFileDurable } from './atomic-write.mts'
import {
  type BootIdentity,
  bootIdentity,
  ownerAlive,
  parseBootIdentity,
} from './boot-safe-lock.mts'
import { resolveKovoStateDir } from './kovo-state-dir.mts'
import {
  judgeUnreadableOwner,
  readStateRecord,
  recordOwnerLive,
  type StateRecordRead,
  type UnreadableOwner,
} from './state-record-read.mts'

type Env = Record<string, string | undefined>

export interface SubsystemLockPaths {
  readonly lockDir: string
  readonly queuePath: string
}

interface HolderRecord {
  readonly key: string
  readonly owner: string
  readonly botKind: string
  readonly pid: number
  /** Boot identity of `pid` (null on a holder written before it was recorded: PID probe alone). */
  readonly boot: BootIdentity | null
  readonly acquiredAt: string
}

export interface SubsystemLockHolder extends HolderRecord {
  /** Live (unexpired) ticket ids sharing this holder's key. */
  readonly tickets: readonly string[]
}

interface TicketRecord {
  readonly ticketId: string
  readonly files: readonly string[]
  readonly acquiredAt: string
  readonly expiresAt: number | null
}

export type SubsystemLockResult =
  | { readonly ok: true; readonly keys: readonly string[]; release(): void }
  | {
      readonly ok: false
      readonly holder: SubsystemLockHolder
      readonly conflictingKeys: readonly string[]
    }

export type CoalesceDecision =
  | { readonly action: 'free' }
  | {
      readonly action: 'deferred'
      readonly holder: SubsystemLockHolder
      readonly conflictingKeys: readonly string[]
    }
  | {
      readonly action: 'coalesced'
      readonly holder: SubsystemLockHolder
      readonly conflictingKeys: readonly string[]
      readonly pendingIssueIds: readonly string[]
    }

interface PendingEntry {
  holder: { owner: string; botKind: string; pid: number }
  issueIds: string[]
  ticketIds: string[]
  files: string[]
  deferredBy: string[]
}
interface Queue {
  version: 1
  pending: Record<string, PendingEntry>
}

const HOLDER = 'holder.json'
const sha = (text: string) => createHash('sha256').update(text).digest('hex').slice(0, 32)
const keyDir = (lockDir: string, key: string) => join(lockDir, `k-${sha(key)}`)
const ticketFile = (ticketId: string) => `t-${sha(ticketId)}.json`
const errCode = (err: unknown) => (err as NodeJS.ErrnoException).code

/** The shared lock dir + coalesced-ticket queue every bot on this host uses. */
export function subsystemLockPaths(env: Env): SubsystemLockPaths {
  const lockDir = env.KOVO_SUBSYSTEM_LOCK_DIR || join(resolveKovoStateDir(env), 'subsystem-locks')
  return { lockDir, queuePath: join(lockDir, 'coalesced-tickets.json') }
}

const GLOB = /[*?[{]/

/** `raw` normalized to a repo-relative posix path, or null when it is empty, absolute or escapes the repo. */
function repoRelativePath(raw: string): string | null {
  const file = posix.normalize(raw.replaceAll('\\', '/')).replace(/^\.\//, '').replace(/\/+$/, '')
  return !file || file === '.' || file.startsWith('../') || posix.isAbsolute(file) ? null : file
}

/** Can `raw` be locked (deriveSubsystemKeys accepts it)? */
export const isLockablePath = (raw: unknown): raw is string =>
  typeof raw === 'string' && repoRelativePath(raw) !== null

/**
 * Canonical lock keys for concrete repo paths: `file:<path>` plus `subsystem:<dir>/<family>`, where the family is the
 * file stem's first two dash-separated tokens (`scripts/lib/coord-backlog-drainer-capacity.mts` and
 * `scripts/lib/coord-backlog.mts` share `subsystem:scripts/lib/coord-backlog`). A glob lease locks its static prefix
 * directory as `subsystem:<prefix>/*`. Deterministic, sorted, deduplicated.
 */
export function deriveSubsystemKeys(files: readonly string[]): string[] {
  const keys = new Set<string>()
  for (const raw of files) {
    const file = repoRelativePath(raw)
    if (file === null)
      throw new Error(`subsystem-bot-lock: not a repo-relative path: ${JSON.stringify(raw)}`)
    keys.add(`file:${file}`)
    const parts = file.split('/')
    const globAt = parts.findIndex(part => GLOB.test(part))
    if (globAt !== -1) {
      keys.add(`subsystem:${parts.slice(0, globAt).join('/') || '.'}/*`)
      continue
    }
    const stem = (parts.at(-1) ?? file).replace(/^\.+/, '').split('.')[0] ?? ''
    const family = stem.split('-').filter(Boolean).slice(0, 2).join('-') || stem
    const dir = parts.slice(0, -1).join('/')
    keys.add(`subsystem:${dir ? `${dir}/` : ''}${family}`)
  }
  return [...keys].sort()
}

function readText(path: string): string | null {
  try {
    return readFileSync(path, 'utf8')
  } catch (err) {
    if (errCode(err) === 'ENOENT' || errCode(err) === 'ENOTDIR') return null
    throw err
  }
}

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value)
const isStrings = (value: unknown): value is string[] =>
  Array.isArray(value) && value.every(item => typeof item === 'string')

function decodeHolder(v: unknown): HolderRecord | null {
  if (
    !isRecord(v) ||
    typeof v.key !== 'string' ||
    typeof v.owner !== 'string' ||
    typeof v.botKind !== 'string' ||
    typeof v.acquiredAt !== 'string' ||
    !Number.isSafeInteger(v.pid)
  )
    return null
  return {
    key: v.key,
    owner: v.owner,
    botKind: v.botKind,
    pid: v.pid as number,
    boot: parseBootIdentity(v.boot),
    acquiredAt: v.acquiredAt,
  }
}

function decodeTicket(v: unknown): TicketRecord | null {
  if (
    !isRecord(v) ||
    typeof v.ticketId !== 'string' ||
    typeof v.acquiredAt !== 'string' ||
    !isStrings(v.files) ||
    !(v.expiresAt === null || Number.isFinite(v.expiresAt))
  )
    return null
  const expiresAt = v.expiresAt === null ? null : (v.expiresAt as number)
  return { ticketId: v.ticketId, files: v.files, acquiredAt: v.acquiredAt, expiresAt }
}

const readHolder = (dir: string): StateRecordRead<HolderRecord> =>
  readStateRecord(join(dir, HOLDER), decodeHolder)

/** A holder's owner, as its marker file name carries it. */
interface MarkerOwner {
  readonly pid: number
  readonly boot: BootIdentity | null
}
const MARKER = 'o-'
const markerName = (owner: MarkerOwner) =>
  `${MARKER}${Buffer.from(JSON.stringify({ pid: owner.pid, boot: owner.boot })).toString('base64url')}`

/** The owner a marker name carries, or null when the name does not decode to one (judged unjudgeable). */
function decodeMarker(name: string): MarkerOwner | null {
  let v: unknown
  try {
    v = JSON.parse(Buffer.from(name.slice(MARKER.length), 'base64url').toString('utf8'))
  } catch (err) {
    if (!(err instanceof SyntaxError)) throw err
    return null
  }
  if (!isRecord(v) || !Number.isSafeInteger(v.pid) || (v.pid as number) <= 0) return null
  const boot = parseBootIdentity(v.boot)
  if (v.boot !== null && boot === null) return null
  return { pid: v.pid as number, boot }
}

/**
 * Judge the owner of `dir`'s unreadable holder (`text`): its own text first (state-record-read), else the owners its
 * marker names carry. Any live marker owner holds; all dead reclaims; no marker, or one that does not decode, is
 * unjudgeable (fail closed). A key dir gone meanwhile has no markers (unjudgeable: the caller re-reads it anyway).
 */
function judgeTornHolder(dir: string, text: string | null): UnreadableOwner {
  const own = judgeUnreadableOwner(text, { kind: 'none' }, ownerAlive)
  if (own.kind !== 'unjudgeable') return own
  let names: string[]
  try {
    names = readdirSync(dir).filter(name => name.startsWith(MARKER))
  } catch (err) {
    if (errCode(err) === 'ENOENT') return own
    throw err
  }
  const owners = names.map(decodeMarker)
  if (owners.length === 0 || owners.some(o => o === null)) return { kind: 'unjudgeable' }
  const verdicts = owners.map(o =>
    judgeUnreadableOwner(text, { kind: 'caller', pid: o!.pid, owner: o!.boot }, ownerAlive),
  )
  return verdicts.find(v => v.kind === 'live') ?? { kind: 'dead', source: 'caller' }
}

/** The live holder of `key`, null when free. Stale holders are reclaimed on the way. */
function liveHolder(lockDir: string, key: string, now: number): SubsystemLockHolder | null {
  const dir = keyDir(lockDir, key)
  for (;;) {
    const read = readHolder(dir)
    if (read.kind === 'absent') return null
    if (read.kind === 'unreadable') {
      const owner = judgeTornHolder(dir, read.text)
      if (owner.kind !== 'dead' || read.text === null)
        throw new Error(
          `${join(dir, HOLDER)}: unreadable subsystem lock holder (${read.why}; owner ${owner.kind})`,
        )
      reportReclaim(dir, reclaim(lockDir, dir, read.text))
      continue
    }
    const holder = read.value
    const tickets = recordOwnerLive(holder.pid, holder.boot, ownerAlive)
      ? readTickets(dir, holder)
      : null
    if (tickets !== null) {
      const live = tickets.readable.filter(t => t.expiresAt === null || t.expiresAt > now)
      if (live.length || tickets.unreadable)
        return { ...holder, tickets: live.map(t => t.ticketId).sort() }
    }
    reportReclaim(dir, reclaim(lockDir, dir, read.text))
  }
}

/** A key's tickets: the readable ones, plus how many unreadable ones still hold for the live `holder`. */
interface KeyTickets {
  readonly readable: readonly TicketRecord[]
  readonly unreadable: number
}

/** `dir`'s tickets (null: the key dir is gone). An unreadable ticket is judged by `holder`, the owner it belongs to. */
function readTickets(dir: string, holder: HolderRecord): KeyTickets | null {
  let names: string[]
  try {
    names = readdirSync(dir)
  } catch (err) {
    if (errCode(err) === 'ENOENT') return null
    throw err
  }
  const readable: TicketRecord[] = []
  let unreadable = 0
  const hint = { kind: 'caller', pid: holder.pid, owner: holder.boot } as const
  for (const name of names) {
    if (!name.startsWith('t-')) continue
    const read = readStateRecord(join(dir, name), decodeTicket)
    if (read.kind === 'parsed') readable.push(read.value)
    else if (read.kind === 'unreadable')
      if (judgeUnreadableOwner(read.text, hint, ownerAlive).kind === 'live') unreadable++
  }
  return { readable, unreadable }
}

/**
 * What `reclaim` did. It only ever deletes the directory it judged stale: a directory it moved aside that turns out to
 * belong to someone else is moved back, and when the key was re-created meanwhile (move-back blocked) that directory is
 * left untouched at `tomb` for its holder — never deleted.
 */
type ReclaimOutcome =
  | { readonly kind: 'already_gone' }
  | { readonly kind: 'retired' }
  | { readonly kind: 'restored' }
  | { readonly kind: 'restore_blocked'; readonly tomb: string; readonly code: string }

/** Atomically retire `dir` iff it still carries the holder text we judged stale; put back anything else. */
function reclaim(lockDir: string, dir: string, staleText: string): ReclaimOutcome {
  const tomb = join(lockDir, `.tomb-${process.pid}-${randomBytes(6).toString('hex')}`)
  try {
    renameSync(dir, tomb)
  } catch (err) {
    if (errCode(err) === 'ENOENT') return { kind: 'already_gone' }
    throw err
  }
  if (readText(join(tomb, HOLDER)) === staleText) {
    rmSync(tomb, { recursive: true, force: true })
    return { kind: 'retired' }
  }
  try {
    renameSync(tomb, dir)
    return { kind: 'restored' }
  } catch (err) {
    const code = errCode(err)
    if (code !== 'ENOTEMPTY' && code !== 'EEXIST') throw err
    return { kind: 'restore_blocked', tomb, code }
  }
}

/** Surface the one reclaim outcome that leaves state behind (the moved-aside live holder's directory). */
function reportReclaim(dir: string, outcome: ReclaimOutcome): void {
  switch (outcome.kind) {
    case 'already_gone':
    case 'retired':
    case 'restored':
      return
    case 'restore_blocked':
      process.stderr.write(
        `subsystem-bot-lock: reclaim moved a non-stale holder aside and ${dir} was re-created ` +
          `(${outcome.code}); left it untouched at ${outcome.tomb}\n`,
      )
      return
    default: {
      const never: never = outcome
      throw new Error(`subsystem-bot-lock: unhandled reclaim outcome ${JSON.stringify(never)}`)
    }
  }
}

function writeTicket(dir: string, ticket: TicketRecord): void {
  const tmp = join(dir, `.tmp-${randomBytes(6).toString('hex')}`)
  writeFileDurable(tmp, `${JSON.stringify(ticket)}\n`)
  renameDurable(tmp, join(dir, ticketFile(ticket.ticketId)))
}

type Identity = Omit<HolderRecord, 'key'>
/**
 * On-disk holder text. A fresh random `token` makes every holder generation byte-unique, so the text-equality checks in
 * `reclaim` and `transferKey` pin exactly one generation (never a look-alike re-acquired in the same millisecond).
 */
const holderText = (holder: HolderRecord) =>
  `${JSON.stringify({ ...holder, token: randomBytes(12).toString('hex') })}\n`
const sameHolder = (
  a: Pick<HolderRecord, 'owner' | 'pid'>,
  b: Pick<HolderRecord, 'owner' | 'pid'>,
) => a.owner === b.owner && a.pid === b.pid

/** One key: 'acquired' (fresh or re-entered by the same owner+pid) or the conflicting live holder. */
function acquireKey(
  lockDir: string,
  key: string,
  holder: Identity,
  ticket: TicketRecord,
  now: number,
): 'acquired' | SubsystemLockHolder {
  const dir = keyDir(lockDir, key)
  for (;;) {
    const current = liveHolder(lockDir, key, now)
    if (current !== null) {
      if (!sameHolder(current, holder)) return current
      writeTicket(dir, ticket)
      return 'acquired'
    }
    const tmp = join(lockDir, `.new-${process.pid}-${randomBytes(6).toString('hex')}`)
    mkdirSync(tmp, { mode: 0o700 })
    writeFileDurable(join(tmp, markerName(holder)), '')
    writeFileDurable(join(tmp, HOLDER), holderText({ key, ...holder }))
    writeTicket(tmp, ticket)
    try {
      renameDurable(tmp, dir)
      return 'acquired'
    } catch (err) {
      rmSync(tmp, { recursive: true, force: true })
      if (errCode(err) !== 'ENOTEMPTY' && errCode(err) !== 'EEXIST') throw err
    }
  }
}

function releaseKey(lockDir: string, key: string, holder: Identity, ticketId: string): void {
  const dir = keyDir(lockDir, key)
  const read = readHolder(dir)
  if (read.kind !== 'parsed' || !sameHolder(read.value, holder)) return
  unlinkIfPresent(join(dir, ticketFile(ticketId)))
  const left = readTickets(dir, read.value)
  if (left === null || left.readable.length + left.unreadable === 0)
    reportReclaim(dir, reclaim(lockDir, dir, read.text))
}

/**
 * Atomically take every file + subsystem key of `files` for one ticket, or none. Keys are taken in sorted order; on
 * any conflict or throw the keys already taken are handed back; every conflicting key is reported with its first holder.
 */
export function acquireSubsystemLock(opts: {
  owner: string
  botKind: string
  files: readonly string[]
  ticketId: string
  pid: number
  /** Caller-chosen expiry; null = PID liveness only. */
  ttlMs: number | null
  lockDir: string
}): SubsystemLockResult {
  const { owner, botKind, files, ticketId, pid, ttlMs, lockDir } = opts
  if (ttlMs !== null && !(Number.isFinite(ttlMs) && ttlMs > 0))
    throw new Error(`subsystem-bot-lock: ttlMs must be a positive number or null, got ${ttlMs}`)
  mkdirSync(lockDir, { recursive: true, mode: 0o700 })
  const keys = deriveSubsystemKeys(files)
  const now = Date.now()
  const holder: Identity = {
    owner,
    botKind,
    pid,
    boot: bootIdentity(pid),
    acquiredAt: new Date(now).toISOString(),
  }
  const ticket: TicketRecord = {
    ticketId,
    files: [...files],
    acquiredAt: holder.acquiredAt,
    expiresAt: ttlMs === null ? null : now + ttlMs,
  }
  const taken: string[] = []
  const conflicts: { key: string; holder: SubsystemLockHolder }[] = []
  const release = () => {
    for (const key of taken.splice(0).reverse()) releaseKey(lockDir, key, holder, ticketId)
  }
  try {
    for (const key of keys) {
      if (conflicts.length) {
        const current = liveHolder(lockDir, key, now)
        if (current !== null && !sameHolder(current, holder))
          conflicts.push({ key, holder: current })
        continue
      }
      // Listed before the attempt: a throw after the publishing rename leaves the key held. Releasing a key that was
      // never taken is a no-op (`releaseKey` checks the holder).
      taken.push(key)
      const result = acquireKey(lockDir, key, holder, ticket, now)
      if (result !== 'acquired') conflicts.push({ key, holder: result })
    }
  } catch (err) {
    release()
    throw err
  }
  const [first] = conflicts
  if (first) {
    release()
    return { ok: false, holder: first.holder, conflictingKeys: conflicts.map(c => c.key) }
  }
  return { ok: true, keys, release }
}

/**
 * Hand every key `owner`+`from` holds among `keys` to pid `to` (atomic holder rewrite): a bot takes the lock under its
 * own pid, spawns, then hands it to the detached worker so the lock lives exactly as long as that worker. False when
 * any key is no longer held by `owner`+`from` (that key is left untouched).
 */
export function transferSubsystemLock(opts: {
  lockDir: string
  keys: readonly string[]
  owner: string
  from: number
  to: number
}): boolean {
  const { lockDir, keys, owner, from, to } = opts
  let ok = true
  for (const key of keys)
    if (!transferKey(keyDir(lockDir, key), { owner, pid: from }, to)) ok = false
  return ok
}

/**
 * Rewrite one key's holder pid, failing closed when the key directory is reclaimed or re-acquired mid-way. The new
 * holder and the new owner's marker are both staged (random `.tmp-` names) inside whatever directory sits at `dir` now;
 * the holder is then re-read to prove `dir` still carries the exact (token-unique) generation we judged ours — a
 * replacement that slipped in before staging shows a foreign holder and the staged files are discarded. Every write
 * after the re-read is a rename whose source is a staged file, so it resolves only inside the staged file's own
 * directory: a directory retired or replaced after the re-read makes it ENOENT (false), never a holder or marker landing
 * in another owner's directory (compare-and-rename; no write is path-resolved against `dir` after the check).
 * The new owner's marker is committed before the holder and the old owner's is dropped after it, so a torn holder.json
 * always names its committed owner by marker (a crash in between leaves both: the key holds while either lives).
 */
function transferKey(dir: string, from: Pick<HolderRecord, 'owner' | 'pid'>, to: number): boolean {
  const path = join(dir, HOLDER)
  const read = readHolder(dir)
  if (read.kind !== 'parsed' || !sameHolder(read.value, from)) return false
  const { value: holder, text } = read
  const next = { ...holder, pid: to, boot: bootIdentity(to) }
  const nextText = holderText(next)
  const stagedHolder = join(dir, `.tmp-${randomBytes(6).toString('hex')}`)
  const stagedMarker = join(dir, `.tmp-${randomBytes(6).toString('hex')}`)
  const discard = () => {
    unlinkIfPresent(stagedHolder)
    unlinkIfPresent(stagedMarker)
  }
  try {
    writeFileDurable(stagedHolder, nextText)
    writeFileDurable(stagedMarker, '')
  } catch (err) {
    discard()
    if (errCode(err) === 'ENOENT') return false // the key directory was retired since the read
    throw err
  }
  if (readText(path) !== text) {
    discard()
    return false
  }
  const nextMarker = join(dir, markerName(next))
  try {
    renameDurable(stagedMarker, nextMarker)
    renameDurable(stagedHolder, path)
  } catch (err) {
    if (errCode(err) === 'ENOENT') return false // the staged files' directory left `dir` after the re-read
    throw err
  }
  // The old marker is the one path-resolved write left: drop it only while `dir` still carries the generation we just
  // committed. (A replacement in the remaining instant can lose a marker only if it names the same `from` pid+boot, and
  // a torn holder missing its marker fails closed — never a stray live marker in another owner's directory.)
  const prevMarker = join(dir, markerName(holder))
  if (prevMarker !== nextMarker && readText(path) === nextText) unlinkIfPresent(prevMarker)
  return true
}

function unlinkIfPresent(path: string): void {
  try {
    unlinkSync(path)
  } catch (err) {
    if (errCode(err) !== 'ENOENT') throw err
  }
}

function readQueue(queuePath: string): Queue {
  const text = readText(queuePath)
  if (text === null) return { version: 1, pending: {} }
  const v: unknown = JSON.parse(text)
  if (!isRecord(v) || v.version !== 1 || !isRecord(v.pending))
    throw new Error(`${queuePath}: malformed coalesced-ticket queue`)
  const pending: Record<string, PendingEntry> = {}
  for (const [key, entry] of Object.entries(v.pending)) {
    if (
      !isRecord(entry) ||
      !isStrings(entry.issueIds) ||
      !isStrings(entry.ticketIds) ||
      !isStrings(entry.files) ||
      !isStrings(entry.deferredBy) ||
      !isRecord(entry.holder) ||
      typeof entry.holder.owner !== 'string' ||
      typeof entry.holder.botKind !== 'string' ||
      !Number.isSafeInteger(entry.holder.pid)
    )
      throw new Error(`${queuePath}: malformed coalesced-ticket entry ${key}`)
    const { owner, botKind } = entry.holder
    pending[key] = {
      holder: { owner, botKind, pid: entry.holder.pid as number },
      issueIds: entry.issueIds,
      ticketIds: entry.ticketIds,
      files: entry.files,
      deferredBy: entry.deferredBy,
    }
  }
  return { version: 1, pending }
}

/** Serialize queue read-modify-write through the lock primitive itself (dead-PID holders are reclaimed). */
function withQueue<T>(lockDir: string, queuePath: string, mutate: (queue: Queue) => T): T {
  const key = `queue:${queuePath}`
  const { pid } = process
  const holder: Identity = {
    owner: `queue-mutex:${pid}`,
    botKind: 'queue-mutex',
    pid,
    boot: bootIdentity(pid),
    acquiredAt: '',
  }
  const ticket: TicketRecord = { ticketId: key, files: [], acquiredAt: '', expiresAt: null }
  mkdirSync(lockDir, { recursive: true, mode: 0o700 })
  const pause = new Int32Array(new SharedArrayBuffer(4))
  while (acquireKey(lockDir, key, holder, ticket, Date.now()) !== 'acquired')
    Atomics.wait(pause, 0, 0, 5)
  try {
    const queue = readQueue(queuePath)
    const result = mutate(queue)
    mkdirSync(dirname(queuePath), { recursive: true, mode: 0o700 })
    const tmp = `${queuePath}.${pid}.${randomBytes(6).toString('hex')}.tmp`
    writeFileSync(tmp, `${JSON.stringify(queue, null, 2)}\n`, { mode: 0o600 })
    renameSync(tmp, queuePath)
    return result
  } finally {
    releaseKey(lockDir, key, holder, key)
  }
}

const union = (...lists: readonly (readonly string[])[]) => [...new Set(lists.flat())]

/**
 * Before spawning a worker for `files`: `free` when no other owner holds any of their keys. Otherwise the ticket must
 * not spawn a colliding worker: with `issueIds` it is `coalesced` into the pending entry of every conflicting key
 * (deduplicated; `pendingIssueIds` is everything now waiting on those keys); with none (a durable backlog row that is
 * its own queue) it is `deferred`.
 */
export function coalesceOrDeferTicket(opts: {
  owner: string
  pid: number
  botKind: string
  files: readonly string[]
  issueIds: readonly string[]
  ticketId: string
  lockDir: string
  queuePath: string
}): CoalesceDecision {
  const { owner, pid, botKind, files, issueIds, ticketId, lockDir, queuePath } = opts
  const now = Date.now()
  const conflicts = deriveSubsystemKeys(files).flatMap(key => {
    const holder = liveHolder(lockDir, key, now)
    return holder !== null && !sameHolder(holder, { owner, pid }) ? [{ key, holder }] : []
  })
  const [first] = conflicts
  if (!first) return { action: 'free' }
  const { holder } = first
  const conflictingKeys = conflicts.map(c => c.key)
  if (issueIds.length === 0) return { action: 'deferred', holder, conflictingKeys }
  const pendingIssueIds = withQueue(lockDir, queuePath, queue => {
    for (const { key, holder: keyHolder } of conflicts) {
      const entry = queue.pending[key]
      queue.pending[key] = {
        holder: { owner: keyHolder.owner, botKind: keyHolder.botKind, pid: keyHolder.pid },
        issueIds: union(entry?.issueIds ?? [], issueIds),
        ticketIds: union(entry?.ticketIds ?? [], [ticketId]),
        files: union(entry?.files ?? [], files),
        deferredBy: union(entry?.deferredBy ?? [], [botKind]),
      }
    }
    return union(...conflictingKeys.map(key => queue.pending[key]?.issueIds ?? []))
  })
  return { action: 'coalesced', holder, conflictingKeys, pendingIssueIds }
}

/** Pop every coalesced entry on `files`' keys: the next single worker on them fixes and cites all of these IDs. */
export function drainCoalescedTickets(opts: {
  files: readonly string[]
  lockDir: string
  queuePath: string
}): { issueIds: string[]; ticketIds: string[] } {
  const keys = deriveSubsystemKeys(opts.files)
  return withQueue(opts.lockDir, opts.queuePath, queue => {
    const drained = keys.flatMap(key => {
      const entry = queue.pending[key]
      delete queue.pending[key]
      return entry ? [entry] : []
    })
    return {
      issueIds: union(...drained.map(e => e.issueIds)),
      ticketIds: union(...drained.map(e => e.ticketIds)),
    }
  })
}
