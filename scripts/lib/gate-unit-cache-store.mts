/**
 * Gate unit cache, Slice 2 (`GATE-CACHE-REDESIGN: a`, `GATE-CACHE-S1: a`): the coordinator's HMAC-signed store of gate
 * unit PASSes, and the node-side replica reader.
 *
 *   layout:   `$KOVO_CACHE_DIR/gate-unit-cache/<index>/<entry-digest>.json` = `{"body":<UnitEntry>,"mac":<hex>}`, where
 *             `index` = sha256 of the unit's IndexKey WITHOUT its toolchain (system + CPU type, unit, normalized argv,
 *             out-of-band inputs)
 *             and `entry-digest` = sha256 of the body text. The toolchain rides inside the body, so a node on another
 *             `node` / `ts` / deps / day sees `GATE_UNIT miss reason=toolchain:<field>`, never a silent 0% hit rate.
 *             (Slice 1's node-local PASSes stay flat `<key>.json` files in the same dir: names never collide.)
 *   custody:  the HMAC key (`hmac.key`, mode 0o600) and the dispatch ledger (`dispatch/<runId>.json`, one file per
 *             dispatched gate run naming its role) live under `$KOVO_DATA_DIR/gate-unit-cache/` (else
 *             `${KOVO_STATE_DIR:-~/.config/kovo}/gate-unit-cache/`), mode 0o700, refused inside the repo, never shipped to a node.
 *   read:     every coordinator read verifies the MAC (`GATE_UNIT_REJECT reason=mac`), the JSON
 *             (`reason=unreadable`), the body shape (`reason=unrecognized`) and the filing (`reason=misfiled`).
 *   admit:    a pulled-back node entry is signed and installed ONLY when its `producer.runId` is in the dispatch ledger
 *             and the ledger's role (`pre-enqueue | speculative | merge | sweep`) is the claimed one
 *             (`GATE_UNIT_REJECT reason=producer`), its handshake runtime matches its toolchain (`reason=runtime`), and
 *             the coordinator re-derives its claims from the gated `<targetSha>^{tree}` (`gate-unit-cache-tree.mts`:
 *             `reason=tree|harness|blob|bedrock`); every write is tmp + rename.
 *   hygiene:  reads race concurrent writers cleanly (a vanished record is skipped), a hit refreshes the record's atime
 *             (Linux `relatime` never would), and `maintain` (orphan tmp sweep) runs under an owner-checked lockfile.
 *   replica:  a gate node never holds the key: its copy of seeded records (shipped in-band over the authenticated ssh
 *             stdin, `remote-gate-memo.mts`) is shape-checked, not MAC-checked. Under `enforce` (Slice 3) a replica
 *             hit skips a TEST unit (`gate-unit-cache.mts` `startTestUnit`): its trust is the coordinator's admission
 *             plus the node's own file permissions, backstopped by the post-merge full sweep and its unsound latch.
 */
import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto'
import {
  existsSync,
  mkdirSync,
  openSync,
  readdirSync,
  readFileSync,
  renameSync,
  rmSync,
  statSync,
  utimesSync,
  writeFileSync,
  closeSync,
  writeSync,
} from 'node:fs'
import { homedir } from 'node:os'
import { isAbsolute, join, relative, resolve } from 'node:path'
import {
  currentOwner,
  ownerAlive,
  ownerTag,
  ownerTagDead,
  parseOwnerRecord,
} from './boot-safe-lock.mts'
import { createLockFile, removeLockIf } from './file-lock.mts'
import type { GatePriorityLane } from './gate-priority-lane.mts'
import type { GateToolchain } from './gate-toolchain.mts'
import type { UnitEntry } from './gate-unit-cache.mts'
import {
  gitTreeReader,
  isHarnessKey,
  isTreeId,
  verifyAgainstTree,
  type GitTree,
} from './gate-unit-cache-tree.mts'
import { resolveKovoStateDir } from './kovo-state-dir.mts'

export const ENTRY_VERSION = 'gate-unit-v3'

/** Gate roles whose runs may produce coordinator-signed PASSes. */
export type GateUnitRole = 'pre-enqueue' | 'speculative' | 'merge' | 'sweep'
const ROLES: Readonly<Record<GateUnitRole, true>> = {
  'pre-enqueue': true,
  speculative: true,
  merge: true,
  sweep: true,
}

/** Who ran a gate: a coordinator-dispatched gate run, or a run nobody dispatched (never signed). */
export type ProducerRun =
  | { readonly kind: 'dispatched'; readonly runId: string; readonly role: GateUnitRole }
  | { readonly kind: 'local' }
/** Who recorded a PASS, on which checkout tree (`git rev-parse HEAD^{tree}`, `none` without git). */
export type Producer = ProducerRun & { readonly tree: string }

/** `<role>:<runId>`, exported by the coordinator's gate script (prefix `KOVO_GATE_UNIT_`: never a traced env read). */
export const GATE_UNIT_PRODUCER_ENV = 'KOVO_GATE_UNIT_PRODUCER'
const RUN_ID_RE = /^[0-9A-Za-z][0-9A-Za-z._-]*$/
const HEX64_RE = /^[0-9a-f]{64}$/
const TOOLCHAIN_FIELDS = [
  'node',
  'ts',
  'deps',
  'day',
] as const satisfies readonly (keyof GateToolchain)[]

export function isGateUnitRole(v: unknown): v is GateUnitRole {
  return typeof v === 'string' && Object.hasOwn(ROLES, v)
}

/** The gate role of a GATE-CPU-PRIORITY lane: landing = the merge gate, advisory = the pre-enqueue check. */
export function gateUnitRoleOfLane(lane: GatePriorityLane): GateUnitRole {
  switch (lane) {
    case 'landing':
      return 'merge'
    case 'speculative':
    case 'speculative_critical':
      return 'speculative'
    case 'advisory':
      return 'pre-enqueue'
    default:
      return assertNever(lane)
  }
}

function assertNever(x: never): never {
  throw new Error(`gate-unit-cache-store: unhandled ${JSON.stringify(x)}`)
}

export function producerEnvValue(runId: string, role: GateUnitRole): string {
  if (!RUN_ID_RE.test(runId))
    throw new Error(`gate-unit-cache-store: invalid runId ${JSON.stringify(runId)}`)
  return `${role}:${runId}`
}

/** This process's producer: `KOVO_GATE_UNIT_PRODUCER` (a malformed value is a config error), else `local`. */
export function producerOf(env: NodeJS.ProcessEnv): ProducerRun {
  const raw = env[GATE_UNIT_PRODUCER_ENV]
  if (raw === undefined || raw === '') return { kind: 'local' }
  const at = raw.indexOf(':')
  const role = raw.slice(0, at)
  const runId = raw.slice(at + 1)
  if (at < 0 || !isGateUnitRole(role) || !RUN_ID_RE.test(runId))
    throw new Error(`${GATE_UNIT_PRODUCER_ENV} must be <role>:<runId>, got ${JSON.stringify(raw)}`)
  return { kind: 'dispatched', runId, role }
}

const sha256 = (s: string): string => createHash('sha256').update(s).digest('hex')

/** The system and CPU type a PASS holds on: a file that skips itself on macOS proves nothing for Linux. */
export const HOST_SYSTEM = `${process.platform}/${process.arch}`

/** The store index of a unit: its IndexKey minus the toolchain (matched per entry, so skew is a named miss). */
export function unitIndexDigest(unit: string, argv: string, inputs: string): string {
  return sha256(JSON.stringify([ENTRY_VERSION, HOST_SYSTEM, unit, argv, inputs]))
}

/** `$KOVO_CACHE_DIR/gate-unit-cache` (Slice 1's local store root and the coordinator store root). */
export function gateUnitStoreRoot(env: NodeJS.ProcessEnv): string {
  return join(env.KOVO_CACHE_DIR || join(homedir(), '.cache', 'kovo'), 'gate-unit-cache')
}

/** `toolchain:<field>` of the first field (node, ts, deps, day) an entry was recorded under differently, else null. */
export function toolchainSkew(recorded: GateToolchain, current: GateToolchain): string | null {
  const field = TOOLCHAIN_FIELDS.find(f => recorded[f] !== current[f])
  return field === undefined ? null : `toolchain:${field}`
}

function isToolchain(x: unknown): x is GateToolchain {
  const t = x as Record<string, unknown> | null
  return (
    typeof t === 'object' && t !== null && TOOLCHAIN_FIELDS.every(f => typeof t[f] === 'string')
  )
}

function isProducer(x: unknown): x is Producer {
  const p = x as Record<string, unknown> | null
  if (typeof p !== 'object' || p === null || !isTreeId(p.tree)) return false
  if (p.kind === 'local') return true
  return (
    p.kind === 'dispatched' &&
    typeof p.runId === 'string' &&
    RUN_ID_RE.test(p.runId) &&
    isGateUnitRole(p.role)
  )
}

/** A `gate-unit-v2` PASS body (reads are re-derived by the reader, so only their container is checked here). */
export function isUnitBody(x: unknown): x is UnitEntry {
  const e = x as Record<string, unknown> | null
  return (
    typeof e === 'object' &&
    e !== null &&
    e.v === ENTRY_VERSION &&
    e.verdict === 'PASS' &&
    typeof e.unit === 'string' &&
    typeof e.key === 'string' &&
    HEX64_RE.test(e.key) &&
    typeof e.index === 'string' &&
    HEX64_RE.test(e.index) &&
    Array.isArray(e.reads) &&
    typeof e.cpuMs === 'number' &&
    typeof e.recordedAt === 'string' &&
    isToolchain(e.toolchain) &&
    isProducer(e.producer) &&
    isHarnessKey(e.harness) &&
    isRuntime(e.runtime)
  )
}

function isRuntime(x: unknown): boolean {
  const r = x as Record<string, unknown> | null
  return (
    typeof r === 'object' &&
    r !== null &&
    typeof r.node === 'string' &&
    typeof r.binary === 'string'
  )
}

export type RejectReason =
  | 'unreadable'
  | 'unrecognized'
  | 'mac'
  | 'misfiled'
  | 'producer'
  | 'runtime'
  | 'tree'
  | 'harness'
  | 'blob'
  | 'bedrock'
type Parsed =
  | { readonly kind: 'ok'; readonly body: UnitEntry }
  | { readonly kind: 'reject'; readonly reason: RejectReason }

/** A signed record's text -> its body when `verify` accepts the MAC over the body text. */
function parseRecord(
  text: string,
  verify: ((body: string, mac: string) => boolean) | null,
): Parsed {
  let rec: unknown
  try {
    rec = JSON.parse(text)
  } catch {
    return { kind: 'reject', reason: 'unreadable' }
  }
  const r = rec as { body?: unknown; mac?: unknown } | null
  if (
    typeof r !== 'object' ||
    r === null ||
    typeof r.body !== 'object' ||
    r.body === null ||
    typeof r.mac !== 'string'
  )
    return { kind: 'reject', reason: 'unreadable' }
  if (verify !== null && !verify(JSON.stringify(r.body), r.mac))
    return { kind: 'reject', reason: 'mac' }
  return isUnitBody(r.body)
    ? { kind: 'ok', body: r.body }
    : { kind: 'reject', reason: 'unrecognized' }
}

const rejectLine = (reason: RejectReason, where: string, detail = ''): string =>
  `GATE_UNIT_REJECT reason=${reason} entry=${where}${detail ? ` ${detail}` : ''}`

const isEnoent = (err: unknown): boolean => (err as NodeJS.ErrnoException)?.code === 'ENOENT'

/** `f()`, or null when its file vanished under a concurrent writer / maintainer (any other fault throws). */
function unlessVanished<T>(f: () => T): T | null {
  try {
    return f()
  } catch (err) {
    if (isEnoent(err)) return null
    throw err
  }
}

/** One index dir's `*.json` records, newest first (mtime); a record removed mid-listing is skipped. */
function recordsNewestFirst(dir: string): string[] {
  const names = unlessVanished(() => readdirSync(dir)) ?? []
  return names
    .filter(f => f.endsWith('.json') && !f.startsWith('.'))
    .flatMap(f => {
      const st = unlessVanished(() => statSync(join(dir, f)))
      return st === null ? [] : [{ f, at: st.mtimeMs }]
    })
    .sort((a, b) => b.at - a.at || (a.f < b.f ? -1 : 1))
    .map(x => join(dir, x.f))
}

/** A hit: refresh the record's atime (LRU order; `relatime` would not), keep its mtime (newest-first order). */
function touchHit(path: string, log: (line: string) => void): void {
  try {
    const st = statSync(path)
    utimesSync(path, new Date(), st.mtime)
  } catch (err) {
    if (!isEnoent(err)) log(shadowFaultLine('touch', err))
  }
}

/** What a node's replica holds for one index. */
export type ReplicaLookup =
  | { readonly kind: 'none' }
  /** Every replica entry for the index was recorded under another toolchain (`toolchain:<field>`). */
  | { readonly kind: 'skew'; readonly reason: string }
  | { readonly kind: 'entries'; readonly entries: readonly UnitEntry[] }

/**
 * The replica entries in `dir` (`<store>/<index>`) recorded for exactly `key` under `toolchain`; logs
 * `GATE_UNIT miss … reason=toolchain:<field>` when only skewed entries exist and a reject line per unreadable record.
 */
export function lookupReplica(
  dir: string,
  want: {
    readonly unit: string
    readonly key: string
    readonly toolchain: GateToolchain
    readonly harness: string
  },
  log: (line: string) => void,
): ReplicaLookup {
  const entries: UnitEntry[] = []
  let skew: string | null = null
  for (const path of recordsNewestFirst(dir)) {
    const text = unlessVanished(() => readFileSync(path, 'utf8'))
    if (text === null) continue
    const p = parseRecord(text, null)
    if (p.kind === 'reject') {
      log(rejectLine(p.reason, path))
      continue
    }
    const why =
      toolchainSkew(p.body.toolchain, want.toolchain) ??
      (p.body.harness.digest === want.harness ? null : 'harness')
    if (why !== null) skew ??= why
    else if (p.body.key === want.key && p.body.unit === want.unit) {
      entries.push(p.body)
      touchHit(path, log)
    }
  }
  if (entries.length > 0) return { kind: 'entries', entries }
  if (skew === null) return { kind: 'none' }
  log(`GATE_UNIT miss unit=${want.unit} reason=${skew}`)
  return { kind: 'skew', reason: skew }
}

/** One signed record shipped to a node (`text` verbatim, written to `<store>/<index>/<digest>.json` there). */
export interface SeedRecord {
  readonly index: string
  readonly digest: string
  readonly text: string
}

export interface CoordinatorStore {
  readonly root: string
  /** Enter `runId` (a gate run this coordinator is about to dispatch) into the dispatch ledger as `role`. */
  recordDispatch(runId: string, role: GateUnitRole): void
  /** The newest MAC-valid record of every index (rejected records are logged and skipped). */
  seedRecords(): SeedRecord[]
  /**
   * Verify, admit (dispatch ledger) and sign one pulled-back node entry of the green gate on `targetSha`:
   * 'installed', the reject reason, or `shadow_fault` (a ledger / git read or store write fault, logged as one
   * `GATE_UNIT_SHADOW_FAULT` line). Never throws: the gate verdict never depends on shadow telemetry.
   */
  admit(entryJson: string, targetSha: string): 'installed' | RejectReason | 'shadow_fault'
  /** Sweep orphan tmp files of dead writers under the store's maintenance lockfile. Never throws. */
  maintain(): void
}

/** The one log line of a shadow-path fault (the caller continues; no gate verdict depends on it). */
export const shadowFaultLine = (kind: string, err: unknown): string =>
  `GATE_UNIT_SHADOW_FAULT kind=${kind} detail=${JSON.stringify(err instanceof Error ? err.message : String(err))}`

/** The custody dir of the HMAC key and the dispatch ledger (never inside the repo, never shipped). */
export function gateUnitCustodyDir(env: NodeJS.ProcessEnv): string {
  return env.KOVO_DATA_DIR
    ? join(env.KOVO_DATA_DIR, 'gate-unit-cache')
    : join(resolveKovoStateDir(env), 'gate-unit-cache')
}

/** `dir` resolved, refused (throws) at or under `repoDir`: host custody never lives where a checkout can write it. */
export function custodyOutsideRepo(dir: string, repoDir: string): string {
  const custody = resolve(dir)
  const rel = relative(resolve(repoDir), custody)
  if (rel === '' || (!rel.startsWith('..') && !isAbsolute(rel)))
    throw new Error(`gate-unit-cache-store: custody dir ${custody} is inside the repo ${repoDir}`)
  return custody
}

/** Load (or create once, exclusively) the mode-0o600 HMAC key; a group/other-accessible key fails closed. */
function custodyKey(dir: string): Buffer {
  mkdirSync(dir, { recursive: true, mode: 0o700 })
  const path = join(dir, 'hmac.key')
  if (!existsSync(path)) {
    try {
      const fd = openSync(path, 'wx', 0o600)
      try {
        writeSync(fd, randomBytes(32).toString('hex'))
      } finally {
        closeSync(fd)
      }
    } catch (err) {
      // A concurrent coordinator process created it first: load theirs.
      if ((err as NodeJS.ErrnoException).code !== 'EEXIST') throw err
    }
  }
  const mode = statSync(path).mode & 0o777
  if ((mode & 0o077) !== 0)
    throw new Error(
      `gate-unit-cache-store: ${path} is mode ${mode.toString(8)}; the HMAC key must be 0600`,
    )
  const hex = readFileSync(path, 'utf8').trim()
  if (!/^[0-9a-f]{64}$/.test(hex))
    throw new Error(`gate-unit-cache-store: ${path} holds no 32-byte hex key`)
  return Buffer.from(hex, 'hex')
}

/** tmp (`<name>.<ownerTag>.<hex>.tmp`) + rename; a failed write removes its tmp. */
export function writeAtomic(path: string, text: string, mode: number): void {
  const tmp = `${path}.${ownerTag()}.${randomBytes(4).toString('hex')}.tmp`
  try {
    writeFileSync(tmp, text, { mode })
    renameSync(tmp, path)
  } catch (err) {
    rmSync(tmp, { force: true })
    throw err
  }
}

/** The writer tag (`ownerTag`, or a legacy bare pid) of a `writeAtomic` tmp name, or null for any other name. */
function tmpWriter(name: string): string | null {
  const parts = name.split('.')
  if (parts.at(-1) !== 'tmp' || parts.length < 4) return null
  return parts.at(-3) ?? null
}

/** Remove every dead writer's orphan tmp under `root`'s index dirs, holding `<root>/.maintain.lock`. */
function maintainStore(root: string, log: (line: string) => void): void {
  if (!existsSync(root)) return
  const lock = join(root, '.maintain.lock')
  const holderDead = (text: string) => {
    const rec = parseOwnerRecord(text)
    return rec === null || !ownerAlive(rec.pid, rec.owner)
  }
  const token = JSON.stringify({ pid: process.pid, owner: currentOwner() })
  if (!createLockFile(lock, token)) {
    if (removeLockIf(lock, cur => holderDead(cur.text)) === null || !createLockFile(lock, token)) {
      log('GATE_UNIT_MAINTAIN skipped=lock_held')
      return
    }
  }
  try {
    let removed = 0
    for (const index of readdirSync(root).filter(d => HEX64_RE.test(d))) {
      const dir = join(root, index)
      if (!unlessVanished(() => statSync(dir))?.isDirectory()) continue
      for (const name of unlessVanished(() => readdirSync(dir)) ?? []) {
        const writer = tmpWriter(name)
        if (writer === null || !ownerTagDead(writer)) continue
        rmSync(join(dir, name), { force: true })
        removed += 1
      }
    }
    if (removed > 0) log(`GATE_UNIT_MAINTAIN orphan_tmp_removed=${removed}`)
  } finally {
    removeLockIf(lock, cur => cur.text === token)
  }
}

/**
 * The coordinator store for `env` (custody refused inside `repoDir`). Throws on a custody fault (key mode, key
 * inside the repo): the caller reports it and runs its gate without the unit cache.
 */
export function openCoordinatorStore(o: {
  readonly env: NodeJS.ProcessEnv
  readonly repoDir: string
  readonly log: (line: string) => void
}): CoordinatorStore {
  const custody = custodyOutsideRepo(gateUnitCustodyDir(o.env), o.repoDir)
  const key = custodyKey(custody)
  const ledger = join(custody, 'dispatch')
  const root = gateUnitStoreRoot(o.env)
  const mac = (body: string) => createHmac('sha256', key).update(body).digest()
  const verify = (body: string, hex: string) => {
    if (!/^[0-9a-f]{64}$/.test(hex)) return false
    return timingSafeEqual(mac(body), Buffer.from(hex, 'hex'))
  }
  const ledgerRole = (runId: string): GateUnitRole | null => {
    const text = unlessVanished(() => readFileSync(join(ledger, `${runId}.json`), 'utf8'))
    if (text === null) return null
    const role = (JSON.parse(text) as { role?: unknown }).role
    return isGateUnitRole(role) ? role : null
  }
  const trees = new Map<string, GitTree>()
  const treeAt = (sha: string): GitTree => {
    let t = trees.get(sha)
    if (t === undefined) trees.set(sha, (t = gitTreeReader(o.repoDir, sha)))
    return t
  }
  function admitEntry(entryJson: string, targetSha: string): 'installed' | RejectReason {
    let body: unknown
    try {
      body = JSON.parse(entryJson)
    } catch {
      o.log(rejectLine('unreadable', 'pull'))
      return 'unreadable'
    }
    if (!isUnitBody(body)) {
      o.log(rejectLine('unrecognized', 'pull'))
      return 'unrecognized'
    }
    const p = body.producer
    const role = p.kind === 'dispatched' ? ledgerRole(p.runId) : null
    if (p.kind !== 'dispatched' || role === null || role !== p.role) {
      const who =
        p.kind === 'dispatched'
          ? `run=${p.runId} role=${p.role} ledger=${role ?? 'absent'}`
          : 'run=local'
      o.log(rejectLine('producer', 'pull', who))
      return 'producer'
    }
    // The node version the traced root itself reported must be the toolchain's (`runTracedUnit`: process.execPath).
    if (body.runtime.node !== body.toolchain.node) {
      o.log(
        rejectLine(
          'runtime',
          'pull',
          `handshake=${body.runtime.node} toolchain=${body.toolchain.node}`,
        ),
      )
      return 'runtime'
    }
    const bad = verifyAgainstTree(treeAt(targetSha), body)
    if (bad !== null) {
      o.log(rejectLine(bad.reason, 'pull', `unit=${body.unit} target=${targetSha} ${bad.detail}`))
      return bad.reason
    }
    const text = JSON.stringify(body)
    const digest = sha256(text)
    const dir = join(root, body.index)
    mkdirSync(dir, { recursive: true })
    writeAtomic(
      join(dir, `${digest}.json`),
      JSON.stringify({ body, mac: mac(text).toString('hex') }),
      0o644,
    )
    return 'installed'
  }
  return {
    root,
    recordDispatch(runId, role) {
      producerEnvValue(runId, role)
      mkdirSync(ledger, { recursive: true, mode: 0o700 })
      writeAtomic(
        join(ledger, `${runId}.json`),
        JSON.stringify({ role, at: new Date().toISOString() }),
        0o600,
      )
    },
    seedRecords() {
      if (!existsSync(root)) return []
      const out: SeedRecord[] = []
      for (const index of readdirSync(root)
        .filter(d => HEX64_RE.test(d))
        .sort()) {
        const dir = join(root, index)
        if (!unlessVanished(() => statSync(dir))?.isDirectory()) continue
        for (const path of recordsNewestFirst(dir)) {
          const text = unlessVanished(() => readFileSync(path, 'utf8'))
          if (text === null) continue
          const p = parseRecord(text, verify)
          if (p.kind === 'reject') {
            o.log(rejectLine(p.reason, path))
            continue
          }
          const digest = sha256(JSON.stringify(p.body))
          if (p.body.index !== index || path !== join(dir, `${digest}.json`)) {
            o.log(rejectLine('misfiled', path))
            continue
          }
          out.push({ index, digest, text })
          touchHit(path, o.log)
          break
        }
      }
      return out
    },
    admit(entryJson, targetSha) {
      try {
        return admitEntry(entryJson, targetSha)
      } catch (err) {
        o.log(shadowFaultLine('admit', err))
        return 'shadow_fault'
      }
    },
    maintain() {
      try {
        maintainStore(root, o.log)
      } catch (err) {
        o.log(shadowFaultLine('maintain', err))
      }
    },
  }
}
