/**
 * Gate unit tracer hooks (GATE-CACHE-S2b-1): the input-recording patches `installUnitTrace`
 * (`scripts/lib/test-import-trace.mts`) installs in every process / thread of one traced gate unit, plus the path and
 * env digests the host lookup (`scripts/lib/gate-unit-cache.mts`) re-derives.
 *
 * Every fact is streamed to the process's `unit-<pid>-<thread>.jsonl` the moment it is observed (one `writeSync` per
 * line): a `start` handshake at install, then `read` / `taint` / `spawned` / `listen` / `connect` lines, then an
 * `end` handshake at a clean exit. A process that is SIGKILLed, `execve`s or aborts keeps every line it wrote before
 * that and leaves its `end` missing, which the host merge turns into a fail-closed taint.
 *
 * Hooked: `node:fs` + `node:fs/promises` (one object), `node:sqlite` (`DatabaseSync` / `Database` open, incl. their
 * `-wal` / `-shm` / `-journal` siblings), `child_process` (node children get the tracer + a fresh token), `Worker`
 * (file workers get the tracer appended to `execArgv`; `eval` workers, which never preload, taint), `process.execve`, `process.dlopen`, `node:net`
 * (TCP + Unix domain sockets), `node:dgram`, `node:dns` (`lookup`, every `resolve*` / `reverse` incl. `Resolver`).
 */
import childProcess from 'node:child_process'
import { createHash, randomUUID } from 'node:crypto'
import dgram from 'node:dgram'
import dns from 'node:dns'
import fs from 'node:fs'
import net from 'node:net'
import { basename, dirname, join, resolve as resolvePath, sep } from 'node:path'
import { fileURLToPath } from 'node:url'
import workerThreads from 'node:worker_threads'
import {
  admitFlock,
  admitGit,
  fdLinkTarget,
  type HostFact,
  hostPath,
  type ReadOp,
  under,
} from './gate-unit-cache-host-paths.mts'
import type { Taint } from './gate-unit-cache.mts'

/** This module: loaded before any resolve hook, so the root tracer notes it as an input itself. */
export const HOOKS_HREF = import.meta.url.replace(/[?#].*$/, '')
/** Every `KOVO_GATE_UNIT_*` var is tracer plumbing, never a unit input. */
const UNIT_ENV_PREFIX = 'KOVO_GATE_UNIT_'
export const TOKEN_PARAM = 'gate-unit-token'
export const OWN_DIRS_PARAM = 'gate-unit-own'
/** Unpatched fs / child_process handles, published before any patch for runner metrology (never a unit read). */
const RAW_HANDLES = Symbol.for('kovo.gate-unit-trace.raw')
/** `{ rebase() }`: re-key the root's env reads after a runner swaps `process.env` in place (warm driver). */
const ENV_API = Symbol.for('kovo.gate-unit-trace.env')
/** Env a process reads implicitly (ICU / libc), whether or not JS ever touches `process.env`. */
const IMPLICIT_ENV = ['TZ', 'LANG', 'LANGUAGE'] as const
const IMPLICIT_ENV_SETS = ['LC_'] as const

/** One traced input; `file` reads are split into git-tracked `blob` / `untracked` by the host merge. */
export type TracedRead =
  | { readonly kind: 'file'; readonly path: string; readonly digest: string }
  | { readonly kind: 'absent'; readonly path: string }
  | { readonly kind: 'dir'; readonly path: string; readonly deep: boolean; readonly digest: string }
  /** `name: '<prefix>*'` = every var with that prefix was enumerated (`'*'`: the whole env); `digest: null` = unset. */
  | { readonly kind: 'env'; readonly name: string; readonly digest: string | null }
  /** A non-execPath binary the unit ran (`node` from PATH, sandboxed `git`): its `--version` is an input. */
  | { readonly kind: 'spawn'; readonly bin: string }
  /** A host fact the unit read (`gate-unit-cache-host-paths.mts`): the host keys its current bytes. */
  | { readonly kind: 'host'; readonly fact: HostFact }

/** One streamed line of a process's trace (`unit-<pid>-<thread>.jsonl`). */
export type UnitTraceLine =
  | {
      readonly t: 'start'
      readonly v: string
      readonly pid: number
      readonly thread: number
      readonly token: string | null
      /** The runtime this process itself runs (`process.version`, `process.execPath`). */
      readonly node: string
      readonly exec: string
    }
  /** The handshake token, when a later `--import` instance brings it (the first instance had none). */
  | { readonly t: 'token'; readonly token: string }
  | { readonly t: 'read'; readonly read: TracedRead }
  | { readonly t: 'taint'; readonly taint: Taint }
  /** A node child / Worker this process started: it must answer with its own `start` and `end`. */
  | { readonly t: 'spawned'; readonly token: string }
  | { readonly t: 'listen'; readonly port: number }
  /** A loopback TCP port connected to: some process of the unit must bind it. */
  | { readonly t: 'connect'; readonly port: number }
  /** The runner swapped the root's env in place: env reads streamed before this line keyed the old env. */
  | { readonly t: 'env_rebase' }
  /** The clean-exit handshake. */
  | { readonly t: 'end'; readonly cpuMs: number }

/** The unpatched fs surface digests read through (`pathState`). */
export interface RawFs {
  readonly statSync: typeof fs.statSync
  readonly lstatSync: typeof fs.lstatSync
  readonly readFileSync: typeof fs.readFileSync
  readonly readdirSync: typeof fs.readdirSync
  readonly readlinkSync: typeof fs.readlinkSync
  readonly realpathSync: typeof fs.realpathSync
}

export interface UnitState {
  token: string | null
  readonly tracerHref: string
  readonly treeRoots: readonly string[]
  readonly depsRoots: readonly string[]
  readonly ownDirs: string[]
  /** Replaced when a warm runner opens the next unit's segment (`test-import-trace.mts` SEGMENT_API). */
  tempRoots: readonly string[]
  readonly reads: Map<string, TracedRead>
  readonly taints: Set<string>
  /** Dirs whose `package.json` scope chain is already recorded. */
  readonly scopeDirs: Set<string>
  readonly listens: Set<number>
  readonly connects: Set<number>
  /** The current segment's record stream (a warm runner re-points it per unit). */
  emit: (line: UnitTraceLine) => void
}

const sha256 = (b: string | Buffer): string => createHash('sha256').update(b).digest('hex')

/** Git's mode of a worktree path: `120000` symlink, `100755` any exec bit, else `100644`. */
const gitFileMode = (mode: number): string => ((mode & 0o111) !== 0 ? '100755' : '100644')

function dirDigest(raw: RawFs, abs: string, deep: boolean): string {
  const lines: string[] = []
  const walk = (dir: string, prefix: string): void => {
    for (const e of raw
      .readdirSync(dir, { withFileTypes: true })
      .sort((a, b) => (a.name < b.name ? -1 : 1))) {
      const rel = `${prefix}${e.name}`
      const type = e.isDirectory() ? 'd' : e.isFile() ? 'f' : e.isSymbolicLink() ? 'l' : 'o'
      const at = join(dir, e.name)
      if (!deep) lines.push(`${type} ${rel}`)
      else if (type === 'd') {
        lines.push(`d ${rel}`)
        walk(at, `${rel}/`)
      } else if (type === 'l') lines.push(`l ${rel} ${raw.readlinkSync(at)} ${pathDigest(raw, at)}`)
      else lines.push(`${type} ${rel} ${pathDigest(raw, at)}`)
    }
  }
  walk(abs, '')
  return sha256(lines.join('\n'))
}

function pathDigest(raw: RawFs, abs: string): string {
  const st = raw.statSync(abs, { throwIfNoEntry: false })
  if (st === undefined) return 'absent'
  return st.isFile()
    ? `${gitFileMode(st.mode)}:${sha256(raw.readFileSync(abs))}`
    : `mode:${st.mode}`
}

/** The current state of checkout path `rel`: what a traced read of it saw, and what a lookup re-derives. */
export function pathState(raw: RawFs, root: string, rel: string, deep: boolean): TracedRead {
  const abs = join(root, rel)
  const lst = raw.lstatSync(abs, { throwIfNoEntry: false })
  if (lst === undefined) return { kind: 'absent', path: rel }
  const link = lst.isSymbolicLink() ? raw.readlinkSync(abs) : null
  const st = link === null ? lst : raw.statSync(abs, { throwIfNoEntry: false })
  const s: TracedRead =
    st === undefined
      ? { kind: 'file', path: rel, digest: 'dangling' }
      : st.isDirectory()
        ? { kind: 'dir', path: rel, deep, digest: dirDigest(raw, abs, deep) }
        : { kind: 'file', path: rel, digest: pathDigest(raw, abs) }
  // A symlink keys its own target text (git mode 120000) as well as what it resolves to.
  return link === null ? s : { ...s, digest: sha256(`120000:${link}\n${s.digest}`) }
}

/** The compile cache folder of one remote command (node-compile-cache.mts): new for each gate, and never a unit input. */
const COMMAND_COMPILE_CACHE = /\/dev\/shm\/kovo-ncc-\d+-\d+-[A-Za-z0-9]{6}/g

/** An env value with every unit temp root and the compile cache folder rewritten, so per-run paths key identically. */
function normalizeEnvValue(value: string, tempRoots: readonly string[]): string {
  let out = value.replace(COMMAND_COMPILE_CACHE, '<compile-cache>')
  for (const r of [...tempRoots].sort((a, b) => b.length - a.length))
    out = out.split(r).join('<unit-tmp>')
  return out
}

export const envValueDigest = (
  v: string | undefined,
  tempRoots: readonly string[],
): string | null => (v === undefined ? null : sha256(normalizeEnvValue(v, tempRoots)))

/** Digest of every env var named `<prefix>…` (enumeration read; `''` = the whole env), tracer plumbing excluded. */
export function envSetDigest(
  env: NodeJS.ProcessEnv,
  tempRoots: readonly string[],
  prefix = '',
): string {
  const lines = Object.keys(env)
    .filter(k => k.startsWith(prefix) && !k.startsWith(UNIT_ENV_PREFIX) && env[k] !== undefined)
    .sort()
    .map(k => `${k}=${normalizeEnvValue(String(env[k]), tempRoots)}`)
  return sha256(lines.join('\n'))
}

const isLoopback = (host: string): boolean =>
  host === 'localhost' ||
  host === '::1' ||
  host.startsWith('127.') ||
  host.startsWith('::ffff:127.')
const isNodeBin = (file: string): boolean =>
  file === process.execPath || /^node(js)?$/.test(basename(file))

/** Case-variant spellings of a root (a filesystem case-sensitivity probe, e.g. a swapped-case `__filename`). */
const underFolded = (abs: string, dirs: readonly string[]): boolean =>
  under(
    abs.toLowerCase(),
    dirs.map(d => d.toLowerCase()),
  )

export function taint(st: UnitState, t: Taint): void {
  const key = JSON.stringify(t)
  if (st.taints.has(key)) return
  st.taints.add(key)
  st.emit({ t: 'taint', taint: t })
}

export function addRead(st: UnitState, key: string, read: TracedRead): void {
  if (st.reads.has(key)) return
  st.reads.set(key, read)
  st.emit({ t: 'read', read })
}

function spawnedToken(st: UnitState): string {
  const token = randomUUID()
  st.emit({ t: 'spawned', token })
  return token
}

function toAbs(p: unknown): string | null {
  if (typeof p === 'string') return p.startsWith('file:') ? fileURLToPath(p) : resolvePath(p)
  if (Buffer.isBuffer(p)) return resolvePath(p.toString())
  if (p instanceof URL) return p.protocol === 'file:' ? fileURLToPath(p) : null
  return null // fd: its open was traced
}

type Where = { readonly kind: 'own' | 'deps' | 'tree'; readonly dir: string } | undefined

/**
 * The most specific root wins: a temp dir inside the checkout is own scratch, a checkout inside a temp dir (a nested
 * unit's fixture) is the tree, `<root>/node_modules` is installed deps (keyed by the lockfile digest).
 */
function classify(st: UnitState, abs: string): Where {
  const classes = [
    { kind: 'own', dirs: [...st.ownDirs, ...st.tempRoots] },
    { kind: 'deps', dirs: st.depsRoots },
    { kind: 'tree', dirs: st.treeRoots },
  ] as const
  const best = (match: typeof under) =>
    classes
      .flatMap(c => c.dirs.filter(d => match(abs, [d])).map(d => ({ kind: c.kind, dir: d })))
      .sort((a, b) => b.dir.length - a.dir.length)[0]
  return best(under) ?? best(underFolded)
}

/** `realpath` of `abs`, or of its nearest existing ancestor joined with the rest (an absent probe under a link). */
function realpathLoose(raw: RawFs, abs: string): string | null {
  let rest = ''
  for (let p = abs; ; p = dirname(p)) {
    try {
      return join(raw.realpathSync(p), rest)
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code
      if ((code !== 'ENOENT' && code !== 'ENOTDIR') || dirname(p) === p) return null
      rest = rest === '' ? basename(p) : join(basename(p), rest)
    }
  }
}

/** Record a read of `p`: an input inside the checkout, ignored in deps / own temp dirs, a taint anywhere else. */
let noting = false
export function noteRead(st: UnitState, raw: RawFs, p: unknown, deep: boolean): void {
  noteOp(st, raw, p, deep, 'read')
}

function noteOp(st: UnitState, raw: RawFs, p: unknown, deep: boolean, op: ReadOp): void {
  if (noting) return
  const abs = toAbs(p)
  if (abs === null || abs === '/dev/null') return
  // fs internals call patched exports (`readFileSync` -> `fs.openSync`): the digest's own reads are not unit reads.
  noting = true
  try {
    noteAbs(st, raw, abs, deep, op)
  } finally {
    noting = false
  }
}

/**
 * The unit tracer's own modules at a checkout's harness path: every lane's harness key carries them
 * (`gate-unit-cache-tree.mts` HARNESS_ROOTS), so a tree root's copy is harness, never a per-unit read, whichever tracer
 * copy (this checkout's, or an outer unit's injected one) loaded it.
 */
const TRACER_HARNESS_FILES = [
  'scripts/lib/test-import-trace.mts',
  'scripts/lib/gate-unit-cache-tracer-hooks.mts',
  'scripts/lib/gate-unit-cache-host-paths.mts',
] as const

function noteAbs(st: UnitState, raw: RawFs, abs: string, deep: boolean, op: ReadOp): void {
  const hit = classify(st, abs)
  if (hit === undefined) return noteOutside(st, raw, abs, deep, op)
  if (hit.kind === 'tree' && TRACER_HARNESS_FILES.some(f => abs === join(hit.dir, f))) return
  // A tree path already read was already resolved through its links.
  if (hit.kind === 'tree' && !noteTreeRead(st, raw, hit.dir, abs, deep)) return
  // A path through a symlink also reads where it resolves, an own / deps path too: a link into the tree is a tree
  // read, an escape out of the tree / allowed dirs taints. An own / deps path resolving inside its own (possibly
  // linked) root moved through no link of its own.
  const real = realpathLoose(raw, abs)
  if (real === null || real === abs) return
  if (hit.kind !== 'tree') {
    const realDir = realpathLoose(raw, hit.dir)
    if (realDir !== null && real === join(realDir, abs.slice(hit.dir.length + 1))) return
  }
  noteAbs(st, raw, real, deep, op)
}

/** An outside-tree read: a host fact / runtime read, a descriptor link to classify by its target, else a taint. */
function noteOutside(st: UnitState, raw: RawFs, abs: string, deep: boolean, op: ReadOp): void {
  const host = hostPath(abs, process.pid, op)
  switch (host.kind) {
    case 'keyed':
      return addRead(st, `host:${host.fact}`, { kind: 'host', fact: host.fact })
    case 'runtime':
      return
    case 'link': {
      const target = fdLinkTarget(raw.readlinkSync, host)
      if (target === null) return taint(st, { kind: 'outside_tree', path: abs })
      return noteAbs(st, raw, target, deep, op)
    }
    case 'none':
      return taint(st, { kind: 'outside_tree', path: abs })
    default:
      return host satisfies never
  }
}

/** Record the tree read `abs` under tree root `dir`; false when it was already recorded. */
function noteTreeRead(st: UnitState, raw: RawFs, dir: string, abs: string, deep: boolean): boolean {
  const rel = abs
    .slice(dir.length + 1)
    .split(sep)
    .join('/')
  const key = `${deep ? 'deep' : 'path'}:${rel}`
  if (st.reads.has(key)) return false
  try {
    addRead(st, key, pathState(raw, dir, rel, deep))
  } catch (err) {
    taint(st, {
      kind: 'trace_write_failed',
      detail: `read:${(err as NodeJS.ErrnoException).code ?? 'error'}:${rel}`,
    })
  }
  return true
}

/** Every ancestor `package.json` of a resolved repo module (`type` / `imports` / `exports` decide how it loads). */
export function noteScopeChain(st: UnitState, raw: RawFs, file: string): void {
  const hit = classify(st, file)
  if (hit?.kind !== 'tree') return
  for (let d = dirname(file); !st.scopeDirs.has(d); d = dirname(d)) {
    st.scopeDirs.add(d)
    noteRead(st, raw, join(d, 'package.json'), false)
    if (d.length <= hit.dir.length || dirname(d) === d) break
  }
}

type AnyFn = (...a: unknown[]) => unknown
function wrap(obj: object, name: string, before: (args: unknown[]) => unknown[] | void): void {
  const orig: unknown = Reflect.get(obj, name)
  if (typeof orig !== 'function') return
  const patched = function (this: unknown, ...args: unknown[]) {
    return (orig as AnyFn).apply(this, before(args) ?? args)
  }
  // Keep `realpathSync.native`, `util.promisify.custom` and friends.
  Object.defineProperties(patched, Object.getOwnPropertyDescriptors(orig))
  Reflect.set(obj, name, patched)
}

/**
 * Each root plus its `realpath` when that differs: a runner-owned temp dir reached through a symlink (the short
 * `/tmp/kt-*` link to a `/dev/shm` or on-disk run dir) is the unit's own under both spellings, so a test that
 * realpaths its sandbox stays inside it. Only the given roots gain an alias: every other `/dev/shm` path still taints.
 */
export function withRealAliases(
  realpath: (p: string) => string,
  roots: readonly string[],
): string[] {
  const out = new Set<string>()
  for (const r of roots) {
    out.add(r)
    try {
      out.add(realpath(r))
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code
      if (code !== 'ENOENT' && code !== 'ENOTDIR') throw err
    }
  }
  return [...out]
}

/** Capture the raw handles every digest (and runner metrology) reads through, before any patch installs. */
export function captureRaw(): RawFs {
  const raw: RawFs = {
    statSync: fs.statSync,
    lstatSync: fs.lstatSync,
    readFileSync: fs.readFileSync,
    readdirSync: fs.readdirSync,
    readlinkSync: fs.readlinkSync,
    realpathSync: fs.realpathSync,
  }
  Reflect.set(globalThis, RAW_HANDLES, {
    existsSync: fs.existsSync,
    readFileSync: fs.readFileSync,
    execFileSync: childProcess.execFileSync,
  })
  return raw
}

export function patchFs(st: UnitState, raw: RawFs): void {
  const read = (deep: (args: unknown[]) => boolean) => (args: unknown[]) =>
    noteRead(st, raw, args[0], deep(args))
  const shallow = read(() => false)
  const probe = (args: unknown[]) => noteOp(st, raw, args[0], false, 'probe')
  const recursive = (args: unknown[]) => {
    const o = args[1]
    return typeof o === 'object' && o !== null && (o as { recursive?: unknown }).recursive === true
  }
  const opensForRead = (flags: unknown) =>
    flags === undefined ||
    flags === null ||
    typeof flags === 'function' ||
    (typeof flags === 'string' && (flags.startsWith('r') || flags.includes('+'))) ||
    (typeof flags === 'number' && (flags & 3) !== fs.constants.O_WRONLY)
  const open = (args: unknown[]) => {
    if (opensForRead(args[1])) shallow(args)
  }
  // Metadata probes vs content reads (`gate-unit-cache-host-paths.mts` admits some outside-tree probes only).
  const probes = ['stat', 'lstat', 'statfs', 'access', 'exists', 'realpath', 'readlink']
  const plain = ['readFile', 'opendir', 'copyFile', 'watch']
  // `fs.promises` IS `node:fs/promises`: one patch covers both import spellings.
  for (const [names, before] of [
    [probes, probe],
    [plain, shallow],
  ] as const)
    for (const n of names) {
      wrap(fs, `${n}Sync`, before)
      wrap(fs, n, before)
      wrap(fs.promises, n, before)
    }
  for (const n of ['watchFile', 'openAsBlob', 'createReadStream']) wrap(fs, n, shallow)
  for (const target of [fs, fs.promises]) wrap(target, 'open', open)
  wrap(fs, 'openSync', open)
  for (const target of [fs, fs.promises]) wrap(target, 'readdir', read(recursive))
  wrap(fs, 'readdirSync', read(recursive))
  for (const [target, n] of [
    [fs, 'cp'],
    [fs, 'cpSync'],
    [fs.promises, 'cp'],
  ] as const)
    wrap(
      target,
      n,
      read(() => true),
    )
  // A glob's inputs are every directory it walked: not traced, so the unit is uncacheable.
  for (const n of ['glob', 'globSync'])
    wrap(fs, n, () => taint(st, { kind: 'untraced_read', api: `fs.${n}` }))
  wrap(fs.promises, 'glob', () => taint(st, { kind: 'untraced_read', api: 'fs.promises.glob' }))
  const ownDir = (ret: unknown) => {
    if (typeof ret === 'string')
      st.ownDirs.push(...withRealAliases(raw.realpathSync, [resolvePath(ret)]))
    return ret
  }
  const mkdtempSyncOrig = fs.mkdtempSync
  Reflect.set(fs, 'mkdtempSync', (...a: Parameters<typeof fs.mkdtempSync>) =>
    ownDir(mkdtempSyncOrig(...a)),
  )
  const mkdtempPromise = fs.promises.mkdtemp
  Reflect.set(fs.promises, 'mkdtemp', async (...a: Parameters<typeof fs.promises.mkdtemp>) =>
    ownDir(await mkdtempPromise(...a)),
  )
  wrap(fs, 'mkdtemp', args => {
    const cb = args.findLast(a => typeof a === 'function') as AnyFn | undefined
    if (!cb) return
    return args.map(a => (a === cb ? (err: unknown, dir: unknown) => cb(err, ownDir(dir)) : a))
  })
}

/** `node:sqlite` databases: the file and its journal siblings are read when the database opens. */
export function patchSqlite(st: UnitState, raw: RawFs): void {
  const sqlite = process.getBuiltinModule('node:sqlite') as Record<string, unknown> | undefined
  if (sqlite === undefined) return
  const noteDb = (p: unknown) => {
    if (p === ':memory:' || p === '' || (typeof p === 'string' && p.startsWith('file::memory:')))
      return
    const abs = toAbs(p)
    if (abs !== null)
      for (const suffix of ['', '-wal', '-shm', '-journal'])
        noteRead(st, raw, `${abs}${suffix}`, false)
  }
  for (const name of ['DatabaseSync', 'Database']) {
    const Base = sqlite[name] as (new (...a: unknown[]) => { open(): unknown }) | undefined
    if (typeof Base !== 'function') continue
    const Traced = class extends Base {
      readonly #path: unknown
      constructor(...args: unknown[]) {
        const opts = args[1] as { open?: unknown } | undefined
        if (opts?.open !== false) noteDb(args[0])
        super(...args)
        this.#path = args[0]
      }
      override open(): unknown {
        noteDb(this.#path)
        return super.open()
      }
    }
    Object.defineProperty(Traced, 'name', { value: name })
    Reflect.set(sqlite, name, Traced)
  }
}

/** A child the unit spawns: node children get the tracer + a fresh token, own-dir git / fd-form flock pass, else taint. */
function admitChild(
  st: UnitState,
  file: string,
  args: string[],
  cwd: string,
  env: Readonly<Record<string, string | undefined>>,
  shell: unknown,
): string[] {
  if (shell) {
    taint(st, {
      kind: 'untraced_child',
      bin: basename(typeof shell === 'string' ? shell : '/bin/sh'),
    })
    return args
  }
  if (isNodeBin(file)) {
    if (file !== process.execPath) addRead(st, `spawn:${file}`, { kind: 'spawn', bin: file })
    return [args[0] ?? file, tracerImport(st), ...args.slice(1)]
  }
  const bin = basename(file)
  const own = [...st.ownDirs, ...st.tempRoots]
  const admitted =
    (bin === 'git' && admitGit(args.slice(1), cwd, env, own)) ||
    (bin === 'flock' && admitFlock(args.slice(1)))
  if (admitted) addRead(st, `spawn:${bin}`, { kind: 'spawn', bin })
  else taint(st, { kind: 'untraced_child', bin })
  return args
}

/** `--import=<tracer>?<fresh token>&<own dirs>` for one node child / Worker (its token joins `spawned`). */
function tracerImport(st: UnitState): string {
  const q = new URLSearchParams({
    [TOKEN_PARAM]: spawnedToken(st),
    [OWN_DIRS_PARAM]: JSON.stringify(st.ownDirs),
  })
  return `--import=${st.tracerHref}?${q}`
}

type SpawnOpts = { cwd?: string | URL; env?: NodeJS.ProcessEnv; shell?: unknown } | undefined
export function patchChildren(st: UnitState): void {
  const proto = childProcess.ChildProcess.prototype
  wrap(proto, 'spawn', args => {
    const o = args[0] as { file: string; args: string[]; cwd?: string; envPairs?: string[] }
    const env = Object.fromEntries(
      (o.envPairs ?? []).map(p => [p.split('=', 1)[0], p.slice(p.indexOf('=') + 1)]),
    )
    o.args = admitChild(st, o.file, o.args, o.cwd ?? process.cwd(), env, false)
  })
  const sync = (args: unknown[]) => {
    const [file, maybeArgs, maybeOpts] = args as [string, unknown, unknown]
    const argv = Array.isArray(maybeArgs) ? (maybeArgs as string[]) : []
    const opts = (Array.isArray(maybeArgs) ? maybeOpts : maybeArgs) as SpawnOpts
    const cwd = opts?.cwd === undefined ? process.cwd() : String(toAbs(opts.cwd))
    const next = admitChild(st, file, [file, ...argv], cwd, opts?.env ?? process.env, opts?.shell)
    return [file, next.slice(1), opts ?? {}]
  }
  wrap(childProcess, 'spawnSync', sync)
  wrap(childProcess, 'execFileSync', sync)
  wrap(childProcess, 'execSync', args => {
    const shell = (args[1] as SpawnOpts)?.shell
    taint(st, {
      kind: 'untraced_child',
      bin: basename(typeof shell === 'string' ? shell : '/bin/sh'),
    })
  })
  // The taint line is already on disk (streamed) when the image is replaced: execve never reaches `exit`.
  wrap(process, 'execve', args =>
    taint(st, { kind: 'untraced_child', bin: `execve:${basename(String(args[0]))}` }),
  )
  // A file worker runs the tracer as a per-thread preload appended to its `execArgv` and answers its own handshakes.
  // An `eval` worker never runs `--import` preloads (Node 26): it is an untraced child.
  const Base = workerThreads.Worker
  class TracedWorker extends Base {
    constructor(
      filename: ConstructorParameters<typeof Base>[0],
      options?: workerThreads.WorkerOptions,
    ) {
      if (options?.eval === true) {
        taint(st, { kind: 'untraced_child', bin: 'worker:eval' })
        super(filename, options)
        return
      }
      // An explicit `execArgv` is the caller's own (Node validates it as written). An inherited one is
      // `process.execArgv`, whose process-wide / V8 flags (`--disable-proto`, `--regexp-*`) Node rejects as Worker
      // `execArgv` while still applying them to every thread: forward only the flags Node accepts per thread.
      // The parent's own tracer `--import` (its token) is replaced in place by the Worker's fresh one, so preload order
      // holds: under a nested unit (a test driving a fixture's traced unit) an outer tracer still loads before the
      // inner one, which therefore never observes the outer tracer module as a read.
      const execArgv = withFreshTracer(
        options?.execArgv ?? workerExecArgv(Base, process.execArgv),
        st.tracerHref,
        tracerImport(st),
      )
      // The default env (`env` unset) is Node's native copy of the parent env, never read through the root's env
      // proxy: spell it out as a copy taken through `process.env`, so every key the Worker can see is a traced read.
      const env = options?.env ?? { ...process.env }
      super(filename, { ...options, env, execArgv })
    }
  }
  Reflect.set(workerThreads, 'Worker', TracedWorker)
  // Forward the loader's arguments exactly: an explicit `undefined` flags argument is `invalid mode for dlopen()`.
  const dlopen = process.dlopen
  process.dlopen = (...args: Parameters<typeof dlopen>) => {
    taint(st, { kind: 'native_addon', name: basename(args[1]) })
    return Reflect.apply(dlopen, process, args) as ReturnType<typeof dlopen>
  }
}

/** `argv` without any `--import` of the tracer at `href` (either `--import=<spec>` or `--import <spec>`). */
/** `argv` with this tracer's `--import` swapped for `fresh` at its first position (appended when absent). */
function withFreshTracer(argv: readonly string[], href: string, fresh: string): string[] {
  const out: string[] = []
  let placed = false
  const place = () => {
    if (!placed) out.push(fresh)
    placed = true
  }
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i] as string
    if (a.startsWith(`--import=${href}`)) place()
    else if (a === '--import' && argv[i + 1]?.startsWith(href) === true) {
      place()
      i++
    } else out.push(a)
  }
  if (!placed) out.push(fresh)
  return out
}

const WORKER_ARGV_PROBE = Symbol(
  'uncloneable workerData: the probe Worker throws before its thread starts',
)
const workerArgvVerdicts = new Map<string, boolean>()
/** Does Node accept `argv` as Worker `execArgv`? Asked of Node itself; the probe never starts a thread. */
function workerAccepts(Base: typeof workerThreads.Worker, argv: readonly string[]): boolean {
  const key = JSON.stringify(argv)
  const known = workerArgvVerdicts.get(key)
  if (known !== undefined) return known
  let ok: boolean
  try {
    // Node validates `execArgv` before posting `workerData`; an uncloneable one aborts ahead of `startThread`.
    void new Base('', {
      eval: true,
      execArgv: [...argv],
      workerData: WORKER_ARGV_PROBE,
    }).terminate()
    ok = true
  } catch (err) {
    ok = (err as { code?: unknown }).code !== 'ERR_WORKER_INVALID_EXEC_ARGV'
  }
  workerArgvVerdicts.set(key, ok)
  return ok
}

/**
 * The per-thread subset of an inherited `execArgv` (each flag kept with its separate value when it needs one), so a
 * traced Worker sees exactly the flags Node's default inheritance gives it.
 */
function workerExecArgv(Base: typeof workerThreads.Worker, argv: readonly string[]): string[] {
  if (workerAccepts(Base, argv)) return [...argv]
  const kept: string[] = []
  for (let i = 0; i < argv.length; i++) {
    const flag = argv[i] as string
    const value = argv[i + 1]
    if (workerAccepts(Base, [...kept, flag])) kept.push(flag)
    else if (value !== undefined && workerAccepts(Base, [...kept, flag, value])) {
      kept.push(flag, value)
      i++
    }
  }
  return kept
}

export function patchNetwork(st: UnitState): void {
  wrap(net.Socket.prototype, 'connect', args => {
    const a0 = Array.isArray(args[0]) ? (args[0] as unknown[])[0] : args[0]
    const o = (
      typeof a0 === 'object' && a0 !== null
        ? a0
        : typeof a0 === 'string' && Number.isNaN(Number(a0))
          ? { path: a0 }
          : { port: a0, host: args[1] }
    ) as { port?: unknown; host?: unknown; path?: unknown }
    if (typeof o.path === 'string') {
      // A Linux abstract socket (`\0name`) lives in a host-global namespace, never in the unit's dirs.
      if (o.path.startsWith('\0')) return taint(st, { kind: 'network', addr: 'unix:abstract' })
      const abs = resolvePath(o.path)
      if (!under(abs, [...st.ownDirs, ...st.tempRoots]))
        taint(st, { kind: 'network', addr: `unix:${abs}` })
      return
    }
    const host = typeof o.host === 'string' ? o.host : 'localhost'
    if (!isLoopback(host)) taint(st, { kind: 'network', addr: `${host}:${String(o.port)}` })
    else if (!st.connects.has(Number(o.port))) {
      st.connects.add(Number(o.port))
      st.emit({ t: 'connect', port: Number(o.port) })
    }
  })
  const origListen = net.Server.prototype.listen
  net.Server.prototype.listen = function (this: net.Server, ...args: unknown[]) {
    this.once('listening', () => {
      const a = this.address()
      if (a !== null && typeof a === 'object' && !st.listens.has(a.port)) {
        st.listens.add(a.port)
        st.emit({ t: 'listen', port: a.port })
      }
    })
    return (origListen as AnyFn).apply(this, args) as net.Server
  } as typeof origListen
  const lookup = (args: unknown[]) => {
    if (typeof args[0] === 'string' && !isLoopback(args[0]) && net.isIP(args[0]) === 0)
      taint(st, { kind: 'network', addr: args[0] })
  }
  wrap(dns, 'lookup', lookup)
  wrap(dns.promises, 'lookup', lookup)
  // `resolve*` / `reverse` always query a DNS server (no hosts file): every call is a network read. The module-level
  // functions are bound to a default resolver at load, so they are wrapped beside both `Resolver` prototypes.
  const resolver = (args: unknown[]) =>
    taint(st, { kind: 'network', addr: `dns:${String(args[0])}` })
  for (const [target, proto] of [
    [dns, dns.Resolver.prototype],
    [dns.promises, dns.promises.Resolver.prototype],
  ] as const)
    for (const n of Object.getOwnPropertyNames(proto))
      if (n.startsWith('resolve') || n === 'reverse') {
        wrap(proto, n, resolver)
        wrap(target, n, resolver)
      }
  for (const n of ['send', 'connect', 'bind'])
    wrap(dgram.Socket.prototype, n, () => taint(st, { kind: 'network', addr: 'udp' }))
}

/**
 * Every env read of the ROOT process, against its initial env (a value the unit wrote itself is not an input), plus
 * the env ICU / libc read implicitly (`TZ`, `LANG`, `LANGUAGE`, `LC_*`). `ENV_API.rebase()` re-keys against the env
 * as it is now, for a runner that swaps a unit's env in place (the warm driver's per-file swap).
 */
export function proxyEnv(st: UnitState, keysJson: string | undefined): void {
  const real = process.env
  if (keysJson === undefined) taint(st, { kind: 'trace_write_failed', detail: 'no_env_keys' })
  const given = new Set(JSON.parse(keysJson ?? '[]') as string[])
  let initial: NodeJS.ProcessEnv = Object.fromEntries(
    Object.entries(real).filter(([k]) => given.has(k)),
  )
  let written = new Set<string>()
  const noteEnv = (k: string | symbol) => {
    if (typeof k !== 'string' || k.startsWith(UNIT_ENV_PREFIX) || written.has(k)) return
    addRead(st, `env:${k}`, {
      kind: 'env',
      name: k,
      digest: envValueDigest(initial[k], st.tempRoots),
    })
  }
  const noteSet = (prefix: string) =>
    addRead(st, `env:${prefix}*`, {
      kind: 'env',
      name: `${prefix}*`,
      digest: envSetDigest(initial, st.tempRoots, prefix),
    })
  const implicit = () => {
    IMPLICIT_ENV.forEach(noteEnv)
    IMPLICIT_ENV_SETS.forEach(noteSet)
  }
  implicit()
  const mark = (k: string | symbol) => typeof k === 'string' && written.add(k)
  let current: NodeJS.ProcessEnv = new Proxy(real, {
    get: (t, k) => (noteEnv(k), Reflect.get(t, k)),
    has: (t, k) => (noteEnv(k), Reflect.has(t, k)),
    getOwnPropertyDescriptor: (t, k) => (noteEnv(k), Reflect.getOwnPropertyDescriptor(t, k)),
    set: (t, k, v) => (mark(k), Reflect.set(t, k, v)),
    deleteProperty: (t, k) => (mark(k), Reflect.deleteProperty(t, k)),
    defineProperty: (t, k, d) => (mark(k), Reflect.defineProperty(t, k, d)),
    // An enumeration after unit writes sees initial env + those writes: the initial env is the input.
    ownKeys: t => (noteSet(''), Reflect.ownKeys(t)),
  })
  const proxied = current
  Object.defineProperty(process, 'env', {
    configurable: true,
    enumerable: true,
    get: () => current,
    set: (v: NodeJS.ProcessEnv) => {
      current = v // a unit-built object: its reads are functions of traced inputs
    },
  })
  Reflect.set(globalThis, ENV_API, {
    rebase(): void {
      current = proxied
      initial = { ...real }
      written = new Set()
      // Reads already streamed keyed the env before the swap: the host drops them, and each is read afresh.
      for (const k of [...st.reads.keys()]) if (k.startsWith('env:')) st.reads.delete(k)
      st.emit({ t: 'env_rebase' })
      implicit()
    },
  })
}
