#!/usr/bin/env node
/**
 * Runtime module-load tracer per test file (c89 W0-S6): shadow coverage for the static test-impact graph
 * (`scripts/lib/test-impact.ts` + `scripts/lib/test-impact-url-barrel.mts`) and its zero-escape audit.
 *
 * Preloaded with `--import`, it installs an in-thread `module.registerHooks` resolve hook that records every
 * resolved ESM `import` / dynamic `import()` / CJS `require` edge `(parent → module)` between repo files, and
 * writes one JSON record per process / thread to `$KOVO_IMPORT_TRACE_DIR` on exit. `NODE_OPTIONS` carries the
 * preload into subprocesses the test spawns (and worker threads inherit it), so their loads count too.
 * Module URLs outside the repo root (`node:` builtins, `node_modules`, temp fixtures) are not recorded.
 *
 * Without `KOVO_IMPORT_TRACE_DIR` the module only exports its helpers (importing it installs nothing).
 *
 * Gate unit tracer (GATE-CACHE-S1, `scripts/lib/gate-unit-cache.mts`): with `KOVO_GATE_UNIT_TRACE_DIR` set, the same
 * module records every input one gate unit's process reads (`file` / `absent` / `dir` / `env` / `spawn`) and every
 * fail-closed taint, and writes one record per process on exit. It is loaded by the leak-detector preload (one hook
 * site: the tracer's patches install first, the leak detector's wrap them), and injected into every node child as
 * `--import=<this file>?gate-unit-token=<one-time token>`: a child that never writes its record (`env: {}`, killed,
 * untraced) leaves its token unanswered and the unit uncacheable.
 *
 * CLI (exit 1 when a test failed or produced no trace record: its loads cannot be fully audited):
 *   node scripts/lib/test-import-trace.mts [--root <dir>] [--json] <test-file>...
 */
import childProcess, { spawnSync } from 'node:child_process'
import { createHash, randomUUID } from 'node:crypto'
import dgram from 'node:dgram'
import dns from 'node:dns'
import fs, { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { registerHooks, syncBuiltinESMExports } from 'node:module'
import net from 'node:net'
import { tmpdir } from 'node:os'
import {
  basename,
  dirname,
  isAbsolute,
  join,
  relative,
  resolve as resolvePath,
  sep,
} from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { parseArgs } from 'node:util'
import workerThreads, { isMainThread, threadId } from 'node:worker_threads'
import type { Taint } from './gate-unit-cache.mts'

export const IMPORT_TRACE_DIR_ENV = 'KOVO_IMPORT_TRACE_DIR'
export const IMPORT_TRACE_ROOT_ENV = 'KOVO_IMPORT_TRACE_ROOT'
const RECORD_PREFIX = 'trace-'

/** One traced process / thread: repo-relative entry script and `[parent, module]` load edges (`''` = entry). */
export interface ImportTraceRecord {
  readonly pid: number
  readonly threadId: number
  readonly entry: string | null
  readonly edges: ReadonlyArray<readonly [string, string]>
}

export interface TestImportTrace {
  readonly test: string
  /** Exit status of the traced test process (`null` when killed by a signal). */
  readonly status: number | null
  readonly records: number
  readonly edges: ReadonlyArray<{ readonly from: string; readonly to: string }>
  /** Every repo module the test's processes loaded (sorted). */
  readonly modules: readonly string[]
}

const INSTALLED = Symbol.for('kovo.test-import-trace.installed')
type TraceGlobal = typeof globalThis & { [INSTALLED]?: true }

/** Repo-relative path of a `file:` URL inside `root` (query stripped); `null` outside it or under node_modules. */
function repoRelative(root: string, url: string): string | null {
  if (!url.startsWith('file:')) return null
  const rel = relative(root, fileURLToPath(url.replace(/[?#].*$/, '')))
    .split('\\')
    .join('/')
  if (rel === '' || rel.startsWith('../') || rel === '..' || isAbsolute(rel)) return null
  return rel.split('/').includes('node_modules') ? null : rel
}

/** Install the resolve hook for this thread; the record is written to `outDir` when the thread exits. */
export function installImportTrace(o: { readonly root: string; readonly outDir: string }): void {
  const g = globalThis as TraceGlobal
  if (g[INSTALLED]) return
  g[INSTALLED] = true
  const root = resolvePath(o.root)
  const edges = new Set<string>()
  registerHooks({
    resolve(specifier, context, nextResolve) {
      const out = nextResolve(specifier, context)
      const to = repoRelative(root, out.url)
      if (to !== null)
        edges.add(
          `${context.parentURL ? (repoRelative(root, context.parentURL) ?? '') : ''}\u0000${to}`,
        )
      return out
    },
  })
  const entryArg = process.argv[1]
  const entry = entryArg ? repoRelative(root, pathToFileURL(resolvePath(entryArg)).href) : null
  process.once('exit', () => {
    const record: ImportTraceRecord = {
      pid: process.pid,
      threadId,
      entry,
      edges: [...edges].sort().map(e => e.split('\u0000') as [string, string]),
    }
    writeFileSync(
      join(o.outDir, `${RECORD_PREFIX}${process.pid}-${threadId}.json`),
      JSON.stringify(record),
    )
  })
}

/** Every record written to `outDir` (sorted by pid / thread). */
export function readImportTraces(outDir: string): ImportTraceRecord[] {
  return readdirSync(outDir)
    .filter(f => f.startsWith(RECORD_PREFIX) && f.endsWith('.json'))
    .map(f => JSON.parse(readFileSync(join(outDir, f), 'utf8')) as ImportTraceRecord)
    .sort((a, b) => a.pid - b.pid || a.threadId - b.threadId)
}

/** Run each test file under the tracer (one fresh record directory per test) and merge its records. */
export function traceTestImports(root: string, tests: readonly string[]): TestImportTrace[] {
  const repo = resolvePath(root)
  const preload = `--import=${import.meta.url}`
  return tests.map(test => {
    const outDir = mkdtempSync(join(tmpdir(), 'kovo-import-trace-'))
    try {
      const env: NodeJS.ProcessEnv = {
        ...process.env,
        [IMPORT_TRACE_DIR_ENV]: outDir,
        [IMPORT_TRACE_ROOT_ENV]: repo,
        NODE_OPTIONS: [process.env.NODE_OPTIONS, preload].filter(Boolean).join(' '),
      }
      delete env.NODE_TEST_CONTEXT // an inherited runner context makes a nested test file skip itself
      const run = spawnSync(process.execPath, [test], {
        cwd: repo,
        env,
        stdio: ['ignore', 'ignore', 'inherit'],
      })
      if (run.error) throw run.error
      const records = readImportTraces(outDir)
      const pairs = new Set(records.flatMap(r => r.edges.map(([from, to]) => `${from}\u0000${to}`)))
      const edges = [...pairs].sort().map(p => {
        const [from, to] = p.split('\u0000')
        return { from, to }
      })
      const modules = new Set([
        ...edges.map(e => e.to),
        ...records.flatMap(r => (r.entry ? [r.entry] : [])),
      ])
      return {
        test,
        status: run.status,
        records: records.length,
        edges,
        modules: [...modules].sort(),
      }
    } finally {
      rmSync(outDir, { recursive: true, force: true })
    }
  })
}

// --- Gate unit tracer (GATE-CACHE-S1) ---

export const UNIT_TRACE_DIR_ENV = 'KOVO_GATE_UNIT_TRACE_DIR'
export const UNIT_ROOT_ENV = 'KOVO_GATE_UNIT_ROOT'
/** JSON array of the unit's own temp dirs (its hermetic sandbox, suite state dir): reads there are not inputs. */
export const UNIT_TEMP_ROOTS_ENV = 'KOVO_GATE_UNIT_TEMP_ROOTS'
/**
 * JSON array of the env keys the runner gave the unit root: only those are env inputs. Keys the runtime adds before
 * any preload (`NODE_TEST_WORKER_ID` from `node --test`) are functions of node version + argv, both in the index key.
 */
export const UNIT_ENV_KEYS_ENV = 'KOVO_GATE_UNIT_ENV_KEYS'
/** The root process's one-time handshake token (deleted from `process.env` on install: children get their own). */
export const UNIT_TOKEN_ENV = 'KOVO_GATE_UNIT_TOKEN'
export const UNIT_TRACE_VERSION = 'gate-unit-trace-v1'
export const UNIT_RECORD_PREFIX = 'unit-'
/** Every `KOVO_GATE_UNIT_*` var is tracer plumbing, never a unit input. */
const UNIT_ENV_PREFIX = 'KOVO_GATE_UNIT_'
const TOKEN_PARAM = 'gate-unit-token'
const OWN_DIRS_PARAM = 'gate-unit-own'
export const UNIT_TRACER_HREF = import.meta.url.replace(/[?#].*$/, '')
const UNIT_STATE = Symbol.for('kovo.gate-unit-trace.state')

/** One traced input; `file` reads are split into git-tracked `blob` / `untracked` by the host merge. */
export type TracedRead =
  | { readonly kind: 'file'; readonly path: string; readonly digest: string }
  | { readonly kind: 'absent'; readonly path: string }
  | { readonly kind: 'dir'; readonly path: string; readonly deep: boolean; readonly digest: string }
  /** `name: '*'` = the whole environment was enumerated; `digest: null` = unset. */
  | { readonly kind: 'env'; readonly name: string; readonly digest: string | null }
  /** A non-execPath binary the unit ran (`node` from PATH, sandboxed `git`): its `--version` is an input. */
  | { readonly kind: 'spawn'; readonly bin: string }

/** One traced process's record (`unit-<pid>-<thread>.json`, written atomically on exit). */
export interface UnitTraceRecord {
  readonly v: typeof UNIT_TRACE_VERSION
  readonly pid: number
  readonly token: string | null
  readonly reads: readonly TracedRead[]
  readonly taints: readonly Taint[]
  /** Handshake tokens of the node children this process spawned (each must answer with its own record). */
  readonly spawned: readonly string[]
  readonly listens: readonly number[]
  /** Loopback TCP ports connected to: each must be bound by some process of the unit. */
  readonly connects: readonly number[]
  readonly cpuMs: number
}

/** The unpatched fs surface digests read through (`pathState`). */
export interface RawFs {
  readonly statSync: typeof fs.statSync
  readonly readFileSync: typeof fs.readFileSync
  readonly readdirSync: typeof fs.readdirSync
}

const sha256 = (b: string | Buffer): string => createHash('sha256').update(b).digest('hex')

function dirDigest(raw: RawFs, abs: string, deep: boolean): string {
  const lines: string[] = []
  const walk = (dir: string, prefix: string): void => {
    for (const e of raw
      .readdirSync(dir, { withFileTypes: true })
      .sort((a, b) => (a.name < b.name ? -1 : 1))) {
      const rel = `${prefix}${e.name}`
      const type = e.isDirectory() ? 'd' : e.isFile() ? 'f' : e.isSymbolicLink() ? 'l' : 'o'
      if (!deep) lines.push(`${type} ${rel}`)
      else if (type === 'd') {
        lines.push(`d ${rel}`)
        walk(join(dir, e.name), `${rel}/`)
      } else lines.push(`${type} ${rel} ${pathDigest(raw, join(dir, e.name))}`)
    }
  }
  walk(abs, '')
  return sha256(lines.join('\n'))
}

function pathDigest(raw: RawFs, abs: string): string {
  const st = raw.statSync(abs, { throwIfNoEntry: false })
  if (st === undefined) return 'absent'
  return st.isFile() ? sha256(raw.readFileSync(abs)) : `mode:${st.mode}`
}

/** The current state of checkout path `rel`: what a traced read of it saw, and what a lookup re-derives. */
export function pathState(raw: RawFs, root: string, rel: string, deep: boolean): TracedRead {
  const abs = join(root, rel)
  const st = raw.statSync(abs, { throwIfNoEntry: false })
  if (st === undefined) return { kind: 'absent', path: rel }
  if (st.isDirectory()) return { kind: 'dir', path: rel, deep, digest: dirDigest(raw, abs, deep) }
  return { kind: 'file', path: rel, digest: pathDigest(raw, abs) }
}

/** An env value with every unit temp root rewritten, so per-run sandbox paths key identically. */
export function normalizeEnvValue(value: string, tempRoots: readonly string[]): string {
  let out = value
  for (const r of [...tempRoots].sort((a, b) => b.length - a.length))
    out = out.split(r).join('<unit-tmp>')
  return out
}

export const envValueDigest = (
  v: string | undefined,
  tempRoots: readonly string[],
): string | null => (v === undefined ? null : sha256(normalizeEnvValue(v, tempRoots)))

/** Digest of a whole environment (enumeration read), tracer plumbing excluded. */
export function envSetDigest(env: NodeJS.ProcessEnv, tempRoots: readonly string[]): string {
  const lines = Object.keys(env)
    .filter(k => !k.startsWith(UNIT_ENV_PREFIX) && env[k] !== undefined)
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

interface UnitState {
  token: string | null
  readonly root: string
  readonly treeRoots: readonly string[]
  readonly depsRoots: readonly string[]
  readonly ownDirs: string[]
  readonly tempRoots: readonly string[]
  readonly reads: Map<string, TracedRead>
  readonly taints: Map<string, Taint>
  readonly spawned: string[]
  readonly listens: Set<number>
  readonly connects: Set<number>
}
type UnitGlobal = typeof globalThis & { [UNIT_STATE]?: UnitState }

const under = (abs: string, dirs: readonly string[]): boolean =>
  dirs.some(d => abs === d || abs.startsWith(d.endsWith(sep) ? d : d + sep))
/** Case-variant spellings of a root (a filesystem case-sensitivity probe, e.g. a swapped-case `__filename`). */
const underFolded = (abs: string, dirs: readonly string[]): boolean =>
  under(
    abs.toLowerCase(),
    dirs.map(d => d.toLowerCase()),
  )

function taint(st: UnitState, t: Taint): void {
  st.taints.set(JSON.stringify(t), t)
}

function toAbs(p: unknown): string | null {
  if (typeof p === 'string') return p.startsWith('file:') ? fileURLToPath(p) : resolvePath(p)
  if (Buffer.isBuffer(p)) return resolvePath(p.toString())
  if (p instanceof URL) return p.protocol === 'file:' ? fileURLToPath(p) : null
  return null // fd: its open was traced
}

/** Record a read of `p`: an input inside the checkout, ignored in deps / own temp dirs, a taint anywhere else. */
let noting = false
function noteRead(st: UnitState, raw: RawFs, p: unknown, deep: boolean): void {
  if (noting) return
  const abs = toAbs(p)
  if (abs === null || abs === '/dev/null') return
  // The most specific root wins: a temp dir inside the checkout is own scratch, a checkout inside a temp dir (a
  // nested unit's fixture) is the tree, `<root>/node_modules` is installed deps (keyed by the lockfile digest).
  const classes = [
    { kind: 'own', dirs: [...st.ownDirs, ...st.tempRoots] },
    { kind: 'deps', dirs: st.depsRoots },
    { kind: 'tree', dirs: st.treeRoots },
  ] as const
  const best = (match: typeof under) =>
    classes
      .flatMap(c => c.dirs.filter(d => match(abs, [d])).map(d => ({ kind: c.kind, dir: d })))
      .sort((a, b) => b.dir.length - a.dir.length)[0]
  const hit = best(under) ?? best(underFolded)
  if (hit === undefined) return taint(st, { kind: 'outside_tree', path: abs })
  if (hit.kind !== 'tree') return
  const treeRoot = hit.dir
  const rel = abs
    .slice(treeRoot.length + 1)
    .split(sep)
    .join('/')
  const key = `${deep ? 'deep' : 'path'}:${rel}`
  if (st.reads.has(key)) return
  // fs internals call patched exports (`readFileSync` -> `fs.openSync`): the digest's own reads are not unit reads.
  noting = true
  try {
    st.reads.set(key, pathState(raw, treeRoot, rel, deep))
  } catch (err) {
    taint(st, {
      kind: 'trace_write_failed',
      detail: `read:${(err as NodeJS.ErrnoException).code ?? 'error'}:${rel}`,
    })
  } finally {
    noting = false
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

function patchFs(st: UnitState, raw: RawFs): void {
  const read = (deep: (args: unknown[]) => boolean) => (args: unknown[]) =>
    noteRead(st, raw, args[0], deep(args))
  const shallow = read(() => false)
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
  const plain = [
    'readFile',
    'stat',
    'lstat',
    'access',
    'exists',
    'realpath',
    'readlink',
    'opendir',
    'copyFile',
  ]
  for (const n of plain) {
    wrap(fs, `${n}Sync`, shallow)
    wrap(fs, n, shallow)
    wrap(fs.promises, n, shallow)
  }
  for (const target of [fs, fs.promises]) wrap(target, 'open', open)
  wrap(fs, 'openSync', open)
  wrap(fs, 'createReadStream', shallow)
  for (const n of ['readdir', 'readdirSync']) wrap(fs, n, read(recursive))
  wrap(fs.promises, 'readdir', read(recursive))
  for (const n of ['cp', 'cpSync'])
    wrap(
      fs,
      n,
      read(() => true),
    )
  wrap(
    fs.promises,
    'cp',
    read(() => true),
  )
  // A glob's inputs are every directory it walked: not traced, so the unit is uncacheable.
  for (const n of ['glob', 'globSync'])
    wrap(fs, n, () => taint(st, { kind: 'untraced_read', api: `fs.${n}` }))
  wrap(fs.promises, 'glob', () => taint(st, { kind: 'untraced_read', api: 'fs.promises.glob' }))
  const ownDir = (ret: unknown) => {
    if (typeof ret === 'string') st.ownDirs.push(resolvePath(ret))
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

/**
 * A git arg or `GIT_*` env value confined to the unit's own dirs: no `..`, no absolute path outside them (`=`, `:` and
 * whitespace separate paths in `--opt=path`, path lists and commands), and no URL-form remote; a `file:` URL counts
 * as its path.
 */
function gitTokenOwned(token: string, own: readonly string[]): boolean {
  if (token.includes('..')) return false
  return token.split(/[=\s]/).every(part => {
    if (/^[A-Za-z][\w+.-]*:(\/\/|:)/.test(part) || part.startsWith('file:')) {
      const url = URL.parse(part)
      return url?.protocol === 'file:' && url.host === '' && under(url.pathname, own)
    }
    return part.split(':').every(p => !isAbsolute(p) || under(p, own))
  })
}

/** A child the unit spawns: node children get the tracer + a fresh token, sandboxed git passes, all else taints. */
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
    const token = randomUUID()
    st.spawned.push(token)
    if (file !== process.execPath) st.reads.set(`spawn:${file}`, { kind: 'spawn', bin: file })
    const q = new URLSearchParams({
      [TOKEN_PARAM]: token,
      [OWN_DIRS_PARAM]: JSON.stringify(st.ownDirs),
    })
    return [args[0] ?? file, `--import=${UNIT_TRACER_HREF}?${q}`, ...args.slice(1)]
  }
  const bin = basename(file)
  const own = [...st.ownDirs, ...st.tempRoots]
  // `GIT_DIR` / `GIT_WORK_TREE` (any `GIT_*` value) relocate the repository exactly like a path arg.
  const sandboxed =
    bin === 'git' &&
    under(resolvePath(cwd), own) &&
    args.slice(1).every(a => gitTokenOwned(a, own)) &&
    Object.entries(env).every(([k, v]) => !k.startsWith('GIT_') || gitTokenOwned(v ?? '', own))
  if (sandboxed) st.reads.set('spawn:git', { kind: 'spawn', bin: 'git' })
  else taint(st, { kind: 'untraced_child', bin })
  return args
}

type SpawnOpts = { cwd?: string | URL; env?: NodeJS.ProcessEnv; shell?: unknown } | undefined
function patchChildren(st: UnitState): void {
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
  const Base = workerThreads.Worker
  class TracedWorker extends Base {
    constructor(...args: ConstructorParameters<typeof Base>) {
      taint(st, { kind: 'worker_or_child_no_handshake' })
      super(...args)
    }
  }
  Reflect.set(workerThreads, 'Worker', TracedWorker)
  const dlopen = process.dlopen
  process.dlopen = (module: object, filename: string, flags?: number) => {
    taint(st, { kind: 'native_addon', name: basename(filename) })
    return dlopen(module, filename, flags)
  }
}

function patchNetwork(st: UnitState): void {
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
      const abs = resolvePath(o.path)
      if (!under(abs, [...st.ownDirs, ...st.tempRoots]))
        taint(st, { kind: 'network', addr: `unix:${abs}` })
      return
    }
    const host = typeof o.host === 'string' ? o.host : 'localhost'
    if (!isLoopback(host)) taint(st, { kind: 'network', addr: `${host}:${String(o.port)}` })
    else st.connects.add(Number(o.port))
  })
  const origListen = net.Server.prototype.listen
  net.Server.prototype.listen = function (this: net.Server, ...args: unknown[]) {
    this.once('listening', () => {
      const a = this.address()
      if (a !== null && typeof a === 'object') st.listens.add(a.port)
    })
    return (origListen as AnyFn).apply(this, args) as net.Server
  } as typeof origListen
  const lookup = (args: unknown[]) => {
    if (typeof args[0] === 'string' && !isLoopback(args[0]) && net.isIP(args[0]) === 0)
      taint(st, { kind: 'network', addr: args[0] })
  }
  wrap(dns, 'lookup', lookup)
  wrap(dns.promises, 'lookup', lookup)
  for (const n of ['send', 'connect'])
    wrap(dgram.Socket.prototype, n, () => taint(st, { kind: 'network', addr: 'udp' }))
}

/** Every env read of the ROOT process, against its initial env (a value the unit wrote itself is not an input). */
function proxyEnv(st: UnitState): void {
  const real = process.env
  const keysJson = real[UNIT_ENV_KEYS_ENV]
  if (keysJson === undefined)
    taint(st, { kind: 'trace_write_failed', detail: `no_${UNIT_ENV_KEYS_ENV}` })
  const given = new Set(JSON.parse(keysJson ?? '[]') as string[])
  const initial = Object.fromEntries(Object.entries(real).filter(([k]) => given.has(k)))
  const written = new Set<string>()
  const noteEnv = (k: string | symbol) => {
    if (
      typeof k !== 'string' ||
      k.startsWith(UNIT_ENV_PREFIX) ||
      written.has(k) ||
      st.reads.has(`env:${k}`)
    )
      return
    st.reads.set(`env:${k}`, {
      kind: 'env',
      name: k,
      digest: envValueDigest(initial[k], st.tempRoots),
    })
  }
  const mark = (k: string | symbol) => typeof k === 'string' && written.add(k)
  let current: NodeJS.ProcessEnv = new Proxy(real, {
    get: (t, k) => (noteEnv(k), Reflect.get(t, k)),
    has: (t, k) => (noteEnv(k), Reflect.has(t, k)),
    getOwnPropertyDescriptor: (t, k) => (noteEnv(k), Reflect.getOwnPropertyDescriptor(t, k)),
    set: (t, k, v) => (mark(k), Reflect.set(t, k, v)),
    deleteProperty: (t, k) => (mark(k), Reflect.deleteProperty(t, k)),
    defineProperty: (t, k, d) => (mark(k), Reflect.defineProperty(t, k, d)),
    // An enumeration after unit writes sees initial env + those writes: the initial env is the input.
    ownKeys: t => {
      if (!st.reads.has('env:*'))
        st.reads.set('env:*', {
          kind: 'env',
          name: '*',
          digest: envSetDigest(initial, st.tempRoots),
        })
      return Reflect.ownKeys(t)
    },
  })
  Object.defineProperty(process, 'env', {
    configurable: true,
    enumerable: true,
    get: () => current,
    set: (v: NodeJS.ProcessEnv) => {
      current = v // a unit-built object: its reads are functions of traced inputs
    },
  })
}

/**
 * Install the gate unit tracer for this process (idempotent; a later `--import` instance only contributes its token).
 * Root process: token from `KOVO_GATE_UNIT_TOKEN`, env reads traced. Node child: token + parent's own temp dirs from
 * the injected `--import` URL; its env is a function of the parent's traced inputs, so only the root traces env.
 */
export function installUnitTrace(outDir: string): void {
  const q = new URL(import.meta.url).searchParams
  const urlToken = q.get(TOKEN_PARAM)
  const g = globalThis as UnitGlobal
  const prior = g[UNIT_STATE]
  if (prior) {
    if (prior.token === null && urlToken !== null) prior.token = urlToken
    return
  }
  const envToken = process.env[UNIT_TOKEN_ENV] ?? null
  delete process.env[UNIT_TOKEN_ENV]
  const root = resolvePath(process.env[UNIT_ROOT_ENV] ?? process.cwd())
  const real = (p: string): string[] => (fs.existsSync(p) ? [p, fs.realpathSync(p)] : [p])
  const st: UnitState = {
    // An explicit env token opens a unit root even inside an outer traced unit (whose handshake then fails closed).
    token: envToken ?? urlToken,
    root,
    treeRoots: [...new Set(real(root))],
    depsRoots: [
      ...new Set([
        ...real(join(root, 'node_modules')),
        ...real(join(root, 'worker', 'node_modules')),
      ]),
    ],
    // A URL's own dirs belong to the unit that injected it: a new unit root (env token) starts with none.
    ownDirs: envToken === null ? (JSON.parse(q.get(OWN_DIRS_PARAM) ?? '[]') as string[]) : [],
    tempRoots: JSON.parse(process.env[UNIT_TEMP_ROOTS_ENV] ?? '[]') as string[],
    reads: new Map(),
    taints: new Map(),
    spawned: [],
    listens: new Set(),
    connects: new Set(),
  }
  g[UNIT_STATE] = st
  const raw: RawFs = {
    statSync: fs.statSync,
    readFileSync: fs.readFileSync,
    readdirSync: fs.readdirSync,
  }
  const writeRaw = fs.writeFileSync
  const renameRaw = fs.renameSync
  // The tracer and its preload host load before the resolve hook exists: they are inputs too. An injected tracer
  // (URL token) is the very file its parent installed from, so only a root preload notes it (in a nested unit root
  // the injected file is the OUTER unit's plumbing, whose unanswered handshake fails the outer unit closed).
  if (urlToken === null) noteRead(st, raw, fileURLToPath(UNIT_TRACER_HREF), false)
  process.execArgv.forEach((a, i) => {
    const spec =
      a === '--import'
        ? process.execArgv[i + 1]
        : a.startsWith('--import=')
          ? a.slice(9)
          : undefined
    if (spec && !spec.startsWith(UNIT_TRACER_HREF)) noteRead(st, raw, spec, false)
  })
  if (envToken !== null) proxyEnv(st)
  patchFs(st, raw)
  patchChildren(st)
  patchNetwork(st)
  syncBuiltinESMExports()
  registerHooks({
    resolve(specifier, context, nextResolve) {
      let out: ReturnType<typeof nextResolve>
      try {
        out = nextResolve(specifier, context)
      } catch (err) {
        // A failed resolve probed the literal path (and its extension / index variants in its dir): planting any of
        // them changes the outcome, so both are inputs (an `absent` read and the dir listing).
        const isPath =
          specifier.startsWith('.') || specifier.startsWith('/') || specifier.startsWith('file:')
        const url = isPath
          ? URL.parse(specifier, context.parentURL ?? pathToFileURL(`${root}/`))
          : null
        const literal =
          url?.protocol === 'file:' && url.host === '' && !/%2f/i.test(url.pathname)
            ? fileURLToPath(url)
            : null
        if (literal !== null)
          for (const p of [literal, dirname(literal)]) noteRead(st, raw, p, false)
        throw err
      }
      if (out.url.startsWith('file:')) {
        const file = fileURLToPath(out.url.replace(/[?#].*$/, ''))
        noteRead(st, raw, file, false)
        // Extension / index probing: a planted file at the literal path would change the resolution.
        if (
          (specifier.startsWith('.') || specifier.startsWith('/')) &&
          context.parentURL?.startsWith('file:')
        ) {
          const literal = resolvePath(fileURLToPath(new URL('.', context.parentURL)), specifier)
          if (literal !== file) noteRead(st, raw, literal, false)
        }
      }
      return out
    },
  })
  process.once('exit', () => {
    const cpu = process.cpuUsage()
    const record: UnitTraceRecord = {
      v: UNIT_TRACE_VERSION,
      pid: process.pid,
      token: st.token,
      reads: [...st.reads.values()],
      taints: [...st.taints.values()],
      spawned: st.spawned,
      listens: [...st.listens],
      connects: [...st.connects],
      cpuMs: Math.round((cpu.user + cpu.system) / 1000),
    }
    const name = `${UNIT_RECORD_PREFIX}${process.pid}-${threadId}.json`
    try {
      writeRaw(join(outDir, `.${name}.tmp`), JSON.stringify(record))
      renameRaw(join(outDir, `.${name}.tmp`), join(outDir, name))
    } catch (err) {
      // The missing record is the fail-closed signal (the host merge taints the unit); say why here.
      process.stderr.write(`gate-unit-trace: trace_write_failed ${(err as Error).message}\n`)
    }
  })
}

function main(argv: readonly string[]): number {
  const { values, positionals } = parseArgs({
    args: [...argv],
    allowPositionals: true,
    options: { root: { type: 'string' }, json: { type: 'boolean' } },
  })
  if (positionals.length === 0) {
    process.stderr.write(
      'usage: node scripts/lib/test-import-trace.mts [--root <dir>] [--json] <test-file>...\n',
    )
    return 2
  }
  const traces = traceTestImports(values.root ?? process.cwd(), positionals)
  if (values.json) process.stdout.write(`${JSON.stringify(traces, null, 2)}\n`)
  else
    for (const t of traces)
      process.stdout.write(
        `${t.test}: status ${t.status}, ${t.records} records, ${t.modules.length} modules, ${t.edges.length} edges\n`,
      )
  // A test that failed or was killed may have stopped before loading everything: its trace is incomplete.
  const incomplete = traces.filter(t => t.records === 0 || t.status !== 0)
  for (const t of incomplete)
    process.stderr.write(
      `test-import-trace: incomplete trace for ${t.test} (status ${t.status}, ${t.records} records)\n`,
    )
  return incomplete.length === 0 ? 0 : 1
}

const traceDir = process.env[IMPORT_TRACE_DIR_ENV]
if (import.meta.main) process.exitCode = main(process.argv.slice(2))
else {
  if (traceDir)
    installImportTrace({
      root: process.env[IMPORT_TRACE_ROOT_ENV] ?? process.cwd(),
      outDir: traceDir,
    })
  const unitDir = process.env[UNIT_TRACE_DIR_ENV]
  // Worker threads never run `--import` preloads (Node 26): the parent taints every `new Worker` instead.
  if (unitDir && isMainThread) installUnitTrace(unitDir)
}
