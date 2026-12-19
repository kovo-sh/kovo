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
 * Gate unit tracer (GATE-CACHE-S1 / S2b-1, `scripts/lib/gate-unit-cache.mts`): with `KOVO_GATE_UNIT_TRACE_DIR` set,
 * the same module records every input one gate unit's process reads (`file` / `absent` / `dir` / `env` / `spawn`) and
 * every fail-closed taint, streamed line by line between a `start` and an `end` handshake (hooks and record format:
 * `scripts/lib/gate-unit-cache-tracer-hooks.mts`). It is loaded by the leak-detector preload (one hook site: the
 * tracer's patches install first, the leak detector's wrap them), and injected into every node child / Worker as
 * `--import=<this file>?gate-unit-token=<one-time token>`: a child that never starts the tracer (`env: {}`) or never
 * reaches a clean exit (killed, `execve`, abort) leaves a handshake unanswered and the unit uncacheable.
 *
 * CLI (exit 1 when a test failed or produced no trace record: its loads cannot be fully audited):
 *   node scripts/lib/test-import-trace.mts [--root <dir>] [--json] <test-file>...
 */
import { spawnSync } from 'node:child_process'
import fs, { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { registerHooks, syncBuiltinESMExports } from 'node:module'
import { tmpdir } from 'node:os'
import { dirname, isAbsolute, join, relative, resolve as resolvePath } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { parseArgs } from 'node:util'
import { isMainThread, threadId } from 'node:worker_threads'
import {
  captureRaw,
  HOOKS_HREF,
  noteRead,
  noteScopeChain,
  OWN_DIRS_PARAM,
  patchChildren,
  patchFs,
  patchNetwork,
  patchSqlite,
  proxyEnv,
  TOKEN_PARAM,
  type UnitState,
  type UnitTraceLine,
} from './gate-unit-cache-tracer-hooks.mts'
import { HOST_PATHS_HREF } from './gate-unit-cache-host-paths.mts'
import type { Taint as UnitTaint } from './gate-unit-cache.mts'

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

// --- Gate unit tracer (GATE-CACHE-S1 / S2b-1; hooks: `gate-unit-cache-tracer-hooks.mts`) ---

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
export const UNIT_TRACE_VERSION = 'gate-unit-trace-v2'
export const UNIT_RECORD_PREFIX = 'unit-'
export const UNIT_RECORD_SUFFIX = '.jsonl'
export const UNIT_TRACER_HREF = import.meta.url.replace(/[?#].*$/, '')
const UNIT_STATE = Symbol.for('kovo.gate-unit-trace.state')
type UnitGlobal = typeof globalThis & { [UNIT_STATE]?: UnitState }

interface UnitStream {
  readonly emit: (line: UnitTraceLine) => void
  readonly close: () => void
}

/**
 * Open this process / thread's streamed record, or null when the trace dir is missing / unwritable; a failed write
 * stops the stream (its missing `end` fails closed).
 */
function openUnitStream(outDir: string): UnitStream | null {
  const path = join(outDir, `${UNIT_RECORD_PREFIX}${process.pid}-${threadId}${UNIT_RECORD_SUFFIX}`)
  let fd: number | null
  try {
    fd = fs.openSync(path, 'a')
  } catch (err) {
    process.stderr.write(`gate-unit-trace: trace_open_failed ${(err as Error).message}\n`)
    return null
  }
  return {
    emit: line => {
      if (fd === null) return
      try {
        fs.writeSync(fd, `${JSON.stringify(line)}\n`)
      } catch (err) {
        fd = null
        process.stderr.write(`gate-unit-trace: trace_write_failed ${(err as Error).message}\n`)
      }
    },
    close: () => {
      if (fd !== null) fs.closeSync(fd)
      fd = null
    },
  }
}

/** `Symbol.for` key of a traced root's `UnitSegmentApi` (the warm runner driver's per-file units). */
export const UNIT_SEGMENT_API = 'kovo.gate-unit-trace.segment'

/**
 * Per-file units of one long-lived traced root (GATE-CACHE S2b-3, `fast-test-runner-driver.mts`): each `open` starts
 * the next unit's own record (a `start` with that unit's token) and replays every read and taint the process already
 * holds, so a unit's trace is the process's whole cumulative read set (its key orders the files run before it).
 */
export interface UnitSegmentApi {
  open(o: {
    readonly dir: string
    readonly token: string
    readonly tempRoots: readonly string[]
  }): void
  /** The unit's clean-exit handshake (`cpuMs`: its own CPU); lines until the next `open` are dropped. */
  close(cpuMs: number): void
  /** The process already holds a taint (asked at boot: every unit it will run inherits the boot's taints). */
  tainted(): boolean
}

function segmentApi(st: UnitState, boot: UnitStream): UnitSegmentApi {
  let stream: UnitStream | null = boot
  const start = (): UnitTraceLine => ({
    t: 'start',
    v: UNIT_TRACE_VERSION,
    pid: process.pid,
    thread: threadId,
    token: st.token,
    node: process.version,
    exec: process.execPath,
  })
  return {
    open({ dir, token, tempRoots }) {
      stream?.close()
      stream = openUnitStream(dir)
      st.token = token
      st.tempRoots = tempRoots
      // A prior unit's own dirs and sockets are not this unit's: touching them again is a taint / unbound connect.
      st.ownDirs.length = 0
      st.listens.clear()
      st.connects.clear()
      // An unopenable unit dir: this unit gets no record (no `start`), so it misses; the process runs on untraced.
      if (stream === null) {
        st.emit = () => {}
        return
      }
      st.emit = stream.emit
      st.emit(start())
      for (const read of st.reads.values()) st.emit({ t: 'read', read })
      for (const t of st.taints) st.emit({ t: 'taint', taint: JSON.parse(t) as UnitTaint })
    },
    close(cpuMs) {
      st.emit({ t: 'end', cpuMs })
      stream?.close()
      stream = null
      st.emit = () => {}
    },
    tainted: () => st.taints.size > 0,
  }
}

/**
 * Install the gate unit tracer for this process / thread (idempotent; a later `--import` instance only contributes
 * its token). Root process: token from `KOVO_GATE_UNIT_TOKEN`, env reads traced. Node child / Worker: token + parent's
 * own temp dirs from the injected `--import` URL; its env is a function of the parent's traced inputs, so only the
 * root traces env.
 */
export function installUnitTrace(outDir: string): void {
  // Node's permission model without write access to the trace dir (a child run `--permission --allow-fs-read=*`):
  // this process can never stream a record, so it installs nothing and runs exactly as untraced. Shadow tracing must
  // not change behaviour; its unanswered start handshake fails the unit closed (`worker_or_child_no_handshake:start`).
  if (process.permission && !process.permission.has('fs.write', outDir)) return
  const q = new URL(import.meta.url).searchParams
  const urlToken = q.get(TOKEN_PARAM)
  const g = globalThis as UnitGlobal
  const prior = g[UNIT_STATE]
  if (prior) {
    if (prior.token === null && urlToken !== null) {
      prior.token = urlToken
      prior.emit({ t: 'token', token: urlToken })
    }
    return
  }
  // A trace dir this process cannot open a record in: tracing stays off and the process runs exactly as untraced;
  // its root / child handshake is never written, so the unit misses (`no_root_record` / `no_handshake:start`).
  const stream = openUnitStream(outDir)
  if (stream === null) return
  const envToken = isMainThread ? (process.env[UNIT_TOKEN_ENV] ?? null) : null
  delete process.env[UNIT_TOKEN_ENV]
  const root = resolvePath(process.env[UNIT_ROOT_ENV] ?? process.cwd())
  const raw = captureRaw()
  const real = (p: string): string[] => (fs.existsSync(p) ? [p, raw.realpathSync(p)] : [p])
  const st: UnitState = {
    // An explicit env token opens a unit root even inside an outer traced unit (whose handshake then fails closed).
    token: envToken ?? urlToken,
    tracerHref: UNIT_TRACER_HREF,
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
    taints: new Set(),
    scopeDirs: new Set(),
    listens: new Set(),
    connects: new Set(),
    emit: stream.emit,
  }
  g[UNIT_STATE] = st
  // The startup handshake: written before any hook, so a child that dies later still proves it was traced.
  st.emit({
    t: 'start',
    v: UNIT_TRACE_VERSION,
    pid: process.pid,
    thread: threadId,
    token: st.token,
    node: process.version,
    exec: process.execPath,
  })
  // The tracer's own modules load before the resolve hook exists. Loaded from this checkout's `scripts/lib` they are
  // harness, keyed once per lane (`gate-unit-cache-tree.mts` HARNESS_ROOTS: the tracer's import closure), never a
  // per-unit read; a tracer loaded from anywhere else stays a noted root read (outside the tree it taints). An
  // injected tracer (URL token) is the very file its parent installed from, so only a root preload notes it (in a
  // nested unit root the injected file is the OUTER unit's plumbing, whose unanswered handshake fails it closed).
  const tracerFile = fileURLToPath(UNIT_TRACER_HREF)
  const tracerIsHarness = st.treeRoots.some(r => dirname(tracerFile) === join(r, 'scripts', 'lib'))
  if (urlToken === null && !tracerIsHarness)
    for (const href of [UNIT_TRACER_HREF, HOOKS_HREF, HOST_PATHS_HREF])
      noteRead(st, raw, fileURLToPath(href), false)
  process.execArgv.forEach((a, i) => {
    const spec =
      a === '--import'
        ? process.execArgv[i + 1]
        : a.startsWith('--import=')
          ? a.slice(9)
          : undefined
    // The tracer itself, as a `file:` URL (with or without its token query) or a plain path, is noted above or not.
    const file = spec?.startsWith('file:') ? fileURLToPath(spec.replace(/[?#].*$/, '')) : spec
    if (spec && file !== undefined && resolvePath(file) !== tracerFile)
      noteRead(st, raw, spec, false)
  })
  if (envToken !== null) proxyEnv(st, process.env[UNIT_ENV_KEYS_ENV])
  patchFs(st, raw)
  patchSqlite(st, raw)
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
        noteScopeChain(st, raw, file)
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
  // The clean-exit handshake. A worker's `process.cpuUsage()` is the whole process's: the main thread reports it.
  process.once('exit', () => {
    const cpu = process.cpuUsage()
    st.emit({ t: 'end', cpuMs: isMainThread ? Math.round((cpu.user + cpu.system) / 1000) : 0 })
  })
  if (envToken !== null)
    Reflect.set(globalThis, Symbol.for(UNIT_SEGMENT_API), segmentApi(st, stream))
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
  // A Worker runs its inherited preloads plus the tokened tracer the parent appended to its `execArgv`.
  if (unitDir) installUnitTrace(unitDir)
}
