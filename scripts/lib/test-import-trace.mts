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
 * CLI (exit 1 when a test failed or produced no trace record: its loads cannot be fully audited):
 *   node scripts/lib/test-import-trace.mts [--root <dir>] [--json] <test-file>...
 */
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { registerHooks } from 'node:module'
import { tmpdir } from 'node:os'
import { isAbsolute, join, relative, resolve as resolvePath } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { parseArgs } from 'node:util'
import { threadId } from 'node:worker_threads'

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
else if (traceDir)
  installImportTrace({
    root: process.env[IMPORT_TRACE_ROOT_ENV] ?? process.cwd(),
    outDir: traceDir,
  })
