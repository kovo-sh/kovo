#!/usr/bin/env node
/**
 * 0-growth static AST handle-teardown ratchet (Handle Teardown Pillar C).
 *
 * Parser-only (`ts.createSourceFile`, no typechecker) scan of `src/server/**` and `tests/**` for OS
 * handles that keep the event loop alive unless torn down. Calls are resolved through imports
 * (named / aliased `{ spawn as sp }`, namespace `import * as cp`, default `import http from`):
 *
 *   - HT-SERVER  `createServer(` / `createSecureServer(` / `new Server(` from `node:http|https|http2|net`,
 *                or `new WebSocketServer(` / `new Server(` from `ws`, whose bound identifier never
 *                receives `.closeAllConnections()` in the same file (an unbound server always counts).
 *   - HT-SPAWN   async `spawn|fork|exec|execFile(` from `node:child_process` (`*Sync` variants exempt).
 *   - HT-TIMER   `setInterval(` (global, `globalThis.`, or `node:timers`) whose result is not chained
 *                `.unref()`, not passed to `defer(...)` / `t.after(...)`, and not bound to an identifier
 *                that reaches `clearInterval(X)` / `clearTimeout(X)` / `X.unref()` / `defer(X)` in the file.
 *
 * Per-file counts per rule are ratcheted against `scripts/handle-teardown-baseline.json` with the
 * move-ledger-aware conserved-mass rule (`evaluateAliasedCountBaseline`): any file above its baseline
 * fails (a new file's baseline is 0). `--update-baseline` only ever ratchets DOWN (a moved file's budget
 * follows its ledger group); `--init-baseline` writes the current counts wholesale. With `KOVO_GATE_BASE_REF` set, the
 * committed baseline may not raise any allowance above the base ref's baseline (same conserved-mass rule;
 * `scripts/lib/ratchet-base-compare.ts`), so new handles cannot be baselined in the same diff that adds them.
 *
 * Usage:
 *   node scripts/check-handle-teardown.ts [--root <dir>] [--baseline <file>] [--json]
 *                                         [--update-baseline | --init-baseline]
 */
import { existsSync, readdirSync, readFileSync, writeFileSync } from 'node:fs'
import { isAbsolute, join, relative, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  HANDLE_TEARDOWN_SCAN_MODULE_URL,
  type HandleTeardownHit,
  type HandleTeardownRule,
  scanHandleTeardownSource,
} from './lib/handle-teardown-scan.ts'
import {
  evaluateAliasedCountBaseline,
  ledgerLinkedGroup,
  loadRepoMoveLedger,
} from './lib/path-aliases.ts'
import type { PathMoveLedger } from './lib/path-aliases.ts'
import { enforceBaseRatchet, raisedCountTables } from './lib/ratchet-base-compare.ts'
import { perFileFindingsCache } from './lib/static-check-file-cache.mts'

export type { HandleTeardownHit, HandleTeardownRule } from './lib/handle-teardown-scan.ts'
export { scanHandleTeardownSource } from './lib/handle-teardown-scan.ts'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))

export const HANDLE_TEARDOWN_BASELINE_PATH = 'scripts/handle-teardown-baseline.json'
export const HANDLE_TEARDOWN_SCAN_ROOTS: readonly string[] = ['src/server', 'tests']
/** Excluded subtrees (repo-relative prefixes): third-party-shaped fixture apps and intentional-leak detector fixtures. */
export const HANDLE_TEARDOWN_EXCLUDED_PREFIXES: readonly string[] = [
  'tests/fixtures/multihop-compat/apps/',
  'tests/fixtures/leak-detector/',
]
/** Files that own handle teardown by construction (the disposable-handle primitives themselves). */
export const HANDLE_TEARDOWN_ALLOWLIST: readonly string[] = [
  'src/server/runtime/disposable-handles.ts',
  'tests/helpers/disposable.ts',
  // Node-builtins-only twin for script tests: every child's process group is killed in the test's `t.after`.
  'tests/helpers/spawn-async.ts',
]

export const HANDLE_TEARDOWN_RULES: readonly HandleTeardownRule[] = [
  'HT-SERVER',
  'HT-SPAWN',
  'HT-TIMER',
]

export type HandleTeardownBaseline = Record<HandleTeardownRule, Record<string, number>>

export interface HandleTeardownViolation {
  rule: HandleTeardownRule
  group: readonly string[]
  actual: number
  allowed: number
  lines: string[]
}

export interface HandleTeardownResult {
  ok: boolean
  filesScanned: number
  counts: HandleTeardownBaseline
  hits: HandleTeardownHit[]
  violations: HandleTeardownViolation[]
  durationMs: number
}

const SOURCE_EXT = /\.(?:[cm]?ts|tsx|[cm]?js)$/
function emptyCounts(): HandleTeardownBaseline {
  return { 'HT-SERVER': {}, 'HT-SPAWN': {}, 'HT-TIMER': {} }
}

function isScannedPath(rel: string): boolean {
  if (!SOURCE_EXT.test(rel) || rel.endsWith('.d.ts')) return false
  if (HANDLE_TEARDOWN_ALLOWLIST.includes(rel)) return false
  return !HANDLE_TEARDOWN_EXCLUDED_PREFIXES.some(prefix => rel.startsWith(prefix))
}

function listScannedFiles(rootDir: string): string[] {
  const out: string[] = []
  const walk = (rel: string): void => {
    const abs = join(rootDir, rel)
    if (!existsSync(abs)) return
    for (const entry of readdirSync(abs, { withFileTypes: true })) {
      if (entry.name === 'node_modules' || entry.name.startsWith('.')) continue
      const child = `${rel}/${entry.name}`
      if (entry.isDirectory()) walk(child)
      else if (entry.isFile() && isScannedPath(child)) out.push(child)
    }
  }
  for (const root of HANDLE_TEARDOWN_SCAN_ROOTS) walk(root)
  return out.sort()
}

/** Parse + validate a baseline document; throws on malformed input (fail closed). */
export function parseHandleTeardownBaseline(text: string): HandleTeardownBaseline {
  const raw: unknown = JSON.parse(text)
  if (!raw || typeof raw !== 'object' || Array.isArray(raw))
    throw new Error('baseline must be a JSON object')
  const doc = raw as Record<string, unknown>
  const out = emptyCounts()
  for (const rule of HANDLE_TEARDOWN_RULES) {
    const section = doc[rule]
    if (!section || typeof section !== 'object' || Array.isArray(section)) {
      throw new Error(`baseline section ${rule} must be an object`)
    }
    for (const [file, n] of Object.entries(section)) {
      if (!Number.isInteger(n) || (n as number) < 0)
        throw new Error(`baseline ${rule} ${file}: count must be a non-negative integer`)
      out[rule][file] = n as number
    }
  }
  return out
}

const fileCache = perFileFindingsCache(HANDLE_TEARDOWN_SCAN_MODULE_URL)

export function scanHandleTeardown(rootDir: string): {
  filesScanned: number
  counts: HandleTeardownBaseline
  hits: HandleTeardownHit[]
} {
  const counts = emptyCounts()
  const hits: HandleTeardownHit[] = []
  const files = listScannedFiles(rootDir)
  for (const rel of files) {
    const text = readFileSync(join(rootDir, rel), 'utf8')
    for (const hit of fileCache.findings('handle-teardown', rel, text, scanHandleTeardownSource)) {
      hits.push(hit)
      counts[hit.rule][rel] = (counts[hit.rule][rel] ?? 0) + 1
    }
  }
  return { filesScanned: files.length, counts, hits }
}

export function evaluateHandleTeardown(
  rootDir: string,
  baseline: HandleTeardownBaseline,
  ledger: PathMoveLedger = loadRepoMoveLedger(rootDir),
): HandleTeardownResult {
  const t0 = Date.now()
  const scan = scanHandleTeardown(rootDir)
  const violations: HandleTeardownViolation[] = []
  for (const rule of HANDLE_TEARDOWN_RULES) {
    for (const v of evaluateAliasedCountBaseline(scan.counts[rule], baseline[rule], ledger)) {
      const lines = scan.hits
        .filter(h => h.rule === rule && v.group.includes(h.file))
        .map(h => `${h.file}:${h.line}  ${h.excerpt}`)
      violations.push({ rule, group: v.group, actual: v.actual, allowed: v.allowed, lines })
    }
  }
  return { ok: violations.length === 0, ...scan, violations, durationMs: Date.now() - t0 }
}

/**
 * Downward-only baseline refresh: each ledger-linked group at/below its allowance takes its actual
 * counts (moved budgets follow the group); a group above allowance keeps its old entries untouched.
 */
export function ratchetHandleTeardownBaseline(
  baseline: HandleTeardownBaseline,
  counts: HandleTeardownBaseline,
  ledger: PathMoveLedger,
): HandleTeardownBaseline {
  const next = emptyCounts()
  for (const rule of HANDLE_TEARDOWN_RULES) {
    const files = new Set([...Object.keys(baseline[rule]), ...Object.keys(counts[rule])])
    for (const file of [...files].sort()) {
      const group = ledgerLinkedGroup(file, ledger)
      const actual = group.reduce((sum, f) => sum + (counts[rule][f] ?? 0), 0)
      const allowed = group.reduce((sum, f) => sum + (baseline[rule][f] ?? 0), 0)
      const n = actual <= allowed ? (counts[rule][file] ?? 0) : (baseline[rule][file] ?? 0)
      if (n > 0) next[rule][file] = n
    }
  }
  return next
}

function serializeBaseline(b: HandleTeardownBaseline): string {
  const sorted: Record<string, Record<string, number>> = {}
  for (const rule of HANDLE_TEARDOWN_RULES) {
    sorted[rule] = Object.fromEntries(
      Object.entries(b[rule]).sort(([a], [c]) => a.localeCompare(c)),
    )
  }
  return `${JSON.stringify(sorted, null, 2)}\n`
}

interface CliArgs {
  rootDir: string
  baselinePath: string | null
  json: boolean
  mode: 'check' | 'update' | 'init'
}

function parseArgs(argv: readonly string[]): CliArgs | string {
  const out: CliArgs = { rootDir: REPO_ROOT, baselinePath: null, json: false, mode: 'check' }
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]!
    if (arg === '--json') out.json = true
    else if (arg === '--update-baseline') out.mode = 'update'
    else if (arg === '--init-baseline') out.mode = 'init'
    else if ((arg === '--root' || arg === '--baseline') && argv[i + 1]) {
      const value = argv[++i]!
      if (arg === '--root') out.rootDir = resolve(value)
      else out.baselinePath = value
    } else return `unknown or incomplete argument: ${arg}`
  }
  return out
}

export function main(argv: readonly string[] = process.argv.slice(2)): number {
  const args = parseArgs(argv)
  if (typeof args === 'string') {
    console.error(`check-handle-teardown: ${args}`)
    console.error(
      'Usage: node scripts/check-handle-teardown.ts [--root <dir>] [--baseline <file>] [--json] [--update-baseline|--init-baseline]',
    )
    return 2
  }
  const rel = args.baselinePath ?? HANDLE_TEARDOWN_BASELINE_PATH
  const baselineAbs = isAbsolute(rel) ? rel : join(args.rootDir, rel)
  const ledger = loadRepoMoveLedger(args.rootDir)
  if (args.mode === 'init') {
    const scan = scanHandleTeardown(args.rootDir)
    writeFileSync(baselineAbs, serializeBaseline(scan.counts))
    console.log(
      `check-handle-teardown: initialized ${rel} from ${scan.hits.length} hit(s) in ${scan.filesScanned} files`,
    )
    return 0
  }
  let baseline: HandleTeardownBaseline
  try {
    baseline = parseHandleTeardownBaseline(readFileSync(baselineAbs, 'utf8'))
  } catch (err) {
    console.error(
      `check-handle-teardown: cannot load baseline ${rel}: ${(err as Error).message} (seed it with --init-baseline)`,
    )
    return 2
  }
  const gate = enforceBaseRatchet({
    root: args.rootDir,
    baselineRel: relative(args.rootDir, baselineAbs),
    candidate: baseline,
    parse: parseHandleTeardownBaseline,
    compare: (base, candidate) => raisedCountTables(base, candidate, ledger),
  })
  for (const m of gate.messages) console.error(`check-handle-teardown: ${m}`)
  if (gate.exitCode !== 0) return gate.exitCode
  const result = evaluateHandleTeardown(args.rootDir, baseline, ledger)
  if (args.json) console.log(JSON.stringify(result, null, 2))
  else {
    const totals = HANDLE_TEARDOWN_RULES.map(
      r => `${r}=${Object.values(result.counts[r]).reduce((s, n) => s + n, 0)}`,
    ).join(' ')
    console.log(
      `check-handle-teardown ${result.ok ? 'PASS' : 'FAIL'} (${result.durationMs}ms): ${result.filesScanned} files, ${totals}`,
    )
    for (const v of result.violations) {
      console.error(
        `  FAIL  ${v.rule} ${v.group.join(' + ')}: ${v.actual} exceeds 0-growth baseline ${v.allowed}`,
      )
      for (const line of v.lines) console.error(`        ${line}`)
    }
    if (!result.ok)
      console.error(
        '  Tear the handle down (closeAllConnections / clearInterval / unref / defer) instead of growing the baseline.',
      )
  }
  if (!result.ok) return 1
  if (args.mode === 'update') {
    writeFileSync(
      baselineAbs,
      serializeBaseline(ratchetHandleTeardownBaseline(baseline, result.counts, ledger)),
    )
    console.log(`check-handle-teardown: ratcheted ${rel} downward`)
  }
  return 0
}

const isMain = process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url
if (isMain) process.exitCode = main()
