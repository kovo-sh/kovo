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
import ts from 'typescript-v6'
import { isTransparentExpressionWrapper, unwrapExpression } from './lib/ts-unwrap-expression.mts'
import {
  evaluateAliasedCountBaseline,
  ledgerLinkedGroup,
  loadRepoMoveLedger,
} from './lib/path-aliases.ts'
import type { PathMoveLedger } from './lib/path-aliases.ts'
import { enforceBaseRatchet, raisedCountTables } from './lib/ratchet-base-compare.ts'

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

export type HandleTeardownRule = 'HT-SERVER' | 'HT-SPAWN' | 'HT-TIMER'
export const HANDLE_TEARDOWN_RULES: readonly HandleTeardownRule[] = [
  'HT-SERVER',
  'HT-SPAWN',
  'HT-TIMER',
]

export type HandleTeardownBaseline = Record<HandleTeardownRule, Record<string, number>>

export interface HandleTeardownHit {
  rule: HandleTeardownRule
  file: string
  line: number
  excerpt: string
}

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
const HTTP_SERVER_MODULES = new Set(['http', 'https', 'http2', 'net'])
const SERVER_FACTORIES = new Set(['createServer', 'createSecureServer'])
const SPAWN_EXPORTS = new Set(['spawn', 'fork', 'exec', 'execFile'])
const GLOBAL_OBJECTS = new Set(['globalThis', 'global'])
/** Cheap text prefilter: a file with none of these substrings cannot produce a hit. */
const PREFILTER = /child_process|setInterval|['"](?:node:)?(?:https?|http2|net|ws)['"]/

function emptyCounts(): HandleTeardownBaseline {
  return { 'HT-SERVER': {}, 'HT-SPAWN': {}, 'HT-TIMER': {} }
}

function bareModule(spec: string): string {
  return spec.startsWith('node:') ? spec.slice(5) : spec
}

/** Import bindings: local name -> `module#export` (`*` for namespace/default whole-module bindings). */
function collectImports(sf: ts.SourceFile): Map<string, { module: string; name: string }> {
  const out = new Map<string, { module: string; name: string }>()
  for (const st of sf.statements) {
    if (!ts.isImportDeclaration(st) || !ts.isStringLiteral(st.moduleSpecifier) || !st.importClause)
      continue
    if (st.importClause.isTypeOnly) continue
    const module = bareModule(st.moduleSpecifier.text)
    const clause = st.importClause
    if (clause.name) out.set(clause.name.text, { module, name: '*' })
    const nb = clause.namedBindings
    if (nb && ts.isNamespaceImport(nb)) out.set(nb.name.text, { module, name: '*' })
    if (nb && ts.isNamedImports(nb)) {
      for (const el of nb.elements) {
        if (el.isTypeOnly) continue
        out.set(el.name.text, { module, name: (el.propertyName ?? el.name).text })
      }
    }
  }
  return out
}

/** Resolve a callee/constructor expression to `{ module, name }` through imports (or `global` for globals). */
function resolveCallee(
  expr: ts.Expression,
  imports: ReadonlyMap<string, { module: string; name: string }>,
): { module: string; name: string } | null {
  if (ts.isIdentifier(expr)) {
    const imp = imports.get(expr.text)
    if (imp) return imp.name === '*' ? null : imp
    return { module: 'global', name: expr.text }
  }
  if (ts.isPropertyAccessExpression(expr) && ts.isIdentifier(expr.expression)) {
    const base = expr.expression.text
    const imp = imports.get(base)
    if (imp && imp.name === '*') return { module: imp.module, name: expr.name.text }
    if (!imp && GLOBAL_OBJECTS.has(base)) return { module: 'global', name: expr.name.text }
  }
  return null
}

function skipWrappers(node: ts.Node): ts.Node {
  let cur = node
  while (
    cur.parent &&
    (isTransparentExpressionWrapper(cur.parent) ||
      (ts.isConditionalExpression(cur.parent) && cur.parent.condition !== cur))
  ) {
    cur = cur.parent
  }
  return cur
}

/** Terminal name of a binding target (`x`, `this.x`, `this.#x`, `obj.x`), else null. */
function terminalName(expr: ts.Node): string | null {
  if (ts.isIdentifier(expr) || ts.isPrivateIdentifier(expr)) return expr.text
  if (ts.isPropertyAccessExpression(expr)) return expr.name.text
  if (isTransparentExpressionWrapper(expr)) return terminalName(unwrapExpression(expr))
  return null
}

/** Identifier the handle expression is bound to (`const x = h`, `x = h`, `this.x = h`, `{ x: h }`). */
function boundName(handle: ts.Node): string | null {
  const outer = skipWrappers(handle)
  const p = outer.parent
  if (!p) return null
  if (ts.isVariableDeclaration(p) && p.initializer === outer) return terminalName(p.name)
  if (
    ts.isBinaryExpression(p) &&
    p.right === outer &&
    p.operatorToken.kind === ts.SyntaxKind.EqualsToken
  ) {
    return terminalName(p.left)
  }
  if (ts.isPropertyAssignment(p) && p.initializer === outer)
    return ts.isIdentifier(p.name) ? p.name.text : null
  if (ts.isPropertyDeclaration(p) && p.initializer === outer) return terminalName(p.name)
  return null
}

function isDeferCallee(expr: ts.Expression): boolean {
  if (ts.isIdentifier(expr)) return expr.text === 'defer'
  if (ts.isPropertyAccessExpression(expr))
    return expr.name.text === 'after' || expr.name.text === 'defer'
  return false
}

/** Per-file teardown evidence: names reaching `closeAllConnections`, timer clears/unrefs, and defer args. */
interface TeardownEvidence {
  closedServers: Set<string>
  clearedTimers: Set<string>
}

function collectEvidence(sf: ts.SourceFile): TeardownEvidence {
  const ev: TeardownEvidence = { closedServers: new Set(), clearedTimers: new Set() }
  const visit = (node: ts.Node): void => {
    if (ts.isCallExpression(node)) {
      const callee = node.expression
      if (ts.isPropertyAccessExpression(callee)) {
        const target = terminalName(callee.expression)
        if (target && callee.name.text === 'closeAllConnections') ev.closedServers.add(target)
        if (target && callee.name.text === 'unref') ev.clearedTimers.add(target)
      }
      const calleeName = terminalName(callee)
      const first = node.arguments[0]
      if (first && (calleeName === 'clearInterval' || calleeName === 'clearTimeout')) {
        const target = terminalName(first)
        if (target) ev.clearedTimers.add(target)
      }
      if (isDeferCallee(callee)) {
        for (const arg of node.arguments) {
          const target = terminalName(arg)
          if (target) ev.clearedTimers.add(target)
        }
      }
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return ev
}

/** `setInterval(...)` chained `.unref()` or passed straight into `defer(...)` / `t.after(...)`. */
function timerSelfDisposed(call: ts.CallExpression): boolean {
  const outer = skipWrappers(call)
  const p = outer.parent
  if (!p) return false
  if (ts.isPropertyAccessExpression(p) && p.expression === outer && p.name.text === 'unref') {
    return !!p.parent && ts.isCallExpression(p.parent) && p.parent.expression === p
  }
  return (
    ts.isCallExpression(p) &&
    p.arguments.includes(outer as ts.Expression) &&
    isDeferCallee(p.expression)
  )
}

function classify(
  node: ts.CallExpression | ts.NewExpression,
  imports: ReadonlyMap<string, { module: string; name: string }>,
  ev: TeardownEvidence,
): HandleTeardownRule | null {
  const target = resolveCallee(node.expression, imports)
  if (!target) return null
  const isNew = ts.isNewExpression(node)
  if (target.module === 'child_process')
    return !isNew && SPAWN_EXPORTS.has(target.name) ? 'HT-SPAWN' : null
  const isHttpServer =
    HTTP_SERVER_MODULES.has(target.module) &&
    ((!isNew && SERVER_FACTORIES.has(target.name)) || (isNew && target.name === 'Server'))
  const isWsServer =
    target.module === 'ws' &&
    isNew &&
    (target.name === 'WebSocketServer' || target.name === 'Server')
  if (isHttpServer || isWsServer) {
    const name = boundName(node)
    return name && ev.closedServers.has(name) ? null : 'HT-SERVER'
  }
  const isTimer =
    !isNew &&
    target.name === 'setInterval' &&
    (target.module === 'global' || target.module === 'timers')
  if (isTimer && ts.isCallExpression(node)) {
    if (timerSelfDisposed(node)) return null
    const name = boundName(node)
    return name && ev.clearedTimers.has(name) ? null : 'HT-TIMER'
  }
  return null
}

/** Scan one source text; returns the rule hits (parser-only, no I/O). */
export function scanHandleTeardownSource(relFile: string, source: string): HandleTeardownHit[] {
  if (!PREFILTER.test(source)) return []
  const kind = relFile.endsWith('.tsx')
    ? ts.ScriptKind.TSX
    : relFile.match(/\.[cm]?js$/)
      ? ts.ScriptKind.JS
      : ts.ScriptKind.TS
  const sf = ts.createSourceFile(relFile, source, ts.ScriptTarget.Latest, true, kind)
  const imports = collectImports(sf)
  const ev = collectEvidence(sf)
  const lines = source.split(/\r?\n/)
  const hits: HandleTeardownHit[] = []
  const visit = (node: ts.Node): void => {
    if (ts.isCallExpression(node) || ts.isNewExpression(node)) {
      const rule = classify(node, imports, ev)
      if (rule) {
        const line = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1
        hits.push({ rule, file: relFile, line, excerpt: (lines[line - 1] ?? '').trim() })
      }
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return hits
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

export function scanHandleTeardown(rootDir: string): {
  filesScanned: number
  counts: HandleTeardownBaseline
  hits: HandleTeardownHit[]
} {
  const counts = emptyCounts()
  const hits: HandleTeardownHit[] = []
  const files = listScannedFiles(rootDir)
  for (const rel of files) {
    for (const hit of scanHandleTeardownSource(rel, readFileSync(join(rootDir, rel), 'utf8'))) {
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
