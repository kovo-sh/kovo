/**
 * The pure per-file scan of `scripts/check-handle-teardown.ts` (rules HT-SERVER, HT-SPAWN, HT-TIMER): its hits depend only
 * on the file's path and text. It is a module of its own so the per-file findings cache can pin every line it runs; the
 * check's ratchet imports cannot be pinned.
 */
import ts from 'typescript-v6'
import { isTransparentExpressionWrapper, unwrapExpression } from './ts-unwrap-expression.mts'

/** The rule module the findings cache digests. */
export const HANDLE_TEARDOWN_SCAN_MODULE_URL = import.meta.url

export type HandleTeardownRule = 'HT-SERVER' | 'HT-SPAWN' | 'HT-TIMER'

export interface HandleTeardownHit {
  rule: HandleTeardownRule
  file: string
  line: number
  excerpt: string
}

const HTTP_SERVER_MODULES = new Set(['http', 'https', 'http2', 'net'])
const SERVER_FACTORIES = new Set(['createServer', 'createSecureServer'])
const SPAWN_EXPORTS = new Set(['spawn', 'fork', 'exec', 'execFile'])
const GLOBAL_OBJECTS = new Set(['globalThis', 'global'])
/** Cheap text prefilter: a file with none of these substrings cannot produce a hit. */
const PREFILTER = /child_process|setInterval|['"](?:node:)?(?:https?|http2|net|ws)['"]/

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
