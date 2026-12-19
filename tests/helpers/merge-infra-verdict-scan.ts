/**
 * Parser-only detector behind tests/merge-infra-verdict-guard.test.ts (failure class: a child's fault read as a final
 * verdict). Scans EVERY `.mjs/.mts/.js/.ts` file under `scripts/` — no scope allowlist, so a new site cannot opt out.
 *
 * A top-level declaration is a verdict site when, without using scripts/lib/merge-infra-verdict.mts, it
 *   1. produces a terminal status: a blame status (`GATE_FAILED`, `MAIN_RED`, …; per named scope), the
 *      `'merge_blocked'` queue state, a `MERGE_STATUS`-keyed status table or a `claimReleased` owner probe; or
 *   2. lets a child-exit observation reach a verdict value. Observations: a `.on|.once('close'|'exit')` handler, a
 *      `.signal` / non-`process` `.exitCode` read, `'ETIMEDOUT'`, a child result's `.status` / `.error` /
 *      `.timedOut`, an exit-named value (`code`, `status`, `rc`, …) compared with an exit code or null / defaulted
 *      with `??`, or a fault exit code (75, 124-192, 255) compared / defaulted / assigned. Verdict values: a
 *      verdict-named binding / property / assignment (`ok`, `pass*`, `fail*`, `gate*`, `review*`, `verdict`, …), a
 *      return from a verdict-named function, a PASS / FAIL style literal or blame status chosen by a conditional /
 *      `if` on the observation, or a close / exit handler that produces one.
 * Exit-code to verdict mapping is thereby structural: the observation and the verdict meet in one declaration.
 */
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import ts from 'typescript-v6'

export const PRIMITIVE = 'merge-infra-verdict.mts'

/** Every scanned script, repo-relative and sorted (declaration files and vendored trees excluded). */
export function scriptFiles(root: string): string[] {
  const out: string[] = []
  const walk = (rel: string): void => {
    for (const e of readdirSync(join(root, rel), { withFileTypes: true })) {
      const path = `${rel}/${e.name}`
      if (e.isDirectory()) {
        if (e.name !== 'node_modules') walk(path)
      } else if (/\.(mjs|mts|js|ts)$/.test(e.name) && !/\.d\.m?ts$/.test(e.name)) out.push(path)
    }
  }
  walk('scripts')
  return out.sort()
}

const EQ_OPS = new Set([
  ts.SyntaxKind.EqualsEqualsEqualsToken,
  ts.SyntaxKind.ExclamationEqualsEqualsToken,
  ts.SyntaxKind.EqualsEqualsToken,
  ts.SyntaxKind.ExclamationEqualsToken,
])
const CMP_OPS = new Set([
  ...EQ_OPS,
  ts.SyntaxKind.LessThanToken,
  ts.SyntaxKind.LessThanEqualsToken,
  ts.SyntaxKind.GreaterThanToken,
  ts.SyntaxKind.GreaterThanEqualsToken,
])
const FALLBACK_OPS = new Set([ts.SyntaxKind.QuestionQuestionToken, ts.SyntaxKind.BarBarToken])
const ASSIGN_OPS = new Set([
  ts.SyntaxKind.EqualsToken,
  ts.SyntaxKind.AmpersandAmpersandEqualsToken,
  ts.SyntaxKind.BarBarEqualsToken,
  ts.SyntaxKind.QuestionQuestionEqualsToken,
])
/** Names that hold a child exit status (a bare binding or a property). */
const EXIT_NAMES = new Set(['code', 'exitCode', 'status', 'rc', 'exit', 'exitStatus'])
const EXIT_FIELDS = new Set(['exitCode', 'rc', 'code', 'status'])
/** Fault exit codes: EX_TEMPFAIL (75), coreutils timeout / exec failures (124-127), 128+signal, ssh failure (255). */
const isFaultCode = (v: number): boolean => v === 75 || (v >= 124 && v <= 192) || v === 255
/** A shell exit status literal (HTTP-range 200-254 excluded: `res.status === 200` is no child exit). */
const isExitLiteral = (n: ts.Node): boolean =>
  ts.isNumericLiteral(n) && (Number(n.text) < 200 || Number(n.text) === 255)

/** Verdict-valued names: a boolean pass / fail, a gate / review result or a verdict. */
const VERDICT_NAME_RE = new RegExp(
  [
    '^(ok|pass|passed|fail|failed|failure|success|succeeded|clean|green|red|verdict|blame|blamed)$',
    '^(gate|review|verdict)',
    '(Ok|Pass|Passed|Fail|Failed|Verdict|Gate|Review|Green|Red)$',
  ].join('|'),
)
/** PASS / FAIL style verdict literals (`'PASS'`, `'TEST_FAIL'`, `'dispatch-failed'`, `'blocked'`). */
const VERDICT_LITERAL_RE = /(^|[_-])(pass|passed|fail|failed|failure|blocked|red)([_-]|$)/i

/** Blame statuses: a member is failed / blocked by them, so only a conclusive verdict may produce one. */
const BLAME_STATUSES = new Set(['BLOCKED_KERNEL_REVIEW', 'GATE_FAILED', 'MAIN_RED', 'gate_failed'])

const nameText = (n: ts.Node | undefined): string => {
  if (!n) return ''
  if (ts.isIdentifier(n) || ts.isPrivateIdentifier(n)) return n.text
  if (ts.isStringLiteral(n)) return n.text
  if (ts.isPropertyAccessExpression(n)) return n.name.text
  return ''
}
const isVerdictName = (n: ts.Node | undefined): boolean => VERDICT_NAME_RE.test(nameText(n))
const isVerdictLiteral = (n: ts.Node): boolean =>
  (ts.isStringLiteral(n) || ts.isNoSubstitutionTemplateLiteral(n)) &&
  (VERDICT_LITERAL_RE.test(n.text) || BLAME_STATUSES.has(n.text) || n.text === 'merge_blocked')

type FileCtx = {
  /** Bindings holding a child result (`const r = spawnSync(…)`, `await execCmd(…)`, …). */
  readonly childVars: ReadonlySet<string>
  /** Callees whose call returns a child result: child_process calls plus aliases / wrappers referencing one. */
  readonly childCallees: ReadonlySet<string>
  /** Tree-wide fault exit constants: `const X = 75`, or an alias of one (`X = INFRA_FAULT_EXIT`). */
  readonly faultConsts: ReadonlySet<string>
  /** Bindings holding a `new AbortController()` (its `.signal` is not a child exit). */
  readonly abortVars: ReadonlySet<string>
  /** File-local top-level functions that route through the primitive (an exit handed to one is routed). */
  readonly routedFns: ReadonlySet<string>
}

const unwrap = (n: ts.Expression): ts.Expression =>
  ts.isAwaitExpression(n) || ts.isParenthesizedExpression(n) ? unwrap(n.expression) : n
const calleeName = (c: ts.CallExpression): string => nameText(c.expression)
const isChildCall = (n: ts.Expression, ctx: FileCtx): boolean => {
  const u = unwrap(n)
  return ts.isCallExpression(u) && ctx.childCallees.has(calleeName(u))
}

const CHILD_CALLEES = ['spawnSync', 'execFileSync', 'execSync', 'execFile', 'spawn', 'exec']
const CHILD_FIELDS = new Set(['status', 'error', 'timedOut'])

/** A callee alias: `io.spawnSync || spawnSync`, `deps.execFile ?? execFilePromise`, a param default `run = spawnSync`. */
const aliasOf = (n: ts.Expression, callees: ReadonlySet<string>): boolean => {
  const u = unwrap(n)
  if (ts.isIdentifier(u)) return callees.has(u.text)
  if (ts.isPropertyAccessExpression(u)) return callees.has(u.name.text)
  if (ts.isBinaryExpression(u) && FALLBACK_OPS.has(u.operatorToken.kind))
    return aliasOf(u.left, callees) || aliasOf(u.right, callees)
  return false
}

/** A wrapper whose result IS a child result: `(a) => spawnSync(…)` or a body returning a child call / bound result. */
function returnsChild(fn: ts.FunctionLikeDeclaration, callees: ReadonlySet<string>): boolean {
  const body = fn.body
  if (!body) return false
  const childCall = (e: ts.Expression): boolean => {
    const u = unwrap(e)
    return ts.isCallExpression(u) && callees.has(calleeName(u))
  }
  if (!ts.isBlock(body)) return childCall(body)
  const vars = new Set<string>()
  let hit = false
  const walk = (x: ts.Node): void => {
    if (hit || (x !== body && ts.isFunctionLike(x))) return
    if (
      ts.isVariableDeclaration(x) &&
      ts.isIdentifier(x.name) &&
      x.initializer &&
      childCall(x.initializer)
    )
      vars.add(x.name.text)
    if (ts.isReturnStatement(x) && x.expression) {
      const e = unwrap(x.expression)
      if (childCall(e) || (ts.isIdentifier(e) && vars.has(e.text))) hit = true
    }
    ts.forEachChild(x, walk)
  }
  walk(body)
  return hit
}

/** Child callees of a file: CHILD_CALLEES plus aliases and result-returning wrappers (fixpoint). */
function childCalleesOf(sf: ts.SourceFile): Set<string> {
  const callees = new Set(CHILD_CALLEES)
  const named: Array<{ readonly name: string; readonly init: ts.Node }> = []
  const collect = (n: ts.Node): void => {
    if (
      (ts.isVariableDeclaration(n) || ts.isParameter(n)) &&
      ts.isIdentifier(n.name) &&
      n.initializer
    )
      named.push({ name: n.name.text, init: n.initializer })
    if (ts.isFunctionDeclaration(n) && n.name) named.push({ name: n.name.text, init: n })
    ts.forEachChild(n, collect)
  }
  collect(sf)
  const isCallee = (init: ts.Node): boolean =>
    ts.isFunctionLike(init) && 'body' in init
      ? returnsChild(init as ts.FunctionLikeDeclaration, callees)
      : ts.isExpression(init) && aliasOf(init, callees)
  for (let grew = true; grew;) {
    grew = false
    for (const { name, init } of named)
      if (!callees.has(name) && isCallee(init)) (callees.add(name), (grew = true))
  }
  return callees
}

/** Tree-wide fault exit constants (`const X = 75` and aliases of one), so an imported alias is caught too. */
export function faultConstsOf(files: readonly ts.SourceFile[]): Set<string> {
  const out = new Set<string>()
  const decls = files.flatMap(sf =>
    sf.statements.flatMap(st =>
      ts.isVariableStatement(st) ? [...st.declarationList.declarations] : [],
    ),
  )
  for (let grew = true; grew;) {
    grew = false
    for (const d of decls) {
      const init = d.initializer
      if (!ts.isIdentifier(d.name) || !init || out.has(d.name.text)) continue
      const lit = ts.isNumericLiteral(init) && isFaultCode(Number(init.text))
      if (lit || (ts.isIdentifier(init) && out.has(init.text)))
        (out.add(d.name.text), (grew = true))
    }
  }
  return out
}

/** The bindings inside one top-level declaration that hold a child result / an AbortController. */
function bindingsOf(st: ts.Node, ctx: FileCtx): Pick<FileCtx, 'childVars' | 'abortVars'> {
  const childVars = new Set<string>()
  const abortVars = new Set<string>()
  const bind = (n: ts.Node): void => {
    if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && n.initializer) {
      if (isChildCall(n.initializer, ctx)) childVars.add(n.name.text)
      const init = n.initializer
      if (ts.isNewExpression(init) && init.expression.getText() === 'AbortController')
        abortVars.add(n.name.text)
    }
    ts.forEachChild(n, bind)
  }
  bind(st)
  return { childVars, abortVars }
}

const isFaultExit = (n: ts.Node, ctx: FileCtx): boolean =>
  (ts.isNumericLiteral(n) && isFaultCode(Number(n.text))) ||
  (ts.isIdentifier(n) && ctx.faultConsts.has(n.text)) ||
  (ts.isPropertyAccessExpression(n) && ctx.faultConsts.has(n.name.text))

const isProcess = (x: ts.Node): boolean => ts.isIdentifier(x) && x.text === 'process'
/** An exit-status value: an exit-named binding, a non-`process` `.exitCode`, or an exit-named property. */
const exitValue = (n: ts.Node): boolean =>
  (ts.isIdentifier(n) && EXIT_NAMES.has(n.text)) ||
  (ts.isPropertyAccessExpression(n) && EXIT_NAMES.has(n.name.text) && !isProcess(n.expression))
const isNull = (x: ts.Node): boolean => x.kind === ts.SyntaxKind.NullKeyword

/** Child-exit observation kind of one node (empty when none). */
export function exitObservation(n: ts.Node, ctx: FileCtx): string {
  if (ts.isBinaryExpression(n)) {
    const op = n.operatorToken.kind
    const [l, r] = [n.left, n.right]
    if (EQ_OPS.has(op) && ((exitValue(l) && isNull(r)) || (exitValue(r) && isNull(l))))
      return 'exit === null'
    if (
      op === ts.SyntaxKind.QuestionQuestionToken &&
      exitValue(l) &&
      (ts.isNumericLiteral(r) || isFaultExit(r, ctx))
    )
      return 'exit ?? fallback'
    if (CMP_OPS.has(op) && (isFaultExit(l, ctx) || isFaultExit(r, ctx))) return 'fault exit compare'
    if (
      CMP_OPS.has(op) &&
      ((exitValue(l) && isExitLiteral(r)) || (exitValue(r) && isExitLiteral(l)))
    )
      return 'exit compare'
    if (FALLBACK_OPS.has(op) && isFaultExit(r, ctx)) return 'fault exit fallback'
  }
  if (ts.isCaseClause(n) && isFaultExit(n.expression, ctx)) return 'fault exit compare'
  if (
    ts.isCallExpression(n) &&
    isVerdictName(n.expression) &&
    !ctx.routedFns.has(nameText(n.expression)) &&
    n.arguments.some(exitValue)
  )
    return 'exit -> verdict call'
  if (ts.isPropertyAssignment(n) && EXIT_FIELDS.has(nameText(n.name))) {
    let hit = false
    const walk = (x: ts.Node): void => {
      if (hit || ts.isFunctionLike(x)) return
      if (isFaultExit(x, ctx)) hit = true
      else ts.forEachChild(x, walk)
    }
    walk(n.initializer)
    if (hit) return 'fault exit assigned'
  }
  if (closeHandler(n))
    return `.${nameText((n as ts.CallExpression).expression)}('${closeHandler(n)}')`
  if (ts.isStringLiteral(n) && n.text === 'ETIMEDOUT') return "'ETIMEDOUT'"
  if (ts.isPropertyAccessExpression(n)) {
    const obj = n.expression
    if (n.name.text === 'signal')
      return ts.isIdentifier(obj) && ctx.abortVars.has(obj.text) ? '' : '.signal'
    if (n.name.text === 'exitCode' && !isProcess(obj)) return '.exitCode'
    if (
      CHILD_FIELDS.has(n.name.text) &&
      ((ts.isIdentifier(obj) && ctx.childVars.has(obj.text)) || isChildCall(obj, ctx))
    )
      return `child .${n.name.text}`
  }
  return ''
}

/** `'close'` / `'exit'` when `n` is a `.on|.once(<event>, handler)` call, else ''. */
function closeHandler(n: ts.Node): string {
  if (!ts.isCallExpression(n) || !ts.isPropertyAccessExpression(n.expression)) return ''
  const m = n.expression.name.text
  const ev = n.arguments[0]
  if ((m !== 'on' && m !== 'once') || !ev || !ts.isStringLiteral(ev)) return ''
  return ev.text === 'close' || ev.text === 'exit' ? ev.text : ''
}

/** Whether `n` (a value / branch / handler) produces a verdict: a verdict literal or a verdict-named sink. */
function producesVerdict(n: ts.Node | undefined): boolean {
  if (!n) return false
  let hit = false
  const walk = (x: ts.Node): void => {
    if (hit) return
    if (
      isVerdictLiteral(x) ||
      ((ts.isPropertyAssignment(x) ||
        ts.isShorthandPropertyAssignment(x) ||
        ts.isVariableDeclaration(x)) &&
        isVerdictName(x.name)) ||
      (ts.isBinaryExpression(x) && ASSIGN_OPS.has(x.operatorToken.kind) && isVerdictName(x.left))
    )
      hit = true
    else ts.forEachChild(x, walk)
  }
  walk(n)
  return hit
}

/** The function `ret` returns from (an arrow expression body counts as a return). */
const functionName = (fn: ts.Node): ts.Node | undefined =>
  ts.isFunctionDeclaration(fn) || ts.isMethodDeclaration(fn) || ts.isFunctionExpression(fn)
    ? (fn.name ?? (ts.isVariableDeclaration(fn.parent) ? fn.parent.name : undefined))
    : ts.isArrowFunction(fn) &&
        (ts.isVariableDeclaration(fn.parent) || ts.isPropertyAssignment(fn.parent))
      ? fn.parent.name
      : undefined

/** Whether observation `n` reaches a verdict value inside top-level statement `top`. */
function reachesVerdict(n: ts.Node, top: ts.Node): boolean {
  if (ts.isCallExpression(n) && !closeHandler(n)) return true // an exit handed to a verdict-named callee
  if (closeHandler(n)) return producesVerdict((n as ts.CallExpression).arguments[1])
  let returned = false
  for (let c: ts.Node = n, a = n.parent; a && c !== top; c = a, a = a.parent) {
    if (
      (ts.isPropertyAssignment(a) || ts.isVariableDeclaration(a)) &&
      a.initializer === c &&
      isVerdictName(a.name)
    )
      return true
    if (
      ts.isBinaryExpression(a) &&
      ASSIGN_OPS.has(a.operatorToken.kind) &&
      a.right === c &&
      isVerdictName(a.left)
    )
      return true
    if (
      ts.isConditionalExpression(a) &&
      a.condition === c &&
      (producesVerdict(a.whenTrue) || producesVerdict(a.whenFalse))
    )
      return true
    if (
      ts.isIfStatement(a) &&
      a.expression === c &&
      (producesVerdict(a.thenStatement) || producesVerdict(a.elseStatement))
    )
      return true
    if (ts.isReturnStatement(a)) returned = true
    if (ts.isFunctionLike(a)) {
      const exprBody = ts.isArrowFunction(a) && a.body === c
      if ((returned || exprBody) && isVerdictName(functionName(a))) return true
      returned = false
    }
  }
  return false
}

/** Identifiers imported from the primitive by this file. */
function primitiveImports(sf: ts.SourceFile): Set<string> {
  const names = new Set<string>()
  for (const st of sf.statements) {
    if (!ts.isImportDeclaration(st) || !ts.isStringLiteral(st.moduleSpecifier)) continue
    if (!st.moduleSpecifier.text.endsWith(`/${PRIMITIVE}`)) continue
    const b = st.importClause?.namedBindings
    if (b && ts.isNamedImports(b)) for (const e of b.elements) names.add(e.name.text)
  }
  return names
}

/** Whether `node` uses one of `names` (nested named scopes excluded when `own`). */
function uses(node: ts.Node, names: ReadonlySet<string>, own: boolean): boolean {
  if (names.size === 0) return false
  let hit = false
  const walk = (n: ts.Node): void => {
    if (hit || (own && n !== node && isNamedScope(n))) return
    if (ts.isIdentifier(n) && names.has(n.text) && !ts.isImportSpecifier(n.parent)) hit = true
    else ts.forEachChild(n, walk)
  }
  walk(node)
  return hit
}

function topName(st: ts.Statement): string {
  if ((ts.isFunctionDeclaration(st) || ts.isClassDeclaration(st)) && st.name) return st.name.text
  if (ts.isVariableStatement(st))
    return st.declarationList.declarations.map(d => d.name.getText()).join(',')
  return `<statement@${st.pos}>`
}

/** A blame status produced (call argument, property / variable / return value, conditional branch), not compared. */
function producesBlame(n: ts.Node): boolean {
  if (!ts.isStringLiteral(n) || !BLAME_STATUSES.has(n.text)) return false
  const p = n.parent
  if (ts.isPropertyAssignment(p) && nameText(p.name) === n.text) return false // a status enum entry `X: 'X'`
  return (
    ts.isCallExpression(p) ||
    ts.isPropertyAssignment(p) ||
    ts.isVariableDeclaration(p) ||
    ts.isReturnStatement(p) ||
    (ts.isConditionalExpression(p) && p.condition !== n) ||
    (ts.isBinaryExpression(p) && p.operatorToken.kind === ts.SyntaxKind.EqualsToken)
  )
}

/** A named function scope: a declaration / method, or a function bound to a variable (`const land = () => …`). */
const isNamedScope = (n: ts.Node): boolean =>
  ts.isFunctionDeclaration(n) ||
  ts.isMethodDeclaration(n) ||
  ((ts.isArrowFunction(n) || ts.isFunctionExpression(n)) && ts.isVariableDeclaration(n.parent))

/** Innermost named scope of `n` inside top-level `top` (`top` itself when there is none). */
function namedScopeOf(n: ts.Node, top: ts.Statement): ts.Node {
  for (let x = n.parent; x && x !== top; x = x.parent) if (isNamedScope(x)) return x
  return top
}

/** `top` or `top>inner` (the inner scope's own name), for a REVIEWED key at function granularity. */
function scopeKey(scope: ts.Node, top: ts.Statement): string {
  const owner = ts.isVariableDeclaration(scope.parent) ? scope.parent : scope
  if (scope === top || (ts.isVariableDeclaration(owner) && owner.parent.parent === top))
    return topName(top)
  const name =
    ts.isVariableDeclaration(owner) ||
    ts.isFunctionDeclaration(owner) ||
    ts.isMethodDeclaration(owner)
      ? (owner.name?.getText() ?? '<anonymous>')
      : '<anonymous>'
  return `${topName(top)}>${name}`
}

/** Terminal-status producers of one node (always a verdict site). */
function terminalStatus(n: ts.Node): string {
  if (ts.isStringLiteral(n) && n.text === 'merge_blocked') return "'merge_blocked'"
  if (
    ts.isComputedPropertyName(n) &&
    ts.isPropertyAccessExpression(n.expression) &&
    n.expression.expression.getText() === 'MERGE_STATUS'
  )
    return '[MERGE_STATUS.*] table'
  if (
    (ts.isPropertyAssignment(n) || ts.isMethodDeclaration(n)) &&
    nameText(n.name) === 'claimReleased'
  )
    return 'claimReleased'
  return ''
}

/** Add `sf`'s unrouted verdict sites to `out` (`file::top` or `file::top>inner` -> kinds). */
export function scanFile(
  sf: ts.SourceFile,
  faultConsts: ReadonlySet<string>,
  out: Map<string, string[]>,
): void {
  const imported = primitiveImports(sf)
  const routedFns = new Set(
    sf.statements.flatMap(st =>
      ts.isFunctionDeclaration(st) || ts.isVariableStatement(st)
        ? uses(st, imported, false) && topName(st)
          ? topName(st).split(',')
          : []
        : [],
    ),
  )
  const base = { childCallees: childCalleesOf(sf), faultConsts, routedFns }
  const add = (key: string, kinds: readonly string[]) =>
    out.set(key, [...(out.get(key) ?? []), ...kinds])
  for (const st of sf.statements) {
    if (ts.isImportDeclaration(st)) continue
    const ctx: FileCtx = {
      ...base,
      ...bindingsOf(st, { ...base, childVars: new Set(), abortVars: new Set() }),
    }
    const seen: string[] = []
    const blame = new Map<string, string[]>()
    const walk = (n: ts.Node): void => {
      const term = terminalStatus(n)
      if (term) seen.push(term)
      const obs = exitObservation(n, ctx)
      if (obs && reachesVerdict(n, st)) seen.push(obs)
      if (producesBlame(n)) {
        const scope = namedScopeOf(n, st)
        if (!uses(scope, imported, true)) {
          const key = `${sf.fileName}::${scopeKey(scope, st)}`
          blame.set(key, [...(blame.get(key) ?? []), `blame '${(n as ts.StringLiteral).text}'`])
        }
      }
      ts.forEachChild(n, walk)
    }
    walk(st)
    if (seen.length && !uses(st, imported, false)) add(`${sf.fileName}::${topName(st)}`, seen)
    for (const [k, v] of blame) add(k, v)
  }
}

/** Unrouted verdict sites of the whole `scripts/` tree, keyed `file::top[>inner]`. */
export function scanTree(root: string): Map<string, string[]> {
  const files = scriptFiles(root).map(rel =>
    ts.createSourceFile(rel, readFileSync(join(root, rel), 'utf8'), ts.ScriptTarget.Latest, true),
  )
  const faultConsts = faultConstsOf(files)
  const out = new Map<string, string[]>()
  // The primitive is where exits become verdicts; its aliases (INFRA_FAULT_EXIT) still seed faultConsts.
  for (const sf of files)
    if (sf.fileName !== `scripts/lib/${PRIMITIVE}`) scanFile(sf, faultConsts, out)
  return out
}

/** `x.mjs::scope` -> kinds of one source text, scanned like a tree file (its own fault constants). */
export function scanSource(src: string, fileName = 'x.mjs'): Map<string, string[]> {
  const sf = ts.createSourceFile(fileName, src, ts.ScriptTarget.Latest, true)
  const out = new Map<string, string[]>()
  scanFile(sf, faultConstsOf([sf]), out)
  return out
}

// ---------------------------------------------------------------------------------------------
// Mirror class: an unknown result read as green / safe-to-clean-up
// ---------------------------------------------------------------------------------------------
//
// An `inconclusive` / `unknown` / `unverifiable` / `no_verdict` result, a run that executed zero tests, or a finished
// remote job whose pull-back was never confirmed says nothing good about the code. Flagged shapes, keyed
// `file::top[marker]` so a reviewed site never masks a different marker in the same declaration:
//   1. a comparison with an unknown marker (`x.kind === 'inconclusive'`, `case 'UNKNOWN':`) whose taken branch yields
//      green: a green / pass / ok / success literal, `ok: true`-style flag, an `.OK` exit constant, `code: 0`, or a
//      cleanup call (`rmSync`, `removeX`, `cleanupX`, …);
//   2. a node:test run (`'--test'`) that yields a green literal without reading how many tests ran (a
//      `*TestCount` / `*TestSummary` reader), so a zero-test exit 0 would read green;
//   3. a generated shell `cleanup()` EXIT trap that deletes a git ref, branch or worktree outside an `if` guard, so a
//      failed step under `set -e` deletes finished work before the pull-back is confirmed.

const UNKNOWN_MARKERS = new Set([
  'inconclusive',
  'unknown',
  'unverifiable',
  'no_verdict',
  'indeterminate',
])
const GREEN_LITERAL_RE = /(^|[_-])(green|pass|passed|success|succeeded|ok|clean|healed)([_-]|$)/i
const GREEN_FLAG_RE = /^(ok|green|pass|passed|success|clean)$/
const CLEANUP_CALLEE_RE =
  /^(rm|rmSync|unlink|unlinkSync|rmdir|rmdirSync)$|^(remove|clean|cleanup|clear|prune|delete|drop)([A-Z]|$)/
const TEST_COUNT_READER_RE = /TestCount|TestSummary/
const TRAP_DELETE_RE = /\b(branch -D|update-ref -d|worktree remove)\b/

const unknownMarker = (n: ts.Node): string =>
  (ts.isStringLiteral(n) || ts.isNoSubstitutionTemplateLiteral(n)) &&
  UNKNOWN_MARKERS.has(n.text.toLowerCase())
    ? n.text
    : ''

/** Whether `n` yields a green value or a cleanup (nested function bodies excluded: they run later, elsewhere). */
function yieldsGreen(n: ts.Node | undefined): string {
  if (!n) return ''
  let hit = ''
  const walk = (x: ts.Node): void => {
    if (hit || (x !== n && ts.isFunctionLike(x))) return
    if (
      (ts.isStringLiteral(x) || ts.isNoSubstitutionTemplateLiteral(x)) &&
      GREEN_LITERAL_RE.test(x.text)
    )
      hit = `green literal '${x.text}'`
    else if (
      (ts.isPropertyAssignment(x) || ts.isVariableDeclaration(x)) &&
      GREEN_FLAG_RE.test(nameText(x.name)) &&
      x.initializer?.kind === ts.SyntaxKind.TrueKeyword
    )
      hit = `${nameText(x.name)}: true`
    else if (ts.isPropertyAccessExpression(x) && x.name.text === 'OK') hit = 'exit OK'
    else if (
      ts.isPropertyAssignment(x) &&
      EXIT_FIELDS.has(nameText(x.name)) &&
      ts.isNumericLiteral(x.initializer) &&
      x.initializer.text === '0'
    )
      hit = 'exit 0'
    else if (ts.isCallExpression(x) && CLEANUP_CALLEE_RE.test(calleeName(x)))
      hit = `cleanup ${calleeName(x)}()`
    else ts.forEachChild(x, walk)
  }
  walk(n)
  return hit
}

/** The branch taken when unknown-marker comparison `cmp` holds, inside its nearest `if` / `?:` / `case`. */
function takenBranch(cmp: ts.Node): ts.Node | undefined {
  if (ts.isCaseClause(cmp)) return ts.factory.createBlock(cmp.statements)
  const op = (cmp as ts.BinaryExpression).operatorToken.kind
  const positive =
    op === ts.SyntaxKind.EqualsEqualsEqualsToken || op === ts.SyntaxKind.EqualsEqualsToken
  for (let c: ts.Node = cmp, a = cmp.parent; a; c = a, a = a.parent) {
    if (ts.isIfStatement(a) && a.expression === c)
      return positive ? a.thenStatement : a.elseStatement
    if (ts.isConditionalExpression(a) && a.condition === c)
      return positive ? a.whenTrue : a.whenFalse
    const logical =
      ts.isBinaryExpression(a) &&
      (a.operatorToken.kind === ts.SyntaxKind.BarBarToken ||
        a.operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandToken)
    if (!logical && !ts.isParenthesizedExpression(a)) return undefined
  }
  return undefined
}

/** The marker of an unknown-marker comparison (`===`, `!==`, `==`, `!=`, `case`), else ''. */
function unknownComparison(n: ts.Node): string {
  if (ts.isCaseClause(n)) return unknownMarker(n.expression)
  if (!ts.isBinaryExpression(n) || !EQ_OPS.has(n.operatorToken.kind)) return ''
  return unknownMarker(n.left) || unknownMarker(n.right)
}

/** The generated shell lines of `st` in source order (string / template literal array elements and pushes). */
function shellLines(st: ts.Node): string[] {
  const out: string[] = []
  const walk = (x: ts.Node): void => {
    if (ts.isStringLiteral(x) || ts.isNoSubstitutionTemplateLiteral(x)) out.push(x.text)
    else if (ts.isTemplateExpression(x)) out.push(x.getText().slice(1, -1))
    else ts.forEachChild(x, walk)
  }
  walk(st)
  return out
}

/** Ref / branch / worktree deletions of a generated `cleanup()` trap that run outside any `if` guard. */
function unguardedTrapDeletes(st: ts.Node): string[] {
  const lines = shellLines(st)
  const start = lines.findIndex(l => /^\s*cleanup\(\)\s*\{\s*$/.test(l))
  if (start < 0 || !lines.some(l => /\btrap cleanup EXIT\b/.test(l))) return []
  const hits: string[] = []
  let depth = 0
  for (const line of lines.slice(start + 1)) {
    if (/^\s*\}\s*$/.test(line)) break
    if (/^\s*if\b/.test(line) && !/\bfi\s*;?\s*$/.test(line)) depth += 1
    const deletes = TRAP_DELETE_RE.exec(line)
    if (deletes && depth === 0 && !/^\s*if\b/.test(line))
      hits.push(`unguarded trap '${deletes[1]}'`)
    if (/^\s*fi\b/.test(line)) depth = Math.max(0, depth - 1)
  }
  return hits
}

/** Test-count readers of a file: `*TestCount` / `*TestSummary` callees plus top-level functions calling one. */
function testCountReaders(sf: ts.SourceFile): Set<string> {
  const readers = new Set<string>()
  const calls = (st: ts.Node): boolean => {
    let hit = false
    const walk = (x: ts.Node): void => {
      if (hit) return
      if (
        ts.isCallExpression(x) &&
        (TEST_COUNT_READER_RE.test(calleeName(x)) || readers.has(calleeName(x)))
      )
        hit = true
      else ts.forEachChild(x, walk)
    }
    walk(st)
    return hit
  }
  for (let grew = true; grew;) {
    grew = false
    for (const st of sf.statements)
      for (const name of topName(st).split(','))
        if (
          !readers.has(name) &&
          (ts.isFunctionDeclaration(st) || ts.isVariableStatement(st)) &&
          calls(st)
        )
          (readers.add(name), (grew = true))
  }
  return readers
}

/** Add `sf`'s unknown-as-green sites to `out` (`file::top[marker]` -> kinds). */
export function scanUnknownFile(sf: ts.SourceFile, out: Map<string, string[]>): void {
  const add = (key: string, kind: string) => out.set(key, [...(out.get(key) ?? []), kind])
  const countReaders = testCountReaders(sf)
  for (const st of sf.statements) {
    if (ts.isImportDeclaration(st)) continue
    const top = `${sf.fileName}::${topName(st)}`
    let runsNodeTest = false
    let readsTestCount = false
    let green = ''
    const walk = (n: ts.Node): void => {
      const marker = unknownComparison(n)
      if (marker) {
        const sink = yieldsGreen(takenBranch(n))
        if (sink) add(`${top}['${marker}']`, sink)
      }
      if (ts.isStringLiteral(n) && n.text === '--test') runsNodeTest = true
      if (
        ts.isCallExpression(n) &&
        (TEST_COUNT_READER_RE.test(calleeName(n)) || countReaders.has(calleeName(n)))
      )
        readsTestCount = true
      if (!green && ts.isStringLiteral(n) && GREEN_LITERAL_RE.test(n.text)) green = n.text
      ts.forEachChild(n, walk)
    }
    walk(st)
    if (runsNodeTest && green && !readsTestCount)
      add(`${top}['--test']`, `zero-test exit -> '${green}'`)
    for (const hit of unguardedTrapDeletes(st)) add(`${top}['trap']`, hit)
  }
}

/** Unknown-as-green sites of the whole `scripts/` tree (the verdict primitive included: it must stay clean). */
export function scanUnknownTree(root: string): Map<string, string[]> {
  const out = new Map<string, string[]>()
  for (const rel of scriptFiles(root))
    scanUnknownFile(
      ts.createSourceFile(rel, readFileSync(join(root, rel), 'utf8'), ts.ScriptTarget.Latest, true),
      out,
    )
  return out
}

/** `x.mjs::top[marker]` -> kinds of one source text. */
export function scanUnknownSource(src: string, fileName = 'x.mjs'): Map<string, string[]> {
  const out = new Map<string, string[]>()
  scanUnknownFile(ts.createSourceFile(fileName, src, ts.ScriptTarget.Latest, true), out)
  return out
}
