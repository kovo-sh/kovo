/**
 * QA c60-d504e1fe8f / c60-2e65175823: a kernel counter-evidence veto never reads the fact graph's decoded
 * `responseJson` alone. An HTML page, a non-JSON body or a JSON body past the parse ceiling has no `responseJson`, so a
 * veto that walks only it sees "names nothing" and lifts on a body whose raw bytes disprove the finding. Vetoes read the
 * response through `bodyNamesId` / `responseBodyPlane` (`src/server/kernel/support/response-body-names.ts`): the raw
 * sealed text when undecoded, `unknown` (veto stays up) when cut, lossy or unsealed.
 *
 * Structural veto shapes flagged under `src/server/kernel/**`:
 *  - `nullish-true`: `<expr reading .responseJson> ?? true` (fail closed on walk exhaustion only);
 *  - `exhausted-as-present`: a function reading bounded-walk exhaustion as present (`=== 'exhausted' ||`, or
 *    `if (… === 'exhausted') return true`) over a walk rooted at a bare `.responseJson` argument, directly or through
 *    one module-local reader function;
 *  - `reject-guard`: a module / imported helper call (bare identifier callee; never a built-in type guard such as
 *    `Array.isArray`) taking a bare `.responseJson` argument with positive polarity in the condition of an `if` whose
 *    branch returns a call (a reject): the veto rejects when the JSON names something, so an undecoded body lifts;
 *  - `leaf-only-sighting` (QA c60-07392278a0): a function returning `<flag> || <walk>.kind !== 'complete'` (a sighting
 *    that fails closed only on walk exhaustion) over `walkJsonBounded(<x>.responseJson, leafVisitor(…))` whose
 *    `onEntry` never reads its key: it misses an HTML / non-JSON body, an id-keyed map and a path-shaped `href`.
 */
import ts from 'typescript-v6'
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'
import { unwrapExpression } from '../lib/ts-unwrap-expression.mts'

const ROOT = 'src/server/kernel'
const WALKS: ReadonlySet<string> = new Set([
  'walkJsonLeavesBounded',
  'collectJsonLeavesBounded',
  'walkJsonBounded',
])
const EXHAUSTED: ReadonlySet<string> = new Set(['exhausted', 'budget_exhausted'])
/**
 * Shrink-only debt (file -> exact call text) of `reject-guard` hits outside this flush's lease, each a follow-up
 * stream; a listed call no longer present is stale and must be removed.
 */
const SHRINK_ONLY_DEBT: Readonly<Record<string, readonly string[]>> = {}

const isResponseJson = (n: ts.Node): boolean =>
  ts.isPropertyAccessExpression(n) && n.name.text === 'responseJson'
function readsResponseJson(n: ts.Node): boolean {
  if (isResponseJson(n)) return true
  return ts.forEachChild(n, c => readsResponseJson(c) || undefined) === true
}
const calleeName = (c: ts.CallExpression): string | null =>
  ts.isIdentifier(c.expression) ? c.expression.text : null
/** The called name, bare or as a namespace member (`JW.leafVisitor`). */
const memberName = (c: ts.CallExpression): string | null =>
  ts.isPropertyAccessExpression(c.expression) ? c.expression.name.text : calleeName(c)
/** `<x>.kind !== 'complete'` (or `=== 'exhausted' / 'budget_exhausted'`): reads walk incompleteness as present. */
const isIncompleteCompare = (n: ts.Node): boolean =>
  isExhaustedCompare(n) ||
  (ts.isBinaryExpression(n) &&
    (n.operatorToken.kind === ts.SyntaxKind.ExclamationEqualsEqualsToken ||
      n.operatorToken.kind === ts.SyntaxKind.ExclamationEqualsToken) &&
    [n.left, n.right].some(s => ts.isStringLiteral(s) && s.text === 'complete'))
/** Whether identifier `name` is read anywhere under `n`. */
function readsIdentifier(n: ts.Node, name: string): boolean {
  if (ts.isIdentifier(n) && n.text === name) return true
  return ts.forEachChild(n, c => readsIdentifier(c, name) || undefined) === true
}
/**
 * `leafVisitor(…)` whose `onEntry` provably never reads its key: absent, or an inline function whose first parameter is
 * missing or never read (any other spelling, a named handler or a spread, is not provable and passes).
 */
function keyBlindLeafVisitor(n: ts.Node): boolean {
  const e = unwrapExpression(n as ts.Expression)
  if (!ts.isCallExpression(e) || memberName(e) !== 'leafVisitor') return false
  const opts = e.arguments[1]
  if (opts === undefined) return true
  if (!ts.isObjectLiteralExpression(opts)) return false
  let blind = true
  for (const p of opts.properties) {
    if (ts.isSpreadAssignment(p)) return false
    if (!p.name || !ts.isIdentifier(p.name) || p.name.text !== 'onEntry') continue
    const fn = ts.isPropertyAssignment(p) ? unwrapExpression(p.initializer) : p
    if (!ts.isArrowFunction(fn) && !ts.isFunctionExpression(fn) && !ts.isMethodDeclaration(fn))
      return false
    const key = fn.parameters[0]
    blind =
      key === undefined || (ts.isIdentifier(key.name) && !readsIdentifier(fn.body!, key.name.text))
  }
  return blind
}
const isExhaustedCompare = (n: ts.Node): boolean =>
  ts.isBinaryExpression(n) &&
  (n.operatorToken.kind === ts.SyntaxKind.EqualsEqualsEqualsToken ||
    n.operatorToken.kind === ts.SyntaxKind.EqualsEqualsToken) &&
  [n.left, n.right].some(s => ts.isStringLiteral(s) && EXHAUSTED.has(s.text))
function returnsTrue(s: ts.Statement): boolean {
  const r = ts.isBlock(s) && s.statements.length === 1 ? s.statements[0]! : s
  return ts.isReturnStatement(r) && r.expression?.kind === ts.SyntaxKind.TrueKeyword
}
function returnsCall(s: ts.Statement): boolean {
  const r = ts.isBlock(s) && s.statements.length === 1 ? s.statements[0]! : s
  return ts.isReturnStatement(r) && r.expression !== undefined && ts.isCallExpression(r.expression)
}
type FnNode = ts.FunctionLikeDeclaration
/** Each function-like body visited without descending into nested function-likes. */
function ownNodes(fn: FnNode, visit: (n: ts.Node) => void): void {
  const walk = (n: ts.Node): void => {
    if (n !== fn && ts.isFunctionLike(n)) return
    visit(n)
    ts.forEachChild(n, walk)
  }
  if (fn.body) walk(fn.body)
}
/** The binding name of a function-like (declaration name, or the `const x =` it initializes). */
function fnName(fn: FnNode): string | null {
  if (fn.name && ts.isIdentifier(fn.name)) return fn.name.text
  const p = fn.parent
  return ts.isVariableDeclaration(p) && ts.isIdentifier(p.name) ? p.name.text : null
}

function fileHits(
  sf: ts.SourceFile,
): { readonly line: number; readonly shape: string; readonly text: string }[] {
  const fns: FnNode[] = []
  const collect = (n: ts.Node): void => {
    if (ts.isFunctionLike(n) && (n as FnNode).body) fns.push(n as FnNode)
    ts.forEachChild(n, collect)
  }
  collect(sf)
  const isWalkOnJson = (c: ts.CallExpression): boolean => {
    const name = calleeName(c)
    return (
      name !== null && WALKS.has(name) && c.arguments.length > 0 && isResponseJson(c.arguments[0]!)
    )
  }
  const readers = new Set<string>()
  for (const fn of fns) {
    const name = fnName(fn)
    if (name === null) continue
    ownNodes(fn, n => void (ts.isCallExpression(n) && isWalkOnJson(n) && readers.add(name)))
  }
  const out: { line: number; shape: string; text: string }[] = []
  const at = (n: ts.Node, shape: string): void =>
    void out.push({
      line: sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1,
      shape,
      text: n.getText(sf),
    })
  for (const fn of fns) {
    let walk: ts.Node | null = null,
      failClosed = false
    ownNodes(fn, n => {
      if (ts.isCallExpression(n)) {
        const name = calleeName(n)
        if (isWalkOnJson(n) || (name !== null && readers.has(name) && fnName(fn) !== name))
          walk ??= n
      }
      if (ts.isIfStatement(n) && isExhaustedCompare(n.expression) && returnsTrue(n.thenStatement))
        failClosed = true
      if (
        ts.isBinaryExpression(n) &&
        n.operatorToken.kind === ts.SyntaxKind.BarBarToken &&
        (isExhaustedCompare(n.left) || isExhaustedCompare(n.right))
      )
        failClosed = true
    })
    if (walk !== null && failClosed) at(walk, 'exhausted-as-present')
    let blindWalk: ts.Node | null = null,
      sighting = false
    ownNodes(fn, n => {
      if (
        ts.isCallExpression(n) &&
        calleeName(n) === 'walkJsonBounded' &&
        isWalkOnJson(n) &&
        n.arguments[1] !== undefined &&
        keyBlindLeafVisitor(n.arguments[1])
      )
        blindWalk ??= n
      if (ts.isReturnStatement(n) && n.expression !== undefined) {
        const r = unwrapExpression(n.expression)
        if (
          ts.isBinaryExpression(r) &&
          r.operatorToken.kind === ts.SyntaxKind.BarBarToken &&
          (isIncompleteCompare(unwrapExpression(r.left)) ||
            isIncompleteCompare(unwrapExpression(r.right)))
        )
          sighting = true
      }
    })
    if (blindWalk !== null && sighting) at(blindWalk, 'leaf-only-sighting')
  }
  const positive = (expr: ts.Expression, negated: boolean): void => {
    const e = unwrapExpression(expr)
    if (ts.isPrefixUnaryExpression(e) && e.operator === ts.SyntaxKind.ExclamationToken)
      return positive(e.operand, !negated)
    if (
      ts.isBinaryExpression(e) &&
      (e.operatorToken.kind === ts.SyntaxKind.BarBarToken ||
        e.operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandToken)
    ) {
      positive(e.left, negated)
      positive(e.right, negated)
      return
    }
    if (
      !negated &&
      ts.isCallExpression(e) &&
      calleeName(e) !== null &&
      e.arguments.some(isResponseJson)
    )
      at(e, 'reject-guard')
  }
  const visit = (n: ts.Node): void => {
    if (
      ts.isBinaryExpression(n) &&
      n.operatorToken.kind === ts.SyntaxKind.QuestionQuestionToken &&
      n.right.kind === ts.SyntaxKind.TrueKeyword &&
      readsResponseJson(n.left)
    )
      at(n, 'nullish-true')
    if (ts.isIfStatement(n) && returnsCall(n.thenStatement)) positive(n.expression, false)
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return out
}

function check(ctx: RepoInvariantContext): string[] {
  const out: string[] = []
  const usedDebt = new Set<string>()
  for (const rel of ctx.files(ROOT)) {
    if (!rel.endsWith('.ts') || !ctx.read(rel).includes('responseJson')) continue
    const debt = SHRINK_ONLY_DEBT[rel] ?? []
    for (const h of fileHits(ctx.sourceFile(rel))) {
      if (h.shape === 'reject-guard' && debt.includes(h.text)) {
        usedDebt.add(`${rel}\u0000${h.text}`)
        continue
      }
      out.push(
        `${rel}:${h.line} ${h.shape}: counter-evidence reads \`responseJson\` alone (an HTML / oversized body ` +
          'reads as "names nothing"); read it through `bodyNamesId` / `responseBodyPlane` ' +
          '(src/server/kernel/support/response-body-names.ts) and lift only on `absent`',
      )
    }
  }
  for (const [rel, calls] of Object.entries(SHRINK_ONLY_DEBT))
    for (const c of calls)
      if (ctx.exists(rel) && !usedDebt.has(`${rel}\u0000${c}`))
        out.push(`stale SHRINK_ONLY_DEBT['${rel}'] entry \`${c}\`: no longer flagged, remove it`)
  return out
}

const CLEAN_ORACLE = [
  "import { bodyNamesId } from '../support/response-body-names.ts'",
  'const names = (v, f, s) => mentions(v, f, s) || bodyNamesId(v, f, s) !== "absent"',
  'const answersForeign = (v, f, foreign) => foreign.some(id => bodyNamesId(v, f, id, spells) !== "absent")',
  'function spells(root, id) {',
  '  let hit = false',
  '  const walk = walkJsonBounded(',
  '    root,',
  '    leafVisitor(x => void (hit ||= String(x) === id), { onEntry: k => ((hit ||= k === id) ? "halt" : "descend") }),',
  '  )',
  '  return hit ? "names" : walk.kind === "complete" ? "absent" : "unknown"',
  '}',
  'function whole(f) {',
  '  let open = false',
  '  const walk = walkJsonBounded(f.responseJson, leafVisitor(v => void (open ||= v !== ""), { onEntry: (_k, v) => "descend" }))',
  '  return open || walk.kind !== "complete" ? "partial" : "whole"',
  '}',
  'export function veto(v, f, copyId, rej) {',
  '  if (!namesRecord(f.responseJson, copyId)) return rej("binding_missing")',
  '  if (bodyNamesId(v, f, copyId) !== "absent") return rej("victim_side")',
  '  return null',
  '}',
  '',
].join('\n')
const VIOLATING_ORACLE = [
  'const names = (v, f, s) => mentions(v, f, s) || (leaves(f.responseJson)?.has(s) ?? true)',
  'export function veto(f, copyId, rej) {',
  '  if (side(f) && namesRecord(f.responseJson, copyId)) return rej("victim_side")',
  '  return null',
  '}',
  'const carries = (f, id) => walkJsonLeavesBounded(f.responseJson, l => String(l.value) === id)',
  'const mayCarry = (f, id) => {',
  '  const r = carries(f, id)',
  '  return r.kind === "exhausted" || r.value',
  '}',
  'function answersForeign(f, foreign) {',
  '  let hit = false',
  '  const walk = walkJsonBounded(',
  '    f.responseJson,',
  '    leafVisitor(v => void (hit ||= foreign.has(String(v))), { onEntry: () => (hit ? "halt" : "descend") }),',
  '  )',
  '  return hit || walk.kind !== "complete"',
  '}',
  '',
].join('\n')

export const invariant: RepoInvariant = {
  id: 'no-unparsed-body-as-empty-veto',
  description:
    'kernel counter-evidence vetoes never read an undecoded response body as "names nothing"',
  check,
  fixtures: {
    clean: { [`${ROOT}/oracles/veto.ts`]: CLEAN_ORACLE },
    violating: { [`${ROOT}/oracles/veto.ts`]: VIOLATING_ORACLE },
  },
}
