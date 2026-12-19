/**
 * Per-file scanners of `scripts/check-lossless-binding-firewall.ts`: rules 1-7 (`scanLossyBindingReads`), rule 9
 * (`scanRawJsonParse`), rule 10 (`scanSortedQueryPairs`) and rule 11 (`scanFoldedResponseJson`) over one parse.
 */
import ts from 'typescript-v6'
import { unwrapExpression } from './ts-unwrap-expression.mts'
import {
  enclosingFunctionName,
  hasFoldedHeaderProjection,
  isBarePathQueryFold,
  isHeaderEntries,
  isHeaderList,
  isNewOf,
  isObjectMethod,
  isRequestJsonRead,
  isSearchParams,
  isWireFirstFallback,
  iteratedSource,
  lastWinsSetRule,
  type LossyFinding,
  type LossyRule,
  nameOf,
  receiverClass,
  resolveConst,
  scanHeaderWrites,
} from './lossless-binding-ast.ts'

/** Reviewed JSON decode leaves (rule 9): the only scanned files that may reference `JSON.parse`. */
const RAW_JSON_PARSE_EXEMPT: ReadonlySet<string> = new Set([
  'src/server/kernel/support/json-leaves.ts',
  'src/server/core/json/wire-json.ts',
])

/** One parse per file feeds rules 1-7, 9, 10 and 11 and the rule-8 prefilter. */
export const parseTs = (rel: string, text: string): ts.SourceFile =>
  ts.createSourceFile(rel, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)

/** Lossy last-wins binding reads of one source file. */
export function scanLossyBindingReads(
  rel: string,
  source: string | ts.SourceFile,
  accessors: readonly string[] = [],
): LossyFinding[] {
  const sf = typeof source === 'string' ? parseTs(rel, source) : source
  const out: LossyFinding[] = []
  const push = (node: ts.Node, rule: LossyRule): void => {
    out.push({
      file: rel,
      line: sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1,
      rule,
    })
  }
  const headerFold = (at: ts.Node): void => push(at, 'case-folded-header-map')
  const visit = (node: ts.Node): void => {
    if (ts.isForOfStatement(node) && ts.isVariableDeclarationList(node.initializer)) {
      const binding = node.initializer.declarations[0]?.name
      if (binding && ts.isArrayBindingPattern(binding) && isHeaderEntries(node.expression))
        scanHeaderWrites(node.statement, binding, true, headerFold)
    } else if (ts.isNewExpression(node) && isNewOf(node, 'Map')) {
      const entries = node.arguments?.[0]
      if (entries && hasFoldedHeaderProjection(entries)) headerFold(node)
    }
    if (isRequestJsonRead(node)) {
      const fn = enclosingFunctionName(node)
      if (!isWireFirstFallback(node) && !(fn !== null && accessors.includes(fn)))
        push(node, 'request-json-read')
    } else if (ts.isCallExpression(node)) {
      const [arg] = node.arguments
      const callee = node.expression
      if (arg && isObjectMethod(callee, ['fromEntries'])) {
        const src = iteratedSource(arg)
        if (hasFoldedHeaderProjection(arg)) headerFold(node)
        else if (isSearchParams(src)) push(node, 'folded-query-entries')
        else if (isHeaderList(src)) push(node, 'folded-header-entries')
      } else if (
        arg &&
        ts.isPropertyAccessExpression(callee) &&
        (ts.isArrowFunction(arg) || ts.isFunctionExpression(arg)) &&
        (callee.name.text === 'forEach' || callee.name.text === 'reduce')
      ) {
        const binding = arg.parameters[callee.name.text === 'forEach' ? 0 : 1]?.name
        if (binding && ts.isArrayBindingPattern(binding) && isHeaderEntries(callee.expression))
          scanHeaderWrites(arg.body, binding, false, headerFold)
      } else if (arg && isObjectMethod(callee, ['entries', 'values'])) {
        if (ts.isPropertyAccessExpression(arg) && arg.name.text === 'query')
          push(node, 'folded-query-record')
      } else if (
        ts.isPropertyAccessExpression(callee) &&
        callee.name.text === 'get' &&
        isSearchParams(callee.expression)
      )
        push(node, 'single-query-get')
      else if (isBarePathQueryFold(node)) push(node, 'folded-query-record')
      else {
        const rule = lastWinsSetRule(node)
        if (rule) push(node, rule)
      }
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return out
}

/** `JSON` itself: bare, `globalThis.JSON`, or a const alias of either (a shadowed `JSON` over-counts: fail closed). */
const isJsonNamespace = (expr: ts.Expression): boolean => nameOf(resolveConst(expr)) === 'JSON'

/** A `parse` member key: a property name, or an element / computed key resolving to a `parse` string literal. */
function isParseKey(key: ts.Node): boolean {
  if (ts.isIdentifier(key) && !ts.isElementAccessExpression(key.parent)) return key.text === 'parse'
  const e = ts.isComputedPropertyName(key)
    ? resolveConst(key.expression)
    : ts.isExpression(key)
      ? resolveConst(key)
      : key
  return ts.isStringLiteralLike(e) && e.text === 'parse'
}

/** Rule 9: every reference to `JSON.parse` (called, aliased, passed or destructured) of one source file. */
export function scanRawJsonParse(rel: string, source: string | ts.SourceFile): LossyFinding[] {
  if (RAW_JSON_PARSE_EXEMPT.has(rel)) return []
  const sf = typeof source === 'string' ? parseTs(rel, source) : source
  const out: LossyFinding[] = []
  const visit = (node: ts.Node): void => {
    const ref =
      ts.isPropertyAccessExpression(node) || ts.isElementAccessExpression(node)
        ? isParseKey(ts.isPropertyAccessExpression(node) ? node.name : node.argumentExpression) &&
          isJsonNamespace(node.expression)
        : ts.isBindingElement(node) &&
          ts.isObjectBindingPattern(node.parent) &&
          ts.isVariableDeclaration(node.parent.parent) &&
          node.parent.parent.initializer !== undefined &&
          isParseKey(node.propertyName ?? node.name) &&
          isJsonNamespace(node.parent.parent.initializer)
    if (ref) {
      const line = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1
      out.push({ file: rel, line, rule: 'raw-json-parse' })
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return out
}

/** Rule 10: `expr` derives from URL search params (spread, `Array.from`, or any method chain over them). */
function derivesFromSearchParams(expr: ts.Expression, depth = 0): boolean {
  const e = resolveConst(expr)
  if (isSearchParams(e) || receiverClass(e) === 'URLSearchParams') return true
  if (depth >= 8) return false
  if (ts.isArrayLiteralExpression(e))
    return e.elements.some(
      el => ts.isSpreadElement(el) && derivesFromSearchParams(el.expression, depth + 1),
    )
  if (!ts.isCallExpression(e)) return false
  const callee = unwrapExpression(e.expression)
  if (!ts.isPropertyAccessExpression(callee)) return false
  const [first] = e.arguments
  if (nameOf(callee.expression) === 'Array' && callee.name.text === 'from')
    return first !== undefined && derivesFromSearchParams(first, depth + 1)
  return derivesFromSearchParams(callee.expression, depth + 1)
}

/** Rule 10: every sort (`.sort` / `.toSorted`, also `['sort']`) of raw URL search-param pairs in one source file. */
export function scanSortedQueryPairs(rel: string, sf: ts.SourceFile): LossyFinding[] {
  const out: LossyFinding[] = []
  const visit = (node: ts.Node): void => {
    if (ts.isCallExpression(node)) {
      const callee = unwrapExpression(node.expression)
      const key = ts.isPropertyAccessExpression(callee)
        ? callee.name.text
        : ts.isElementAccessExpression(callee) && ts.isStringLiteralLike(callee.argumentExpression)
          ? callee.argumentExpression.text
          : null
      if (
        (key === 'sort' || key === 'toSorted') &&
        (ts.isPropertyAccessExpression(callee) || ts.isElementAccessExpression(callee)) &&
        derivesFromSearchParams(callee.expression)
      ) {
        const line = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1
        out.push({ file: rel, line, rule: 'sorted-query-pairs' })
      }
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return out
}

/** Rule 11 scope: the confirmation kernel trees. */
const KERNEL_TREES: readonly string[] = ['src/server/kernel/', 'src/server/proof-kernel/']
/** Rule 11 duplicate-key plane readers: a call / property of one of these names, or the contradiction literal. */
const DUP_KEY_GUARDS: ReadonlySet<string> = new Set([
  'walkPayload',
  'repeatsJsonKey',
  'resUnwalkable',
])
const isFunctionLike = (n: ts.Node): n is ts.SignatureDeclaration =>
  ts.isFunctionDeclaration(n) ||
  ts.isMethodDeclaration(n) ||
  ts.isArrowFunction(n) ||
  ts.isFunctionExpression(n)
/** `node`'s subtree names a duplicate-key plane reader. */
function consultsDupKeyPlane(node: ts.Node): boolean {
  let hit = false
  const visit = (n: ts.Node): void => {
    if (hit) return
    if (
      (ts.isIdentifier(n) && DUP_KEY_GUARDS.has(n.text)) ||
      (ts.isStringLiteralLike(n) && n.text === 'json_duplicate_key')
    )
      hit = true
    else ts.forEachChild(n, visit)
  }
  visit(node)
  return hit
}
/** Some function enclosing `node` (up to its named declaration) consults the duplicate-key plane. */
function guardedByDupKeyPlane(node: ts.Node): boolean {
  for (let n: ts.Node | undefined = node.parent; n; n = n.parent) {
    if (!isFunctionLike(n)) continue
    if (consultsDupKeyPlane(n)) return true
    if (ts.isFunctionDeclaration(n) || ts.isMethodDeclaration(n)) return false
  }
  return false
}
/** Rule 11: unguarded response-plane JSON folds (`x.responseJson(ref)` calls, `.resJson` reads) in one kernel file. */
export function scanFoldedResponseJson(rel: string, sf: ts.SourceFile): LossyFinding[] {
  if (!KERNEL_TREES.some(t => rel.startsWith(t))) return []
  const out: LossyFinding[] = []
  const visit = (node: ts.Node): void => {
    const read =
      (ts.isCallExpression(node) &&
        ts.isPropertyAccessExpression(node.expression) &&
        node.expression.name.text === 'responseJson' &&
        node.arguments.length === 1) ||
      (ts.isPropertyAccessExpression(node) && node.name.text === 'resJson')
    if (read && !guardedByDupKeyPlane(node)) {
      const line = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1
      out.push({ file: rel, line, rule: 'folded-response-json' })
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return out
}
