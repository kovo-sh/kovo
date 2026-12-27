/**
 * The query-reading scan of `scripts/check-kernel-identity-primitives.ts` (which documents the bans and judges the
 * sites): first-wins `URLSearchParams#get` reads, lossy case-folded query maps and local query-pair parsers in one
 * source file, plus the exact legacy pins each bucket is judged against. Pure: text in, sites out.
 */
import ts from 'typescript-v6'
import { unwrapExpression } from './ts-unwrap-expression.mts'

/** A raw `URLSearchParams#get` read: one repeated query key folded to its first value. */
export interface FirstWinsQueryRead {
  readonly file: string
  readonly line: number
  readonly detail: string
}

/**
 * Exact per-file pins for legacy first-wins query reads outside every credit-side identity binding (shrink-only; edit
 * by hand only to lower or delete). Every other kernel file is held at zero.
 */
export const FIRST_WINS_QUERY_READ_LEGACY: Readonly<Record<string, number>> = {
  // decodePair: decodes one `&`-split plain pair's value (a single key by construction), never a repeated-key read.
  'src/server/kernel/support/resource-identity.ts': 1,
}

/** QA-A306F7B55: exact per-file pins for legacy `lossyQueryMap` sites (shrink-only, like the first-wins pins). */
export const LOSSY_QUERY_MAP_LEGACY: Readonly<Record<string, number>> = {}

/** QA-61AB3307A: exact per-file pins for legacy `localQueryParser` sites (shrink-only, like the first-wins pins). */
export const LOCAL_QUERY_PARSER_LEGACY: Readonly<Record<string, number>> = {
  // fields/valuesByPath: a form-shaped string body's field observation map (last value wins per path).
  'src/server/kernel/invariants/oracle-invariants-3.ts': 1,
}
/** The one lossless query codec (`DecodedParamPlane` + its kernel reading): the only home of query-pair parsing. */
const QUERY_CODEC_OWNERS: ReadonlySet<string> = new Set([
  'src/server/core/http/decoded-param-plane.ts',
  'src/server/kernel/support/decoded-request-plane.ts',
])
const RETIRED_QUERY_PARSER = /^(?:parseQueryMap|canonicalQueryPairs)$/

const unwrap = unwrapExpression

/** `new URLSearchParams(..)` or `<x>.searchParams`: an expression that is surely a `URLSearchParams`. */
function isSearchParamsSource(e: ts.Expression): boolean {
  const x = unwrap(e)
  return (
    (ts.isNewExpression(x) &&
      ts.isIdentifier(x.expression) &&
      x.expression.text === 'URLSearchParams') ||
    (ts.isPropertyAccessExpression(x) && x.name.text === 'searchParams')
  )
}

const isSearchParamsType = (t: ts.TypeNode | undefined): boolean =>
  !!t &&
  ts.isTypeReferenceNode(t) &&
  ts.isIdentifier(t.typeName) &&
  t.typeName.text === 'URLSearchParams'

/** `<x>.split('&')`: raw query (or form) pairs split by hand. */
function isAmpSplit(x: ts.Expression): boolean {
  const sep = methodCall(x, /^split$/) ? x.arguments[0] : undefined
  return sep !== undefined && ts.isStringLiteralLike(sep) && sep.text === '&'
}

/** `e` reads (a chain over) a `URLSearchParams`: a source or bound name, `[...x]`, `Array.from(x)`, `x.m(..)`, `x.p`; with
 * `amp`, a `.split('&')` chain counts as a source too. */
function overParams(e: ts.Expression, bound: ReadonlySet<string>, amp = false): boolean {
  const x = unwrap(e)
  if (
    isSearchParamsSource(x) ||
    (ts.isIdentifier(x) && bound.has(x.text)) ||
    (amp && isAmpSplit(x))
  )
    return true
  if (ts.isArrayLiteralExpression(x))
    return x.elements.some(el => ts.isSpreadElement(el) && overParams(el.expression, bound, amp))
  const callee = ts.isCallExpression(x) ? x.expression : x
  return (
    ts.isPropertyAccessExpression(callee) &&
    (overParams(callee.expression, bound, amp) ||
      (ts.isCallExpression(x) && x.arguments.some(a => overParams(a, bound, amp))))
  )
}
/** `n` (or a descendant) satisfies `hit`. */
const anyNode = (n: ts.Node, hit: (c: ts.Node) => boolean): boolean =>
  hit(n) || ts.forEachChild(n, c => anyNode(c, hit) || undefined) === true
type MethodCall = ts.CallExpression & { expression: ts.PropertyAccessExpression }
const methodCall = (n: ts.Node, re: RegExp): n is MethodCall =>
  ts.isCallExpression(n) &&
  ts.isPropertyAccessExpression(n.expression) &&
  re.test(n.expression.name.text)
const CASE_FOLD = /^to(?:Locale)?(?:Lower|Upper)Case$/

/** A loop body storing into a case-folded key (`out[k.toLowerCase()] = v`, `m.set(lk, v)`) it never tests first
 * (`.has(key)` / `Object.hasOwn(.., key)`: a duplicate-rejecting map is not lossy). */
function storesFoldedKey(body: ts.Node): boolean {
  const named = new Set<string>()
  anyNode(body, n => {
    if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && n.initializer)
      if (anyNode(n.initializer, c => methodCall(c, CASE_FOLD))) named.add(n.name.text)
    return false
  })
  const key = (e: ts.Expression | undefined): boolean =>
    !!e && anyNode(e, c => methodCall(c, CASE_FOLD) || (ts.isIdentifier(c) && named.has(c.text)))
  const stored = anyNode(
    body,
    n =>
      (ts.isBinaryExpression(n) &&
        n.operatorToken.kind === ts.SyntaxKind.EqualsToken &&
        ts.isElementAccessExpression(n.left) &&
        key(n.left.argumentExpression)) ||
      (methodCall(n, /^set$/) && key(n.arguments[0])),
  )
  return stored && !anyNode(body, n => methodCall(n, /^(?:has|hasOwn)$/) && n.arguments.some(key))
}

/** QA-61AB3307A: a loop body storing by a computed key (`o[k] = v`, `m.set(k, v)`) it neither tests nor accumulates. */
const storesKeyLossily = (body: ts.Node): boolean =>
  anyNode(
    body,
    n =>
      (ts.isBinaryExpression(n) &&
        n.operatorToken.kind === ts.SyntaxKind.EqualsToken &&
        ts.isElementAccessExpression(n.left) &&
        !ts.isLiteralExpression(n.left.argumentExpression)) ||
      (methodCall(n, /^set$/) && n.arguments.length === 2),
  ) &&
  !anyNode(
    body,
    n =>
      methodCall(n, /^(?:has|hasOwn|get)$/) ||
      (ts.isBinaryExpression(n) && n.operatorToken.kind === ts.SyntaxKind.InKeyword),
  )

/** `n` declares a retired parser name or folds raw query pairs into a keyed object (QA-61AB3307A). */
function localQueryParser(n: ts.Node, bound: ReadonlySet<string>): string | null {
  const name = ts.isFunctionDeclaration(n) || ts.isVariableDeclaration(n) ? n.name : undefined
  if (name && ts.isIdentifier(name) && RETIRED_QUERY_PARSER.test(name.text))
    return `retired local query parser ${name.text}`
  const folded =
    (methodCall(n, /^fromEntries$/) &&
      ts.isIdentifier(n.expression.expression) &&
      n.expression.expression.text === 'Object') ||
    (ts.isNewExpression(n) && ts.isIdentifier(n.expression) && n.expression.text === 'Map')
  const arg = folded ? (n as ts.CallExpression | ts.NewExpression).arguments?.[0] : undefined
  if (arg && overParams(arg, bound, true)) return 'raw query pairs folded into a keyed object'
  if (
    ts.isForOfStatement(n) &&
    overParams(n.expression, bound, true) &&
    storesKeyLossily(n.statement)
  )
    return 'raw query pairs stored by key (last value wins)'
  return null
}

/**
 * Raw first-wins `URLSearchParams#get` reads (`reads`), QA-A306F7B55 `lossyQueryMap` sites (`maps`) and QA-61AB3307A
 * `localQueryParser` sites (`parsers`; never in a codec owner, never double-counted as a map) of one source file
 * (syntax only; local bindings by name).
 */
export function querySites(file: string, text: string): Record<QueryBucket, FirstWinsQueryRead[]> {
  const sf = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
  const bound = new Set<string>()
  const bind = (n: ts.Node): void => {
    if (
      (ts.isVariableDeclaration(n) || ts.isParameter(n)) &&
      ts.isIdentifier(n.name) &&
      (isSearchParamsType(n.type) ||
        (n.initializer !== undefined &&
          (isSearchParamsSource(n.initializer) || isAmpSplit(unwrap(n.initializer)))))
    )
      bound.add(n.name.text)
    ts.forEachChild(n, bind)
  }
  bind(sf)
  const out: Record<QueryBucket, FirstWinsQueryRead[]> = { reads: [], maps: [], parsers: [] }
  const push = (to: QueryBucket, n: ts.Node, detail: string): void => {
    out[to].push({ file, line: sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1, detail })
  }
  anyNode(sf, n => {
    if (ts.isCallExpression(n)) {
      const callee = unwrap(n.expression)
      const [recv, name] = ts.isPropertyAccessExpression(callee)
        ? [callee.expression, callee.name.text]
        : ts.isElementAccessExpression(callee) && ts.isStringLiteralLike(callee.argumentExpression)
          ? [callee.expression, callee.argumentExpression.text]
          : [null, null]
      const r = recv && unwrap(recv)
      if (
        r &&
        name === 'get' &&
        (isSearchParamsSource(r) || (ts.isIdentifier(r) && bound.has(r.text)))
      )
        push('reads', n, `first-wins query read ${r.getText(sf)}.get(..)`)
    }
    const map =
      ts.isForOfStatement(n) && overParams(n.expression, bound) && storesFoldedKey(n.statement)
    if (map) push('maps', n, 'last-wins case-folded query map')
    const parser = map || QUERY_CODEC_OWNERS.has(file) ? null : localQueryParser(n, bound)
    if (parser) push('parsers', n, parser)
    return false
  })
  return out
}

/** Every raw first-wins `URLSearchParams#get` read in one source file (syntax only; local bindings by name). */
export const findFirstWinsQueryReads = (file: string, text: string): FirstWinsQueryRead[] =>
  querySites(file, text).reads

type QueryBucket = 'reads' | 'maps' | 'parsers'
