/**
 * Rules 13-15 of `scripts/check-lossless-binding-firewall.ts` (QA lossy-identity-keys, `c60-53a02e2513` /
 * `c60-cb8f06550f`): inside the confirmation kernel and the protocol codecs, an identity or equality key built from a
 * DECODED view of the wire silently folds two wire-distinct values into one key. Flags:
 *   - `parsed-number-identity` (rule 13): a number-narrowed value (`typeof x === 'number'`, the walk of a `JSON.parse`
 *     reading) stringified (`String(x)`, `` `${x}` ``, `x.toString()`) with no `Number.isSafeInteger(x)` check in the
 *     narrowed branch: `12345678901234567890123` reads `1.2345678901234568e+22`, so the wire spelling never matches.
 *     Read the wire spelling instead (`spelledJsonReading` / `exactNumerals`, `src/server/core/json/wire-json.ts`);
 *   - `unencoded-query-rejoin` (rule 14): decoded query pairs re-joined as `` `${k}=${v}` `` with a part that is not
 *     `encodeURIComponent(...)`: `?id=7%26scope%3Dorg` (one pair) re-joins into `?id=7&scope=org` (two pairs);
 *   - `unescaped-decoded-join` (rule 15): a capture / element of a `RegExp#exec`, `String#match` or `JSON.parse`
 *     result spliced bare into a template with a delimiter or another part after it: `/a:b` + `c` and `/a` + `b:c`
 *     both read `/a:b:c`. Escape (or length-prefix) every non-terminal part through any call before the join.
 * Each value is followed through locals, callbacks and containers (`lossless-binding-identity-dataflow.ts`), which also
 * adds `decoded-json-identity` (a decoded JSON value stringified into an identity key or equality without the wire
 * numerals) and `unguarded-json-quantity` (an `asJson` quantity operand without `repeatsJsonKey` or the sealed reading).
 * Pure TS-AST (`typescript-v6` parse shared with the firewall), no type checker, no source-text regexes.
 */
import ts from 'typescript-v6'
import { isTransparentExpressionWrapper, unwrapExpression } from './ts-unwrap-expression.mts'
import {
  callFlowsToIdentitySink,
  type DataflowRule,
  readsDecodedQueryPart,
  scanIdentityDataflow,
} from './lossless-binding-identity-dataflow.ts'

/**
 * Kernel-exchange builders (QA lossy-identity-keys §4): every host adapter that shapes a kernel exchange or identity
 * (`src/server/verify/**`, `src/server/boundary/**`) is walked for rules 13-15 even outside the firewall's rule 1-12
 * scope, so a parsed fold handed to the kernel is ratcheted like one built inside it.
 */
export const IDENTITY_KEY_ADAPTER_DIRS: readonly string[] = [
  'src/server/verify',
  'src/server/boundary',
]
/** Rules 13-15 scope: the confirmation kernel trees, the protocol codecs and the kernel-exchange builders. */
const IDENTITY_KEY_TREES: readonly string[] = [
  'src/server/kernel/',
  'src/server/proof-kernel/',
  'src/server/protocol/',
  ...IDENTITY_KEY_ADAPTER_DIRS.map(d => `${d}/`),
]
/** Own shrink-only baseline (a missing file reads as empty: every finding fails). */
export const LOSSY_IDENTITY_KEYS_PENDING_FILE =
  'scripts/lossless-binding-identity-keys-pending.json'
export const LOSSY_IDENTITY_KEYS_DESCRIPTION =
  'Shrink-only per-file ratchet of lossy identity keys (rules 13-15, QA lossy-identity-keys): a number-narrowed ' +
  'value stringified without a safe-integer check, decoded query pairs re-joined without encodeURIComponent, or a ' +
  'regex / JSON.parse part joined bare beside a delimiter folds wire-distinct values into one key; the dataflow ' +
  'half follows the value through locals, callbacks and containers (decoded-json-identity, unguarded-json-quantity). ' +
  'Read wire spellings (spelledJsonReading / exactNumerals), guard quantities with repeatsJsonKey, encode or escape ' +
  'every part, and prune with --write-pending.'

export type IdentityKeyRule =
  | 'parsed-number-identity'
  | 'unencoded-query-rejoin'
  | 'unescaped-decoded-join'
  | DataflowRule

export interface IdentityKeyHit {
  readonly file: string
  readonly line: number
  readonly rule: IdentityKeyRule
}

const unwrap = unwrapExpression
const isFallbackOp = (k: ts.SyntaxKind): boolean =>
  k === ts.SyntaxKind.QuestionQuestionToken ||
  k === ts.SyntaxKind.BarBarToken ||
  k === ts.SyntaxKind.AmpersandAmpersandToken
/** Collection writes / probes that make a stringified value an identity-set member or key. */
const KEY_SINKS: ReadonlySet<string> = new Set(['add', 'push', 'set', 'has', 'includes', 'indexOf'])
const isEq = (k: ts.SyntaxKind): boolean =>
  k === ts.SyntaxKind.EqualsEqualsEqualsToken || k === ts.SyntaxKind.EqualsEqualsToken

/** `typeof <name> === 'number'` (either operand order). */
function isNumberTypeof(e: ts.Expression, name: string): boolean {
  const x = unwrap(e)
  if (!ts.isBinaryExpression(x) || !isEq(x.operatorToken.kind)) return false
  const [l, r] = [unwrap(x.left), unwrap(x.right)]
  const probe = (t: ts.Expression, lit: ts.Expression): boolean =>
    ts.isTypeOfExpression(t) &&
    ts.isIdentifier(unwrap(t.expression)) &&
    (unwrap(t.expression) as ts.Identifier).text === name &&
    ts.isStringLiteralLike(lit) &&
    lit.text === 'number'
  return probe(l, r) || probe(r, l)
}

/** The condition admits `<name>` as a number: a `typeof` test, or one under `||` / `&&`. */
function conditionNarrowsNumber(cond: ts.Expression, name: string): boolean {
  const x = unwrap(cond)
  if (isNumberTypeof(x, name)) return true
  if (
    ts.isBinaryExpression(x) &&
    (x.operatorToken.kind === ts.SyntaxKind.BarBarToken ||
      x.operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandToken)
  )
    return conditionNarrowsNumber(x.left, name) || conditionNarrowsNumber(x.right, name)
  return false
}

/** `Number.isSafeInteger(<name>)` anywhere below `node`. */
function checksSafeInteger(node: ts.Node, name: string): boolean {
  let found = false
  const visit = (n: ts.Node): void => {
    if (found) return
    if (
      ts.isCallExpression(n) &&
      ts.isPropertyAccessExpression(n.expression) &&
      ts.isIdentifier(n.expression.expression) &&
      n.expression.expression.text === 'Number' &&
      n.expression.name.text === 'isSafeInteger' &&
      n.arguments.some(
        a => ts.isIdentifier(unwrap(a)) && (unwrap(a) as ts.Identifier).text === name,
      )
    )
      found = true
    else ts.forEachChild(n, visit)
  }
  visit(node)
  return found
}

/** The branch of the nearest ancestor guard that narrows `<name>` to a number, or `null`. */
function numberGuardBranch(node: ts.Node, name: string): ts.Node | null {
  let child: ts.Node = node
  for (let p = node.parent; p !== undefined; child = p, p = p.parent) {
    if (ts.isFunctionLike(p)) return null
    if (
      ts.isIfStatement(p) &&
      p.thenStatement === child &&
      conditionNarrowsNumber(p.expression, name)
    )
      return p.thenStatement
    if (
      ts.isConditionalExpression(p) &&
      p.whenTrue === child &&
      conditionNarrowsNumber(p.condition, name)
    )
      return p.whenTrue
    if (
      ts.isBinaryExpression(p) &&
      p.operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandToken &&
      p.right === child &&
      conditionNarrowsNumber(p.left, name)
    )
      return p.right
  }
  return null
}

/** Calls of a {@link KEY_SINKS} method taking `name` (a local) as an argument, below `scope`. */
function sinksLocal(scope: ts.Node, name: string): boolean {
  const visit = (n: ts.Node): boolean =>
    (ts.isCallExpression(n) &&
      ts.isPropertyAccessExpression(n.expression) &&
      KEY_SINKS.has(n.expression.name.text) &&
      n.arguments.some(
        a => ts.isIdentifier(unwrap(a)) && (unwrap(a) as ts.Identifier).text === name,
      )) ||
    ts.forEachChild(n, visit) === true
  return visit(scope)
}

/**
 * The stringified value `n` becomes an identity-set member or key inside `branch`: through argument / template / operand
 * positions it reaches a {@link KEY_SINKS} call argument, a computed key, or a local the branch then hands to one.
 */
function reachesKeySink(n: ts.Node, branch: ts.Node): boolean {
  let child: ts.Node = n
  for (let p = n.parent; p !== undefined && child !== branch; child = p, p = p.parent) {
    if (ts.isCallExpression(p) && p.arguments.includes(child as ts.Expression)) {
      const callee = unwrap(p.expression)
      if (ts.isPropertyAccessExpression(callee) && KEY_SINKS.has(callee.name.text)) return true
      // One hop: a same-file function / a caller-bound callback whose parameter sinks the value.
      if (callFlowsToIdentitySink(p, p.arguments.indexOf(child as ts.Expression))) return true
      continue
    }
    if (ts.isElementAccessExpression(p) && p.argumentExpression === child) return true
    if (ts.isComputedPropertyName(p)) return true
    if (ts.isBinaryExpression(p) && isEq(p.operatorToken.kind)) return true
    if (ts.isVariableDeclaration(p) && p.initializer === child)
      return ts.isIdentifier(p.name) && sinksLocal(branch, p.name.text)
    if (
      isTransparentExpressionWrapper(p) ||
      ts.isTemplateSpan(p) ||
      ts.isTemplateExpression(p) ||
      ts.isBinaryExpression(p) ||
      ts.isConditionalExpression(p)
    )
      continue
    return false
  }
  return false
}

/** The identifier `x` stringified by `String(x)` / `x.toString()` (`null` otherwise; template spans are separate). */
function stringifiedName(n: ts.Node): string | null {
  if (!ts.isCallExpression(n)) return null
  const callee = unwrap(n.expression)
  if (ts.isIdentifier(callee) && callee.text === 'String' && n.arguments.length === 1) {
    const a = unwrap(n.arguments[0]!)
    return ts.isIdentifier(a) ? a.text : null
  }
  if (
    ts.isPropertyAccessExpression(callee) &&
    callee.name.text === 'toString' &&
    n.arguments.length === 0
  ) {
    const r = unwrap(callee.expression)
    return ts.isIdentifier(r) ? r.text : null
  }
  return null
}

const isEncodeCall = (e: ts.Expression): boolean => {
  const x = unwrap(e)
  return (
    ts.isCallExpression(x) &&
    ts.isIdentifier(x.expression) &&
    x.expression.text === 'encodeURIComponent'
  )
}

/** `x.searchParams` or `new URLSearchParams(...)` anywhere below `e` (the decoded query-pair source). */
function readsSearchParams(e: ts.Node): boolean {
  if (ts.isPropertyAccessExpression(e) && e.name.text === 'searchParams') return true
  if (
    ts.isNewExpression(e) &&
    ts.isIdentifier(e.expression) &&
    e.expression.text === 'URLSearchParams'
  )
    return true
  return ts.forEachChild(e, readsSearchParams) === true
}

/** `t` runs per decoded query pair: inside a callback over search params, or a `for ... of` over them. */
function perSearchParamPair(t: ts.Node): boolean {
  let child: ts.Node = t
  for (let p = t.parent; p !== undefined; child = p, p = p.parent) {
    if (ts.isForOfStatement(p) && p.statement === child && readsSearchParams(p.expression))
      return true
    if (
      ts.isFunctionLike(child) &&
      ts.isCallExpression(p) &&
      p.arguments.includes(child as ts.Expression) &&
      readsSearchParams(p.expression)
    )
      return true
  }
  return false
}

/**
 * `` `${k}=${v}` `` per decoded query pair: a literal run ending in `=` sits between two bare (unencoded) parts, inside a
 * callback over search params or with a part derived from a decode through any local / container / callback.
 */
function isUnencodedPairJoin(t: ts.TemplateExpression): boolean {
  const perPair = perSearchParamPair(t)
  return t.templateSpans.some((span, i) => {
    const next = t.templateSpans[i + 1]
    return (
      next !== undefined &&
      span.literal.text.endsWith('=') &&
      !(isEncodeCall(span.expression) && isEncodeCall(next.expression)) &&
      (perPair ||
        readsDecodedQueryPart(t, span.expression) ||
        readsDecodedQueryPart(t, next.expression))
    )
  })
}

/** Locals bound (initializer or assignment) to a `RegExp#exec`, `String#match` or `JSON.parse` result. */
function decodedBindings(fn: ts.Node): Set<string> {
  const out = new Set<string>()
  const isDecodeCall = (e: ts.Expression | undefined): boolean => {
    const x = e === undefined ? undefined : unwrap(e)
    if (x !== undefined && ts.isConditionalExpression(x))
      return isDecodeCall(x.whenTrue) || isDecodeCall(x.whenFalse)
    if (x !== undefined && ts.isBinaryExpression(x) && isFallbackOp(x.operatorToken.kind))
      return isDecodeCall(x.left) || isDecodeCall(x.right)
    if (x === undefined || !ts.isCallExpression(x) || !ts.isPropertyAccessExpression(x.expression))
      return false
    const m = x.expression.name.text
    const recv = unwrap(x.expression.expression)
    return (
      m === 'exec' ||
      m === 'match' ||
      (m === 'parse' && ts.isIdentifier(recv) && recv.text === 'JSON')
    )
  }
  const visit = (n: ts.Node): void => {
    if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && isDecodeCall(n.initializer))
      out.add(n.name.text)
    if (
      ts.isBinaryExpression(n) &&
      n.operatorToken.kind === ts.SyntaxKind.EqualsToken &&
      ts.isIdentifier(n.left) &&
      isDecodeCall(n.right)
    )
      out.add(n.left.text)
    ts.forEachChild(n, visit)
  }
  visit(fn)
  return out
}

/** `m[1]` / `arr[0]` over a decoded binding (a bare part, never one passed through a call first). */
function isBareDecodedPart(e: ts.Expression, decoded: ReadonlySet<string>): boolean {
  const x = unwrap(e)
  if (!ts.isElementAccessExpression(x)) return false
  const recv = unwrap(x.expression)
  return ts.isIdentifier(recv) && decoded.has(recv.text)
}

/**
 * A bare decoded part something follows (a delimiter literal or another part): its own spelling may hold the delimiter,
 * so the split point is ambiguous. The terminal part (last span, empty tail) is delimited by the escaped prefix.
 */
function isUnescapedDecodedJoin(t: ts.TemplateExpression, decoded: ReadonlySet<string>): boolean {
  const last = t.templateSpans.length - 1
  return t.templateSpans.some(
    (span, i) =>
      isBareDecodedPart(span.expression, decoded) && (i < last || span.literal.text !== ''),
  )
}

/** Rules 13-15 hits of one parsed file (`[]` outside the kernel / protocol / adapter trees). */
export function scanLossyIdentityKeys(rel: string, sf: ts.SourceFile): IdentityKeyHit[] {
  if (!IDENTITY_KEY_TREES.some(t => rel.startsWith(t))) return []
  const out: IdentityKeyHit[] = []
  const hit = (node: ts.Node, rule: IdentityKeyRule): void => {
    out.push({
      file: rel,
      line: sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1,
      rule,
    })
  }
  const lossyNumber = (n: ts.Node, name: string): boolean => {
    const branch = numberGuardBranch(n, name)
    return branch !== null && !checksSafeInteger(branch, name) && reachesKeySink(n, branch)
  }
  const decodedOf = new Map<ts.Node, Set<string>>()
  const decodedIn = (n: ts.Node): ReadonlySet<string> => {
    let fn: ts.Node = n
    while (fn.parent !== undefined && !ts.isFunctionLike(fn)) fn = fn.parent
    let set = decodedOf.get(fn)
    if (set === undefined) decodedOf.set(fn, (set = decodedBindings(fn)))
    return set
  }
  const visit = (node: ts.Node): void => {
    const named = stringifiedName(node)
    if (named !== null && lossyNumber(node, named)) hit(node, 'parsed-number-identity')
    if (ts.isTemplateExpression(node)) {
      const spanNumber = node.templateSpans.some(s => {
        const e = unwrap(s.expression)
        return ts.isIdentifier(e) && lossyNumber(node, e.text)
      })
      if (spanNumber) hit(node, 'parsed-number-identity')
      if (isUnencodedPairJoin(node)) hit(node, 'unencoded-query-rejoin')
      if (isUnescapedDecodedJoin(node, decodedIn(node))) hit(node, 'unescaped-decoded-join')
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return [...out, ...scanIdentityDataflow(rel, sf)]
}
