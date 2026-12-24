/**
 * Dataflow half of rules 13-15 (`lossless-binding-identity-keys.ts`, QA lossy-identity-keys third cycle,
 * `c60-99b838a66c` / `c60-5c7226d52f` / `systemic-504f2badc2`). The call-shape rules let four kernel sites through
 * because the lossy value reached its identity sink through a local, a callback or a container. This module follows the
 * value instead: an intra-scope taint pass (one top-level declaration = one scope) seeded by a decode, propagated
 * through locals, assignments, `for ... of`, callback parameters over a tainted receiver / argument, and container
 * writes (`arr.push(x)` taints `arr`), plus one interprocedural hop into a same-file function's parameter.
 *   - `decoded-json-identity`: a `String(x)` / `x.toString()` / `${x}` of a value decoded by `JSON.parse`,
 *     `parseWireJsonText` or a `responseJson` / `requestJson` read reaches an identity sink (a
 *     collection key / probe or an equality operand) in a scope that never reads the wire numerals (`exactNumerals`,
 *     `spelledJsonReading`, `readSpelledLeaf`, `Number.isSafeInteger`): `12345678901234567891` and
 *     `12345678901234567890` decode to one double, so the key binds a wire-distinct id;
 *   - `unencoded-query-rejoin` (extended): `${k}=${v}` over pairs decoded by `decodeURIComponent` / `decodeURI` or a
 *     same-file function wrapping one, whatever container carried them (an array filled in a `forEachKv` callback);
 *   - `unguarded-json-quantity`: a body-field re-parse (`asJson(b.body)`, the last-wins codec fold of a step / exchange
 *     body) used as an arithmetic / ordering operand in a scope that never consults `repeatsJsonKey` or the sealed
 *     three-state reading (`readStepJson` / `readBodyJson`): the last-wins fold picks one of two wire quantities;
 *   - `callFlowsToIdentitySink`: rule 13's hop through a callback (`visit(String(n))` where a caller passes
 *     `leaf => ids.add(leaf)`) or a same-file function parameter.
 * Pure TS-AST (`typescript-v6`), no type checker, no source-text regexes.
 */
import ts from 'typescript-v6'
import { isTransparentExpressionWrapper, unwrapExpression } from './ts-unwrap-expression.mts'

export type DataflowRule = 'decoded-json-identity' | 'unguarded-json-quantity'

export interface DataflowHit {
  readonly file: string
  readonly line: number
  readonly rule: DataflowRule
}

const unwrap = unwrapExpression
/** Collection writes / probes that make a value an identity-set member or key. */
const KEY_SINKS: ReadonlySet<string> = new Set(['add', 'push', 'set', 'has', 'includes', 'indexOf'])
/** Container writes that carry a tainted element into the receiver local. */
const CONTAINER_WRITES: ReadonlySet<string> = new Set(['push', 'unshift', 'add', 'set', 'splice'])
const EQUALITY: ReadonlySet<ts.SyntaxKind> = new Set([
  ts.SyntaxKind.EqualsEqualsEqualsToken,
  ts.SyntaxKind.ExclamationEqualsEqualsToken,
  ts.SyntaxKind.EqualsEqualsToken,
  ts.SyntaxKind.ExclamationEqualsToken,
])
const QUANTITY_OPS: ReadonlySet<ts.SyntaxKind> = new Set([
  ts.SyntaxKind.MinusToken,
  ts.SyntaxKind.AsteriskToken,
  ts.SyntaxKind.SlashToken,
  ts.SyntaxKind.PercentToken,
  ts.SyntaxKind.AsteriskAsteriskToken,
  ts.SyntaxKind.LessThanToken,
  ts.SyntaxKind.LessThanEqualsToken,
  ts.SyntaxKind.GreaterThanToken,
  ts.SyntaxKind.GreaterThanEqualsToken,
])

const calleeName = (call: ts.CallExpression): string | null => {
  const c = unwrap(call.expression)
  if (ts.isIdentifier(c)) return c.text
  return ts.isPropertyAccessExpression(c) ? c.name.text : null
}

/** Every identifier a binding name declares (identifier or destructuring pattern). */
function bindingNames(name: ts.BindingName, out: string[] = []): string[] {
  if (ts.isIdentifier(name)) out.push(name.text)
  else for (const el of name.elements) if (!ts.isOmittedExpression(el)) bindingNames(el.name, out)
  return out
}

const paramNames = (fn: ts.SignatureDeclaration): string[] =>
  fn.parameters.flatMap(p => bindingNames(p.name))

/** The top-level statement holding `n` (one taint scope). */
function scopeOf(n: ts.Node): ts.Node {
  let cur = n
  while (cur.parent !== undefined && !ts.isSourceFile(cur.parent)) cur = cur.parent
  return cur
}

/** `n` or a descendant names any of `names` (identifier or property name). */
function mentions(n: ts.Node, names: ReadonlySet<string>): boolean {
  if (ts.isIdentifier(n) && names.has(n.text)) return true
  return ts.forEachChild(n, c => mentions(c, names) || undefined) === true
}

type Seed = (e: ts.Node) => boolean

/** Intra-scope taint: `tainted(e)` holds when `e` reads a seed or a local the fixpoint marked as derived from one. */
function taintOf(scope: ts.Node, isSeed: Seed): (e: ts.Node) => boolean {
  const names = new Set<string>()
  const tainted = (e: ts.Node): boolean => {
    if (ts.isIdentifier(e)) return names.has(e.text)
    if (isSeed(e)) return true
    if (ts.isFunctionLike(e)) return false
    if (ts.isPropertyAccessExpression(e)) return tainted(e.expression)
    if (ts.isPropertyAssignment(e)) return tainted(e.initializer)
    return ts.forEachChild(e, c => tainted(c) || undefined) === true
  }
  const addAll = (xs: readonly string[]): boolean => {
    let grew = false
    for (const x of xs)
      if (!names.has(x)) {
        names.add(x)
        grew = true
      }
    return grew
  }
  for (let grew = true; grew;) {
    grew = false
    const visit = (n: ts.Node): void => {
      if (ts.isVariableDeclaration(n) && n.initializer !== undefined && tainted(n.initializer))
        grew = addAll(bindingNames(n.name)) || grew
      else if (
        ts.isBinaryExpression(n) &&
        n.operatorToken.kind === ts.SyntaxKind.EqualsToken &&
        ts.isIdentifier(n.left) &&
        tainted(n.right)
      )
        grew = addAll([n.left.text]) || grew
      else if (
        (ts.isForOfStatement(n) || ts.isForInStatement(n)) &&
        ts.isVariableDeclarationList(n.initializer) &&
        tainted(n.expression)
      )
        grew = addAll(n.initializer.declarations.flatMap(d => bindingNames(d.name))) || grew
      else if (ts.isCallExpression(n)) {
        const callee = unwrap(n.expression)
        const recvTainted = ts.isPropertyAccessExpression(callee) && tainted(callee.expression)
        const argTainted = n.arguments.some(a => !ts.isFunctionLike(unwrap(a)) && tainted(a))
        if (recvTainted || argTainted)
          for (const a of n.arguments) {
            const fn = unwrap(a)
            if (ts.isArrowFunction(fn) || ts.isFunctionExpression(fn))
              grew = addAll(paramNames(fn)) || grew
          }
        if (
          argTainted &&
          ts.isPropertyAccessExpression(callee) &&
          CONTAINER_WRITES.has(callee.name.text) &&
          ts.isIdentifier(unwrap(callee.expression))
        )
          grew = addAll([(unwrap(callee.expression) as ts.Identifier).text]) || grew
      }
      ts.forEachChild(n, visit)
    }
    visit(scope)
  }
  return tainted
}

/** Memoized taint per (scope, seed): a file's scopes share one pass per rule. */
const TAINTS = new WeakMap<Seed, WeakMap<ts.Node, (e: ts.Node) => boolean>>()
function scopeTaint(n: ts.Node, isSeed: Seed): (e: ts.Node) => boolean {
  const scope = scopeOf(n)
  let bySeed = TAINTS.get(isSeed)
  if (bySeed === undefined) TAINTS.set(isSeed, (bySeed = new WeakMap()))
  let t = bySeed.get(scope)
  if (t === undefined) bySeed.set(scope, (t = taintOf(scope, isSeed)))
  return t
}

/**
 * `n` (a stringified value) becomes an identity key or equality operand before leaving `boundary`: through argument /
 * template / operand positions it reaches a {@link KEY_SINKS} argument, an element / computed key, an equality
 * operand, or a local `boundary` then sinks.
 */
function reachesIdentitySink(n: ts.Node, boundary: ts.Node): boolean {
  let child: ts.Node = n
  for (let p = n.parent; p !== undefined && child !== boundary; child = p, p = p.parent) {
    if (ts.isCallExpression(p) && p.arguments.includes(child as ts.Expression)) {
      const callee = unwrap(p.expression)
      if (ts.isPropertyAccessExpression(callee) && KEY_SINKS.has(callee.name.text)) return true
      continue
    }
    if (ts.isElementAccessExpression(p) && p.argumentExpression === child) return true
    if (ts.isComputedPropertyName(p)) return true
    if (ts.isBinaryExpression(p) && EQUALITY.has(p.operatorToken.kind)) return true
    if (ts.isVariableDeclaration(p) && p.initializer === child)
      return ts.isIdentifier(p.name) && localSinks(boundary, p.name.text)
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

/** Some read of local `name` below `scope` reaches an identity sink (a direct sink use, never a further local). */
function localSinks(scope: ts.Node, name: string): boolean {
  const visit = (n: ts.Node): boolean =>
    (ts.isIdentifier(n) &&
      n.text === name &&
      !(ts.isVariableDeclaration(n.parent) && n.parent.name === n) &&
      !ts.isParameter(n.parent) &&
      reachesIdentitySinkDirect(n, scope)) ||
    ts.forEachChild(n, visit) === true
  return visit(scope)
}

/** {@link reachesIdentitySink} without the local hop (bounds the recursion). */
function reachesIdentitySinkDirect(n: ts.Node, boundary: ts.Node): boolean {
  let child: ts.Node = n
  for (let p = n.parent; p !== undefined && child !== boundary; child = p, p = p.parent) {
    if (ts.isCallExpression(p) && p.arguments.includes(child as ts.Expression)) {
      const callee = unwrap(p.expression)
      if (ts.isPropertyAccessExpression(callee) && KEY_SINKS.has(callee.name.text)) return true
      continue
    }
    if (ts.isElementAccessExpression(p) && p.argumentExpression === child) return true
    if (ts.isBinaryExpression(p) && EQUALITY.has(p.operatorToken.kind)) return true
    if (
      isTransparentExpressionWrapper(p) ||
      ts.isTemplateSpan(p) ||
      ts.isTemplateExpression(p) ||
      ts.isConditionalExpression(p)
    )
      continue
    return false
  }
  return false
}

/** The same-file function declared as `name` (a `function` or a `const` arrow / function expression). */
function localFunction(sf: ts.SourceFile, name: string): ts.SignatureDeclaration | null {
  let found: ts.SignatureDeclaration | null = null
  const visit = (n: ts.Node): void => {
    if (found !== null) return
    if (ts.isFunctionDeclaration(n) && n.name?.text === name && n.body !== undefined) found = n
    else if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && n.name.text === name) {
      const init = n.initializer === undefined ? undefined : unwrap(n.initializer)
      if (init !== undefined && (ts.isArrowFunction(init) || ts.isFunctionExpression(init)))
        found = init
    }
    if (found === null) ts.forEachChild(n, visit)
  }
  visit(sf)
  return found
}

/** Parameter `index` of `fn` (a plain identifier) reaches an identity sink inside `fn`. */
function paramSinks(fn: ts.SignatureDeclaration, index: number): boolean {
  const p = fn.parameters[index]
  return p !== undefined && ts.isIdentifier(p.name) && localSinks(fn, p.name.text)
}

/** The function-like `n` sits in (`null` at module level). */
function enclosingFunction(n: ts.Node): ts.SignatureDeclaration | null {
  for (let p = n.parent; p !== undefined; p = p.parent) if (ts.isFunctionLike(p)) return p
  return null
}

/** The name a function-like is declared or bound under (`function f`, `const f = () => ...`). */
function declaredName(fn: ts.SignatureDeclaration): string | null {
  if (ts.isFunctionDeclaration(fn)) return fn.name?.text ?? null
  const parent = fn.parent
  return parent !== undefined && ts.isVariableDeclaration(parent) && ts.isIdentifier(parent.name)
    ? parent.name.text
    : null
}

/**
 * Argument `index` of `call` reaches an identity sink one hop away: the callee is a same-file function whose parameter
 * sinks it, or a callback parameter of the enclosing function that some same-file caller binds to a function (literal
 * or same-file name) whose parameter sinks it (`visit(String(n))` with `eachLeaf(root, leaf => ids.add(leaf))`).
 */
export function callFlowsToIdentitySink(call: ts.CallExpression, index: number): boolean {
  const callee = unwrap(call.expression)
  if (!ts.isIdentifier(callee)) return false
  const sf = call.getSourceFile()
  const outer = enclosingFunction(call)
  const cbIndex =
    outer === null
      ? -1
      : outer.parameters.findIndex(p => ts.isIdentifier(p.name) && p.name.text === callee.text)
  if (cbIndex === -1) {
    const fn = localFunction(sf, callee.text)
    return fn !== null && paramSinks(fn, index)
  }
  const outerName = outer === null ? null : declaredName(outer)
  if (outerName === null) return false
  const sinks = (arg: ts.Expression | undefined): boolean => {
    if (arg === undefined) return false
    const a = unwrap(arg)
    if (ts.isArrowFunction(a) || ts.isFunctionExpression(a)) return paramSinks(a, index)
    if (!ts.isIdentifier(a)) return false
    const fn = localFunction(sf, a.text)
    return fn !== null && paramSinks(fn, index)
  }
  const visit = (n: ts.Node): boolean =>
    (ts.isCallExpression(n) &&
      ts.isIdentifier(unwrap(n.expression)) &&
      (unwrap(n.expression) as ts.Identifier).text === outerName &&
      sinks(n.arguments[cbIndex])) ||
    ts.forEachChild(n, visit) === true
  return visit(sf)
}

const isJsonDecode: Seed = e => {
  if (ts.isPropertyAccessExpression(e))
    return e.name.text === 'responseJson' || e.name.text === 'requestJson'
  if (!ts.isCallExpression(e)) return false
  const c = unwrap(e.expression)
  if (ts.isPropertyAccessExpression(c) && c.name.text === 'parse')
    return (
      ts.isIdentifier(unwrap(c.expression)) &&
      (unwrap(c.expression) as ts.Identifier).text === 'JSON'
    )
  const name = calleeName(e)
  return name === 'parseWireJsonText'
}
/** Wire body fields of an impact step / transcript exchange. */
const BODY_FIELDS: ReadonlySet<string> = new Set(['body', 'requestBody', 'responseBody'])
/** A last-wins codec fold (`asJson`) of a body field (`asJson(b.body)`): a repeated key reads as its last copy. */
const isLastWinsJsonRead: Seed = e => {
  if (!ts.isCallExpression(e) || calleeName(e) !== 'asJson' || e.arguments[0] === undefined)
    return false
  const arg = unwrap(e.arguments[0])
  return ts.isPropertyAccessExpression(arg) && BODY_FIELDS.has(arg.name.text)
}
/** Reads that carry the wire numerals: a scope consulting one is migrated onto exact numerals. */
const EXACT_NUMERAL_READS: ReadonlySet<string> = new Set([
  'exactNumerals',
  'spelledJsonReading',
  'readSpelledLeaf',
  'isSafeInteger',
])
/** A repeated-key gate, or the sealed three-state reading that is `unread` on one. */
const REPEAT_GUARDS: ReadonlySet<string> = new Set([
  'repeatsJsonKey',
  'readStepJson',
  'readBodyJson',
])
/** Prefilters: a scope naming no decode has nothing to taint. */
const JSON_DECODE_NAMES: ReadonlySet<string> = new Set([
  'parse',
  'parseWireJsonText',
  'responseJson',
  'requestJson',
])
const LAST_WINS_JSON: ReadonlySet<string> = new Set(['asJson'])

/** Decoders: `decodeURIComponent` / `decodeURI`, or a same-file function whose body calls one. */
function queryDecodeSeed(sf: ts.SourceFile): Seed {
  const decoders = new Map<string, boolean>()
  const isDecoder = (name: string): boolean => {
    if (DIRECT_DECODERS.has(name)) return true
    let known = decoders.get(name)
    if (known === undefined) {
      const fn = localFunction(sf, name)
      // A canonicalizer that re-encodes (`encodeURIComponent`) hands out encoded spellings, not raw decoded parts.
      decoders.set(
        name,
        (known = fn !== null && callsAny(fn, DIRECT_DECODERS) && !callsAny(fn, ENCODERS)),
      )
    }
    return known
  }
  return e => {
    if (ts.isPropertyAccessExpression(e) && e.name.text === 'searchParams') return true
    if (ts.isNewExpression(e))
      return ts.isIdentifier(e.expression) && e.expression.text === 'URLSearchParams'
    if (!ts.isCallExpression(e)) return false
    const c = unwrap(e.expression)
    return ts.isIdentifier(c) && isDecoder(c.text)
  }
}

const DIRECT_DECODERS: ReadonlySet<string> = new Set(['decodeURIComponent', 'decodeURI'])
const ENCODERS: ReadonlySet<string> = new Set(['encodeURIComponent', 'encodeURI'])

/** `fn` calls one of `names` (a bare identifier callee). */
function callsAny(fn: ts.Node, names: ReadonlySet<string>): boolean {
  const visit = (n: ts.Node): boolean =>
    (ts.isCallExpression(n) &&
      ts.isIdentifier(unwrap(n.expression)) &&
      names.has((unwrap(n.expression) as ts.Identifier).text)) ||
    ts.forEachChild(n, visit) === true
  return visit(fn)
}

const QUERY_SEEDS = new WeakMap<ts.SourceFile, Seed>()

/** A part of `` `${k}=${v}` `` reads a decoded query pair through any local / container / callback of its scope. */
export function readsDecodedQueryPart(t: ts.TemplateExpression, part: ts.Expression): boolean {
  const sf = t.getSourceFile()
  let seed = QUERY_SEEDS.get(sf)
  if (seed === undefined) QUERY_SEEDS.set(sf, (seed = queryDecodeSeed(sf)))
  return scopeTaint(t, seed)(part)
}

/** The expression a `String(x)` / `x.toString()` stringifies (`null` otherwise). */
function stringifiedOperand(n: ts.Node): ts.Expression | null {
  if (!ts.isCallExpression(n)) return null
  const c = unwrap(n.expression)
  if (ts.isIdentifier(c) && c.text === 'String' && n.arguments.length === 1) return n.arguments[0]!
  if (ts.isPropertyAccessExpression(c) && c.name.text === 'toString' && n.arguments.length === 0)
    return c.expression
  return null
}

const isStringLike = (e: ts.Expression): boolean =>
  ts.isStringLiteralLike(unwrap(e)) || ts.isTemplateExpression(unwrap(e))

/** Dataflow hits (`decoded-json-identity`, `unguarded-json-quantity`) of one parsed in-scope file. */
export function scanIdentityDataflow(rel: string, sf: ts.SourceFile): DataflowHit[] {
  const out: DataflowHit[] = []
  const hit = (node: ts.Node, rule: DataflowRule): void => {
    out.push({
      file: rel,
      line: sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1,
      rule,
    })
  }
  for (const scope of sf.statements) {
    const exact = !mentions(scope, JSON_DECODE_NAMES) || mentions(scope, EXACT_NUMERAL_READS)
    const guarded = !mentions(scope, LAST_WINS_JSON) || mentions(scope, REPEAT_GUARDS)
    const visit = (n: ts.Node): void => {
      if (!exact) {
        const operand = stringifiedOperand(n)
        const parts =
          operand !== null
            ? [operand]
            : ts.isTemplateExpression(n)
              ? n.templateSpans.map(s => s.expression)
              : []
        if (
          parts.some(p => !isStringLike(p) && scopeTaint(n, isJsonDecode)(p)) &&
          reachesIdentitySink(n, scope)
        )
          hit(n, 'decoded-json-identity')
      }
      if (
        !guarded &&
        ts.isBinaryExpression(n) &&
        (QUANTITY_OPS.has(n.operatorToken.kind) ||
          (n.operatorToken.kind === ts.SyntaxKind.PlusToken &&
            !isStringLike(n.left) &&
            !isStringLike(n.right))) &&
        (scopeTaint(n, isLastWinsJsonRead)(n.left) || scopeTaint(n, isLastWinsJsonRead)(n.right))
      )
        hit(n, 'unguarded-json-quantity')
      ts.forEachChild(n, visit)
    }
    visit(scope)
  }
  return out
}
