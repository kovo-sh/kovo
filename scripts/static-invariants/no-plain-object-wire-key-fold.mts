/**
 * `systemic-2728c69c45` (2nd hit): a decoder under `src/server/verify/**` never folds sender-chosen wire / form / param
 * keys into a plain object literal. `out[k] = v` on a `{}` loses a `__proto__` key to the inherited setter, and reading
 * `out[k]` first finds `Object.prototype.constructor` / `toString` as a "previous value". Decoders fold through
 * `foldWirePairs` / `wireKeyRecord` (`src/server/verify/wire-key-fold.ts`) or an `Object.create(null)` record.
 *
 * Flagged (AST, comments and strings ignored): a computed write `out[<key>] = ...` where `out` is initialized with an
 * object literal and `<key>` derives from an element of a decoded wire source, iterated by `for..of`, `.forEach` or
 * `.reduce`. A wire source is `URLSearchParams`, a `.searchParams` / `.argSlots` / `.parts` member, a parameter typed as
 * `[string, string]` pairs, or a local bound to one. A template key with a literal head (`body:${k}`) is never a
 * prototype name and passes, as does a `{ __proto__: null }` literal.
 */
import ts from 'typescript-v6'
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'

const ROOT = 'src/server/verify'
const WIRE_MEMBERS: ReadonlySet<string> = new Set(['searchParams', 'argSlots', 'parts'])
const PREFILTER = ['URLSearchParams', ...WIRE_MEMBERS, '[string, string]'] as const

type Binding = ts.VariableDeclaration | ts.ParameterDeclaration

function unwrap(e: ts.Expression): ts.Expression {
  let cur = e
  while (
    ts.isAsExpression(cur) ||
    ts.isSatisfiesExpression(cur) ||
    ts.isParenthesizedExpression(cur) ||
    ts.isNonNullExpression(cur)
  )
    cur = cur.expression
  return cur
}

function some(n: ts.Node, hit: (n: ts.Node) => boolean): boolean {
  return hit(n) || ts.forEachChild(n, c => some(c, hit) || undefined) === true
}

function boundNames(name: ts.BindingName, out: Set<string>): Set<string> {
  if (ts.isIdentifier(name)) out.add(name.text)
  else for (const el of name.elements) if (ts.isBindingElement(el)) boundNames(el.name, out)
  return out
}

/** The declarations a scope node introduces itself (never those of a nested scope). */
function scopeBindings(scope: ts.Node): readonly Binding[] {
  if (ts.isFunctionLike(scope)) return scope.parameters.filter(ts.isParameter)
  if (ts.isForOfStatement(scope) || ts.isForStatement(scope) || ts.isForInStatement(scope))
    return scope.initializer && ts.isVariableDeclarationList(scope.initializer)
      ? scope.initializer.declarations
      : []
  if (!ts.isBlock(scope) && !ts.isSourceFile(scope) && !ts.isCaseOrDefaultClause(scope)) return []
  return scope.statements.flatMap(s =>
    ts.isVariableStatement(s) ? [...s.declarationList.declarations] : [],
  )
}

/** The nearest lexical variable / parameter `id` names. */
function bindingOf(id: ts.Identifier): Binding | null {
  for (let scope: ts.Node | undefined = id.parent; scope; scope = scope.parent)
    for (const b of scopeBindings(scope)) if (boundNames(b.name, new Set()).has(id.text)) return b
  return null
}

const isPairType = (n: ts.Node): boolean =>
  (ts.isTupleTypeNode(n) &&
    n.elements.length === 2 &&
    n.elements.every(e => e.kind === ts.SyntaxKind.StringKeyword)) ||
  (ts.isTypeReferenceNode(n) && ts.isIdentifier(n.typeName) && n.typeName.text === 'URLSearchParams')

/** Whether iterating `e` yields sender-chosen wire keys. */
function isWireSource(e: ts.Node, seen: ReadonlySet<Binding> = new Set()): boolean {
  return some(e, n => {
    if (ts.isNewExpression(n))
      return ts.isIdentifier(n.expression) && n.expression.text === 'URLSearchParams'
    if (ts.isPropertyAccessExpression(n)) return WIRE_MEMBERS.has(n.name.text)
    if (!ts.isIdentifier(n) || (ts.isPropertyAccessExpression(n.parent) && n.parent.name === n))
      return false
    const b = bindingOf(n)
    if (b === null || seen.has(b)) return false
    if (b.type && some(b.type, isPairType)) return true
    return (
      ts.isVariableDeclaration(b) &&
      b.initializer !== undefined &&
      isWireSource(b.initializer, new Set([...seen, b]))
    )
  })
}

const isObjectPrototypeLiteral = (e: ts.Expression | undefined): boolean => {
  const lit = e && unwrap(e)
  return (
    lit !== undefined &&
    ts.isObjectLiteralExpression(lit) &&
    !lit.properties.some(
      p =>
        ts.isPropertyAssignment(p) &&
        (ts.isIdentifier(p.name) || ts.isStringLiteral(p.name)) &&
        p.name.text === '__proto__' &&
        p.initializer.kind === ts.SyntaxKind.NullKeyword,
    )
  )
}

/** The iterated source when `fn` is a `source.forEach(fn)` / `source.reduce(fn, init)` callback. */
function callbackOf(
  fn: ts.Node,
): { readonly source: ts.Expression; readonly init?: ts.Expression; readonly element: number } | null {
  const call = fn.parent
  if (!call || !ts.isCallExpression(call) || call.arguments[0] !== fn) return null
  if (!ts.isPropertyAccessExpression(call.expression)) return null
  const { expression: source, name } = call.expression
  if (name.text === 'forEach') {
    // `URLSearchParams.forEach((value, key) => ...)`: the key is the second parameter, so every parameter counts.
    return { source, element: 0 }
  }
  return name.text === 'reduce' ? { source, init: call.arguments[1], element: 1 } : null
}

/** Whether `b` holds (or derives from) an element of an iterated wire source. */
function isWireElement(b: Binding, seen: ReadonlySet<Binding> = new Set()): boolean {
  if (seen.has(b)) return false
  if (ts.isParameter(b)) {
    const cb = callbackOf(b.parent)
    return cb !== null && b.parent.parameters.indexOf(b) >= cb.element && isWireSource(cb.source)
  }
  const loop = b.parent.parent
  if (ts.isForOfStatement(loop) && loop.initializer === b.parent) return isWireSource(loop.expression)
  return b.initializer !== undefined && isWireKey(b.initializer, new Set([...seen, b]))
}

function isWireKey(key: ts.Expression, seen: ReadonlySet<Binding> = new Set()): boolean {
  const e = unwrap(key)
  if (ts.isTemplateExpression(e) && e.head.text.length > 0) return false
  return some(e, n => {
    if (!ts.isIdentifier(n) || (ts.isPropertyAccessExpression(n.parent) && n.parent.name === n))
      return false
    const b = bindingOf(n)
    return b !== null && isWireElement(b, seen)
  })
}

function isPlainTarget(target: ts.Identifier): boolean {
  const b = bindingOf(target)
  if (b === null) return false
  if (ts.isVariableDeclaration(b)) return isObjectPrototypeLiteral(b.initializer)
  return b.parent.parameters.indexOf(b) === 0 && isObjectPrototypeLiteral(callbackOf(b.parent)?.init)
}

function foldLines(sf: ts.SourceFile): number[] {
  const out: number[] = []
  const visit = (n: ts.Node): void => {
    if (
      ts.isBinaryExpression(n) &&
      n.operatorToken.kind >= ts.SyntaxKind.FirstAssignment &&
      n.operatorToken.kind <= ts.SyntaxKind.LastAssignment &&
      ts.isElementAccessExpression(n.left)
    ) {
      const target = unwrap(n.left.expression)
      if (ts.isIdentifier(target) && isPlainTarget(target) && isWireKey(n.left.argumentExpression))
        out.push(sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1)
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return out
}

function check(ctx: RepoInvariantContext): string[] {
  const out: string[] = []
  for (const rel of ctx.files(ROOT)) {
    if (!rel.endsWith('.ts')) continue
    const text = ctx.read(rel)
    if (!PREFILTER.some(p => text.includes(p))) continue
    const lines = foldLines(ctx.sourceFile(rel))
    if (lines.length > 0)
      out.push(
        `${rel}:${lines.join(',')} folds wire keys into a plain object literal (a \`__proto__\` key is lost, an unsent ` +
          '`constructor` reads inherited); fold through `foldWirePairs` / `wireKeyRecord` ' +
          '(src/server/verify/wire-key-fold.ts)',
      )
  }
  return out
}

const CLEAN = [
  "import { foldWirePairs, wireKeyRecord } from '../wire-key-fold.ts'",
  '/** Doc comments may show out[k] = v on a {} freely. */',
  'export const form = (body: string) => foldWirePairs(new URLSearchParams(body))',
  'export function query(url: URL) {',
  '  const out = wireKeyRecord<string>()',
  '  for (const [k, v] of url.searchParams) out[k] = v',
  '  const bare: Record<string, string> = Object.create(null)',
  '  for (const [k, v] of url.searchParams) bare[k] = v',
  '  const prefixed: Record<string, string> = {}',
  '  for (const [k, v] of url.searchParams) prefixed[`body:${k}`] = v',
  '  const counts: Record<string, number> = {}',
  "  for (const kind of ['a', 'b']) counts[kind] = 0",
  '  return { out, bare, prefixed, counts }',
  '}',
  '',
].join('\n')

/** One violating decoder per file, so each source shape is shown to be caught on its own. */
const VIOLATING: Readonly<Record<string, string>> = {
  'search-params': [
    'export function decode(body: string) {',
    '  const out: Record<string, string> = {}',
    '  for (const [k, v] of new URLSearchParams(body)) out[k] = v',
    '  return out',
    '}',
  ].join('\n'),
  'typed-pairs': [
    'export function fold(pairs: readonly (readonly [string, string])[]) {',
    '  const out = {} as Record<string, string>',
    '  for (const [k, v] of pairs) {',
    '    const key = k.toLowerCase()',
    '    out[key] = v',
    '  }',
    '  return out',
    '}',
  ].join('\n'),
  'reduce-parts': [
    'export const slots = (env) =>',
    '  env.parts.reduce((out, p) => {',
    '    out[p.name] = p.rawBody',
    '    return out',
    '  }, {})',
  ].join('\n'),
  'for-each': [
    'export function query(url: URL) {',
    '  const params = url.searchParams',
    '  const out: Record<string, string> = {}',
    '  params.forEach((v, k) => {',
    '    out[k] = v',
    '  })',
    '  return out',
    '}',
  ].join('\n'),
}

export const invariant: RepoInvariant = {
  id: 'no-plain-object-wire-key-fold',
  description:
    'verify decoders fold wire / form / param keys into a null-prototype record, never a plain object literal',
  check,
  fixtures: {
    clean: { [`${ROOT}/inline/decoder.ts`]: CLEAN },
    violating: Object.fromEntries(
      Object.entries(VIOLATING).map(([name, text]) => [`${ROOT}/inline/${name}.ts`, `${text}\n`]),
    ),
  },
}
