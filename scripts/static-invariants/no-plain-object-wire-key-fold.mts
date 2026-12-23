/**
 * `systemic-2728c69c45` / `systemic-5ce3eb3a42`: no code under `src/server/**` folds runtime-iterated keys into a record
 * that inherits `Object.prototype`. `out[k] = v` on a `{}` loses a `__proto__` key to the inherited setter, and reading
 * `out[k]` first finds `Object.prototype.constructor` / `toString` as a "previous value". Fold into an
 * `Object.create(null)` record (`foldWirePairs` / `wireKeyRecord` of `src/server/verify/wire-key-fold.ts` in the verify
 * layer) or a `{ __proto__: null }` literal.
 *
 * Flagged by structure alone (AST; no member, type or variable name list): a computed write `out[<key>] = ...` where
 *   - `<key>` derives from an element of an iteration (`for..of`, `for..in`, or the callback of a method call such as
 *     `.forEach` / `.reduce`) over a value that reaches the function through a parameter or `this`. Elements of
 *     source-constant lists and template keys with a literal head (`body:${k}`) are never sender-chosen, and a write to
 *     a key read from `out` itself is in place; and
 *   - `out` is a plain object: an object literal (also spread, cast, `??`, a ternary arm, a parameter default or a
 *     `.reduce` seed), `Object.assign({}, ...)`, an uninitialized binding later assigned one, an alias of one, or a
 *     string-keyed record parameter whose same-file callers pass one (no same-file caller: the callee cannot prove
 *     the prototype, so it is flagged). `Record<SomeUnion, V>` has compiler-closed keys and passes.
 *
 * Accumulators declared `= {}` are also counted by the older shrink-only ratchet (`check-plain-object-wire-keys.mts`),
 * whose per-file pins hold the pre-existing debt; this rule reads those pins instead of keeping a second ledger. A
 * shape the ratchet cannot see is never covered by a pin.
 */
import ts from 'typescript-v6'
import { scanSource } from '../check-plain-object-wire-keys.mts'
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'
import { unwrapExpression } from '../lib/ts-unwrap-expression.mts'

const ROOT = 'src/server'
const RATCHET_BASELINE = 'scripts/plain-object-wire-keys-baseline.json'

/**
 * Shrink-only fold counts of the confirmation-kernel files (`scripts/kernel-manifest.json`) whose fix needs a kernel
 * lease: `ingestAmpPairs` folds decoded query names into its caller's plain `params` / `wireParams`, and
 * `decodeRequestArgsMeta` folds GraphQL inline argument names into a spread copy; a `__proto__` name is lost in both.
 * The count is exact: a new fold fails, and so does a fix that leaves its entry behind.
 */
const PROTECTED_DEBT: ReadonlyMap<string, number> = new Map([
  ['src/server/proof-kernel/reflection.ts', 2],
  ['src/server/protocol/operation-args.ts', 1],
])

type Binding = ts.VariableDeclaration | ts.ParameterDeclaration
type Seen = ReadonlySet<Binding>

const NONE: Seen = new Set()
const and = (seen: Seen, b: Binding): Seen => new Set([...seen, b])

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

const scopes = new WeakMap<ts.Node, ReadonlyMap<string, Binding>>()
function scopeOf(node: ts.Node): ReadonlyMap<string, Binding> {
  let names = scopes.get(node)
  if (names === undefined) {
    names = new Map(
      scopeBindings(node).flatMap(b =>
        [...boundNames(b.name, new Set())].map(n => [n, b] as const),
      ),
    )
    scopes.set(node, names)
  }
  return names
}

/** The nearest lexical variable / parameter `id` names (null: an import, a function or a global). */
function bindingOf(id: ts.Identifier): Binding | null {
  for (let scope: ts.Node | undefined = id.parent; scope; scope = scope.parent) {
    const b = scopeOf(scope).get(id.text)
    if (b !== undefined) return b
  }
  return null
}

/** The binding `n` reads, when `n` is a value reference (never a member or property name). */
function readBinding(n: ts.Node): Binding | null {
  if (!ts.isIdentifier(n)) return null
  const p = n.parent
  if ((ts.isPropertyAccessExpression(p) || ts.isPropertyAssignment(p)) && p.name === n) return null
  return bindingOf(n)
}

function loopOf(b: Binding): ts.ForOfStatement | ts.ForInStatement | null {
  if (!ts.isVariableDeclaration(b)) return null
  const loop = b.parent.parent
  return ts.isForOfStatement(loop) || ts.isForInStatement(loop) ? loop : null
}

/** Whether `e` reaches runtime input: a parameter or `this`, directly or through function-local bindings. */
function isRuntimeValue(e: ts.Node, seen: Seen = NONE): boolean {
  if (e.kind === ts.SyntaxKind.ThisKeyword) return true
  if (ts.isTypeNode(e)) return false
  // `TABLE[x]` is one of `TABLE`'s own values, whatever picks it.
  if (ts.isElementAccessExpression(e)) return isRuntimeValue(e.expression, seen)
  const b = readBinding(e)
  if (b === null) return ts.forEachChild(e, c => isRuntimeValue(c, seen) || undefined) === true
  if (seen.has(b)) return false
  if (ts.isParameter(b)) return true
  const loop = loopOf(b)
  if (loop !== null) return isRuntimeValue(loop.expression, and(seen, b))
  // A module-level binding is a source constant, not a message.
  if (ts.isSourceFile(b.parent.parent.parent)) return false
  return b.initializer !== undefined && isRuntimeValue(b.initializer, and(seen, b))
}

/** Whether `source` lists the own keys of `target` itself (`Object.keys(out).filter(...)`): a write to one is in place. */
function listsOwnKeys(source: ts.Expression, target: Binding): boolean {
  const e = unwrapExpression(source)
  if (!ts.isCallExpression(e) || !ts.isPropertyAccessExpression(e.expression)) return false
  const { expression: receiver, name } = e.expression
  if (ts.isIdentifier(receiver) && receiver.text === 'Object') {
    const arg = e.arguments[0] && unwrapExpression(e.arguments[0])
    return (
      (name.text === 'keys' || name.text === 'entries') &&
      arg !== undefined &&
      ts.isIdentifier(arg) &&
      bindingOf(arg) === target
    )
  }
  return listsOwnKeys(receiver, target)
}

/** The iterated source when `fn` is the callback of `source.method(fn, seed?)`; `reduce` passes its seed first. */
function callbackOf(fn: ts.Node): {
  readonly source: ts.Expression
  readonly seed?: ts.Expression
  readonly element: number
} | null {
  const call = fn.parent
  if (!call || !ts.isCallExpression(call) || call.arguments[0] !== fn) return null
  if (!ts.isPropertyAccessExpression(call.expression)) return null
  const { expression: source, name } = call.expression
  return name.text === 'reduce' || name.text === 'reduceRight'
    ? { source, seed: call.arguments[1], element: 1 }
    : { source, element: 0 }
}

/** Whether `b` holds (or derives from) an element of an iterated runtime value other than `target`'s own keys. */
function isIteratedElement(b: Binding, target: Binding, seen: Seen): boolean {
  if (seen.has(b)) return false
  if (ts.isParameter(b)) {
    const cb = callbackOf(b.parent)
    return (
      cb !== null &&
      b.parent.parameters.indexOf(b) >= cb.element &&
      !listsOwnKeys(cb.source, target) &&
      isRuntimeValue(cb.source)
    )
  }
  const loop = loopOf(b)
  if (loop !== null)
    return !listsOwnKeys(loop.expression, target) && isRuntimeValue(loop.expression)
  return b.initializer !== undefined && isRuntimeKey(b.initializer, target, and(seen, b))
}

function isRuntimeKey(key: ts.Expression, target: Binding, seen: Seen = NONE): boolean {
  const e = unwrapExpression(key)
  if (ts.isTemplateExpression(e) && e.head.text.length > 0) return false
  return some(e, n => {
    const b = readBinding(n)
    return b !== null && isIteratedElement(b, target, seen)
  })
}

const isNullPrototypeLiteral = (lit: ts.ObjectLiteralExpression): boolean =>
  lit.properties.some(
    p =>
      ts.isPropertyAssignment(p) &&
      (ts.isIdentifier(p.name) || ts.isStringLiteral(p.name)) &&
      p.name.text === '__proto__' &&
      unwrapExpression(p.initializer).kind === ts.SyntaxKind.NullKeyword,
  )

const isObjectAssign = (e: ts.Expression): boolean =>
  ts.isPropertyAccessExpression(e) &&
  ts.isIdentifier(e.expression) &&
  e.expression.text === 'Object' &&
  e.name.text === 'assign'

/** The binding (`owner` unless `e` aliases another one) through which `e` yields a plain object, or null. */
function plainRoot(e: ts.Expression | undefined, owner: Binding, seen: Seen): Binding | null {
  if (e === undefined) return null
  const x = unwrapExpression(e)
  if (ts.isObjectLiteralExpression(x)) return isNullPrototypeLiteral(x) ? null : owner
  if (ts.isCallExpression(x))
    return isObjectAssign(x.expression) ? plainRoot(x.arguments[0], owner, seen) : null
  if (ts.isConditionalExpression(x))
    return plainRoot(x.whenTrue, owner, seen) ?? plainRoot(x.whenFalse, owner, seen)
  if (ts.isBinaryExpression(x)) {
    const op = x.operatorToken.kind
    return op === ts.SyntaxKind.QuestionQuestionToken || op === ts.SyntaxKind.BarBarToken
      ? (plainRoot(x.left, owner, seen) ?? plainRoot(x.right, owner, seen))
      : null
  }
  const b = ts.isIdentifier(x) ? bindingOf(x) : null
  return b === null ? null : plainBinding(b, seen)
}

/** `Record<string, V>` / `{ [k: string]: V }`: `open` keys; `Record<K, V>` over anything else: `closed` keys. */
function recordKeys(type: ts.TypeNode | undefined): 'open' | 'closed' | null {
  if (type === undefined) return null
  if (ts.isTypeLiteralNode(type))
    return type.members.some(ts.isIndexSignatureDeclaration) ? 'open' : null
  if (!ts.isTypeReferenceNode(type) || !ts.isIdentifier(type.typeName)) return null
  if (type.typeName.text !== 'Record') return null
  return type.typeArguments?.[0]?.kind === ts.SyntaxKind.StringKeyword ? 'open' : 'closed'
}

function declaredKeys(b: Binding): 'open' | 'closed' | null {
  const init = b.initializer
  return recordKeys(b.type) ?? (init && ts.isAsExpression(init) ? recordKeys(init.type) : null)
}

/** The plain object a record parameter is handed: by its same-file callers, or unprovable when it has none. */
function plainArgument(b: ts.ParameterDeclaration, seen: Seen): Binding | null {
  if (declaredKeys(b) !== 'open') return null
  const fn = b.parent
  const named = ts.isFunctionDeclaration(fn)
    ? fn.name
    : ts.isVariableDeclaration(fn.parent)
      ? fn.parent.name
      : undefined
  const at = fn.parameters.indexOf(b)
  let called = false
  let root: Binding | null = null
  if (named !== undefined && ts.isIdentifier(named))
    some(b.getSourceFile(), n => {
      if (!ts.isCallExpression(n) || !ts.isIdentifier(n.expression)) return false
      const arg = n.expression.text === named.text ? n.arguments[at] : undefined
      if (arg === undefined) return false
      called = true
      root = plainRoot(arg, b, seen)
      return root !== null
    })
  return called ? root : b
}

/** The declaration that makes `b` a plain object, or null when it is not one (or its keys are compiler-closed). */
function plainBinding(b: Binding, visited: Seen = NONE): Binding | null {
  if (visited.has(b) || !ts.isIdentifier(b.name) || declaredKeys(b) === 'closed') return null
  const seen = and(visited, b)
  if (b.initializer !== undefined) {
    const root = plainRoot(b.initializer, b, seen)
    if (root !== null || ts.isVariableDeclaration(b)) return root
  }
  if (ts.isParameter(b)) {
    const seed = b.parent.parameters.indexOf(b) === 0 ? callbackOf(b.parent)?.seed : undefined
    return seed === undefined ? plainArgument(b, seen) : plainRoot(seed, b, seen)
  }
  const { text } = b.name
  let root: Binding | null = null
  some(b.parent.parent.parent, n => {
    if (
      ts.isBinaryExpression(n) &&
      n.operatorToken.kind === ts.SyntaxKind.EqualsToken &&
      ts.isIdentifier(n.left) &&
      n.left.text === text &&
      bindingOf(n.left) === b
    )
      root = plainRoot(n.right, b, seen)
    return root !== null
  })
  return root
}

interface Fold {
  readonly line: number
  /** Line of the declaration that creates the plain object. */
  readonly rootLine: number
}

function foldsOf(sf: ts.SourceFile): Fold[] {
  const out: Fold[] = []
  const lineOf = (n: ts.Node): number => sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1
  const visit = (n: ts.Node): void => {
    if (
      ts.isBinaryExpression(n) &&
      n.operatorToken.kind >= ts.SyntaxKind.FirstAssignment &&
      n.operatorToken.kind <= ts.SyntaxKind.LastAssignment &&
      ts.isElementAccessExpression(n.left)
    ) {
      const target = unwrapExpression(n.left.expression)
      const b = ts.isIdentifier(target) ? bindingOf(target) : null
      if (b !== null && isRuntimeKey(n.left.argumentExpression, b)) {
        const root = plainBinding(b)
        if (root !== null) out.push({ line: lineOf(n), rootLine: lineOf(root) })
      }
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return out
}

function ratchetPins(ctx: RepoInvariantContext): Readonly<Record<string, number>> {
  if (!ctx.exists(RATCHET_BASELINE)) return {}
  return (JSON.parse(ctx.read(RATCHET_BASELINE)) as { sites: Record<string, number> }).sites
}

/** The folds of `rel` no ratchet pin holds: every fold when the file is over its pin, else the shapes it cannot see. */
function unpinnedFolds(ctx: RepoInvariantContext, rel: string, pin: number): readonly Fold[] {
  const folds = foldsOf(ctx.sourceFile(rel))
  if (folds.length === 0 || pin === 0) return folds
  const counted = scanSource(rel, ctx.read(rel))
  if (counted.length > pin) return folds
  const lines = new Set(counted.map(s => s.line))
  return folds.filter(f => !lines.has(f.rootLine))
}

function check(ctx: RepoInvariantContext): string[] {
  const out: string[] = []
  const pins = ratchetPins(ctx)
  for (const rel of ctx.files(ROOT)) {
    if (!rel.endsWith('.ts')) continue
    const folds = unpinnedFolds(ctx, rel, pins[rel] ?? 0)
    const debt = PROTECTED_DEBT.get(rel) ?? 0
    if (folds.length < debt)
      out.push(`${rel} has ${folds.length} fold(s): lower its PROTECTED_DEBT entry of ${debt}`)
    if (folds.length > debt)
      out.push(
        `${rel}:${folds.map(f => f.line).join(',')} folds runtime keys into a plain object (a \`__proto__\` key is ` +
          'lost, an unsent `constructor` reads inherited); fold into an `Object.create(null)` record ' +
          '(`foldWirePairs` / `wireKeyRecord`, src/server/verify/wire-key-fold.ts)',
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
  '  const literal = { __proto__: null } as unknown as Record<string, string>',
  '  for (const [k, v] of url.searchParams) literal[k] = v',
  '  let late: Record<string, string>',
  '  late = Object.create(null)',
  '  for (const [k, v] of url.searchParams) late[k] = v',
  '  const merged = Object.assign(Object.create(null), literal)',
  '  for (const [k, v] of url.searchParams) merged[k] = v',
  '  return { out, bare, prefixed, counts, literal, late, merged }',
  '}',
  'function put(target: Record<string, string>, pairs: Iterable<[string, string]>) {',
  '  for (const [k, v] of pairs) target[k] = v',
  '}',
  'export function viaParam(pairs: Iterable<[string, string]>) {',
  '  const out = wireKeyRecord<string>()',
  '  put(out, pairs)',
  '  return out',
  '}',
  "const TABLE = { x: { a: 'A' }, y: { b: 'B' } }",
  "export function pick(which: 'x' | 'y') {",
  '  const out: Record<string, string> = {}',
  '  for (const [k, v] of Object.entries(TABLE[which])) out[k] = v',
  '  return out',
  '}',
  'export function mask(headers: Record<string, string>) {',
  '  const masked = { ...headers }',
  "  for (const k of Object.keys(masked)) masked[k] = 'x'",
  '  return masked',
  '}',
  "export function closed(rows: readonly { kind: 'a' | 'b' }[]) {",
  "  const n: Record<'a' | 'b', number> = { a: 0, b: 0 }",
  '  for (const r of rows) n[r.kind] += 1',
  '  return n',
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
  'record-copy': [
    'export function lower(headers: Record<string, string>) {',
    '  const out: Record<string, string> = {}',
    '  for (const k of Object.keys(headers).sort()) out[k.toLowerCase()] = headers[k]!',
    '  return out',
    '}',
  ].join('\n'),
  uninitialized: [
    'export function decode(body: string) {',
    '  let out: Record<string, string>',
    '  out = {}',
    '  for (const [k, v] of new URLSearchParams(body)) out[k] = v',
    '  return out',
    '}',
  ].join('\n'),
  'object-assign': [
    'export function merge(base: object, pairs: Iterable<[string, string]>) {',
    '  const out: Record<string, string> = Object.assign({}, base)',
    '  for (const [k, v] of pairs) out[k] = v',
    '  return out',
    '}',
  ].join('\n'),
  alias: [
    'export function decode(pairs: Iterable<[string, string]>) {',
    '  const out: Record<string, string> = {}',
    '  const sink = out',
    '  for (const [k, v] of pairs) sink[k] = v',
    '  return out',
    '}',
  ].join('\n'),
  'mutated-param': [
    'function put(target: Record<string, string>, pairs: Iterable<[string, string]>) {',
    '  for (const [k, v] of pairs) target[k] = v',
    '}',
    'export function decode(pairs: Iterable<[string, string]>) {',
    '  const out: Record<string, string> = {}',
    '  put(out, pairs)',
    '  return out',
    '}',
  ].join('\n'),
  'exported-param': [
    'export function put(target: Record<string, string>, pairs: Iterable<[string, string]>) {',
    '  for (const [k, v] of pairs) target[k] = v',
    '}',
  ].join('\n'),
}

export const invariant: RepoInvariant = {
  id: 'no-plain-object-wire-key-fold',
  description:
    'server code folds runtime-iterated keys into a null-prototype record, never a plain object',
  check,
  fixtures: {
    clean: { [`${ROOT}/protocol/decoder.ts`]: CLEAN },
    violating: Object.fromEntries(
      Object.entries(VIOLATING).map(([name, text]) => [`${ROOT}/protocol/${name}.ts`, `${text}\n`]),
    ),
  },
}
