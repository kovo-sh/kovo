/**
 * NO-INTERNAL-MOCKS: a change adds no new hand-made copy of our own code to `tests/`, helpers included.
 *
 * A test that swaps out one of Kovo's own `src/` / `worker/` parts proves the copy, not the product. Only the outside may
 * be scripted: model server, target app, container program, clock, network, `node:*` and packages. A fake is:
 *
 *   - `mock-module`: `mock.module(spec)` / `vi.mock` / `vi.doMock` / `jest.mock` / `jest.doMock` of our module;
 *   - `mock-method`: `mock.method|getter|setter|property(target, ..)` / `vi.spyOn` / `jest.spyOn` on our code, or on a
 *     local value whose origin the file does not show;
 *   - `prototype-patch`: `X.prototype.m = ..`, and `define-property`: `Object.defineProperty(target, ..)`, on our code;
 *   - `forced-fake`: an object literal or local class with behaviour (a method, an accessor, a function-valued field) that
 *     a cast forces into a type declared in `src/` / `worker/`, or that `as never` / `as any` forces into an argument, a
 *     field or a declared type of our code. It is followed through variables, spreads, fields and local functions. Data
 *     without functions is not a fake, and neither is our own class over a scripted outside.
 *
 * New means: not in the gate's base tree (`ctx.base()`). Fakes are compared by kind and code without white space, counted
 * over all of `tests/`: moving code adds nothing; one more copy, or a fake with changed code, is new. Without a readable
 * base the rule fails.
 *
 * A file that imports `src/server/kernel/` directly is not judged for `forced-fake`. Syntax only, one file at a time: a
 * plain object that a helper returns and another file casts is not seen, nor is a cast hidden behind a local wrapper. Our
 * own interface over an outside program (a browser page) counts as our type: write such a stand-in without a cast.
 */
import { posix } from 'node:path'
import ts from 'typescript-v6'
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'
import { unwrapExpression } from '../lib/ts-unwrap-expression.mts'

export type InternalMockKind =
  | 'mock-module'
  | 'mock-method'
  | 'prototype-patch'
  | 'define-property'
  | 'forced-fake'

export interface InternalMockHit {
  readonly kind: InternalMockKind
  readonly line: number
  /** The mocked module specifier, the target expression, or the forced object and its cast. */
  readonly target: string
  /** The whole fake without white space: what the base is searched for. */
  readonly code: string
  /** False for a `forced-fake` in a file that imports the kernel: it pairs with the base but is never reported. */
  readonly judged: boolean
}

const MODULE_MOCKERS: ReadonlySet<string> = new Set(['mock', 'doMock'])
const MOCK_FRAMEWORKS: ReadonlySet<string> = new Set(['vi', 'jest'])
const NODE_MOCK_TARGETERS: ReadonlySet<string> = new Set(['method', 'getter', 'setter', 'property'])
/** `sealed-run-broker.ts` hands tests the real `RequestBroker`: faking or patching it is faking that seam. */
const INTERNAL_ROOTS = ['src/', 'worker/', 'tests/helpers/sealed-run-broker.ts']

/** `local`: a value born in the test itself (a parameter, `this`, an object literal) whose seam is unknown. */
type Origin = 'internal' | 'local' | 'edge'

const nameOf = (e: ts.Expression): string | null =>
  ts.isIdentifier(e) ? e.text : ts.isPropertyAccessExpression(e) ? e.name.text : null

/** A relative specifier resolving into `src/` / `worker/` is internal; `node:*`, bare packages and helpers are edges. */
function specOrigin(spec: string, relPath: string): Origin {
  if (!spec.startsWith('.')) return 'edge'
  const resolved = posix.normalize(posix.join(posix.dirname(relPath), spec))
  return INTERNAL_ROOTS.some(root => resolved.startsWith(root)) ? 'internal' : 'edge'
}

interface Bindings {
  /** Local name -> module specifier of an import binding. */
  readonly imports: ReadonlyMap<string, string>
  /** Local name -> every initializer bound to that name anywhere in the file. */
  readonly inits: ReadonlyMap<string, readonly ts.Expression[]>
  /** Every name declared in the file (variables, parameters, functions, classes, catch clauses). */
  readonly declared: ReadonlySet<string>
}

function collectBindings(sf: ts.SourceFile): Bindings {
  const imports = new Map<string, string>()
  const inits = new Map<string, ts.Expression[]>()
  const declared = new Set<string>()
  const declareNames = (name: ts.BindingName, init: ts.Expression | undefined): void => {
    if (ts.isIdentifier(name)) {
      declared.add(name.text)
      if (init !== undefined) inits.set(name.text, [...(inits.get(name.text) ?? []), init])
      return
    }
    for (const el of name.elements) if (!ts.isOmittedExpression(el)) declareNames(el.name, init)
  }
  const visit = (n: ts.Node): void => {
    if (ts.isImportDeclaration(n) && ts.isStringLiteral(n.moduleSpecifier)) {
      const spec = n.moduleSpecifier.text
      const clause = n.importClause
      if (clause?.name !== undefined) imports.set(clause.name.text, spec)
      const nb = clause?.namedBindings
      if (nb !== undefined && ts.isNamespaceImport(nb)) imports.set(nb.name.text, spec)
      if (nb !== undefined && ts.isNamedImports(nb))
        for (const el of nb.elements) imports.set(el.name.text, spec)
    } else if (ts.isVariableDeclaration(n) || ts.isParameter(n)) {
      declareNames(n.name, n.initializer)
    } else if ((ts.isFunctionDeclaration(n) || ts.isClassDeclaration(n)) && n.name !== undefined) {
      declared.add(n.name.text)
    } else if (ts.isCatchClause(n) && n.variableDeclaration !== undefined) {
      declareNames(n.variableDeclaration.name, undefined)
    }
    n.forEachChild(visit)
  }
  visit(sf)
  return { imports, inits, declared }
}

/** Origin of the root binding of `expr`, traced through imports, dynamic `import()` and local initializers. */
function originOf(
  expr: ts.Expression,
  b: Bindings,
  relPath: string,
  seen: Set<string> = new Set(),
): Origin {
  const e = unwrapExpression(expr)
  if (ts.isIdentifier(e)) {
    const spec = b.imports.get(e.text)
    if (spec !== undefined) return specOrigin(spec, relPath)
    if (!b.declared.has(e.text)) return 'edge'
    const inits = b.inits.get(e.text)
    if (inits === undefined || seen.has(e.text)) return 'local'
    seen.add(e.text)
    const origins = inits.map(init => originOf(init, b, relPath, seen))
    return origins.includes('internal') ? 'internal' : origins.includes('local') ? 'local' : 'edge'
  }
  if (
    ts.isCallExpression(e) &&
    e.expression.kind === ts.SyntaxKind.ImportKeyword &&
    e.arguments[0] !== undefined &&
    ts.isStringLiteralLike(e.arguments[0])
  )
    return specOrigin(e.arguments[0].text, relPath)
  if (
    ts.isAwaitExpression(e) ||
    ts.isPropertyAccessExpression(e) ||
    ts.isElementAccessExpression(e) ||
    ts.isCallExpression(e) ||
    ts.isNewExpression(e)
  )
    return originOf(e.expression, b, relPath, seen)
  return 'local'
}

/** True for `mock`, `t.mock`, `ctx.mock`: the node:test MockTracker receiver. */
const isNodeMockTracker = (e: ts.Expression): boolean => nameOf(e) === 'mock'

/** An import binding resolving into `src/` / `worker/`. */
const isInternalImport = (name: string, b: Bindings, relPath: string): boolean => {
  const spec = b.imports.get(name)
  return spec !== undefined && specOrigin(spec, relPath) === 'internal'
}

const isFunctionValue = (n: ts.Node): boolean =>
  (ts.isFunctionLike(n) && !ts.isConstructorDeclaration(n)) || ts.isCallExpression(n)

const memberName = (n: ts.PropertyName | ts.Expression | undefined): string | null =>
  n !== undefined && (ts.isIdentifier(n) || ts.isPrivateIdentifier(n) || ts.isStringLiteralLike(n))
    ? n.text
    : null

/** Every `return` expression of a function body, skipping nested functions. */
function returnsOf(f: ts.Node): ts.Expression[] {
  if (!('body' in f) || f.body === undefined) return []
  const body = f.body as ts.ConciseBody
  if (!ts.isBlock(body)) return [body]
  const out: ts.Expression[] = []
  const visit = (n: ts.Node): void => {
    if (ts.isReturnStatement(n)) {
      if (n.expression !== undefined) out.push(n.expression)
    } else if (!ts.isFunctionLike(n) && !ts.isClassLike(n)) n.forEachChild(visit)
  }
  body.forEachChild(visit)
  return out
}

type Cast = ts.AsExpression | ts.TypeAssertion
type NamedDeclaration =
  | ts.VariableDeclaration
  | ts.ParameterDeclaration
  | ts.BindingElement
  | ts.FunctionDeclaration
  | ts.ClassDeclaration

/** The two sides of `a ? b : c`, `a ?? b`, `a || b`, `a && b`: the operands an expression can yield. */
const LOGICAL: ReadonlySet<ts.SyntaxKind> = new Set([
  ts.SyntaxKind.QuestionQuestionToken,
  ts.SyntaxKind.BarBarToken,
  ts.SyntaxKind.AmpersandAmpersandToken,
])
const isLogical = (n: ts.Node): n is ts.BinaryExpression =>
  ts.isBinaryExpression(n) && LOGICAL.has(n.operatorToken.kind)

/**
 * The hand-made objects with behaviour of one file that a cast forces into our own code: `forced-fake`.
 *
 * Syntax only, within one file: variables are resolved by scope, calls of local functions to what they return.
 */
class ForcedFakes {
  readonly #b: Bindings
  readonly #rel: string
  readonly #named = new Map<string, NamedDeclaration[]>()
  readonly #types = new Map<string, ts.InterfaceDeclaration | ts.TypeAliasDeclaration>()
  readonly #casts: Cast[] = []
  readonly #uses = new Map<string, ts.Identifier[]>()
  /** Values of an expression; an entry in progress is empty, so a cycle ends. */
  readonly #values = new Map<ts.Node, readonly ts.Node[]>()

  constructor(sf: ts.SourceFile, b: Bindings, rel: string) {
    this.#b = b
    this.#rel = rel
    const visit = (n: ts.Node): void => {
      if (
        ts.isVariableDeclaration(n) ||
        ts.isParameter(n) ||
        ts.isBindingElement(n) ||
        ts.isFunctionDeclaration(n) ||
        ts.isClassDeclaration(n)
      ) {
        if (n.name !== undefined && ts.isIdentifier(n.name)) push(this.#named, n.name.text, n)
      } else if (ts.isInterfaceDeclaration(n) || ts.isTypeAliasDeclaration(n))
        this.#types.set(n.name.text, n)
      else if (ts.isAsExpression(n) || ts.isTypeAssertionExpression(n)) this.#casts.push(n)
      else if (ts.isIdentifier(n)) push(this.#uses, n.text, n)
      n.forEachChild(visit)
    }
    visit(sf)
  }

  /** Each forced object once, with the first cast that forces it. */
  find(): ReadonlyMap<ts.Node, Cast> {
    const out = new Map<ts.Node, Cast>()
    for (const cast of this.#casts) {
      if (!this.#isForced(cast)) continue
      for (const fake of this.#fakesIn(cast.expression)) if (!out.has(fake)) out.set(fake, cast)
    }
    // An object written inside another fake is part of that one's code.
    for (const fake of [...out.keys()])
      for (let p = fake.parent; p !== undefined; p = p.parent)
        if (out.has(p)) {
          out.delete(fake)
          break
        }
    return out
  }

  #isForced(cast: Cast): boolean {
    const { kind } = cast.type
    return kind === ts.SyntaxKind.NeverKeyword || kind === ts.SyntaxKind.AnyKeyword
      ? this.#reachesOurCode(cast, new Set())
      : this.#isOurType(cast.type)
  }

  /** Whether the value of `from` lands in an argument, a field or a declared type of our code. */
  #reachesOurCode(from: ts.Node, seen: Set<ts.Node>): boolean {
    const internal = (e: ts.Expression) => originOf(e, this.#b, this.#rel) === 'internal'
    for (let cur = from, p = from.parent; ; cur = p, p = p.parent) {
      if (seen.has(p)) return false
      seen.add(p)
      if (ts.isAsExpression(p) || ts.isSatisfiesExpression(p) || ts.isTypeAssertionExpression(p)) {
        if (this.#isOurType(p.type)) return true
      } else if (ts.isCallExpression(p) || ts.isNewExpression(p)) {
        if (p.expression === cur) return false
        if (internal(p.expression)) return true
        if (!this.#isGlobal(p.expression)) return false
      } else if (ts.isBinaryExpression(p) && p.operatorToken.kind === ts.SyntaxKind.EqualsToken)
        return p.right === cur && ts.isPropertyAccessExpression(p.left) && internal(p.left)
      else if (ts.isReturnStatement(p) || (ts.isArrowFunction(p) && p.body === cur)) {
        let f: ts.Node = p
        while (!ts.isFunctionLike(f)) f = f.parent
        return f.type !== undefined && this.#isOurType(f.type)
      } else if (ts.isVariableDeclaration(p)) {
        if (p.type !== undefined) return this.#isOurType(p.type)
        if (!ts.isIdentifier(p.name)) return false
        return (this.#uses.get(p.name.text) ?? []).some(
          use =>
            use !== p.name && this.#declarationOf(use) === p && this.#reachesOurCode(use, seen),
        )
      } else if (ts.isPropertyDeclaration(p) || ts.isParameter(p))
        return p.type !== undefined && this.#isOurType(p.type)
      else if (
        !(
          ts.isParenthesizedExpression(p) ||
          ts.isNonNullExpression(p) ||
          ts.isObjectLiteralExpression(p) ||
          ts.isArrayLiteralExpression(p) ||
          (ts.isPropertyAssignment(p) && p.initializer === cur) ||
          ts.isShorthandPropertyAssignment(p) ||
          ts.isSpreadElement(p) ||
          ts.isSpreadAssignment(p) ||
          ts.isConditionalExpression(p) ||
          ts.isAwaitExpression(p) ||
          isLogical(p)
        )
      )
        return false
    }
  }

  /** A type our code declares, also inside `Partial<..>`, `T[]`, `Parameters<typeof f>[0]` or an alias of this file. */
  #isOurType(type: ts.Node, seen: Set<ts.Node> = new Set()): boolean {
    if (seen.has(type)) return false
    seen.add(type)
    const ours = (n: ts.Node) => this.#isOurType(n, seen)
    if (ts.isTypeReferenceNode(type) || ts.isExpressionWithTypeArguments(type)) {
      let root: ts.Node = ts.isTypeReferenceNode(type) ? type.typeName : type.expression
      while (ts.isQualifiedName(root)) root = root.left
      if (!ts.isIdentifier(root)) return false
      if (isInternalImport(root.text, this.#b, this.#rel)) return true
      const local = this.#types.get(root.text)
      if (local !== undefined && ts.isTypeAliasDeclaration(local) && ours(local.type)) return true
      if (local !== undefined && ts.isInterfaceDeclaration(local))
        return (local.heritageClauses ?? []).some(h => h.types.some(ours))
      return (type.typeArguments ?? []).some(ours)
    }
    if (ts.isImportTypeNode(type)) {
      const spec = ts.isLiteralTypeNode(type.argument) ? type.argument.literal : undefined
      return (
        spec !== undefined &&
        ts.isStringLiteral(spec) &&
        specOrigin(spec.text, this.#rel) === 'internal'
      )
    }
    if (ts.isTypeQueryNode(type)) {
      let root = type.exprName
      while (ts.isQualifiedName(root)) root = root.left
      return ts.isIdentifier(root) && originOf(root, this.#b, this.#rel) === 'internal'
    }
    if (ts.isIndexedAccessTypeNode(type)) return ours(type.objectType)
    if (
      ts.isUnionTypeNode(type) ||
      ts.isIntersectionTypeNode(type) ||
      ts.isArrayTypeNode(type) ||
      ts.isTupleTypeNode(type) ||
      ts.isParenthesizedTypeNode(type) ||
      ts.isTypeOperatorNode(type)
    )
      return type.forEachChild(c => (ours(c) ? true : undefined)) === true
    return false
  }

  /** The hand-made objects and local classes with behaviour that `e` yields or holds. */
  #fakesIn(e: ts.Expression, out: Set<ts.Node> = new Set(), seen: Set<ts.Node> = new Set()) {
    for (const v of this.#valuesOf(e)) {
      if (seen.has(v)) continue
      seen.add(v)
      if (ts.isClassLike(v)) {
        if (v.members.some(m => this.#behaves(m))) out.add(v)
      } else if (ts.isObjectLiteralExpression(v)) {
        if (v.properties.some(p => this.#behaves(p))) out.add(v)
        for (const p of v.properties) {
          const held = ts.isSpreadAssignment(p) ? p.expression : fieldValue(p)
          if (held !== null) this.#fakesIn(held, out, seen)
        }
      }
    }
    return out
  }

  #behaves(p: ts.ObjectLiteralElementLike | ts.ClassElement): boolean {
    if (ts.isMethodDeclaration(p) || ts.isAccessor(p)) return true
    const value = fieldValue(p)
    return value !== null && this.#valuesOf(value).some(isFunctionValue)
  }

  /** The object literals, classes and functions of this file that `e` can yield. */
  #valuesOf(e: ts.Expression): readonly ts.Node[] {
    const u = unwrapExpression(e)
    const known = this.#values.get(u)
    if (known !== undefined) return known
    this.#values.set(u, [])
    const values = this.#resolve(u)
    this.#values.set(u, values)
    return values
  }

  #resolve(u: ts.Expression): readonly ts.Node[] {
    const all = (es: readonly ts.Expression[]) => es.flatMap(x => this.#valuesOf(x))
    if (
      ts.isObjectLiteralExpression(u) ||
      ts.isArrowFunction(u) ||
      ts.isFunctionExpression(u) ||
      ts.isClassExpression(u)
    )
      return [u]
    if (ts.isIdentifier(u)) return this.#declared(this.#declarationOf(u))
    if (ts.isArrayLiteralExpression(u)) return all(u.elements)
    if (ts.isSpreadElement(u) || ts.isAwaitExpression(u)) return this.#valuesOf(u.expression)
    if (ts.isConditionalExpression(u)) return all([u.whenTrue, u.whenFalse])
    if (isLogical(u)) return all([u.left, u.right])
    if (ts.isPropertyAccessExpression(u)) return this.#member(u.expression, u.name.text)
    if (ts.isCallExpression(u) || ts.isNewExpression(u)) {
      const { expression: callee } = u
      if (nameOf(callee) === 'fn' && ts.isPropertyAccessExpression(callee)) {
        if (isNodeMockTracker(callee.expression)) return [u]
      }
      // `Object.assign(real, { .. })`, `Promise.resolve({ .. })`, `new Proxy(real, { .. })`.
      if (this.#isGlobal(callee)) return all(u.arguments ?? [])
      const made = this.#valuesOf(callee)
      return ts.isNewExpression(u)
        ? made.filter(ts.isClassLike)
        : made.flatMap(f => (ts.isFunctionLike(f) ? all(returnsOf(f)) : []))
    }
    return []
  }

  #declared(d: NamedDeclaration | null): readonly ts.Node[] {
    if (d === null) return []
    if (ts.isFunctionDeclaration(d) || ts.isClassDeclaration(d)) return [d]
    if (!ts.isBindingElement(d))
      return d.initializer === undefined ? [] : this.#valuesOf(d.initializer)
    const owner = d.parent.parent
    const name = memberName((d.propertyName ?? d.name) as ts.PropertyName)
    const from = ts.isVariableDeclaration(owner) ? owner.initializer : undefined
    return from === undefined || name === null || !ts.isObjectBindingPattern(d.parent)
      ? []
      : this.#member(from, name)
  }

  #member(owner: ts.Expression, name: string): readonly ts.Node[] {
    return this.#valuesOf(owner).flatMap(v => {
      const members = ts.isObjectLiteralExpression(v)
        ? v.properties
        : ts.isClassLike(v)
          ? v.members
          : []
      return [...members].flatMap((m): readonly ts.Node[] => {
        if (memberName(m.name) !== name) return []
        const value = fieldValue(m)
        return value !== null ? this.#valuesOf(value) : ts.isMethodDeclaration(m) ? [m] : []
      })
    })
  }

  /** A name nothing in the file declares or imports. */
  #isGlobal(callee: ts.Expression): boolean {
    let root = unwrapExpression(callee)
    while (ts.isPropertyAccessExpression(root)) root = unwrapExpression(root.expression)
    return (
      ts.isIdentifier(root) && !this.#b.declared.has(root.text) && !this.#b.imports.has(root.text)
    )
  }

  /** The declaration `use` refers to: the one in the closest scope around it. */
  #declarationOf(use: ts.Identifier): NamedDeclaration | null {
    const candidates = this.#named.get(use.text)
    if (candidates === undefined) return null
    const byScope = new Map(candidates.map(d => [scopeOf(d), d]))
    for (let p: ts.Node = use; p !== undefined; p = p.parent) {
      const d = byScope.get(p)
      if (d !== undefined) return d
    }
    return null
  }
}

const push = <T,>(map: Map<string, T[]>, key: string, value: T): void => {
  const list = map.get(key)
  if (list === undefined) map.set(key, [value])
  else list.push(value)
}

/** The value of a field: `x: v`, `x`, or a class's `x = v`. */
const fieldValue = (p: ts.ObjectLiteralElementLike | ts.ClassElement): ts.Expression | null =>
  ts.isPropertyAssignment(p)
    ? p.initializer
    : ts.isShorthandPropertyAssignment(p)
      ? p.name
      : ts.isPropertyDeclaration(p)
        ? (p.initializer ?? null)
        : null

function scopeOf(d: NamedDeclaration): ts.Node {
  let p: ts.Node = d.parent
  while (
    !(
      ts.isBlock(p) ||
      ts.isSourceFile(p) ||
      ts.isCaseBlock(p) ||
      ts.isModuleBlock(p) ||
      ts.isFunctionLike(p) ||
      ts.isForStatement(p) ||
      ts.isForOfStatement(p) ||
      ts.isForInStatement(p) ||
      ts.isCatchClause(p)
    )
  )
    p = p.parent
  return p
}

const lineOf = (sf: ts.SourceFile, n: ts.Node): number =>
  sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1

/** Without white space, and without the trailing comma the formatter adds when it breaks a line. */
const codeOf = (n: ts.Node, sf: ts.SourceFile): string =>
  n
    .getText(sf)
    .replace(/\s+/g, '')
    .replace(/,(?=[)\]}])/g, '')

/** `{ run, event }` or `class FakeStore`. */
const outlineOf = (fake: ts.Node): string =>
  ts.isObjectLiteralExpression(fake)
    ? `{ ${fake.properties.map(p => memberName(p.name) ?? '..').join(', ')} }`
    : `class ${(ts.isClassLike(fake) ? fake.name?.text : undefined) ?? ''}`.trim()

/** Whether the file itself imports from the confirmation kernel. */
const importsKernel = (sf: ts.SourceFile, relPath: string): boolean =>
  sf.statements.some(
    s =>
      (ts.isImportDeclaration(s) || ts.isExportDeclaration(s)) &&
      s.moduleSpecifier !== undefined &&
      ts.isStringLiteral(s.moduleSpecifier) &&
      s.moduleSpecifier.text.startsWith('.') &&
      posix.join(posix.dirname(relPath), s.moduleSpecifier.text).startsWith('src/server/kernel/'),
  )

/** The pure detector: every fake in one file of `tests/`. */
export function scanInternalMockHits(sourceText: string, relPath: string): InternalMockHit[] {
  const sf = ts.createSourceFile(
    relPath,
    sourceText,
    ts.ScriptTarget.Latest,
    true,
    ts.ScriptKind.TS,
  )
  return scanSourceFile(sf, relPath)
}

function scanSourceFile(sf: ts.SourceFile, relPath: string): InternalMockHit[] {
  const b = collectBindings(sf)
  const hits: InternalMockHit[] = []
  const hit = (kind: InternalMockKind, node: ts.Node, target: string): void => {
    hits.push({ kind, line: lineOf(sf, node), target, code: codeOf(node, sf), judged: true })
  }
  /** A mock / patch target fails closed: an internal seam or an untraceable test-local value. */
  const mockable = (e: ts.Expression): boolean => originOf(e, b, relPath) !== 'edge'
  /** `Object.defineProperty` also forges test inputs (getter traps on local objects): only an internal seam counts. */
  const internal = (e: ts.Expression): boolean => originOf(e, b, relPath) === 'internal'
  const visit = (n: ts.Node): void => {
    if (ts.isCallExpression(n) && ts.isPropertyAccessExpression(n.expression)) {
      const method = n.expression.name.text
      const recv = n.expression.expression
      const recvName = nameOf(recv)
      const arg0 = n.arguments[0]
      if (arg0 !== undefined) {
        const frameworkModule =
          recvName !== null && MOCK_FRAMEWORKS.has(recvName) && MODULE_MOCKERS.has(method)
        const nodeModule = method === 'module' && isNodeMockTracker(recv)
        if ((frameworkModule || nodeModule) && ts.isStringLiteralLike(arg0)) {
          if (specOrigin(arg0.text, relPath) === 'internal') hit('mock-module', n, arg0.text)
        } else if (
          ((NODE_MOCK_TARGETERS.has(method) && isNodeMockTracker(recv)) ||
            (method === 'spyOn' && recvName !== null && MOCK_FRAMEWORKS.has(recvName))) &&
          mockable(arg0)
        ) {
          hit('mock-method', n, arg0.getText(sf))
        } else if (
          method === 'defineProperty' &&
          ts.isIdentifier(recv) &&
          recv.text === 'Object' &&
          internal(arg0)
        ) {
          hit('define-property', n, arg0.getText(sf))
        }
      }
    }
    if (
      ts.isBinaryExpression(n) &&
      n.operatorToken.kind === ts.SyntaxKind.EqualsToken &&
      ts.isPropertyAccessExpression(n.left)
    ) {
      const owner = unwrapExpression(n.left.expression)
      if (
        ts.isPropertyAccessExpression(owner) &&
        owner.name.text === 'prototype' &&
        mockable(owner.expression)
      )
        hit('prototype-patch', n, n.left.getText(sf))
    }
    n.forEachChild(visit)
  }
  visit(sf)
  const judged = !importsKernel(sf, relPath)
  for (const [fake, cast] of new ForcedFakes(sf, b, relPath).find()) {
    const type = cast.type.getText(sf).replace(/\s+/g, ' ')
    const target = `${outlineOf(fake)} forced by \`as ${type}\` (line ${lineOf(sf, cast.type)})`
    hits.push({
      kind: 'forced-fake',
      line: lineOf(sf, fake),
      target,
      code: codeOf(fake, sf),
      judged,
    })
  }
  return hits
}

interface PlacedHit extends InternalMockHit {
  readonly path: string
}

/** The hits of `now` that pair with no hit of `was`: first in the same file, then anywhere in the tree. */
function newHits(now: readonly PlacedHit[], was: readonly PlacedHit[]): PlacedHit[] {
  // A base fake goes to a judged file before it goes to one that is not judged.
  let fresh = [...now].sort((x, y) => Number(y.judged) - Number(x.judged))
  let spare = was
  const pairings: ((h: PlacedHit) => string)[] = [
    h => `${h.kind}\0${h.code}\0${h.path}`,
    h => `${h.kind}\0${h.code}`,
  ]
  for (const keyOf of pairings) {
    const pool = Map.groupBy(spare, keyOf)
    fresh = fresh.filter(h => pool.get(keyOf(h))?.shift() === undefined)
    spare = [...pool.values()].flat()
  }
  return fresh.filter(h => h.judged)
}

const isJudgedFile = (rel: string): boolean => rel.startsWith('tests/') && /\.m?ts$/.test(rel)

function check(ctx: RepoInvariantContext): string[] {
  const loaded = ctx.base()
  if (loaded.kind === 'no_base') return [`could not judge which fakes are new: ${loaded.reason}`]
  const { paths, old } = loaded.base
  // A file that equals its base adds nothing, so only the changed ones are parsed.
  const now = (ctx.exists('tests') ? ctx.files('tests') : [])
    .filter(rel => isJudgedFile(rel) && (!paths.has(rel) || old.has(rel)))
    .flatMap(path => scanSourceFile(ctx.sourceFile(path), path).map(h => ({ ...h, path })))
  const was = [...old]
    .filter(([rel]) => isJudgedFile(rel))
    .flatMap(([path, text]) => scanInternalMockHits(text, path).map(h => ({ ...h, path })))
  return newHits(now, was)
    .sort((x, y) => x.path.localeCompare(y.path) || x.line - y.line)
    .map(
      h =>
        `${h.path}:${h.line} new ${h.kind}: ${h.target}. This is a hand-made copy of our own code: the test proves the ` +
        'copy, not the product. Use the real part and script only the outside (model server, target app, container ' +
        'program, clock, network); for the run store use `realRunStore` of tests/helpers/real-run-store.ts',
    )
}

const ENGINE = 'export class Engine {\n  start(): void {}\n}\n'
const IMPORT = "import { Engine } from '../src/server/engine.ts'\n"
const OLD_FAKE = `${IMPORT}export const engine = { start: () => {} } as unknown as Engine\n`
// Assembled, so that scripts-test-path-literals never counts a fixture path as a suite selector.
const fixtureTest = (stem: string): string => `tests/${stem}.test.ts`

export const invariant: RepoInvariant = {
  id: 'no-internal-mocks',
  description:
    'a change adds no new hand-made copy of our own src/ or worker/ code to tests/ (helpers included): only the outside ' +
    'is scripted',
  check,
  fixtures: {
    base: { 'src/server/engine.ts': ENGINE, [fixtureTest('old')]: OLD_FAKE },
    clean: {
      'src/server/engine.ts': ENGINE,
      'tests/helpers/moved.ts': OLD_FAKE.replace('../src', '../../src'),
      [fixtureTest('edges')]:
        `import { test } from 'node:test'\n${IMPORT}` +
        "test('edges only', t => {\n  t.mock.method(Date, 'now', () => 0)\n" +
        "  t.mock.method(globalThis, 'fetch', async () => new Response('{}'))\n  new Engine().start()\n})\n",
    },
    violating: {
      'src/server/engine.ts': ENGINE,
      [fixtureTest('old')]: OLD_FAKE,
      [fixtureTest('copy')]: OLD_FAKE,
    },
  },
}
