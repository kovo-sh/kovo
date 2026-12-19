/**
 * C98 W0C formal-parameter handler input keys for `/kovo-shared/entrypoint-sink-index.jsonl` (advisory, `$0`). Recorded
 * DURING the index's own single walk (TS / JS parser files + the run's polyglot IR; never a second parse), one
 * structural rule and no key / parameter wordlist: a literal key read off an access chain whose root identifier is a
 * formal parameter of the handler symbol (`formalParamsOf(file, symbol).has(root)`) is an input key of that handler.
 * Literal keys, any language:
 *   - a string / symbol subscript (`request.POST['username']`, `params[:id]`);
 *   - the first positional string / symbol argument of a member call (`request.GET.get('next')`, `c.Param("id")`);
 *   - a property name no further access reads through (`req.body.username`; `request.GET` before `.get('next')` and
 *     `request.POST` before `['username']` are containers, a called member is a method, never a key);
 *   - a destructured property name (`const { id } = req.params`, a destructured formal `({ projectId }) => ...`).
 * A symbol's formal parameters are those of its FIRST function-shaped definition in the walk (nested closures inside a
 * handler never add formals to it). Resolution of a registration to its handler definition is the call graph's
 * cross-file import resolution (`surface-entrypoint-sink-multihop.ts`).
 */
import ts from 'typescript-v6'
import type { Expr, Param } from './syntax/polyglot-ir.ts'

/** A resolved handler definition's location and its sorted unique formal-parameter-rooted literal keys. */
export interface HandlerInputs {
  readonly handlerAt: string
  readonly inputKeys: readonly string[]
}

/** Per-build recorder (local to one `buildEntrypointSinkIndex` call; dropped with it). */
export interface HandlerInputKeys {
  /** A polyglot IR function declaration's formals under its scope-qualified symbol. */
  irFunction(file: string, symbol: string, line: number, params: readonly Param[]): void
  /** Every TS / JS node the index visits, with the symbol the walk attributes it to. */
  tsNode(file: string, sym: string | null, n: ts.Node, sf: ts.SourceFile): void
  /** Every polyglot IR node the index visits, with the symbol the walk attributes it to. */
  irNode(file: string, sym: string | null, node: unknown): void
  /** The handler defined as `symbol` in `file`, or `null` when the walk saw no function-shaped definition of it. */
  inputsOf(file: string, symbol: string): HandlerInputs | null
}

type Handler = { line: number; formals: ReadonlySet<string>; keys: Set<string> }
const symKey = (file: string, symbol: string): string => `${file}\0${symbol}`

export function createHandlerInputKeys(): HandlerInputKeys {
  const handlers = new Map<string, Handler>()
  /** Literal keys per `file\0symbol`, per chain root identifier (filtered by the formals when read). */
  const reads = new Map<string, Map<string, Set<string>>>()
  /** Accesses another access reads through (containers) and called members (methods): never property keys. */
  const containers = new WeakSet<object>()
  const called = new WeakSet<object>()

  const formalParamsOf = (file: string, symbol: string): ReadonlySet<string> =>
    handlers.get(symKey(file, symbol))?.formals ?? new Set()
  const define = (file: string, symbol: string, line: number, formals: Strs, keys: Strs) => {
    const k = symKey(file, symbol)
    if (!handlers.has(k)) handlers.set(k, { line, formals: new Set(formals), keys: new Set(keys) })
  }
  const paramRootedKey = (
    file: string,
    symbol: string | null,
    root: string | null,
    key: string | null,
  ) => {
    if (symbol === null || root === null || key === null) return
    const k = symKey(file, symbol)
    const byRoot = reads.get(k) ?? new Map<string, Set<string>>()
    reads.set(k, byRoot)
    const set = byRoot.get(root) ?? new Set<string>()
    byRoot.set(root, set.add(key))
  }

  return {
    irFunction(file, symbol, line, params) {
      define(
        file,
        symbol,
        line,
        params.map(p => p.name),
        [],
      )
    },
    tsNode(file, sym, n, sf) {
      const line = (): number => sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1
      if (ts.isFunctionDeclaration(n) || ts.isMethodDeclaration(n)) {
        const name =
          n.name && (ts.isIdentifier(n.name) || ts.isStringLiteral(n.name)) ? n.name.text : sym
        if (name !== null) define(file, name, line(), ...tsFormals(n.parameters))
      } else if ((ts.isArrowFunction(n) || ts.isFunctionExpression(n)) && sym !== null)
        define(file, sym, line(), ...tsFormals(n.parameters))
      else if (ts.isPropertyAccessExpression(n)) {
        if (!called.has(n)) containers.add(n.expression)
        if (!called.has(n) && !containers.has(n))
          paramRootedKey(file, sym, tsRoot(n.expression), n.name.text)
      } else if (ts.isElementAccessExpression(n)) {
        containers.add(n.expression)
        paramRootedKey(file, sym, tsRoot(n.expression), tsLiteral(n.argumentExpression))
      } else if (ts.isCallExpression(n) && ts.isPropertyAccessExpression(n.expression)) {
        called.add(n.expression)
        const key = tsLiteral(n.arguments[0])
        if (key !== null) containers.add(n.expression.expression)
        paramRootedKey(file, sym, tsRoot(n.expression.expression), key)
      } else if (
        ts.isVariableDeclaration(n) &&
        n.initializer &&
        ts.isObjectBindingPattern(n.name)
      ) {
        containers.add(n.initializer)
        const root = tsRoot(n.initializer)
        for (const key of tsPatternKeys(n.name)) paramRootedKey(file, sym, root, key)
      }
    },
    irNode(file, sym, node) {
      if (node === null || typeof node !== 'object' || !('kind' in node)) return
      const e = node as Expr
      if (e.kind === 'func' && sym !== null)
        define(
          file,
          sym,
          e.span.startLine,
          e.params.map(p => p.name),
          [],
        )
      else if (e.kind === 'member') {
        if (!called.has(e)) containers.add(e.object)
        if (!called.has(e) && !containers.has(e))
          paramRootedKey(file, sym, irRoot(e.object), e.property)
      } else if (e.kind === 'index') {
        containers.add(e.object)
        paramRootedKey(file, sym, irRoot(e.object), irLiteral(e.index))
      } else if (e.kind === 'call' && e.callee.kind === 'member') {
        called.add(e.callee)
        const first = e.args.find(a => a.name === null && !a.spread)
        const key = first ? irLiteral(first.value) : null
        if (key !== null) containers.add(e.callee.object)
        paramRootedKey(file, sym, irRoot(e.callee.object), key)
      }
    },
    inputsOf(file, symbol) {
      const h = handlers.get(symKey(file, symbol))
      if (!h) return null
      const formals = formalParamsOf(file, symbol)
      const keys = new Set(h.keys)
      for (const [root, set] of reads.get(symKey(file, symbol)) ?? [])
        if (formals.has(root)) for (const key of set) keys.add(key)
      return { handlerAt: `${file}:${h.line}`, inputKeys: [...keys].sort() }
    },
  }
}

type Strs = readonly string[]
/** The root identifier of a property / subscript / call chain (`request.GET.get` -> `request`), else `null`. */
function tsRoot(e: ts.Expression): string | null {
  if (ts.isIdentifier(e)) return e.text
  if (ts.isPropertyAccessExpression(e) || ts.isElementAccessExpression(e) || ts.isCallExpression(e))
    return tsRoot(e.expression)
  return null
}
const tsLiteral = (e: ts.Node | undefined): string | null =>
  e && (ts.isStringLiteral(e) || ts.isNoSubstitutionTemplateLiteral(e)) ? e.text : null
/** Leaf property names of an object destructuring pattern (`{ a, b: { c } }` -> `a`, `c`). */
function tsPatternKeys(p: ts.BindingPattern): string[] {
  if (ts.isArrayBindingPattern(p))
    return p.elements.flatMap(el =>
      ts.isBindingElement(el) && !ts.isIdentifier(el.name) ? tsPatternKeys(el.name) : [],
    )
  return p.elements.flatMap(el => {
    if (!ts.isIdentifier(el.name)) return tsPatternKeys(el.name)
    const prop = el.propertyName ?? el.name
    return ts.isIdentifier(prop) || ts.isStringLiteral(prop) ? [prop.text] : []
  })
}
/** Every identifier a binding name introduces (`{ a, b: [c] }` -> `a`, `c`). */
function tsBound(name: ts.BindingName): string[] {
  if (ts.isIdentifier(name)) return [name.text]
  return name.elements.flatMap(el => (ts.isBindingElement(el) ? tsBound(el.name) : []))
}
/** A parameter list's formals (every bound identifier) and its destructured-formal keys. */
function tsFormals(params: readonly ts.ParameterDeclaration[]): [Strs, Strs] {
  const keys = params.flatMap(p => (ts.isIdentifier(p.name) ? [] : tsPatternKeys(p.name)))
  return [params.flatMap(p => tsBound(p.name)), keys]
}
function irRoot(e: Expr): string | null {
  if (e.kind === 'ident') return e.name
  if (e.kind === 'member' || e.kind === 'index') return irRoot(e.object)
  return e.kind === 'call' ? irRoot(e.callee) : null
}
const irLiteral = (e: Expr): string | null =>
  e.kind === 'string' ? e.value : e.kind === 'symbol' ? e.name : null
