/**
 * TS / JS handler location for the guard-anchor verifier (`layer: discovery`): the smallest exported handler, router
 * registration (`router.post(path, ...mw, fn)`) or tRPC router procedure enclosing an anchor line.
 *
 * Router registrations are found in the module body AND inside live router factory functions, nested to any depth
 * (`export function adminRoutes() { const r = Router(); r.use(requireAdmin); r.delete('/x', fn); return r }`). A
 * top-level factory is live when it is exported (named, default, re-exported, `module.exports` / `exports.x`) or called
 * in its own file; every function nested in a live factory is scanned. Express router-level middleware gates a
 * registration structurally: a `<recv>.use(...)` statement on the SAME receiver that precedes it in its block or an
 * enclosing block of the same function, either path-less with exactly one middleware (`r.use(mw)`) or prefixed by a
 * literal mount path the registration's literal path lies under (`r.use('/admin', mw)` gates `r.post('/admin/x')`).
 * A `.use` inside a conditional block, after the registration, on another receiver, under an unrelated or non-literal
 * prefix, or a multi-argument call whose first argument is not a literal path (path vs middleware is ambiguous) never
 * gates. Names never matter: only the receiver identity, statement order and literal paths.
 *
 * CommonJS exports count as exports (`module.exports = X`, `module.exports = new X()`, `exports.x = X`,
 * `module.exports = { a, b: c }`, `export default new X()`): a class instantiated or named by one is an exported
 * handler class, and the methods of an exported class are live router factories (`init() { this.router.get(...) }`).
 * A bound handler or middleware reference (`ctl.update.bind(this)`) is its callee (`ctl.update`): `Function#bind` only
 * fixes the receiver, never the body that runs.
 */
import ts from 'typescript-v6'

export interface Handler {
  readonly symbol: string
  readonly node: ts.Node
  readonly decs: readonly ts.Decorator[]
  /** Router middleware arguments, preceding `.use` middleware, and tRPC procedure-builder roots guarding the handler. */
  readonly gates: readonly ts.Expression[]
  /**
   * A router registration's NAMED terminal handler (`router.post(path, ...mw, updateUser)`, `ctl.update.bind(this)` ->
   * `ctl.update`): the last hop of the operation's own `route -> middleware -> handler` chain, resolved to its
   * module-local or imported definition.
   */
  readonly terminal: ts.Identifier | ts.PropertyAccessExpression | null
  /** Route-template parameter names of a router registration (`/x/:id` -> `id`): request entity-ID selectors. */
  readonly routeParams: ReadonlySet<string>
  /** A router registration's own literal `METHOD path` (`all` = every method); null for any other handler shape. */
  readonly route: { readonly method: string; readonly path: string } | null
  readonly start: number
  readonly end: number
  readonly span: number
}

const ROUTER_VERBS: ReadonlySet<string> = new Set([
  'get',
  'post',
  'put',
  'patch',
  'delete',
  'head',
  'options',
  'all',
])

const lineOf = (sf: ts.SourceFile, pos: number): number =>
  sf.getLineAndCharacterOfPosition(pos).line + 1

/** Root identifier of a builder chain (`adminProcedure.input(x).mutation(fn)` -> `adminProcedure`). */
function chainRoot(e: ts.Expression): ts.Identifier | null {
  let cur: ts.Expression = e
  for (;;) {
    if (ts.isCallExpression(cur)) cur = cur.expression
    else if (ts.isPropertyAccessExpression(cur)) cur = cur.expression
    else return ts.isIdentifier(cur) ? cur : null
  }
}

/**
 * The function a `Function#bind` call produces (`ctl.update.bind(this)` -> `ctl.update`, nested binds unwrapped); any
 * other expression is returned unchanged. `bind` is the language's own receiver-fixing member, never a name heuristic.
 */
export function boundCallee(e: ts.Expression): ts.Expression {
  let cur = e
  while (
    ts.isCallExpression(cur) &&
    ts.isPropertyAccessExpression(cur.expression) &&
    cur.expression.name.text === 'bind'
  )
    cur = cur.expression.expression
  return cur
}

/** A named function reference (`updateUser`, `ctl.update`): the shape a terminal handler / middleware hop resolves. */
const isNamedRef = (e: ts.Expression): e is ts.Identifier | ts.PropertyAccessExpression =>
  ts.isIdentifier(e) || ts.isPropertyAccessExpression(e)

/** `module.exports`, `module.exports.x` or `exports.x`: an assignment target that exports from a CommonJS module. */
function isCommonJsExportTarget(left: ts.Expression): boolean {
  for (let cur = left; ts.isPropertyAccessExpression(cur); cur = cur.expression) {
    const obj = cur.expression
    if (ts.isIdentifier(obj) && obj.text === 'exports') return true
    if (ts.isIdentifier(obj) && obj.text === 'module') return cur.name.text === 'exports'
  }
  return false
}

/** Names a CommonJS / default export statement exports (`module.exports = new X()` -> `X`); empty for any other. */
function commonJsExported(st: ts.Statement): readonly string[] {
  let value: ts.Expression
  if (ts.isExportAssignment(st)) value = st.expression
  else if (
    ts.isExpressionStatement(st) &&
    ts.isBinaryExpression(st.expression) &&
    st.expression.operatorToken.kind === ts.SyntaxKind.EqualsToken
  ) {
    if (!isCommonJsExportTarget(st.expression.left)) return []
    value = st.expression.right
  } else return []
  const nameOf = (e: ts.Expression): string[] => {
    if (ts.isIdentifier(e)) return [e.text]
    if (ts.isNewExpression(e) && ts.isIdentifier(e.expression)) return [e.expression.text]
    return []
  }
  if (!ts.isObjectLiteralExpression(value)) return nameOf(value)
  return value.properties.flatMap(p =>
    ts.isShorthandPropertyAssignment(p)
      ? [p.name.text]
      : ts.isPropertyAssignment(p)
        ? nameOf(p.initializer)
        : [],
  )
}

/** Router-level middleware recorded by `<recv>.use(...)`: a literal mount prefix (null = every path) and its middleware. */
interface RouterUse {
  readonly prefix: string | null
  readonly mws: readonly ts.Expression[]
}
type Uses = ReadonlyMap<string, readonly RouterUse[]>

/** A `<recv>.use(...)` statement's gating middleware, else null (not a `.use`, or path vs middleware is ambiguous). */
function routerUseOf(call: ts.CallExpression): RouterUse | null {
  const [first, ...rest] = call.arguments.map(boundCallee)
  if (!first) return null
  if (ts.isStringLiteralLike(first))
    return rest.length > 0 ? { prefix: first.text, mws: rest } : null
  return call.arguments.length === 1 && !ts.isArrayLiteralExpression(first)
    ? { prefix: null, mws: [first] }
    : null
}

/** True when a literal registration path lies under a `.use` mount prefix (`/admin` covers `/admin` and `/admin/x`). */
const underPrefix = (path: string | null, prefix: string | null): boolean => {
  if (prefix === null) return true
  if (path === null) return false
  // @syntactic-regex: Trim trailing URL path separators from a mount prefix.
  const p = prefix.replace(/\/+$/, '')
  return p === '' || path === p || path.startsWith(`${p}/`)
}

type FnWithBody = ts.FunctionLikeDeclaration & { readonly body: ts.ConciseBody }
const isFnWithBody = (n: ts.Node): n is FnWithBody =>
  ts.isFunctionLike(n) && 'body' in n && n.body !== undefined

/** Identifiers some call expression of the file invokes directly (`routes(app)` -> `routes`). */
function calledNames(sf: ts.SourceFile): ReadonlySet<string> {
  const out = new Set<string>()
  const visit = (n: ts.Node): void => {
    if (ts.isCallExpression(n) && ts.isIdentifier(n.expression)) out.add(n.expression.text)
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return out
}

export function findHandlerAt(sf: ts.SourceFile, targetLine: number): Handler | null {
  const reExp = new Set<string>()
  for (const st of sf.statements) {
    if (ts.isExportDeclaration(st) && st.exportClause && ts.isNamedExports(st.exportClause))
      for (const el of st.exportClause.elements) reExp.add((el.propertyName ?? el.name).text)
    else for (const name of commonJsExported(st)) reExp.add(name)
  }
  const hasExp = (n: ts.Node) =>
    (ts.canHaveModifiers(n) ? ts.getModifiers(n) : undefined)?.some(
      m => m.kind === ts.SyntaxKind.ExportKeyword,
    ) ?? false
  const out: Handler[] = []
  const add = (
    symbol: string,
    node: ts.Node,
    decs: readonly ts.Decorator[],
    gates: readonly ts.Expression[] = [],
    routeParams: ReadonlySet<string> = new Set(),
    terminal: Handler['terminal'] = null,
    route: Handler['route'] = null,
  ) => {
    const start = Math.min(
      lineOf(sf, node.getStart(sf)),
      ...decs.map(d => lineOf(sf, d.getStart(sf))),
    )
    const end = lineOf(sf, node.getEnd())
    if (targetLine >= start && targetLine <= end)
      out.push({
        symbol,
        node,
        decs,
        gates,
        routeParams,
        terminal,
        route,
        start,
        end,
        span: end - start,
      })
  }
  const addRouterProcedures = (owner: string, init: ts.CallExpression) => {
    for (const arg of init.arguments)
      if (ts.isObjectLiteralExpression(arg))
        for (const p of arg.properties)
          if (ts.isPropertyAssignment(p) && ts.isIdentifier(p.name)) {
            const root = chainRoot(p.initializer)
            add(`${owner}.${p.name.text}`, p, [], root ? [root] : [])
          }
  }
  /**
   * Router registration: `router.post('/path', ...middleware, handler)` (the handler is the last arg: an inline function
   * scanned in place, or a named handler resolved along the operation's own chain as its `terminal`), gated first by
   * the receiver's preceding `.use` middleware whose mount prefix covers its literal path. Below the module body only
   * an HTTP-verb call with a literal `/` path registers (`cache.get('k', fallback)` in a factory is no route).
   */
  const addRegistration = (call: ts.CallExpression, uses: Uses, moduleBody: boolean) => {
    const args = call.arguments.map(boundCallee),
      last = args[args.length - 1]
    if (!ts.isPropertyAccessExpression(call.expression) || args.length < 2) return
    if (!last || !(ts.isFunctionLike(last) || isNamedRef(last))) return
    const routeArg = args[0]
    const route = routeArg && ts.isStringLiteralLike(routeArg) ? ` ${routeArg.text}` : ''
    const verb = call.expression.name.text.toLowerCase()
    const routed = ROUTER_VERBS.has(verb) && route.startsWith(' /')
    // A member / bound terminal (`ctl.update.bind(this)`) registers only as an HTTP-verb call with a literal `/` path.
    const plain =
      ts.isFunctionLike(last) || (ts.isIdentifier(last) && last === call.arguments.at(-1))
    if (!routed && (!moduleBody || !plain)) return
    // @syntactic-regex: Express colon-prefixed parameter names in a literal route template.
    const routeParams = new Set([...route.matchAll(/:(\w+)/g)].map(x => x[1]!))
    const path = route ? route.trim() : null
    const used = (uses.get(call.expression.expression.getText(sf)) ?? []).flatMap(u =>
      underPrefix(path, u.prefix) ? u.mws : [],
    )
    add(
      `${call.expression.getText(sf)}${route}`,
      call,
      [],
      [...used, ...args.slice(route ? 1 : 0, -1)],
      routeParams,
      isNamedRef(last) ? last : null,
      route && ROUTER_VERBS.has(verb) ? { method: verb.toUpperCase(), path: route.trim() } : null,
    )
  }
  const called = calledNames(sf)
  const liveClass = (c: ts.ClassDeclaration): boolean =>
    c.name !== undefined && (hasExp(c) || reExp.has(c.name.text))
  /** True when a module-level function is a live router factory (see module doc). */
  const liveFactory = (fn: FnWithBody): boolean => {
    if (ts.isFunctionDeclaration(fn))
      return (
        hasExp(fn) ||
        (fn.name !== undefined && (reExp.has(fn.name.text) || called.has(fn.name.text)))
      )
    const p = fn.parent
    if (ts.isExportAssignment(p)) return true
    if (ts.isVariableDeclaration(p) && ts.isIdentifier(p.name)) {
      const st = p.parent.parent
      return (
        (ts.isVariableStatement(st) && hasExp(st)) ||
        reExp.has(p.name.text) ||
        called.has(p.name.text)
      )
    }
    if (ts.isBinaryExpression(p) && p.operatorToken.kind === ts.SyntaxKind.EqualsToken) {
      const root = chainRoot(p.left)
      return root !== null && (root.text === 'module' || root.text === 'exports')
    }
    // A method of an exported class (ES or CommonJS): `init() { this.router.get('/x', ctl.list.bind(this)) }`.
    return ts.isMethodDeclaration(fn) && ts.isClassDeclaration(p) && liveClass(p)
  }
  /** Function scope reset: `.use` middleware never crosses a function boundary. */
  const scanFn = (fn: FnWithBody): void => {
    if (ts.isBlock(fn.body)) scanStatements(fn.body.statements, new Map(), true)
    else scanNode(fn.body, new Map(), true)
  }
  const scanNode = (n: ts.Node, uses: Uses, inFn: boolean): void => {
    if (isFnWithBody(n)) {
      if (inFn || liveFactory(n)) scanFn(n)
      return
    }
    if (ts.isBlock(n) || ts.isCaseClause(n) || ts.isDefaultClause(n))
      return scanStatements(n.statements, uses, inFn)
    ts.forEachChild(n, c => scanNode(c, uses, inFn))
  }
  /** Registrations of one statement list; a `.use` gates only later siblings and their nested blocks. */
  const scanStatements = (stmts: readonly ts.Statement[], inherited: Uses, inFn: boolean) => {
    const uses = new Map(inherited)
    for (const st of stmts) {
      const call =
        ts.isExpressionStatement(st) && ts.isCallExpression(st.expression) ? st.expression : null
      if (call && ts.isPropertyAccessExpression(call.expression)) {
        addRegistration(call, uses, stmts === sf.statements)
        const use = call.expression.name.text === 'use' ? routerUseOf(call) : null
        const recv = call.expression.expression.getText(sf)
        if (use) uses.set(recv, [...(uses.get(recv) ?? []), use])
      }
      scanNode(st, uses, inFn)
    }
  }
  for (const st of sf.statements) {
    if (
      ts.isFunctionDeclaration(st) &&
      st.name &&
      st.body &&
      (hasExp(st) || reExp.has(st.name.text))
    )
      add(st.name.text, st, [])
    else if (ts.isVariableStatement(st)) {
      for (const d of st.declarationList.declarations)
        if (
          ts.isIdentifier(d.name) &&
          d.initializer &&
          (hasExp(st) || reExp.has(d.name.text)) &&
          (ts.isFunctionLike(d.initializer) || ts.isCallExpression(d.initializer))
        ) {
          add(d.name.text, st, [])
          if (ts.isCallExpression(d.initializer)) addRouterProcedures(d.name.text, d.initializer)
        }
    } else if (ts.isClassDeclaration(st) && st.name && liveClass(st)) {
      const cDecs = ts.canHaveDecorators(st) ? [...(ts.getDecorators(st) ?? [])] : []
      for (const m of st.members)
        if (ts.isMethodDeclaration(m) && m.body && ts.isIdentifier(m.name))
          add(`${st.name.text}.${m.name.text}`, m, [
            ...cDecs,
            ...(ts.canHaveDecorators(m) ? (ts.getDecorators(m) ?? []) : []),
          ])
    }
  }
  scanStatements(sf.statements, new Map(), false)
  return out.sort((a, b) => a.span - b.span)[0] ?? null
}
