/**
 * Go route-group grammar for the policy model extractor (framework grammar only, no target-app identifiers), read
 * from the polyglot syntax IR (`PolyglotFileIR`): call / closure trees, never masked source text.
 *
 * Resolves every Go route registration to a full `METHOD /joined/path` template plus the handler symbol it binds,
 * walking nested route groups across the common router shapes:
 *
 *   - Macaron-style `r.Group("/p", func(sub T) { ... }, mw...)` (middleware before or after the func literal); a
 *     parameterless group closure re-binds the group's own receiver inside its body;
 *   - chi `r.Route("/p", func(r chi.Router) { r.Use(mw); r.Get(...) })` (`Use` applies to later registrations);
 *   - Gin / Echo `g := r.Group("/p", mw...); g.GET(...)` (assigned group variables chain their parent prefix);
 *   - chi pathless `r.Group(func(r chi.Router) { r.Use(mw); ... })` and `r.With(mw...)` chains (`.Get`, `.Group`,
 *     `.Route`): middleware is bounded by the func-literal body / the chained call and never leaks to siblings;
 *   - gorilla/mux builder chains: `sub := r.PathPrefix("/p").Subrouter()` (also `Path(...)`, `NewRoute()`) binds a
 *     child router carrying the parent prefix + middleware, `sub.Use(mw...)` guards later registrations on `sub` and
 *     its later child subrouters only, and `sub.Path("/x").HandlerFunc(h).Methods("DELETE")` /
 *     `sub.HandleFunc("/x", h).Methods("GET", "POST")` bind one route per declared method (none declared -> `ANY`).
 *
 * A registration whose path matcher, route path or verb is non-literal binds no route, yet stays in the table as an
 * unresolved registration (`resolved: false`): it is a live registration of its handler, so it still joins the
 * handler's guard intersection and a guarded sibling registration can never stand for it.
 *
 * Router bindings are lexically scoped: every closure parameter shadows the outer binding of the same name, and a
 * `Use` re-binds its receiver only in the current block. Local middleware aliases (`guard := mw.SomethingAdmin(cfg)`)
 * resolve to their defining expression within the same top-level function (package-level declarations are visible
 * file-wide). Roles come from the caller-supplied `rolesOf` (the extractor's role vocabulary), so authentication-only
 * middleware yields none; string literals count only for a verified in-repo authorization gate (`goWrapperGates`).
 */
import type { RepoSourceFile } from './data-access-obligations.ts'
import {
  goLiteralFreeText,
  goWrapperGates,
  type GoWrapperGates,
} from './policy-go-wrapper-guard.ts'
import type { PolicySyntaxOf } from './policy-model-types.ts'
import { walkStmts } from '../syntax/flow.ts'
import type { Decl, Expr, ParsedSyntaxFile, Stmt } from '../syntax/polyglot-ir.ts'

/** One Go route registration with its joined path and the privileged roles its group / route middleware requires. */
export interface GoRouteBinding {
  readonly resolved: true
  readonly method: string
  readonly path: string
  readonly symbol: string
  readonly qualifier?: string
  /** Selector chain before the symbol when it is a struct-field method expression (`hs.svc.Handle` -> hs, svc). */
  readonly selector?: readonly string[]
  readonly roles: readonly string[]
  readonly file: string
  readonly line: number
  readonly text: string
}
/** A handler registration under a non-literal path matcher / route path / verb: no route, still a registration. */
type GoUnresolvedRegistration = Omit<GoRouteBinding, 'resolved' | 'method' | 'path'> & {
  readonly resolved: false
}
type GoRegistration = GoRouteBinding | GoUnresolvedRegistration
/** Privileged roles implied by a middleware expression: callee identifiers + the raw argument text. */
export type GoRolesOf = (calleeIdents: readonly string[], argText: string) => readonly string[]
/** True when one camelCase word names a non-privileged (lower) principal role of the caller's role ladder. */
export type GoLowerRole = (word: string) => boolean

type CallExpr = Extract<Expr, { kind: 'call' }>
/** Handler step of a mux builder chain and the router state (prefix after path matchers) it registers on. */
interface MuxHandler {
  readonly call: CallExpr
  readonly pathArg: boolean
  readonly router: Router
}
/**
 * Router state: `prefix` is `null` once a path matcher is unresolved (non-literal), so registrations beneath it are
 * unresolved; `methods` is the verb set declared by mux `Methods(...)` matchers (`null`: unconstrained, ANDed across
 * matchers; `UNRESOLVED`: a non-literal verb argument).
 */
interface Router {
  readonly prefix: string | null
  readonly roles: readonly string[]
  readonly methods: readonly string[] | null | typeof UNRESOLVED
}
const UNRESOLVED = 'unresolved'
const ROOT: Router = { prefix: '', roles: [], methods: null }
/** gorilla/mux route-builder steps: path / method matchers, handler binders, and `Subrouter()` / `NewRoute()`. */
const MUX_STEPS = new Set(
  'Path PathPrefix Methods Subrouter NewRoute HandlerFunc Handler HandleFunc Handle Name Schemes Headers Queries'.split(
    ' ',
  ),
)

const GROUP_METHODS = new Set(['Group', 'Route'])
const ROUTE_METHODS = new Set(
  'Get Post Put Patch Delete Head Options Any GET POST PUT PATCH DELETE HEAD OPTIONS'.split(' '),
)
/** Parse-admission prefilter: only files spelling a route-method call can bind a route (no parse otherwise). */
const ROUTE_CALL_TOKEN_RE =
  /\.\s*(?:Get|Post|Put|Patch|Delete|Head|Options|Any|GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|Handle(?:r?Func|r)?)\s*\(/
const IDENT_RE = /[A-Za-z_]\w*/g
const PARAM_SEG_RE = /^(?::|\*|\{|<)/

const uniq = <T>(xs: readonly T[]): T[] => [...new Set(xs)]
const joinPath = (...parts: readonly string[]): string =>
  `/${parts
    .flatMap(p => p.split('/'))
    .filter(Boolean)
    .join('/')}`

/** Method name of a `recv.Method(...)` call, else `null`. */
const methodOf = (c: CallExpr): string | null =>
  c.callee.kind === 'member' ? c.callee.property : null
/** Dotted identifier chain of `a.b.c` (`null` for any other shape): the lexical key of a router receiver. */
function chainOf(e: Expr): string[] | null {
  if (e.kind === 'ident') return [e.name]
  if (e.kind !== 'member') return null
  const head = chainOf(e.object)
  return head === null ? null : [...head, e.property]
}
/** Identifiers outside any call arguments (`mw.Foo(cfg)` -> `mw`, `Foo`; `authorize(x)` -> `authorize`). */
function calleeIdents(e: Expr): string[] {
  switch (e.kind) {
    case 'ident':
      return [e.name]
    case 'member':
      return [...calleeIdents(e.object), e.property]
    case 'call':
      return calleeIdents(e.callee)
    case 'index':
      return calleeIdents(e.object)
    default:
      return []
  }
}
/** Every bare identifier the expression reads (closures included). */
function identsIn(e: Expr): string[] {
  const out: string[] = []
  const visit = (x: Expr): void => {
    if (x.kind === 'ident') out.push(x.name)
  }
  walkStmts([{ kind: 'expr', expr: e, span: e.span }], { expr: visit, decl: () => undefined })
  return out
}
const stringOf = (e: Expr | undefined): string | undefined =>
  e?.kind === 'string' ? e.value : undefined
/**
 * Literal text of a mux path matcher: a string literal, or a `base + "lit"` concatenation whose non-literal leading
 * operand is a mount base (`webPath + "api"`) contributing no resolvable segment; any other shape is unresolved.
 */
const muxPathOf = (e: Expr | undefined): string | undefined => {
  if (e?.kind !== 'binary' || e.op !== '+') return stringOf(e)
  const right = stringOf(e.right)
  if (right === undefined) return undefined
  return `${e.left.kind === 'string' || e.left.kind === 'binary' ? (muxPathOf(e.left) ?? '') : ''}${right}`
}
/** Go `net/http` method constants (`http.MethodGet` = "GET"): the stdlib spelling of a mux verb argument. */
const HTTP_METHOD_CONST_RE = /^Method(Get|Head|Post|Put|Patch|Delete|Connect|Options|Trace)$/
/** Verb of a mux `Methods(...)` argument: a string literal or a `net/http` method constant; else unresolved. */
const muxVerbOf = (e: Expr): string | undefined => {
  if (e.kind === 'member' && e.object.kind === 'ident' && e.object.name === 'http')
    return HTTP_METHOD_CONST_RE.exec(e.property)?.[1]?.toUpperCase()
  return stringOf(e)?.toUpperCase()
}
/** True when a call / route expression contains a route-group call (never a middleware alias definition). */
const holdsGroupCall = (e: Expr): boolean => {
  let hit = false
  const visit = (x: Expr): void => {
    if (x.kind === 'call' && GROUP_METHODS.has(methodOf(x) ?? '')) hit = true
  }
  walkStmts([{ kind: 'expr', expr: e, span: e.span }], { expr: visit, decl: () => undefined })
  return hit
}

/** camelCase / PascalCase words of an identifier (`reqOrgAdminOrTeamAdmin` -> req Org Admin Or Team Admin). */
const camelWords = (id: string): string[] => id.match(/[A-Z]+(?![a-z])|[A-Z]?[a-z0-9]+/g) ?? []
/**
 * Disjunctive compound middleware (`OrgAdminFolderAdminOrTeamAdmin`, `AdminOrEditorAndFeatureEnabled`) that admits a
 * lower or resource-scoped principal: never an unconditional org-wide role premise (0-FP direction). Structural split
 * on the `Or` word; roles come only from the caller's vocabulary (`rolesOf` / `lowerRole`, no local word list). Any
 * word naming a lower ladder role (`Editor`, `Viewer`, `Member`) or two or more distinctly scoped privileged role
 * segments across the disjuncts (`OrgAdmin` / `FolderAdmin` / `TeamAdmin`) disqualifies the name. A non-principal
 * feature gate disjunct (`AdminOrFeatureEnabled`) keeps the single privileged role premise.
 */
function admitsLowerDisjunct(id: string, rolesOf: GoRolesOf, lowerRole: GoLowerRole): boolean {
  const words = camelWords(id)
  const disjuncts: string[][] = [[]]
  words.forEach((w, i) => {
    if (w === 'Or' && i > 0 && i < words.length - 1) disjuncts.push([])
    else disjuncts[disjuncts.length - 1]!.push(w)
  })
  if (disjuncts.length < 2) return false
  if (words.some(lowerRole)) return true
  const privileged = (name: string): boolean => rolesOf([name], '').length > 0
  const segments = new Set<string>()
  for (const d of disjuncts) {
    let acc = ''
    for (const w of d) {
      acc += w
      if (!privileged(w)) continue
      segments.add(acc)
      acc = ''
    }
  }
  return segments.size >= 2
}

/** Middleware alias definitions of one lexical function scope (`guard := mw.Admin(cfg)`, last assignment wins). */
function aliasDefs(stmts: readonly Stmt[], into: Map<string, Expr>): Map<string, Expr> {
  const put = (name: string, value: Expr): void => {
    if (value.kind !== 'func' && !holdsGroupCall(value)) into.set(name, value)
  }
  const visitStmts = (ss: readonly Stmt[]): void => {
    for (const s of ss) {
      if (s.kind === 'assign' && s.targets.length === 1 && s.targets[0]!.kind === 'ident')
        put(s.targets[0]!.name, s.value)
      if (s.kind === 'decl' && s.decl.kind === 'variable' && s.decl.value !== null)
        put(s.decl.name, s.decl.value)
      if (s.kind === 'if') visitStmts([...s.then, ...s.otherwise])
      if (s.kind === 'loop') visitStmts(s.body)
      if (s.kind === 'try') visitStmts([...s.body, ...s.handlers.flat(), ...s.finalizer])
    }
  }
  visitStmts(stmts)
  // Closure bodies share the enclosing top-level function's alias scope.
  walkStmts(stmts, {
    expr: e => {
      if (e.kind === 'func') visitStmts(e.body)
    },
    decl: () => undefined,
  })
  return into
}

/** Lexical router scope: closure parameters and `Use` re-bindings shadow outer bindings of the same key. */
interface RouterScope {
  readonly get: (key: string) => Router | undefined
  readonly set: (key: string, r: Router) => void
}
function routerScope(parent: RouterScope | null): RouterScope {
  const vars = new Map<string, Router>()
  return {
    get: key => vars.get(key) ?? parent?.get(key),
    set: (key, r) => void vars.set(key, r),
  }
}

/** Walk one parsed Go file into route bindings. */
function fileRoutes(
  sf: ParsedSyntaxFile,
  text: string,
  rolesOf: GoRolesOf,
  lowerRole: GoLowerRole,
  gates: GoWrapperGates,
): GoRegistration[] {
  const pkgAliases = new Map<string, Expr>()
  for (const d of sf.decls) {
    if (
      d.kind === 'variable' &&
      d.value !== null &&
      d.value.kind !== 'func' &&
      !holdsGroupCall(d.value)
    )
      pkgAliases.set(d.name, d.value)
  }
  const out: GoRegistration[] = []
  const src = (e: Expr): string => text.slice(e.span.startOffset, e.span.endOffset)
  const blank = (s: string): string =>
    s.replace(IDENT_RE, id =>
      admitsLowerDisjunct(id, rolesOf, lowerRole) ? ' '.repeat(id.length) : id,
    )
  const kept = (id: string): boolean => !admitsLowerDisjunct(id, rolesOf, lowerRole)

  const bare = (e: Expr): string => goLiteralFreeText(e, text)

  const walkFunction = (body: readonly Stmt[]): void => {
    const aliases = aliasDefs(body, new Map(pkgAliases))
    const site = { text, aliasOf: (id: string) => aliases.get(id) }
    /**
     * The ONE literal view of every role extraction: literal text (`"admin"`) shows only when the callee, wrapping its
     * handler at `inner`, is a verified in-repo authorization gate (`goWrapperGates`); otherwise literals are blanked
     * (identifiers kept), so logging / metrics / label middleware or wrappers never confer a role (fail closed).
     */
    const viewOf = (callee: Expr, inner: number): ((e: Expr) => string) =>
      gates(callee, inner, site) ? src : bare
    /** Roles of one expression under a gate-decided view, following alias definitions in that view (cycle-safe). */
    const exprRoles = (e: Expr, seen: Set<string>, text: (e: Expr) => string): string[] => {
      const t = blank(text(e))
      const open = t.indexOf('(')
      const own = [...rolesOf(calleeIdents(e).filter(kept), open >= 0 ? t.slice(open) : '')]
      for (const id of identsIn(e).filter(kept)) {
        const def = aliases.get(id)
        if (def === undefined || seen.has(id)) continue
        seen.add(id)
        own.push(...exprRoles(def, seen, text))
      }
      return uniq(own)
    }
    /**
     * Roles of middleware values (`Use(mw)`, `With(mw)`, group / route middleware arguments), each judged as the callee
     * of its application `mw(next)`: a factory `requireRole("admin")` shows its literals only when it gates.
     */
    const roles = (es: readonly Expr[]): string[] =>
      uniq(es.flatMap(e => exprRoles(e, new Set(), viewOf(e, 0))))
    /**
     * Roles of a handler wrapper (`pm(h, "perm")`): its callee + every argument except the wrapped handler, all under
     * the wrapper's own gate view, alias definitions included (`d := describe("admin")` stays masked).
     */
    const wrapperRoles = ({ call, inner }: HandlerWrapper): string[] => {
      const rest = call.args.filter((_, i) => i !== inner).map(a => a.value)
      const shown = viewOf(call.callee, inner)
      const argText = `(${rest.map(a => blank(shown(a))).join(', ')})`
      const own = rolesOf(calleeIdents(call.callee).filter(kept), argText)
      return uniq([...own, ...[call.callee, ...rest].flatMap(e => exprRoles(e, new Set(), shown))])
    }

    /** Router value of a receiver expression (group / `With` chains evaluated, their closures walked once). */
    const routerOf = (e: Expr, scope: RouterScope): Router => {
      const key = chainOf(e)
      if (key !== null) return scope.get(key.join('.')) ?? ROOT
      if (e.kind !== 'call') return ROOT
      const m = methodOf(e)
      if (m === 'With' && e.callee.kind === 'member') {
        const base = routerOf(e.callee.object, scope)
        return { ...base, roles: uniq([...base.roles, ...roles(e.args.map(a => a.value))]) }
      }
      if (m !== null && GROUP_METHODS.has(m)) return groupCall(e, scope)
      const mux = muxChain(e, scope)
      if (mux?.sub === true) return mux.router
      return { ...ROOT, roles: roles([e]) }
    }

    const groupCall = (c: CallExpr, scope: RouterScope): Router => {
      if (c.callee.kind !== 'member') return ROOT
      const parent = routerOf(c.callee.object, scope)
      const lit0 = stringOf(c.args[0]?.value)
      const fns = c.args.flatMap(a => (a.value.kind === 'func' ? [a.value] : []))
      const mw = c.args
        .filter((a, i) => i > 0 && a.value.kind !== 'func') // a leading non-literal prefix is never middleware
        .map(a => a.value)
      const router: Router = {
        prefix: parent.prefix === null ? null : joinPath(parent.prefix, lit0 ?? ''),
        roles: uniq([...parent.roles, ...roles(mw)]),
        methods: parent.methods,
      }
      const fn = fns.at(-1)
      if (fn !== undefined) {
        const inner = routerScope(scope)
        for (const p of fn.params) inner.set(p.name, ROOT)
        const self = fn.params[0]?.name ?? chainOf(c.callee.object)?.join('.')
        if (self !== undefined) inner.set(self, router)
        walkBlock(fn.body, inner)
      }
      return router
    }

    /**
     * Emit one binding per method for a route call (`pathArg`: the first argument is the route path), or one
     * unresolved registration when its path matcher, route path or verb is non-literal (never dropped).
     */
    const emitRoute = (
      c: CallExpr,
      ctx: Router,
      methods: readonly string[] | typeof UNRESOLVED,
      pathArg: boolean,
    ): void => {
      const path = pathArg ? stringOf(c.args[0]?.value) : ''
      const last = c.args.at(-1)?.value
      const prefix = ctx.prefix
      if ((path && !path.startsWith('/')) || c.args.length < (pathArg ? 2 : 1)) return
      if (last === undefined || last.kind === 'func') return
      const { ref, wrappers } = handlerRef(last)
      const symbol = ref?.at(-1)
      if (ref === null || symbol === undefined) return
      const selector = ref.slice(0, -1)
      const own = [
        ...roles(c.args.slice(pathArg ? 1 : 0, -1).map(a => a.value)),
        ...wrappers.flatMap(wrapperRoles),
      ]
      const reg = {
        symbol,
        ...(selector.length ? { qualifier: selector.at(-1)! } : {}),
        ...(selector.length >= 2 ? { selector } : {}),
        roles: uniq([...ctx.roles, ...own]),
        file: sf.rel,
        line: c.span.startLine,
        text: src(c).trim(),
      }
      if (prefix === null || path === undefined || methods === UNRESOLVED)
        return void out.push({ ...reg, resolved: false })
      for (const method of methods)
        out.push({ ...reg, resolved: true, method, path: joinPath(prefix, path) })
    }
    const routeCall = (c: CallExpr, verb: string, scope: RouterScope): void => {
      if (c.callee.kind !== 'member') return
      emitRoute(c, routerOf(c.callee.object, scope), [verb.toUpperCase()], true)
    }

    /**
     * gorilla/mux builder chain rooted at a router receiver: path matchers extend the prefix (an unresolved matcher
     * nulls it), `Methods(...)` narrows the router's verbs (kept on the router, so a later `Subrouter()`'s routes
     * inherit them), a handler step marks a registration, `Subrouter()` yields a child router inheriting the
     * receiver's middleware. `null` when the call is no builder step.
     */
    const muxChain = (
      e: CallExpr,
      scope: RouterScope,
    ): { router: Router; handler: MuxHandler | null; sub: boolean } | null => {
      const steps: { method: string; call: CallExpr }[] = []
      let cur: Expr = e
      while (
        cur.kind === 'call' &&
        cur.callee.kind === 'member' &&
        MUX_STEPS.has(cur.callee.property)
      ) {
        steps.unshift({ method: cur.callee.property, call: cur })
        cur = cur.callee.object
      }
      // A Route-level handler binder (`HandlerFunc(h)` / `Handler(h)`) needs a preceding route-creating step.
      const terminal = steps.some(
        ({ method, call }, i) =>
          method === 'Subrouter' ||
          method === 'HandleFunc' ||
          method === 'Handle' ||
          ((method === 'HandlerFunc' || method === 'Handler') && i > 0 && call.args.length === 1),
      )
      if (!terminal) return null
      let router = routerOf(cur, scope)
      let handler: MuxHandler | null = null
      let sub = false
      for (const [i, { method, call }] of steps.entries()) {
        if (method === 'Path' || method === 'PathPrefix') {
          const p = muxPathOf(call.args[0]?.value)
          const prefix =
            router.prefix === null || p === undefined ? null : joinPath(router.prefix, p)
          router = { ...router, prefix }
        } else if (method === 'Methods') {
          // A non-literal verb argument leaves the matcher unresolved: registrations beneath it are unresolved.
          const verbs = call.args.map(a => muxVerbOf(a.value))
          const declared = verbs.every((v): v is string => v !== undefined)
            ? uniq(verbs)
            : UNRESOLVED
          const prior = router.methods
          router = {
            ...router,
            methods:
              declared === UNRESOLVED || prior === UNRESOLVED
                ? UNRESOLVED
                : prior === null
                  ? declared
                  : declared.filter(v => prior.includes(v)),
          }
        } else if (
          (method === 'HandlerFunc' || method === 'Handler') &&
          i > 0 &&
          call.args.length === 1
        ) {
          handler = { call, pathArg: false, router }
        } else if (method === 'HandleFunc' || method === 'Handle') {
          handler = { call, pathArg: true, router }
        } else if (method === 'Subrouter') sub = true
      }
      return { router, handler, sub }
    }

    const useCall = (c: CallExpr, scope: RouterScope): void => {
      if (c.callee.kind !== 'member') return
      const key = chainOf(c.callee.object)?.join('.')
      if (key === undefined) return
      const cur = scope.get(key) ?? ROOT
      scope.set(key, { ...cur, roles: uniq([...cur.roles, ...roles(c.args.map(a => a.value))]) })
    }

    /** Route-relevant structure of one expression; other calls are searched for nested closures. */
    const visitExpr = (e: Expr, scope: RouterScope): void => {
      if (e.kind === 'call') {
        const mux = muxChain(e, scope)
        if (mux?.handler) {
          const { call, pathArg, router } = mux.handler
          // Verbs come from the whole chain: a trailing `.Methods(...)` narrows the route registered before it.
          const methods = mux.router.methods
          return emitRoute(call, { ...router, methods }, methods ?? ['ANY'], pathArg)
        }
        const m = methodOf(e)
        if (m !== null && GROUP_METHODS.has(m)) return void groupCall(e, scope)
        if (m !== null && ROUTE_METHODS.has(m)) return routeCall(e, m, scope)
        if (m === 'Use') return useCall(e, scope)
        visitExpr(e.callee, scope)
        for (const a of e.args) visitExpr(a.value, scope)
        return
      }
      if (e.kind === 'func') {
        const inner = routerScope(scope)
        for (const p of e.params) inner.set(p.name, ROOT)
        return walkBlock(e.body, inner)
      }
      if (e.kind === 'member' || e.kind === 'index') return visitExpr(e.object, scope)
      if (e.kind === 'unary') return visitExpr(e.operand, scope)
      if (e.kind === 'binary') {
        visitExpr(e.left, scope)
        return visitExpr(e.right, scope)
      }
      if (e.kind === 'list') for (const x of e.items) visitExpr(x, scope)
      if (e.kind === 'map') for (const x of e.entries) visitExpr(x.value, scope)
    }

    /** `g := r.Group(...)` / `var adm = r.With(mw)` bind a router; any other value is searched for routes. */
    const bindOrVisit = (target: string | null, v: Expr, scope: RouterScope): void => {
      const m = v.kind === 'call' ? methodOf(v) : null
      if (target !== null && (m === 'With' || GROUP_METHODS.has(m ?? '')))
        return scope.set(target, routerOf(v, scope))
      const mux = target !== null && v.kind === 'call' ? muxChain(v, scope) : null
      if (target !== null && mux?.sub === true && mux.handler === null)
        return scope.set(target, mux.router)
      return visitExpr(v, scope)
    }
    const walkBlock = (stmts: readonly Stmt[], scope: RouterScope): void => {
      for (const s of stmts) walkStmt(s, scope)
    }
    const walkStmt = (s: Stmt, scope: RouterScope): void => {
      switch (s.kind) {
        case 'expr':
          return visitExpr(s.expr, scope)
        case 'assign': {
          const target = s.targets.length === 1 ? chainOf(s.targets[0]!) : null
          return bindOrVisit(target === null ? null : target.join('.'), s.value, scope)
        }
        case 'return':
        case 'throw':
          return s.value === null ? undefined : visitExpr(s.value, scope)
        case 'if':
          visitExpr(s.test, scope)
          walkBlock(s.then, routerScope(scope))
          return walkBlock(s.otherwise, routerScope(scope))
        case 'loop':
          return walkBlock(s.body, routerScope(scope))
        case 'try':
          walkBlock(s.body, routerScope(scope))
          for (const h of s.handlers) walkBlock(h, routerScope(scope))
          return walkBlock(s.finalizer, routerScope(scope))
        case 'decl':
          if (s.decl.kind === 'variable' && s.decl.value !== null)
            return bindOrVisit(s.decl.name, s.decl.value, scope)
          return
        case 'opaque':
          return
        default:
          return assertNever(s)
      }
    }
    const root = routerScope(null)
    walkBlock(body, root)
  }

  for (const d of sf.decls) {
    if (d.kind === 'function' && d.body !== null) walkFunction(d.body)
  }
  return out
}

/** A call wrapping the route handler (`pm(h, "perm")`, `AdminOnly(h)`) and the argument index of the wrapped handler. */
interface HandlerWrapper {
  readonly call: CallExpr
  readonly inner: number
}
const namesHandler = (e: Expr): boolean =>
  e.kind === 'ident' || e.kind === 'member' || e.kind === 'call'
/**
 * Argument index of the handler a wrapper call wraps: the last argument when it names one (`wrap(mw, h)`), else the
 * first that does (Go variadic options trail the handler: `pm(h, "a", "b")`, `TimeoutHandler(h, d, "msg")`); -1 when
 * none does or the last argument is an inline func literal.
 */
function wrappedArgIndex(c: CallExpr): number {
  const last = c.args.at(-1)?.value
  if (last === undefined || last.kind === 'func') return -1 // an inline handler literal binds no symbol
  return namesHandler(last) ? c.args.length - 1 : c.args.findIndex(a => namesHandler(a.value))
}
/**
 * Identifier chain of the handler a route binds (wrapper calls descend into their wrapped argument, a zero-argument
 * call into its callee, down to a selector chain) plus the wrapper calls passed on the way, outermost first.
 */
function handlerRef(
  e: Expr,
  wrappers: readonly HandlerWrapper[] = [],
): { ref: string[] | null; wrappers: readonly HandlerWrapper[] } {
  if (e.kind === 'call' && e.args.length === 0) return handlerRef(e.callee, wrappers)
  if (e.kind === 'call') {
    const inner = wrappedArgIndex(e)
    if (inner < 0) return { ref: null, wrappers }
    return handlerRef(e.args[inner]!.value, [...wrappers, { call: e, inner }])
  }
  if (e.kind === 'member' && chainOf(e) === null) return { ref: [e.property], wrappers }
  return { ref: chainOf(e), wrappers }
}

/** Route table over every `.go` file in the index, unresolved registrations included (`resolved: false`). */
export function collectGoRouteTable(
  files: readonly RepoSourceFile[],
  syntaxOf: PolicySyntaxOf,
  rolesOf: GoRolesOf,
  lowerRole: GoLowerRole,
): GoRegistration[] {
  const gates = goWrapperGates(files, syntaxOf)
  return files
    .filter(f => f.ext === '.go' && ROUTE_CALL_TOKEN_RE.test(f.text))
    .flatMap(f => {
      const sf = syntaxOf(f)
      return sf === null ? [] : fileRoutes(sf, f.text, rolesOf, lowerRole, gates)
    })
}

// ---- binding onto extractor handler units ---------------------------------------------------------------------

interface GoGuardShape {
  readonly kind: string
  roles: string[]
  readonly line: number
  readonly text: string
}
/** Structural mirror of the extractor's handler unit (only the fields route binding reads / writes). */
export interface GoUnitShape {
  readonly name: string
  readonly lang: string
  readonly file: string
  readonly start: number
  handlerLike: boolean
  routeHint?: string
  guards: GoGuardShape[]
}

/** Declared type of a Go struct field / receiver: optional `*`, optional package qualifier, type name. */
const NAMED_TYPE_RE = /^\*?\s*(?:([^\W\d]\w*)\.)?([^\W\d]\w*)$/
const dirName = (rel: string): string => rel.split('/').slice(-2, -1)[0] ?? ''

interface GoFieldType {
  /** Package qualifier of the field type (`pushhttp` in `*pushhttp.Gateway`), else the declaring file's package dir. */
  readonly pkg: string
  readonly type: string
}
/** Named struct field -> declared field types across every Go struct type in the index (composite types never match). */
function goStructFieldTypes(
  files: readonly RepoSourceFile[],
  syntaxOf: PolicySyntaxOf,
): Map<string, GoFieldType[]> {
  const out = new Map<string, GoFieldType[]>()
  const visit = (decls: readonly Decl[], rel: string): void => {
    for (const d of decls) {
      if (d.kind !== 'type') continue
      if (d.form === 'struct') {
        for (const m of d.members) {
          const fm = m.kind === 'variable' ? NAMED_TYPE_RE.exec(m.typeText ?? '') : null
          if (m.kind !== 'variable' || fm === null) continue
          out.set(m.name, [
            ...(out.get(m.name) ?? []),
            { pkg: fm[1] ?? dirName(rel), type: fm[2]! },
          ])
        }
      }
      visit(d.members, rel)
    }
  }
  for (const f of files) {
    if (f.ext !== '.go' || !f.text.includes('struct')) continue
    const sf = syntaxOf(f)
    if (sf !== null) visit(sf.decls, f.rel)
  }
  return out
}

/** Receiver of the Go method declared at `line` in `sf` (`func (s *T) M()` -> s, `*T`), else `null`. */
function receiverAt(
  sf: ParsedSyntaxFile | null,
  name: string,
  line: number,
): { readonly name: string; readonly type: string | undefined } | null {
  const fn = sf?.decls.find(
    d => d.kind === 'function' && d.name === name && d.span.startLine === line,
  )
  if (fn?.kind !== 'function' || fn.receiver === null) return null
  const type = NAMED_TYPE_RE.exec((fn.receiver.typeText ?? '').replace(/\[[^\]]*\]$/, ''))?.[2]
  return { name: fn.receiver.name, type }
}

/**
 * Bind Go route-table entries onto handler units: the full `METHOD /path` becomes the unit's route hint and the
 * group / route middleware roles (when EVERY registration of the handler, unresolved ones included, requires them)
 * become a `middleware` guard; a handler with only unresolved registrations stays unbound.
 * A symbol binds to the unit whose receiver variable / package matches the handler qualifier, or (struct-field method
 * expression `hs.svc.Handle`) whose receiver type is the field's declared type, else to the only Go unit of that name;
 * ambiguous symbols never bind. Returns the units bound this way.
 */
export function applyGoRouteTable<U extends GoUnitShape>(
  units: readonly U[],
  files: readonly RepoSourceFile[],
  syntaxOf: PolicySyntaxOf,
  rolesOf: GoRolesOf,
  lowerRole: GoLowerRole,
): Set<U> {
  if (!files.some(f => f.ext === '.go' && ROUTE_CALL_TOKEN_RE.test(f.text))) return new Set<U>()
  return bindGoRoutes(units, files, syntaxOf, rolesOf, lowerRole)
}

function bindGoRoutes<U extends GoUnitShape>(
  units: readonly U[],
  files: readonly RepoSourceFile[],
  syntaxOf: PolicySyntaxOf,
  rolesOf: GoRolesOf,
  lowerRole: GoLowerRole,
): Set<U> {
  const bound = new Set<U>()
  const table = collectGoRouteTable(files, syntaxOf, rolesOf, lowerRole)
  if (!table.length) return bound
  const fileOf = new Map(files.map(f => [f.rel, f]))
  const recvOf = (u: U): ReturnType<typeof receiverAt> => {
    const f = fileOf.get(u.file)
    return receiverAt(f === undefined ? null : syntaxOf(f), u.name, u.start)
  }
  const byName = new Map<string, U[]>()
  for (const u of units) if (u.lang === 'go') byName.set(u.name, [...(byName.get(u.name) ?? []), u])
  const regs = new Map<U, GoRegistration[]>()
  let fieldTypes: Map<string, GoFieldType[]> | undefined
  for (const b of table) {
    const cands = byName.get(b.symbol) ?? []
    const qualified = b.qualifier
      ? cands.filter(u => recvOf(u)?.name === b.qualifier || dirName(u.file) === b.qualifier)
      : []
    // Struct-field method expression (`hs.svc.Handle`): bind through the field's declared type to the one method
    // whose receiver type (and package dir) it names; an interface / unknown / ambiguous field type adds nothing.
    if (!qualified.length && b.selector && b.qualifier) {
      fieldTypes ??= goStructFieldTypes(files, syntaxOf)
      const types = fieldTypes.get(b.qualifier) ?? []
      const viaField = cands.filter(u => {
        const recvType = recvOf(u)?.type
        return types.some(t => t.type === recvType && t.pkg === dirName(u.file))
      })
      if (viaField.length === 1) qualified.push(viaField[0]!)
    }
    const pick = qualified.length ? qualified : cands
    if (pick.length !== 1) continue
    regs.set(pick[0]!, [...(regs.get(pick[0]!) ?? []), b])
  }
  for (const [u, bs] of regs) {
    // An unresolved registration binds no route hint, but still joins the guard intersection below.
    const first = bs.find((b): b is GoRouteBinding => b.resolved)
    if (first === undefined) continue
    u.routeHint = `${first.method} ${first.path}`
    u.handlerLike = true
    bound.add(u)
    const roles = first.roles.filter(r => bs.every(b => b.roles.includes(r)))
    if (roles.length)
      u.guards.push({
        kind: 'middleware',
        roles: [...roles],
        line: u.start,
        text: first.text.slice(0, 160),
      })
  }
  return bound
}

const pathOf = (hint: string | undefined): string => hint?.split(' ')[1] ?? ''
const methodOfHint = (hint: string | undefined): string => hint?.split(' ')[0] ?? ''
/** Route collection stem: the path with trailing parameter segments dropped (`/a/:id/members/:uid` -> `/a/:id/members`). */
const stemOf = (path: string): string => {
  const segs = path.split('/').filter(Boolean)
  while (segs.length && PARAM_SEG_RE.test(segs[segs.length - 1]!)) segs.pop()
  return `/${segs.join('/')}`
}

/**
 * Unguarded Go read handlers (route-table bound `GET`) whose route collection stem is shared ONLY by role-guarded
 * mutation siblings in the same handler group: at least two of them, one registered on the read's exact path (the
 * collection write). Any unguarded mutation or other read on the stem disqualifies it; a bare collection list next
 * to a guarded item delete (`GET /x` vs `DELETE /x/{id}`) never qualifies.
 */
export function goRouteSiblingReads<U extends GoUnitShape>(
  group: readonly U[],
  guarded: readonly U[],
  bound: ReadonlySet<U>,
): Set<U> {
  const out = new Set<U>()
  for (const c of group) {
    if (!bound.has(c) || c.guards.length || methodOfHint(c.routeHint) !== 'GET') continue
    const stem = stemOf(pathOf(c.routeHint))
    const sibs = group.filter(u => u !== c && bound.has(u) && stemOf(pathOf(u.routeHint)) === stem)
    const allGuardedMutations = sibs.every(
      u => guarded.includes(u) && methodOfHint(u.routeHint) !== 'GET',
    )
    const samePathMutation = sibs.some(u => pathOf(u.routeHint) === pathOf(c.routeHint))
    if (sibs.length >= 2 && allGuardedMutations && samePathMutation) out.add(c)
  }
  return out
}

function assertNever(value: never): never {
  throw new Error(`unhandled Go statement: ${JSON.stringify(value)}`)
}
