/**
 * Structural role-operand analysis for the `file:line` guard-anchor verifier (`cam-guard-anchor-verifier.ts`,
 * `layer: discovery`). Roles are OPAQUE constants compared against a principal value inside a branch that DOMINATES a
 * live deny exit; no role vocabulary, attribute name or guard name is ever consulted. A condition an entity / per-owner
 * binding alone satisfies (`doc.ownerId === user.id`, a lookup keyed by `req.params.id` / `input.id`) is never a role
 * gate, and a dead (`if (false)`) or non-dominating branch never counts.
 */
import ts from 'typescript'
import { moduleShape, type ModuleShape } from '../route-ir/import-graph.ts'

/** An opaque role value exactly as source compares it (case-folded token), never mapped onto a vocabulary. */
export const opaqueRole = (raw: string): string | undefined => {
  const t = raw.trim().toLowerCase()
  return /^[a-z0-9_-]+$/.test(t) ? t : undefined
}

const calleeName = (call: ts.CallExpression): string =>
  ts.isPropertyAccessExpression(call.expression)
    ? call.expression.name.text
    : ts.isIdentifier(call.expression)
      ? call.expression.text
      : ''

/** A deny exit: a 401 / 403 status literal or a `redirect(...)` inside `node` (nested functions excluded). */
function isDenyExpr(node: ts.Node): boolean {
  let found = false
  const walk = (n: ts.Node): void => {
    if (found || ts.isFunctionLike(n)) return
    if (ts.isNumericLiteral(n) && (n.text === '401' || n.text === '403')) found = true
    else if (ts.isCallExpression(n) && calleeName(n) === 'redirect') found = true
    else ts.forEachChild(n, walk)
  }
  walk(node)
  return found
}

/** A `return` that passes the request through (`return true`, `return next()` of a parameter callback) never denies. */
function isPassThroughReturn(r: ts.ReturnStatement): boolean {
  const e = r.expression && unparen(r.expression)
  if (!e) return false
  if (e.kind === ts.SyntaxKind.TrueKeyword) return true
  return ts.isCallExpression(e) && ts.isIdentifier(e.expression) && isParamName(e.expression)
}

/** True when SOME live deny exit exists in `node` (vacuity check only; a guard branch must {@link alwaysDenies}). */
function hasLiveDenyExit(node: ts.Node): boolean {
  let found = false
  const walk = (n: ts.Node): void => {
    if (found || ts.isFunctionLike(n)) return
    if (ts.isIfStatement(n) && isFalsy(n.expression))
      return n.elseStatement ? walk(n.elseStatement) : undefined
    if (
      ts.isThrowStatement(n) ||
      (ts.isReturnStatement(n) && !isPassThroughReturn(n)) ||
      (ts.isExpressionStatement(n) && isDenyExpr(n))
    )
      found = true
    else ts.forEachChild(n, walk)
  }
  walk(node)
  return found
}

/** Deny-exit DOMINANCE: every path through `s` ends in a throw, a non-pass-through return or a 401/403/redirect. */
function alwaysDenies(s: ts.Statement): boolean {
  if (ts.isBlock(s)) return s.statements.some(alwaysDenies)
  if (ts.isThrowStatement(s)) return true
  if (ts.isReturnStatement(s)) return !isPassThroughReturn(s)
  if (ts.isExpressionStatement(s)) return isDenyExpr(s)
  if (ts.isIfStatement(s))
    return isFalsy(s.expression)
      ? !!s.elseStatement && alwaysDenies(s.elseStatement)
      : !!s.elseStatement && alwaysDenies(s.thenStatement) && alwaysDenies(s.elseStatement)
  return false
}

export const unparen = (e: ts.Expression): ts.Expression =>
  ts.isParenthesizedExpression(e) ||
  ts.isAwaitExpression(e) ||
  ts.isAsExpression(e) ||
  ts.isNonNullExpression(e)
    ? unparen(e.expression)
    : e

/** A dead condition (`false`, `0`, `null`, `undefined`, `!true`): its branch never runs. */
export const isFalsy = (e: ts.Expression): boolean => {
  const x = unparen(e)
  return (
    x.kind === ts.SyntaxKind.FalseKeyword ||
    x.kind === ts.SyntaxKind.NullKeyword ||
    (ts.isNumericLiteral(x) && x.text === '0') ||
    (ts.isIdentifier(x) && x.text === 'undefined') ||
    (ts.isPrefixUnaryExpression(x) &&
      x.operator === ts.SyntaxKind.ExclamationToken &&
      x.operand.kind === ts.SyntaxKind.TrueKeyword)
  )
}

const bindsName = (b: ts.BindingName, name: string): boolean =>
  ts.isIdentifier(b)
    ? b.text === name
    : b.elements.some(el => !ts.isOmittedExpression(el) && bindsName(el.name, name))

/** True when `id` names a parameter (or destructured parameter binding) of an enclosing function. */
function isParamName(id: ts.Identifier): boolean {
  for (let p: ts.Node | undefined = id.parent; p; p = p.parent)
    if (ts.isFunctionLike(p) && p.parameters.some(q => bindsName(q.name, id.text))) return true
  return false
}

/** Root identifier of a selection chain (`req.params.id` -> `req`, `rows[i].x` -> `rows`), else null. */
export function selectionRoot(e: ts.Expression): ts.Identifier | null {
  let cur = unparen(e)
  while (ts.isPropertyAccessExpression(cur) || ts.isElementAccessExpression(cur))
    cur = unparen(cur.expression)
  return ts.isIdentifier(cur) ? cur : null
}

/**
 * A guard definition: positional parameter names (`rest` for `...xs`), the node its checks live in, and the analyzer of
 * the file it is declared in (an imported guard's body is read in its OWN module scope: its enums, consts, imports).
 */
export interface LocalGuard {
  readonly params: readonly { readonly name: string; readonly rest: boolean }[]
  readonly node: ts.Node
  readonly home: RoleAnalyzer
}

/**
 * Cross-file guard lookup (host-owned module resolution over the shared `import-graph.ts` binder): the guard definition
 * local identifier `local` of repo file `fromFile` binds to in ANOTHER file (`member`: the `ns.member` export of a
 * namespace binding, else `null`); `undefined` when the module is not an in-repo source file, the binding is no guard
 * definition, or the barrel walk cycles / exceeds its depth bound.
 */
export interface GuardImportResolver {
  readonly importedGuard: (
    fromFile: string,
    local: string,
    member: string | null,
  ) => LocalGuard | undefined
}

/** Structural role-operand analysis of one TS source file (see {@link roleAnalyzer}). */
export interface RoleAnalyzer {
  /** Guard a callee names: a same-file definition, else an import / namespace member resolved across files. */
  readonly resolve: (callee: ts.Expression) => LocalGuard | undefined
  /** Guard definition this file DECLARES as `name` (imports excluded: those resolve through the shared binder). */
  readonly localGuard: (name: string) => LocalGuard | undefined
  /** This file's shared import / export link table (`import-graph.ts` {@link ModuleShape}). */
  readonly shape: ModuleShape
  readonly scopeOf: (
    guard: LocalGuard,
    args: readonly ts.Expression[],
    caller: RoleScope,
  ) => RoleScope
  readonly rootScope: (node: ts.Node) => RoleScope
  readonly branchRequirement: (n: ts.IfStatement, sc: RoleScope) => Requirement | null
  readonly admits: (cond: ts.Expression, sc: RoleScope) => Requirement
}

const paramsOf = (fn: ts.SignatureDeclaration): LocalGuard['params'] =>
  fn.parameters.map(p => ({
    name: ts.isIdentifier(p.name) ? p.name.text : '',
    rest: p.dotDotDotToken !== undefined,
  }))

/**
 * Same-file guard definitions by name: function declarations, `const x = (...) => { ... }`, and builder chains
 * (`const adminProcedure = t.procedure.use(({ ctx, next }) => { ... })`) whose nested callbacks hold the checks.
 */
function localGuards(sf: ts.SourceFile, home: RoleAnalyzer): ReadonlyMap<string, LocalGuard> {
  const out = new Map<string, LocalGuard>()
  for (const st of sf.statements) {
    if (ts.isFunctionDeclaration(st) && st.name && st.body)
      out.set(st.name.text, { params: paramsOf(st), node: st.body, home })
    else if (ts.isVariableStatement(st))
      for (const d of st.declarationList.declarations) {
        // A CommonJS `require` binding is an import (shared binder), never a same-file builder chain.
        if (!ts.isIdentifier(d.name) || !d.initializer || home.shape.imports.has(d.name.text))
          continue
        const init = d.initializer
        if (ts.isArrowFunction(init) || ts.isFunctionExpression(init))
          out.set(d.name.text, { params: paramsOf(init), node: init.body, home })
        else if (ts.isCallExpression(init)) out.set(d.name.text, { params: [], node: init, home })
      }
  }
  return out
}

/** Variable initializers declared inside `node` by bound name (`const { user } = x` binds `user` to `x`). */
function localsOf(node: ts.Node): ReadonlyMap<string, ts.Expression> {
  const out = new Map<string, ts.Expression>()
  const bind = (b: ts.BindingName, init: ts.Expression): void => {
    if (ts.isIdentifier(b)) out.set(b.text, init)
    else for (const el of b.elements) if (!ts.isOmittedExpression(el)) bind(el.name, init)
  }
  const walk = (n: ts.Node): void => {
    if (ts.isVariableDeclaration(n) && n.initializer) bind(n.name, n.initializer)
    ts.forEachChild(n, walk)
  }
  walk(node)
  return out
}

/** A call in statement position (`requireAdmin(u)`, `await assertRole(u, 'admin')`): it asserts, never branches. */
export function isStatementCall(n: ts.CallExpression): boolean {
  let p: ts.Node = n.parent
  while (ts.isAwaitExpression(p) || ts.isParenthesizedExpression(p)) p = p.parent
  return ts.isExpressionStatement(p)
}

/** True when any live deny exit exists anywhere in a guard definition (nested middleware callbacks included). */
export function hasAnyDenyExit(node: ts.Node): boolean {
  if (hasLiveDenyExit(node)) return true
  let found = false
  const walk = (n: ts.Node): void => {
    if (found) return
    if (ts.isFunctionLike(n) && (n as ts.FunctionLikeDeclarationBase).body)
      found = hasLiveDenyExit((n as ts.FunctionLikeDeclarationBase).body!)
    ts.forEachChild(n, walk)
  }
  walk(node)
  return found
}

/**
 * What a branch condition requires of the caller: opaque role constants it admits, whether an entity / per-owner
 * binding alone can satisfy it (`entity`: identity x resource comparison or request entity-ID selector dataflow), and
 * whether it DENIES a named role (`if (u.role === 'admin') throw`: never a requirement).
 */
export interface Requirement {
  readonly roles: readonly string[]
  readonly entity: boolean
  readonly deniesRole: boolean
}
const NO_REQUIREMENT: Requirement = { roles: [], entity: false, deniesRole: false }
/** Both requirements must hold: an entity binding bypasses only when no side demands a role. */
const allOf = (a: Requirement, b: Requirement): Requirement => ({
  roles: [...a.roles, ...b.roles],
  entity: (a.entity || b.entity) && (a.entity || !a.roles.length) && (b.entity || !b.roles.length),
  deniesRole: a.deniesRole || b.deniesRole,
})
/** Either requirement admits: an entity binding on any side bypasses the role. */
const anyOf = (a: Requirement, b: Requirement): Requirement => ({
  roles: [...a.roles, ...b.roles],
  entity: a.entity || b.entity,
  deniesRole: a.deniesRole || b.deniesRole,
})

/** Per-analysis binding scope: guard parameters bound to call-site role constants, and the body's local dataflow. */
export interface RoleScope {
  /** Role constants a guard parameter is bound to (`null`: bound to a dynamic argument; `undefined`: not a parameter). */
  readonly bound: (name: string) => readonly string[] | null | undefined
  readonly locals: ReadonlyMap<string, ts.Expression>
  readonly inProgress: ReadonlySet<LocalGuard>
}
const isEq = (k: ts.SyntaxKind): boolean =>
  k === ts.SyntaxKind.EqualsEqualsEqualsToken || k === ts.SyntaxKind.EqualsEqualsToken
const isNeq = (k: ts.SyntaxKind): boolean =>
  k === ts.SyntaxKind.ExclamationEqualsEqualsToken || k === ts.SyntaxKind.ExclamationEqualsToken

/**
 * Structural role-operand analysis of one TS source file. Roles are OPAQUE constants (string literals, module-scope
 * enum / const members, literal arrays, guard parameters bound to them) compared against a principal value; no role
 * vocabulary, attribute name or guard name is consulted.
 */
export function roleAnalyzer(
  sf: ts.SourceFile,
  routeParams: ReadonlySet<string>,
  importer: GuardImportResolver,
): RoleAnalyzer {
  // Residual Heuristic (Debt): sunset after 2 consecutive warm-farm waves of 100% wire-witness RBAC settlement
  const shape = moduleShape(sf)
  const self: RoleAnalyzer = {
    resolve: callee => resolve(callee),
    localGuard: name => local.get(name),
    shape,
    scopeOf: (guard, args, caller) => scopeOf(guard, args, caller),
    rootScope: node => rootScope(node),
    branchRequirement: (n, sc) => branchRequirement(n, sc),
    admits: (cond, sc) => admits(cond, sc),
  }
  const local = localGuards(sf, self)
  const moduleNames = new Set<string>(shape.imports.keys()),
    moduleInits = new Map<string, ts.Expression>()
  for (const st of sf.statements) {
    if ((ts.isEnumDeclaration(st) || ts.isClassDeclaration(st)) && st.name)
      moduleNames.add(st.name.text)
    if (ts.isVariableStatement(st))
      for (const d of st.declarationList.declarations)
        if (ts.isIdentifier(d.name) && d.initializer) moduleInits.set(d.name.text, d.initializer)
  }
  /** Role constants an operand denotes; `[]` = a constant that names no role; `null` = a dynamic (principal) value. */
  const constRoles = (
    e: ts.Expression,
    sc: RoleScope,
    seen = new Set<string>(),
  ): string[] | null => {
    const x = unparen(e)
    if (ts.isStringLiteralLike(x)) return [opaqueRole(x.text)].filter(r => r !== undefined)
    if (
      ts.isNumericLiteral(x) ||
      x.kind === ts.SyntaxKind.NullKeyword ||
      x.kind === ts.SyntaxKind.TrueKeyword ||
      x.kind === ts.SyntaxKind.FalseKeyword
    )
      return []
    if (ts.isArrayLiteralExpression(x) && x.elements.length > 0) {
      const els = x.elements.map(el => constRoles(el, sc, seen))
      return els.every(r => r !== null) ? els.flat() : null
    }
    if (ts.isPropertyAccessExpression(x) && ts.isIdentifier(x.expression)) {
      const owner = x.expression.text // `Role.ADMIN`: a member of a module-scope enum / const / import
      return sc.bound(owner) === undefined && !sc.locals.has(owner) && moduleNames.has(owner)
        ? [opaqueRole(x.name.text)].filter(r => r !== undefined)
        : null
    }
    if (!ts.isIdentifier(x) || seen.has(x.text)) return null
    if (x.text === 'undefined') return []
    seen.add(x.text)
    const b = sc.bound(x.text)
    if (b !== undefined) return b === null ? null : [...b]
    const init = sc.locals.get(x.text) ?? moduleInits.get(x.text)
    if (init) return constRoles(init, sc, seen)
    return moduleNames.has(x.text) ? [opaqueRole(x.text)].filter(r => r !== undefined) : null
  }
  /** A request selection (`req.params.id`, `input.id`) reaches `e`: a property / element read off a parameter. */
  const selectsRequest = (e: ts.Node, sc: RoleScope, seen: Set<string>): boolean => {
    let hit = false
    const walk = (n: ts.Node): void => {
      if (hit || ts.isFunctionLike(n)) return
      if (ts.isPropertyAccessExpression(n) || ts.isElementAccessExpression(n)) {
        const root = selectionRoot(n)
        if (root && isParamName(root)) hit = true
        else walk(n.expression)
        if (ts.isElementAccessExpression(n)) walk(n.argumentExpression)
        return
      }
      if (ts.isIdentifier(n) && !seen.has(n.text) && sc.locals.has(n.text)) {
        seen.add(n.text)
        walk(sc.locals.get(n.text)!)
        return
      }
      ts.forEachChild(n, walk)
    }
    walk(e)
    return hit
  }
  /**
   * Request entity-ID selector dataflow: the operand is fetched by a lookup keyed by a request selection
   * (`db.find(req.params.id)`, `getDoc(input.id)`), indexed by one, or IS a route-template parameter (`:id`).
   */
  const entityTainted = (e: ts.Expression, sc: RoleScope, seen = new Set<string>()): boolean => {
    let hit = false
    const walk = (n: ts.Node): void => {
      if (hit || ts.isFunctionLike(n)) return
      if (ts.isCallExpression(n) && n.arguments.some(a => selectsRequest(a, sc, new Set(seen))))
        hit = true
      else if (
        ts.isElementAccessExpression(n) &&
        selectsRequest(n.argumentExpression, sc, new Set(seen))
      )
        hit = true
      else if (ts.isPropertyAccessExpression(n)) {
        const root = selectionRoot(n)
        if (routeParams.has(n.name.text) && root && isParamName(root)) hit = true
        else walk(n.expression)
      } else if (ts.isIdentifier(n) && !seen.has(n.text) && sc.locals.has(n.text)) {
        seen.add(n.text)
        walk(sc.locals.get(n.text)!)
      } else ts.forEachChild(n, walk)
    }
    walk(e)
    return hit
  }
  /** `a OP b` admitting on equality: one role-constant side vs a principal value; two dynamic sides bind an entity. */
  const compare = (l: ts.Expression, r: ts.Expression, sc: RoleScope): Requirement => {
    const lc = constRoles(l, sc),
      rc = constRoles(r, sc)
    if (lc !== null && rc !== null) return NO_REQUIREMENT
    if (lc === null && rc === null) return { roles: [], entity: true, deniesRole: false }
    const [roles, subject] = lc !== null ? [lc, r] : [rc!, l]
    return { roles, entity: entityTainted(subject, sc), deniesRole: false }
  }
  /** Membership (`['a', 'b'].includes(u.role)`, `u.roles.includes('a')`) or a resolved same-file predicate. */
  const callAdmits = (c: ts.CallExpression, sc: RoleScope): Requirement => {
    if (ts.isPropertyAccessExpression(c.expression) && c.arguments.length > 0) {
      const recv = constRoles(c.expression.expression, sc),
        args = c.arguments.map(a => constRoles(a, sc))
      if (recv !== null && args.every(a => a === null))
        return {
          roles: recv,
          entity: c.arguments.some(a => entityTainted(a, sc)),
          deniesRole: false,
        }
      if (recv === null && args.every(a => a !== null))
        return {
          roles: args.flat() as string[],
          entity: entityTainted(c.expression.expression, sc),
          deniesRole: false,
        }
    }
    const guard = resolve(c.expression)
    if (!guard || sc.inProgress.has(guard)) return NO_REQUIREMENT
    const inner = scopeOf(guard, c.arguments, sc)
    // Every positive return path of the predicate admits (`return u.role === r`, roles bound through parameters),
    // read in the predicate's own module scope (an imported predicate's role constants are its file's).
    let out = NO_REQUIREMENT
    const take = (e: ts.Expression): void => void (out = anyOf(out, guard.home.admits(e, inner)))
    if (ts.isBlock(guard.node)) {
      const walk = (x: ts.Node): void => {
        if (ts.isFunctionLike(x)) return
        if (ts.isReturnStatement(x) && x.expression) take(x.expression)
        ts.forEachChild(x, walk)
      }
      walk(guard.node)
    } else if (guard.params.length > 0 && ts.isExpression(guard.node)) take(guard.node)
    return out
  }
  /** Requirement a truthy `cond` imposes when it ADMITS (`if (cond) grant else deny`). */
  const admits = (cond: ts.Expression, sc: RoleScope): Requirement => {
    const e = unparen(cond)
    if (ts.isCallExpression(e)) return callAdmits(e, sc)
    if (!ts.isBinaryExpression(e)) return NO_REQUIREMENT
    const op = e.operatorToken.kind
    if (op === ts.SyntaxKind.AmpersandAmpersandToken)
      return allOf(admits(e.left, sc), admits(e.right, sc))
    if (op === ts.SyntaxKind.BarBarToken) return anyOf(admits(e.left, sc), admits(e.right, sc))
    return isEq(op) ? compare(e.left, e.right, sc) : NO_REQUIREMENT
  }
  /** Requirement a truthy `cond` imposes when it DENIES (`if (cond) throw`). */
  const denies = (cond: ts.Expression, sc: RoleScope): Requirement => {
    const e = unparen(cond)
    if (ts.isPrefixUnaryExpression(e) && e.operator === ts.SyntaxKind.ExclamationToken)
      return admits(e.operand, sc)
    if (!ts.isBinaryExpression(e)) return NO_REQUIREMENT
    const op = e.operatorToken.kind
    if (op === ts.SyntaxKind.BarBarToken) return allOf(denies(e.left, sc), denies(e.right, sc))
    if (op === ts.SyntaxKind.AmpersandAmpersandToken)
      return anyOf(denies(e.left, sc), denies(e.right, sc))
    if (isNeq(op)) return compare(e.left, e.right, sc)
    if (!isEq(op)) return NO_REQUIREMENT
    const named = [constRoles(e.left, sc), constRoles(e.right, sc)].some(r => r?.length)
    return named ? { ...NO_REQUIREMENT, deniesRole: true } : NO_REQUIREMENT
  }
  /**
   * Guard a callee names: a plain identifier's same-file definition, else the definition its import binding (named,
   * default, CommonJS `require`) or a namespace member (`ns.guard(...)`) resolves to across files through the shared
   * `import-graph.ts` binder; any other member callee never resolves and an unresolvable import confers nothing.
   */
  const resolve = (callee: ts.Expression): LocalGuard | undefined => {
    // Only this module's own import bindings can name another file (the run's import graph stays unbuilt otherwise).
    if (ts.isIdentifier(callee))
      return (
        local.get(callee.text) ??
        (shape.imports.has(callee.text)
          ? importer.importedGuard(sf.fileName, callee.text, null)
          : undefined)
      )
    if (!ts.isPropertyAccessExpression(callee) || !ts.isIdentifier(callee.expression))
      return undefined
    if (!shape.imports.has(callee.expression.text)) return undefined
    return importer.importedGuard(sf.fileName, callee.expression.text, callee.name.text)
  }
  /** A resolved guard's scope: its parameters bound to the call-site arguments' role constants (caller scope). */
  const scopeOf = (
    guard: LocalGuard,
    args: readonly ts.Expression[],
    caller: RoleScope,
  ): RoleScope => {
    const argRoles = args.map(a => constRoles(a, caller))
    return {
      bound: name => {
        const i = guard.params.findIndex(p => p.name === name)
        const p = guard.params[i]
        if (!p) return undefined
        const xs = p.rest ? argRoles.slice(i) : argRoles.slice(i, i + 1)
        return xs.length > 0 && xs.every(r => r !== null) ? (xs.flat() as string[]) : null
      },
      locals: localsOf(guard.node),
      inProgress: new Set(caller.inProgress).add(guard),
    }
  }
  const rootScope = (node: ts.Node): RoleScope => ({
    bound: () => undefined,
    locals: localsOf(node),
    inProgress: new Set(),
  })
  /** Requirement of one `if`: its condition when the then-branch dominates a deny exit, else-branch inverted. */
  const branchRequirement = (n: ts.IfStatement, sc: RoleScope): Requirement | null =>
    alwaysDenies(n.thenStatement)
      ? denies(n.expression, sc)
      : n.elseStatement && alwaysDenies(n.elseStatement)
        ? admits(n.expression, sc)
        : null
  return self
}
