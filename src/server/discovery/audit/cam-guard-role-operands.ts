/**
 * Structural role-operand analysis for the `file:line` guard-anchor verifier (`cam-guard-anchor-verifier.ts`,
 * `layer: discovery`). Roles are OPAQUE constants compared against a principal value inside a branch that DOMINATES a
 * live deny exit; no role vocabulary, attribute name or guard name is ever consulted. A condition an entity / per-owner
 * binding alone satisfies (`doc.ownerId === user.id`, a lookup keyed by `req.params.id` / `input.id`) is never a role
 * gate, and a dead (`if (false)`) or non-dominating branch never counts.
 */
import ts from 'typescript'
import { moduleShape, type ModuleShape } from '../route-ir/import-graph.ts'
import {
  blockLines,
  indentOf,
  isDenyExit,
  live,
  logicalLine,
  stripStrings,
  wordsOf,
} from './cam-guard-polyglot-grammar.ts'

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

/** An integer constant expression (`4`, `1 << 2`, `A_FLAG | 8` of literals): a bitmask flag value. */
const isIntConst = (e: ts.Expression): boolean => {
  const x = unparen(e)
  if (ts.isNumericLiteral(x)) return true
  if (!ts.isBinaryExpression(x)) return false
  const op = x.operatorToken.kind
  return (
    (op === ts.SyntaxKind.LessThanLessThanToken || op === ts.SyntaxKind.BarToken) &&
    isIntConst(x.left) &&
    isIntConst(x.right)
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
  /**
   * Flag constants a bitwise mask operand denotes: {@link constRoles}, or a module-scope constant bound to an integer
   * constant expression (`const MANAGE = 1 << 2`), whose own name is the opaque flag.
   */
  const maskRoles = (e: ts.Expression, sc: RoleScope): string[] | null => {
    const x = unparen(e)
    if (!ts.isIdentifier(x) || sc.bound(x.text) !== undefined || sc.locals.has(x.text))
      return constRoles(x, sc)
    const init = moduleInits.get(x.text)
    return init && isIntConst(init)
      ? [opaqueRole(x.text)].filter(r => r !== undefined)
      : constRoles(x, sc)
  }
  /**
   * `subject & MASK` HELD (truthy, or equal to the mask `k`): exactly one side is a flag constant tested on a principal
   * value. A literal-only mask (`perms & 4`), two constant / two dynamic sides, or a `k` other than the mask yield none.
   */
  const flagHeld = (
    and: ts.BinaryExpression,
    k: ts.Expression | null,
    sc: RoleScope,
  ): Requirement => {
    const l = maskRoles(and.left, sc),
      r = maskRoles(and.right, sc)
    if ((l === null) === (r === null)) return NO_REQUIREMENT
    const [roles, mask, subject] = l !== null ? [l, and.left, and.right] : [r!, and.right, and.left]
    if (k && unparen(k).getText() !== unparen(mask).getText()) return NO_REQUIREMENT
    return { roles, entity: entityTainted(subject, sc), deniesRole: false }
  }
  /** A flag test `(s & M) OP k` against `0` or the mask: `held` when a truthy result means the flag is SET. */
  const flagTest = (
    e: ts.BinaryExpression,
    sc: RoleScope,
  ): { readonly req: Requirement; readonly held: boolean } | null => {
    const op = e.operatorToken.kind
    if (op === ts.SyntaxKind.AmpersandToken) return { req: flagHeld(e, null, sc), held: true }
    if (!isEq(op) && !isNeq(op)) return null
    for (const [a, k] of [
      [e.left, e.right],
      [e.right, e.left],
    ] as const) {
      const and = unparen(a)
      if (!ts.isBinaryExpression(and) || and.operatorToken.kind !== ts.SyntaxKind.AmpersandToken)
        continue
      const kx = unparen(k),
        zero = ts.isNumericLiteral(kx) && Number(kx.text) === 0
      return { req: flagHeld(and, zero ? null : kx, sc), held: zero === isNeq(op) }
    }
    return null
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
    // Admitting on a CLEARED flag (`(p & F) === 0`) requires nothing of the caller.
    const flag = flagTest(e, sc)
    if (flag) return flag.held ? flag.req : NO_REQUIREMENT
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
    // Denying a cleared flag requires it; denying a HELD flag (`if (p & BANNED) throw`) denies its holders.
    const flag = flagTest(e, sc)
    if (flag)
      return !flag.held
        ? flag.req
        : flag.req.roles.length
          ? { ...NO_REQUIREMENT, deniesRole: true }
          : NO_REQUIREMENT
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

// ---- Polyglot capability-flag middleware (`R.Use(Factory(pkg.Flag))`) -------------------------------------------

/** The run's whole-repo source index (`RepoPolicyContext`, structurally): indexed lines and non-TS declarations. */
export interface CapabilitySourceIndex {
  readonly linesOf: (rel: string) => readonly string[] | null
  readonly declarationsOf: (
    symbol: string,
  ) => readonly { readonly file: string; readonly line: number }[]
}

/** A capability-flag middleware guard of the anchored route; the flag constant's member name is the opaque role. */
export interface CapabilityGuardHit {
  readonly roles: readonly string[]
  readonly line: number
  readonly pattern: string
  readonly symbol: string
  readonly crossFile: boolean
}

/** Named callable header (Go receiver-aware `func`, `def`, `function`): group 1 name, group 2 parameter list. */
const CALLABLE_RE = /^\s*(?:func|def|function)\b\s*(?:\([^)]*\)\s*)?([A-Za-z_]\w*)?\s*\(([^)]*)\)/
/** Function literal parameter lists anywhere on a line (`return func(next http.Handler) ...`). */
const FUNC_LITERAL_RE = /\b(?:func|function)\s*\(([^)]*)\)/g
/** A statement on a receiver: rebinding (`R := ...`, group 2) or a method call (`R.Use(`, group 3 the method). */
const RECEIVER_STMT_RE = /^([A-Za-z_]\w*)\s*(?:(:?=)(?!=)|\.\s*([A-Za-z_]\w*)\s*\()/
/** A call passing ONE symbolic member constant (`GetMustCan(db.CanManage)`): callee, root, member. */
const FLAG_CALL_RE = /([A-Za-z_]\w*)\s*\(\s*([A-Za-z_]\w*)\.([A-Za-z_]\w*)\s*\)/g
/** A negated predicate call (`!role.Can(p)`): receiver path, callee, flat arguments. */
const NEGATED_CALL_RE = /^!\s*((?:[A-Za-z_][\w[\]]*\.)*)([A-Za-z_]\w*)\s*\(([^()]*)\)$/
/** A bitwise flag test `(a & b) OP k`. */
const BIT_TEST_RE = /^\(?\s*([\w.[\]()]+?)\s*&\s*([\w.[\]]+)\s*\)?\s*(==|!=)\s*([\w.]+)$/
/** Principal-attribute bypass (`!me.Admin`): a negated pure member path admits a principal superset. */
const NEGATED_MEMBER_RE = /^!\s*[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+$/
/** Literal exemption (`r.Method != "GET"`): the guard waives requests whose member path equals the literal token. */
const LITERAL_EXEMPTION_RE = /^[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+\s*!=\s*"([A-Z]+)"$/
const CALL_ROOT_RE = /([A-Za-z_]\w*)(?:\s*\.\s*[A-Za-z_]\w*)*\s*\(/g

const paramNamesOf = (list: string): string[] =>
  list.trim() ? list.split(',').map(p => /^[A-Za-z_]\w*/.exec(p.trim())?.[0] ?? '') : []
const callRoots = (s: string): string[] => [...s.matchAll(CALL_ROOT_RE)].map(m => m[1]!)

interface Callable {
  readonly file: string
  readonly line: number
  readonly lines: readonly string[]
  readonly params: readonly string[]
}
/** Every in-repo declaration of callable `name` (non-TS index; fail closed when unindexed). */
function callablesOf(index: CapabilitySourceIndex, name: string): Callable[] {
  return index.declarationsOf(name).flatMap(d => {
    const lines = index.linesOf(d.file)
    const head = lines ? CALLABLE_RE.exec(lines[d.line - 1] ?? '') : null
    return lines && head?.[1] === name
      ? [{ file: d.file, line: d.line, lines, params: paramNamesOf(head[2]!) }]
      : []
  })
}

/** `(a & b) OP k` tests flag `p` HELD (`== p`, `!= 0`) or CLEARED (`== 0`, `!= p`) on a non-literal subject, else null. */
function bitTestOf(expr: string, p: string): 'held' | 'cleared' | null {
  const m = BIT_TEST_RE.exec(expr.trim())
  if (!m || (m[1] === p) === (m[2] === p) || /^\d/.test(m[1] === p ? m[2]! : m[1]!)) return null
  const zero = m[4] === '0'
  if (!zero && m[4] !== p) return null
  return zero === (m[3] === '!=') ? 'held' : 'cleared'
}

/**
 * A predicate every in-repo declaration of which returns a single bitwise HELD test of its parameter at `at`
 * (`func (r Role) Can(p Perm) bool { return (perms[r] & p) == p }`); an external / unindexed callee attests nothing.
 */
function isHeldPredicate(index: CapabilitySourceIndex, name: string, at: number): boolean {
  const ds = callablesOf(index, name)
  return (
    ds.length > 0 &&
    ds.every(d => {
      const body = blockLines(d.lines, d.line),
        q = d.params[at]
      const ret = /^return\s+(.+?);?$/.exec(stripStrings((d.lines[body[0]! - 1] ?? '').trim()))
      return !!q && body.length === 1 && !!ret && bitTestOf(ret[1]!, q) === 'held'
    })
  )
}

/** A deny-condition term that LACKS capability `p`: `!recv.Pred(p)` over a held predicate, or a cleared bit test. */
function lacksCapability(index: CapabilitySourceIndex, term: string, p: string): boolean {
  const call = NEGATED_CALL_RE.exec(term)
  if (!call) return bitTestOf(term, p) === 'cleared'
  const args = call[3]!.split(',').map(a => a.trim())
  const at = args.indexOf(p)
  // The principal value is the receiver or another argument: a bare `!Pred(p)` tests no principal.
  if (at < 0 || args.lastIndexOf(p) !== at || (!call[1] && args.length < 2)) return false
  return isHeldPredicate(index, call[2]!, at)
}

/**
 * Guard line of a single-parameter middleware factory whose body denies unless the principal holds the flag bound to
 * that parameter: the parameter's only use is one `if` whose `&&` terms are exactly one capability-lacking test plus
 * principal-attribute bypasses / literal exemptions (an exemption naming the probed `method` waives the guard), whose
 * branch exits without invoking the continuation (a function-literal parameter the pass path invokes), and no earlier
 * line invokes that continuation. Anything else (no deny, `||`, a logging / no-op factory) is null.
 */
function capabilityGuardLine(
  index: CapabilitySourceIndex,
  d: Callable,
  method: string,
): number | null {
  const p = d.params[0]
  if (d.params.length !== 1 || !p) return null
  const body = blockLines(d.lines, d.line)
  const text = (k: number): string => d.lines[k - 1] ?? ''
  const uses = body.filter(k => wordsOf(stripStrings(text(k))).includes(p))
  const g = uses[0]
  const cond = g === undefined ? undefined : /^if\s+(.+?)\s*\{?$/.exec(text(g).trim())?.[1]
  if (uses.length !== 1 || !cond || stripStrings(cond).includes('||')) return null
  const terms = cond.split('&&').map(t => t.trim())
  const tested = terms.filter(t => wordsOf(stripStrings(t)).includes(p))
  if (tested.length !== 1 || !lacksCapability(index, tested[0]!, p)) return null
  const heads = body.filter(k => k < g! && text(k).search(FUNC_LITERAL_RE) >= 0)
  const params = heads.flatMap(k =>
    [...text(k).matchAll(FUNC_LITERAL_RE)].flatMap(m => paramNamesOf(m[1]!)),
  )
  // A bypass flag read off a request-bound parameter is caller-controlled; an unknown method waives every exemption.
  const waived = terms.some(t => {
    const lit = LITERAL_EXEMPTION_RE.exec(t)?.[1]
    const bypass = NEGATED_MEMBER_RE.test(t) && !params.includes(wordsOf(t)[0] ?? '')
    return t !== tested[0] && !bypass && (!lit || !method || lit === method.toUpperCase())
  })
  if (waived) return null
  const branch = blockLines(d.lines, g!),
    end = branch.at(-1) ?? g!
  const pass = body.filter(k => k > end).flatMap(k => callRoots(stripStrings(text(k))))
  const next = params.find(c => c && pass.includes(c))
  if (!next || !branch.some(k => isDenyExit(stripStrings(text(k))))) return null
  const mentions = (k: number): boolean => wordsOf(stripStrings(text(k))).includes(next)
  if (branch.some(mentions) || body.some(k => k < g! && !heads.includes(k) && mentions(k)))
    return null
  return g!
}

/**
 * Capability-flag middleware guards of the route statement at `anchor` (a top-level statement `R.<...>` of a named
 * function): the receiver's own `R.Use(...)` statements since its last rebinding in the same block, plus the anchor
 * line, each passing a symbolic member constant (`Factory(pkg.Flag)`, the root never a local / parameter) to an
 * in-repo factory {@link capabilityGuardLine} verifies. The flag member is the opaque role; no middleware, guard or
 * flag NAME is ever read, and an unguarded receiver or logging-only middleware yields nothing.
 */
export function capabilityMiddlewareHits(
  index: CapabilitySourceIndex,
  file: { readonly rel: string; readonly lines: readonly string[] },
  anchor: number,
  method: string,
): CapabilityGuardHit[] {
  const { lines } = file
  const at = indentOf(lines[anchor - 1] ?? '')
  let decl = 0
  for (let k = anchor - 1; k >= 1 && decl === 0; k -= 1)
    if (live(lines[k - 1]) && indentOf(lines[k - 1]!) < at)
      decl = CALLABLE_RE.exec(lines[k - 1]!)?.[1] ? k : -1
  const recv = RECEIVER_STMT_RE.exec((lines[anchor - 1] ?? '').trim())?.[1]
  if (decl <= 0 || !recv) return []
  const head = CALLABLE_RE.exec(lines[decl - 1]!)!
  const sites = [anchor]
  for (let k = anchor - 1; k > decl; k -= 1) {
    const s = lines[k - 1]!
    const m = live(s) ? RECEIVER_STMT_RE.exec(s.trim()) : null
    // A rebinding anywhere (a nested block included) detaches the earlier middleware; nested `.Use` never gates.
    if (m?.[1] === recv && m[2]) break
    if (m?.[1] === recv && m[3] === 'Use' && indentOf(s) === at) sites.push(k)
  }
  const localNames = new Set([
    ...paramNamesOf(head[2]!),
    ...blockLines(lines, decl).flatMap(k => {
      const m = RECEIVER_STMT_RE.exec((lines[k - 1] ?? '').trim())
      return m?.[2] ? [m[1]!] : []
    }),
  ])
  const hits: CapabilityGuardHit[] = []
  for (const site of sites) {
    const text = logicalLine(lines, site, lines.length)
    for (const m of stripStrings(text).matchAll(FLAG_CALL_RE)) {
      const role = opaqueRole(m[3]!),
        ds = callablesOf(index, m[1]!)
      if (!role || localNames.has(m[2]!) || ds.length !== 1) continue
      const g = capabilityGuardLine(index, ds[0]!, method)
      if (g === null) continue
      const pattern = `${text.replace(/\s+/g, ' ').slice(0, 120)} -> ${ds[0]!.file}:${g}`
      hits.push({
        roles: [role],
        line: site,
        pattern,
        symbol: head[1]!,
        crossFile: ds[0]!.file !== file.rel,
      })
    }
  }
  return hits
}
