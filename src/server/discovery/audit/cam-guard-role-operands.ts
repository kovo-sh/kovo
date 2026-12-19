/**
 * Structural role-operand analysis for the `file:line` guard-anchor verifier (`cam-guard-anchor-verifier.ts`,
 * `layer: discovery`). Roles are OPAQUE constants compared against a principal value inside a branch that DOMINATES a
 * live deny exit; no role vocabulary, attribute name or guard name is ever consulted. A condition an entity / per-owner
 * binding alone satisfies (`doc.ownerId === user.id`, a lookup keyed by `req.params.id` / `input.id`) is never a role
 * gate, and a dead (`if (false)`) or non-dominating branch never counts.
 */
import ts from 'typescript-v6'
import { moduleShape, type ModuleShape } from '../route-ir/import-graph.ts'
import { bindingDefault, isParamName, unparen } from './cam-guard-control-flow.ts'
import { alwaysDenies, isFalsy } from './cam-guard-deny-dominance.ts'
import { getAccessorBodies } from './cam-guard-getters.ts'
import { localBindings, soleValue, type LocalBinding } from './cam-guard-local-bindings.ts'

export { unparen } from './cam-guard-control-flow.ts'
export { hasAnyDenyExit, isFalsy } from './cam-guard-deny-dominance.ts'

/** An opaque role value exactly as source compares it (case-folded token), never mapped onto a vocabulary. */
export const opaqueRole = (raw: string): string | undefined => {
  const t = raw.trim().toLowerCase()
  return /^[a-z0-9_-]+$/.test(t) ? t : undefined
}
/** Opaque token of a permission literal (`"lists:manage"` -> `lists_manage`): scope separators fold to `_`. */
export const permissionToken = (raw: string): string | undefined =>
  opaqueRole(raw.replace(/[:.]/g, '_'))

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
  /** This file's `get` accessors named `name` (stable identity per analyzer). */
  readonly getterGuards: (name: string) => readonly LocalGuard[]
  /** Requirement a plain property read `name` imposes through every agreeing getter its {@link GetterIndex} sees. */
  readonly propertyAdmits: (name: string) => Requirement
}
/**
 * Run-scoped getter ledger: each getter's requirement is computed once per canonical `(file, getter)` key; a key
 * re-entered while in progress closes a cycle (`get a() { return this.b }` <-> `get b() { return this.a }`, or
 * self-recursion) and every getter on it fails closed (`NO_REQUIREMENT`).
 */
export function getterLedger() {
  const memo = new Map<string, Requirement>(),
    stack: string[] = [],
    cyclic = new Set<string>()
  const evaluate = (key: string, compute: () => Requirement): Requirement => {
    const at = stack.indexOf(key)
    if (at >= 0) return (stack.slice(at).forEach(k => cyclic.add(k)), NO_REQUIREMENT)
    if (!memo.has(key)) {
      stack.push(key)
      try {
        memo.set(key, compute())
      } finally {
        stack.pop()
        if (cyclic.delete(key)) memo.set(key, NO_REQUIREMENT)
      }
    }
    return memo.get(key)!
  }
  return { evaluate }
}
/** Getters a property read sees from `from` (own file: anchor verifier; whole repo: policy model) + the run's ledger. */
export interface GetterIndex {
  readonly candidates: (name: string, from: RoleAnalyzer) => readonly LocalGuard[]
  readonly ledger: ReturnType<typeof getterLedger>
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

/**
 * Every default a binding of `x` may fall back to, as a flow-insensitive union (fail closed): its parameter default
 * (whatever the call site passes, an `undefined` argument takes it) and the pattern default at the binding site of each
 * of its `values`: a declaration (`const { role = 'x' } = u`), a destructuring write (`({ role = 'x' } = u)`,
 * `[role = 'x'] = u`) or a loop head. A plain write (`role = u.role`) adds none: its value is already in `values`.
 */
function bindingDefaults(x: ts.Identifier, values: readonly ts.Expression[]): ts.Expression[] {
  const out: ts.Expression[] = []
  const param = bindingDefault(x)
  if (param) out.push(param)
  const scan = (n: ts.Node): void => {
    if (
      ts.isBindingElement(n) &&
      ts.isIdentifier(n.name) &&
      n.name.text === x.text &&
      n.initializer
    )
      out.push(n.initializer)
    else if (
      ts.isShorthandPropertyAssignment(n) &&
      n.name.text === x.text &&
      n.objectAssignmentInitializer
    )
      out.push(n.objectAssignmentInitializer)
    else if (
      ts.isBinaryExpression(n) &&
      n.operatorToken.kind === ts.SyntaxKind.EqualsToken &&
      ts.isIdentifier(n.left) &&
      n.left.text === x.text
    )
      out.push(n.right)
    ts.forEachChild(n, scan)
  }
  for (const v of values) {
    const p = v.parent
    if (ts.isVariableDeclaration(p)) scan(p.name)
    else if (ts.isBinaryExpression(p) && p.right === v && !ts.isIdentifier(p.left)) scan(p.left)
    else if ((ts.isForOfStatement(p) || ts.isForInStatement(p)) && p.expression === v)
      scan(p.initializer)
  }
  return out
}

/** A call in statement position (`requireAdmin(u)`, `await assertRole(u, 'admin')`): it asserts, never branches. */
export function isStatementCall(n: ts.CallExpression): boolean {
  let p: ts.Node = n.parent
  while (ts.isAwaitExpression(p) || ts.isParenthesizedExpression(p)) p = p.parent
  return ts.isExpressionStatement(p)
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
/** Either admits: an entity binding, or an alternative naming no role (constant, unresolved), bypasses the role. */
const anyOf = (a: Requirement, b: Requirement): Requirement => ({
  roles: a.roles.length && b.roles.length ? [...a.roles, ...b.roles] : [],
  entity: a.entity || b.entity,
  deniesRole: a.deniesRole || b.deniesRole,
})

/** Per-analysis binding scope: guard parameters bound to call-site role constants, and the body's local dataflow. */
export interface RoleScope {
  /** Role constants a guard parameter is bound to (`null`: bound to a dynamic argument; `undefined`: not a parameter). */
  readonly bound: (name: string) => readonly string[] | null | undefined
  readonly locals: ReadonlyMap<string, LocalBinding>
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
  return analyzerWith(sf, routeParams, importer, {
    candidates: (name, from) => from.getterGuards(name),
    ledger: getterLedger(),
  })
}
/** A {@link roleAnalyzer} whose property reads resolve through a repo-wide getter index (`cam-guard-repo-getters.ts`). */
export const repoRoleAnalyzer = (
  sf: ts.SourceFile,
  importer: GuardImportResolver,
  getters: GetterIndex,
) => analyzerWith(sf, new Set(), importer, getters)
function analyzerWith(
  sf: ts.SourceFile,
  routeParams: ReadonlySet<string>,
  importer: GuardImportResolver,
  getterIndex: GetterIndex,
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
    getterGuards: name => getterGuards(name),
    propertyAdmits: name => propertyAdmits(name),
  }
  const local = localGuards(sf, self)
  // A module binding written (or shadowed) anywhere in the file has no single value: never a role constant.
  const fileBindings = localBindings(sf)
  const moduleNames = new Set<string>(shape.imports.keys()),
    moduleInits = new Map<string, ts.Expression>()
  for (const st of sf.statements) {
    if ((ts.isEnumDeclaration(st) || ts.isClassDeclaration(st)) && st.name)
      if (!fileBindings.has(st.name.text)) moduleNames.add(st.name.text)
    if (ts.isVariableStatement(st))
      for (const d of st.declarationList.declarations) {
        const b = ts.isIdentifier(d.name) ? fileBindings.get(d.name.text) : undefined
        if (ts.isIdentifier(d.name) && d.initializer && b && soleValue(b) === d.initializer)
          moduleInits.set(d.name.text, d.initializer)
      }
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
    const loc = sc.locals.get(x.text)
    // A reassigned / opaque local denotes no single constant: dynamic, never its declaration's value.
    const init = loc ? soleValue(loc) : moduleInits.get(x.text)
    if (init) return constRoles(init, sc, seen)
    if (loc) return null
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
        sc.locals.get(n.text)!.values.forEach(walk)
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
        sc.locals.get(n.text)!.values.forEach(walk)
      } else ts.forEachChild(n, walk)
    }
    walk(e)
    return hit
  }
  /** Subject that can itself BE a constant (`u.role ?? 'x'`, a ternary arm, a binding default) or a `typeof` tag. */
  const mayBeConst = (e: ts.Expression, sc: RoleScope, seen = new Set<string>()): boolean => {
    const x = unparen(e)
    if (ts.isTypeOfExpression(x)) return true
    if (ts.isConditionalExpression(x))
      return [x.whenTrue, x.whenFalse].some(b => mayBeConst(b, sc, seen))
    const op = ts.isBinaryExpression(x) ? x.operatorToken.kind : null
    if (
      ts.isBinaryExpression(x) &&
      (op === ts.SyntaxKind.QuestionQuestionToken ||
        op === ts.SyntaxKind.BarBarToken ||
        op === ts.SyntaxKind.AmpersandAmpersandToken)
    )
      return mayBeConst(x.left, sc, seen) || mayBeConst(x.right, sc, seen)
    if (ts.isIdentifier(x) && !seen.has(x.text) && seen.add(x.text)) {
      const values = sc.locals.get(x.text)?.values ?? []
      if ([...values, ...bindingDefaults(x, values)].some(v => mayBeConst(v, sc, seen))) return true
    }
    return !!constRoles(x, sc)?.length
  }
  /** `roles` demanded of a principal `subject`; an ambiguous subject ({@link mayBeConst}) demands none (fail closed). */
  const ofSubject = (
    roles: readonly string[],
    subject: ts.Expression,
    sc: RoleScope,
  ): Requirement =>
    mayBeConst(subject, sc)
      ? NO_REQUIREMENT
      : { roles, entity: entityTainted(subject, sc), deniesRole: false }
  /** `a OP b` admitting on equality: one role-constant side vs a principal value; two dynamic sides bind an entity. */
  const compare = (l: ts.Expression, r: ts.Expression, sc: RoleScope): Requirement => {
    const lc = constRoles(l, sc),
      rc = constRoles(r, sc)
    if (lc !== null && rc !== null) return NO_REQUIREMENT
    if (lc === null && rc === null) return { roles: [], entity: true, deniesRole: false }
    return lc !== null ? ofSubject(lc, r, sc) : ofSubject(rc!, l, sc)
  }
  /** Membership (`['a', 'b'].includes(u.role)`, `u.roles.includes('a')`) or a resolved same-file predicate. */
  const callAdmits = (c: ts.CallExpression, sc: RoleScope): Requirement => {
    if (ts.isPropertyAccessExpression(c.expression) && c.arguments.length > 0) {
      const recv = constRoles(c.expression.expression, sc),
        args = c.arguments.map(a => constRoles(a, sc))
      if (recv !== null && args.every(a => a === null))
        return c.arguments.some(a => mayBeConst(a, sc))
          ? NO_REQUIREMENT
          : { roles: recv, entity: c.arguments.some(a => entityTainted(a, sc)), deniesRole: false }
      if (recv === null && args.every(a => a !== null))
        return ofSubject(args.flat() as string[], c.expression.expression, sc)
    }
    const guard = resolve(c.expression)
    return guard ? predicateAdmits(guard, c.arguments, sc) : NO_REQUIREMENT
  }
  /** A resolved predicate (guard call, accessor getter) admits only through every positive return path. */
  const predicateAdmits = (
    guard: LocalGuard,
    args: readonly ts.Expression[],
    sc: RoleScope,
  ): Requirement => {
    if (sc.inProgress.has(guard)) return NO_REQUIREMENT
    const inner = scopeOf(guard, args, sc)
    // Every positive return path of the predicate admits (`return u.role === r`, roles bound through parameters),
    // read in the predicate's own module scope (an imported predicate's role constants are its file's); a falsy
    // return never admits, a `return true` admits with no role.
    let out: Requirement | undefined
    const take = (e: ts.Expression): void => {
      const req = isFalsy(e) ? undefined : guard.home.admits(e, inner)
      if (req) out = out ? anyOf(out, req) : req
    }
    if (ts.isBlock(guard.node)) {
      const walk = (x: ts.Node): void => {
        if (ts.isFunctionLike(x)) return
        if (ts.isReturnStatement(x) && x.expression) take(x.expression)
        ts.forEachChild(x, walk)
      }
      walk(guard.node)
    } else if (guard.params.length > 0 && ts.isExpression(guard.node)) take(guard.node)
    return out ?? NO_REQUIREMENT
  }
  let getters: ReadonlyMap<string, readonly LocalGuard[]> | undefined
  const getterGuards = (name: string): readonly LocalGuard[] =>
    (getters ??= new Map(
      [...getAccessorBodies(sf)].map(([k, bs]) => [
        k,
        bs.map(node => ({ params: [], node, home: self })),
      ]),
    )).get(name) ?? []
  /**
   * A plain property read `name` admits through every `get` accessor of that name the getter index sees, each read in
   * its own module scope and root scope (an accessor binds no caller argument) through the run's cycle-safe ledger:
   * all must agree on a role requirement; a disagreeing duplicate, a getter naming no role, or a cycle admits nothing.
   */
  const propertyAdmits = (name: string): Requirement => {
    const at = (g: LocalGuard): string => `${g.node.getSourceFile().fileName}:${name}:${g.node.pos}`
    const reqs = getterIndex
      .candidates(name, self)
      .map(g => getterIndex.ledger.evaluate(at(g), () => predicateAdmits(g, [], rootScope(g.node))))
    const key = (r: Requirement): string =>
      JSON.stringify([[...r.roles].sort(), r.entity, r.deniesRole])
    const req = reqs.length && reqs.every(r => key(r) === key(reqs[0]!)) ? reqs[0]! : NO_REQUIREMENT
    return req.roles.length ? req : NO_REQUIREMENT
  }
  /** A property read's getter requirement; an entity-tainted receiver (`(await find(id)).isOwner`) stays bypassable. */
  const getterAdmits = (e: ts.PropertyAccessExpression, sc: RoleScope): Requirement => {
    const req = constRoles(e, sc) === null ? propertyAdmits(e.name.text) : NO_REQUIREMENT
    return req.roles.length
      ? { ...req, entity: req.entity || entityTainted(e.expression, sc) }
      : req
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
    return ofSubject(roles, subject, sc)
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
    if (ts.isPropertyAccessExpression(e)) return getterAdmits(e, sc)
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
    const locals = localBindings(guard.node)
    return {
      bound: name => {
        const i = guard.params.findIndex(p => p.name === name)
        const p = guard.params[i]
        if (!p) return undefined
        // A parameter the body writes no longer holds the call-site argument: dynamic.
        if (locals.has(name)) return null
        const xs = p.rest ? argRoles.slice(i) : argRoles.slice(i, i + 1)
        return xs.length > 0 && xs.every(r => r !== null) ? (xs.flat() as string[]) : null
      },
      locals,
      inProgress: new Set(caller.inProgress).add(guard),
    }
  }
  const rootScope = (node: ts.Node): RoleScope => ({
    bound: () => undefined,
    locals: localBindings(node),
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

// ---- Polyglot capability guards (`cam-guard-go-capability.ts`, Java in-body checks) ---------------------------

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
