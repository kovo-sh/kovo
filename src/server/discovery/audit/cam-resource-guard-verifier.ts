/**
 * Per-resource role-guard tuple verifier (`layer: discovery`). The guard-anchor verifier rejects a role check keyed by a
 * request entity id (`entity_binding_guard`); this module extracts exactly those checks as opaque per-resource tuples
 * `(resourceParam, roleConst, hasDenyExit)`: a principal's role on ONE resource (a membership row fetched by a lookup
 * keyed by a request selection such as `req.params.projectId`) compared against a role constant.
 *
 * Role constants are SYMBOL-RESOLVED, never value- or name-matched: `ProjectRole.ADMIN` binds to its declaring module
 * member (through imports and barrels via the shared `import-graph.ts` binder), so `ProjectRole.ADMIN` and
 * `OrgRole.ADMIN` stay distinct even when both carry the same value. No role vocabulary is consulted anywhere.
 *
 *   - TS / JS: TypeScript AST. A guard is an `if` whose deny side holds a live deny exit (shared
 *     `cam-guard-role-operands.ts` liveness), comparing a resource-keyed principal value against a role constant.
 *   - Other languages: no guard IR yet; the file yields no tuples and emits {@link CAM_RESOURCE_GUARD_LEXER_FALLBACK}
 *     (unsupported-language telemetry; the advisory lexer scan was deleted).
 */
import ts from 'typescript-v6'
import { linkedBinding, moduleShape, type ModuleShape } from '../route-ir/import-graph.ts'
import { hasAnyDenyExit, isFalsy, selectionRoot, unparen } from './cam-guard-role-operands.ts'

/** A per-resource guard tuple with a live deny exit was extracted (counted by the consumer per returned tuple). */
export const CAM_RESOURCE_GUARD_TUPLE_EXTRACTED = 'rbac.cam_resource_guard.tuple_extracted'
/** A non-TS file was skipped: no guard IR for its language, so no tuples are extracted (coverage telemetry). */
export const CAM_RESOURCE_GUARD_LEXER_FALLBACK = 'rbac.cam_resource_guard.lexer_fallback'
/** A compared role operand's owner did not resolve to an in-repo declaration; the tuple is dropped. */
export const CAM_RESOURCE_GUARD_ROLE_UNRESOLVED = 'rbac.cam_resource_guard.role_const_unresolved'
export type CamResourceGuardCounter =
  | typeof CAM_RESOURCE_GUARD_TUPLE_EXTRACTED
  | typeof CAM_RESOURCE_GUARD_LEXER_FALLBACK
  | typeof CAM_RESOURCE_GUARD_ROLE_UNRESOLVED

/** A role constant bound to its declaration; parity compares declaration identity, never the value. */
export type SymbolResolvedRoleConst =
  | {
      readonly kind: 'symbol'
      readonly resolution: 'ast'
      /** Declaring module (repo-relative as the caller's module index names it). */
      readonly declFile: string
      readonly owner: string
      readonly member: string
      /** The member's literal initializer when it has one (opaque; informational only). */
      readonly value: string | null
    }
  | { readonly kind: 'literal'; readonly value: string }

export interface ResourceGuardTuple {
  /** Request selection keying the resource lookup (`projectId` of `req.params.projectId`). */
  readonly resourceParam: string
  readonly roleConst: SymbolResolvedRoleConst
  readonly hasDenyExit: boolean
  readonly file: string
  readonly line: number
}

/** Host module index the TS path binds imports through (the run's shared import-graph resolution). */
export interface ResourceGuardModules {
  /** In-repo source text by module path (`undefined`: not an indexed in-repo file). */
  readonly textOf: (file: string) => string | undefined
  readonly resolveModule: (fromFile: string, spec: string) => string | null
}

/** Same role constant: the same declaration (AST) or the same literal. */
export function sameRoleConst(a: SymbolResolvedRoleConst, b: SymbolResolvedRoleConst): boolean {
  if (a.kind === 'literal' || b.kind === 'literal')
    return a.kind === 'literal' && b.kind === 'literal' && a.value === b.value
  return (
    a.resolution === b.resolution &&
    a.declFile === b.declFile &&
    a.owner === b.owner &&
    a.member === b.member
  )
}

const TS_EXTENSIONS: ReadonlySet<string> = new Set([
  'ts',
  'tsx',
  'mts',
  'cts',
  'js',
  'jsx',
  'mjs',
  'cjs',
])
const extOf = (file: string): string => file.slice(file.lastIndexOf('.') + 1).toLowerCase()

/**
 * Extract every per-resource role-guard tuple of one source file. `routeParams` (the operation's route-template
 * parameter names) disambiguate a lookup keyed by several request selections: the route-bound one is the resource.
 */
export function extractResourceGuards(input: {
  readonly file: string
  readonly modules: ResourceGuardModules
  readonly routeParams: ReadonlySet<string>
  readonly count: (counter: CamResourceGuardCounter) => void
}): readonly ResourceGuardTuple[] {
  const { file, modules, routeParams, count } = input
  const text = modules.textOf(file)
  if (text === undefined) return []
  if (!TS_EXTENSIONS.has(extOf(file))) {
    count(CAM_RESOURCE_GUARD_LEXER_FALLBACK)
    return []
  }
  const parsed = new Map<string, ts.SourceFile | undefined>()
  const sourceOf = (f: string): ts.SourceFile | undefined => {
    if (!parsed.has(f)) {
      const t = f === file ? text : modules.textOf(f)
      parsed.set(
        f,
        t === undefined ? undefined : ts.createSourceFile(f, t, ts.ScriptTarget.Latest, true),
      )
    }
    return parsed.get(f)
  }
  return astGuards(file, sourceOf, modules.resolveModule, routeParams, count)
}

/** The resource selection: the sole route-bound candidate, else the sole candidate; ambiguity binds nothing. */
function pickResource(
  candidates: readonly string[],
  routeParams: ReadonlySet<string>,
): string | null {
  const unique = [...new Set(candidates)]
  const routed = unique.filter(c => routeParams.has(c))
  if (routed.length === 1) return routed[0]!
  return routed.length === 0 && unique.length === 1 ? unique[0]! : null
}

// ---------------------------------------------------------------------------------------------------------------
// TS / JS AST path

const isEq = (k: ts.SyntaxKind): boolean =>
  k === ts.SyntaxKind.EqualsEqualsEqualsToken || k === ts.SyntaxKind.EqualsEqualsToken
const isNeq = (k: ts.SyntaxKind): boolean =>
  k === ts.SyntaxKind.ExclamationEqualsEqualsToken || k === ts.SyntaxKind.ExclamationEqualsToken

const bindsName = (b: ts.BindingName, name: string): boolean =>
  ts.isIdentifier(b)
    ? b.text === name
    : b.elements.some(el => !ts.isOmittedExpression(el) && bindsName(el.name, name))

/** The innermost enclosing function of `n` that binds `name` as a parameter. */
function paramOwner(n: ts.Node, name: string): ts.SignatureDeclaration | undefined {
  for (let p: ts.Node | undefined = n.parent; p; p = p.parent)
    if (ts.isFunctionLike(p) && p.parameters.some(q => bindsName(q.name, name))) return p
  return undefined
}

interface Comparison {
  /** Role operands (one or more constants) and the principal-side operand. */
  readonly roles: readonly ts.Expression[]
  readonly subject: ts.Expression
  /** True when a truthy condition DENIES (`!==`, negated membership). */
  readonly denyOnTrue: boolean
}

function astGuards(
  file: string,
  sourceOf: (file: string) => ts.SourceFile | undefined,
  resolveModule: ResourceGuardModules['resolveModule'],
  routeParams: ReadonlySet<string>,
  count: (counter: CamResourceGuardCounter) => void,
): ResourceGuardTuple[] {
  const sf = sourceOf(file)!
  const shapes = new Map<string, ModuleShape | undefined>()
  const shapeOf = (f: string): ModuleShape | undefined => {
    if (!shapes.has(f)) {
      const m = sourceOf(f)
      const shape = m && moduleShape(m)
      // The shared shape omits `export enum` declarations; a role enum is exactly what this binder must reach.
      for (const st of m?.statements ?? [])
        if (
          shape &&
          ts.isEnumDeclaration(st) &&
          (ts.getModifiers(st) ?? []).some(x => x.kind === ts.SyntaxKind.ExportKeyword)
        )
          shape.exports.set(st.name.text, { local: st.name.text })
      shapes.set(f, shape)
    }
    return shapes.get(f)
  }
  const linker = { shapeOf, resolveModule }
  /** Initializers of block-scoped declarations visible from `at` (innermost function blocks outward; module excluded). */
  const localInit = (at: ts.Node, name: string): ts.Expression | undefined => {
    for (let p: ts.Node | undefined = at; p; p = p.parent) {
      if (!ts.isBlock(p)) continue
      for (const st of p.statements)
        if (ts.isVariableStatement(st))
          for (const d of st.declarationList.declarations)
            if (d.initializer && bindsName(d.name, name)) return d.initializer
    }
    return undefined
  }

  /** Declaration of `owner.member` in `declFile`: an enum member or a `const owner = { member: ... }` property. */
  const memberDecl = (
    declFile: string,
    owner: string,
    member: string,
  ): { value: string | null } | undefined => {
    const decl = sourceOf(declFile)
    if (!decl) return undefined
    for (const st of decl.statements) {
      if (ts.isEnumDeclaration(st) && st.name.text === owner) {
        const m = st.members.find(x => ts.isIdentifier(x.name) && x.name.text === member)
        if (!m) return undefined
        const v = m.initializer && unparen(m.initializer)
        return { value: v && ts.isStringLiteralLike(v) ? v.text : null }
      }
      if (ts.isVariableStatement(st))
        for (const d of st.declarationList.declarations) {
          if (!ts.isIdentifier(d.name) || d.name.text !== owner || !d.initializer) continue
          const init = unparen(d.initializer)
          if (!ts.isObjectLiteralExpression(init)) return undefined
          const p = init.properties.find(
            x => ts.isPropertyAssignment(x) && ts.isIdentifier(x.name) && x.name.text === member,
          )
          if (!p || !ts.isPropertyAssignment(p)) return undefined
          const v = unparen(p.initializer)
          return { value: ts.isStringLiteralLike(v) ? v.text : null }
        }
    }
    return undefined
  }

  /** A role operand bound to its declaration; `null` = not a constant (principal side); `'unresolved'` = dropped. */
  const roleConstOf = (e: ts.Expression): SymbolResolvedRoleConst | null | 'unresolved' => {
    const x = unparen(e)
    if (ts.isStringLiteralLike(x)) return { kind: 'literal', value: x.text }
    if (!ts.isPropertyAccessExpression(x) || !ts.isIdentifier(x.expression)) return null
    const owner = x.expression.text
    const member = x.name.text
    // A parameter / function-local owner is a runtime value (the principal side), never a role declaration.
    if (paramOwner(x, owner) || localInit(x.parent, owner)) return null
    const bound = linkedBinding(linker, file, owner)
    if (!bound || bound.name === '*') return 'unresolved'
    const decl = memberDecl(bound.file, bound.name, member)
    if (!decl) return 'unresolved'
    return {
      kind: 'symbol',
      resolution: 'ast',
      declFile: bound.file,
      owner: bound.name,
      member,
      value: decl.value,
    }
  }

  /** `a === C`, `a !== C`, `[C, D].includes(a)`, `!` of a membership: role constants vs a principal operand. */
  const comparisonOf = (cond: ts.Expression): Comparison | null => {
    const e = unparen(cond)
    if (ts.isPrefixUnaryExpression(e) && e.operator === ts.SyntaxKind.ExclamationToken) {
      const inner = comparisonOf(e.operand)
      return inner && { ...inner, denyOnTrue: !inner.denyOnTrue }
    }
    if (ts.isBinaryExpression(e) && (isEq(e.operatorToken.kind) || isNeq(e.operatorToken.kind))) {
      const [l, r] = [roleConstOf(e.left), roleConstOf(e.right)]
      const denyOnTrue = isNeq(e.operatorToken.kind)
      if (l !== null && r === null) return { roles: [e.left], subject: e.right, denyOnTrue }
      if (r !== null && l === null) return { roles: [e.right], subject: e.left, denyOnTrue }
      return null
    }
    if (
      ts.isCallExpression(e) &&
      ts.isPropertyAccessExpression(e.expression) &&
      e.expression.name.text === 'includes' &&
      e.arguments.length === 1
    ) {
      const recv = unparen(e.expression.expression)
      if (ts.isArrayLiteralExpression(recv) && recv.elements.length > 0)
        return { roles: [...recv.elements], subject: e.arguments[0]!, denyOnTrue: false }
    }
    return null
  }

  /** Request selections (`req.params.projectId`, `{ projectId }` param destructure) inside a lookup's arguments. */
  const requestSelections = (n: ts.Node, out: string[], seen: Set<string>): void => {
    if (ts.isFunctionLike(n)) return
    if (ts.isPropertyAccessExpression(n)) {
      const root = selectionRoot(n)
      if (root && paramOwner(root, root.text)) out.push(n.name.text)
      else requestSelections(n.expression, out, seen)
      return
    }
    if (ts.isIdentifier(n) && !seen.has(n.text)) {
      seen.add(n.text)
      if (paramOwner(n, n.text) && !ts.isPropertyAccessExpression(n.parent)) out.push(n.text)
      else {
        const init = localInit(n, n.text)
        if (init) requestSelections(init, out, seen)
      }
      return
    }
    ts.forEachChild(n, c => requestSelections(c, out, seen))
  }
  /** The request selection keying the lookup the principal operand was fetched by (`null`: not resource-keyed). */
  const resourceParamOf = (subject: ts.Expression): string | null => {
    const root = selectionRoot(subject)
    if (!root) return null
    const seen = new Set<string>()
    let name: ts.Identifier | null = root
    while (name && !seen.has(name.text)) {
      seen.add(name.text)
      const init = localInit(name, name.text)
      if (!init) return null
      const value = unparen(init)
      if (ts.isCallExpression(value)) {
        const found: string[] = []
        for (const arg of value.arguments) requestSelections(arg, found, new Set())
        return pickResource(found, routeParams)
      }
      name = selectionRoot(value)
    }
    return null
  }

  const out: ResourceGuardTuple[] = []
  const visit = (n: ts.Node): void => {
    if (ts.isIfStatement(n) && !isFalsy(n.expression)) {
      const cmp = comparisonOf(n.expression)
      const resourceParam = cmp && resourceParamOf(cmp.subject)
      if (cmp && resourceParam) {
        const denySide = cmp.denyOnTrue ? n.thenStatement : n.elseStatement
        const hasDenyExit = denySide !== undefined && hasAnyDenyExit(denySide)
        const line = sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1
        for (const role of cmp.roles) {
          const roleConst = roleConstOf(role)
          if (roleConst === 'unresolved' || roleConst === null) {
            count(CAM_RESOURCE_GUARD_ROLE_UNRESOLVED)
            continue
          }
          // `[R.A, R.A].includes(x)` names one constant once.
          if (!out.some(t => t.line === line && sameRoleConst(t.roleConst, roleConst)))
            out.push({ resourceParam, roleConst, hasDenyExit, file, line })
        }
      }
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return out
}
