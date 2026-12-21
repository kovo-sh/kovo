/**
 * deliverable-production-caller.mts — the `production_caller` / `member_caller` `## Deliverable Check` rules' caller
 * search plus the declaration AST helpers (`exportedNames`, `findContainer`) every rule reads
 * (scripts/lib/cutover-manifest-check.mts owns the schema, rule evaluation and the failure line).
 *
 * A production caller is a non-test source file matching the rule's `callerGlob` that (1) imports `export` from
 * `file` — static `import { x }` / `import x` / `import * as ns`, or dynamic `await import('...')` destructured or
 * property-accessed — through a relative specifier that resolves to `file`, and (2) references that binding outside
 * the import itself in a value position (call, argument, property value, ...). For a value export (function, const,
 * class, enum, or any export whose kind is not provably type-only) type-only imports and type references never count.
 * For a type export (`exportKind`: interface, type alias, or a re-export of only those) `import type { T }`,
 * `import { type T }` and `import('./file').T` bind it and type-position references count: under
 * `verbatimModuleSyntax` a type can only be imported type-only. Test files (`tests/` / `__tests__/` segments, `*.test.*` / `*.spec.*`) are reported
 * separately so a symbol wired only in tests fails with an actionable diagnostic. Pure TypeScript AST per file
 * (`createSourceFile`, no program / type checker).
 *
 * A member caller (`member_caller`) is a non-test `callerGlob` file (the declaring file excluded) that READS the
 * member through a property access: `x.name` / `x?.name` (not as an assignment target), `x['name']`, or a destructuring
 * `{ name } = x` / `({ name }: T) =>`, on a receiver BOUND to the declared container. Binding is resolved from the
 * import binding (no program / type checker): the receiver's lexical declaration carries a type annotation (or an
 * `as` cast, initializer, local function return type, `this.` class property, destructured / chained local type
 * member) that names `container` imported from `file` (`import { Port }`, `import * as m` + `m.Port`,
 * `import('./file').Port`), or the receiver is the imported container value itself (`Port.name`, `new Port()`). A
 * same-named member on an unrelated or unresolvable receiver (`subscription.dispose()`) never counts: fail closed.
 */
import { existsSync, globSync, readFileSync, statSync } from 'node:fs'
import { createRequire } from 'node:module'
import { join, posix, sep } from 'node:path'
import type ts from 'typescript-v6'
import type {
  CallerRule,
  MemberCallerRule,
  ProductionCallerRule,
} from './cutover-manifest-check.mts'

type TsApi = typeof ts
type Unwrap = (e: ts.Expression) => ts.Expression

export type ProductionCallerSearch =
  | { readonly kind: 'no-files' }
  | {
      readonly kind: 'scanned'
      /** Non-test files matched by `callerGlob` (the declaring file excluded). */
      readonly scanned: number
      /** `path:line` of the first value reference in each production caller. */
      readonly callers: readonly string[]
      /** `path:line` of test files matched by `callerGlob` that reference the export (diagnostic only). */
      readonly testOnlyCallers: readonly string[]
    }

function propName(api: TsApi, name: ts.PropertyName | ts.BindingName | undefined): string | null {
  if (!name) return null
  if (api.isIdentifier(name) || api.isPrivateIdentifier(name)) return name.text
  if (
    api.isStringLiteral(name) ||
    api.isNumericLiteral(name) ||
    api.isNoSubstitutionTemplateLiteral(name)
  )
    return name.text
  return null
}

/** Type-literal members reachable from a type node (literal, intersection, parenthesized). */
function typeMembers(api: TsApi, t: ts.TypeNode): ts.TypeElement[] {
  if (api.isTypeLiteralNode(t)) return [...t.members]
  if (api.isIntersectionTypeNode(t)) return t.types.flatMap(x => typeMembers(api, x))
  if (api.isParenthesizedTypeNode(t)) return typeMembers(api, t.type)
  return []
}

type ContainerMembers = { readonly names: Set<string>; readonly callSignatures: number }

/** Every top-level interface / type alias / class / object-literal const named `container` (merged). */
export function findContainer(
  api: TsApi,
  unwrap: Unwrap,
  sf: ts.SourceFile,
  container: string,
): ContainerMembers | null {
  let found = false
  const names = new Set<string>()
  let callSignatures = 0
  const addTypeElements = (els: readonly ts.TypeElement[]): void => {
    for (const el of els) {
      if (api.isCallSignatureDeclaration(el)) callSignatures += 1
      const n = propName(api, el.name)
      if (n !== null) names.add(n)
    }
  }
  const visit = (node: ts.Node): void => {
    if (api.isInterfaceDeclaration(node) && node.name.text === container) {
      found = true
      addTypeElements(node.members)
    } else if (api.isTypeAliasDeclaration(node) && node.name.text === container) {
      found = true
      addTypeElements(typeMembers(api, node.type))
    } else if (api.isClassDeclaration(node) && node.name?.text === container) {
      found = true
      for (const m of node.members) {
        const n = propName(api, m.name)
        if (n !== null) names.add(n)
      }
    } else if (
      api.isVariableDeclaration(node) &&
      api.isIdentifier(node.name) &&
      node.name.text === container
    ) {
      const init = node.initializer && unwrap(node.initializer)
      if (init && api.isObjectLiteralExpression(init)) {
        found = true
        for (const p of init.properties) {
          const n = propName(api, p.name)
          if (n !== null) names.add(n)
        }
      }
    }
    api.forEachChild(node, visit)
  }
  visit(sf)
  return found ? { names, callSignatures } : null
}

function hasModifier(api: TsApi, node: ts.Node, kind: ts.SyntaxKind): boolean {
  return api.canHaveModifiers(node) && (api.getModifiers(node) ?? []).some(m => m.kind === kind)
}

export function exportedNames(api: TsApi, sf: ts.SourceFile): Set<string> {
  const out = new Set<string>()
  for (const st of sf.statements) {
    if (api.isExportDeclaration(st)) {
      if (st.exportClause && api.isNamedExports(st.exportClause))
        for (const el of st.exportClause.elements) out.add(el.name.text)
      else if (st.exportClause && api.isNamespaceExport(st.exportClause))
        out.add(st.exportClause.name.text)
      continue
    }
    if (api.isExportAssignment(st)) {
      out.add('default')
      continue
    }
    if (!hasModifier(api, st, api.SyntaxKind.ExportKeyword)) continue
    if (hasModifier(api, st, api.SyntaxKind.DefaultKeyword)) out.add('default')
    if (api.isVariableStatement(st)) {
      for (const d of st.declarationList.declarations)
        if (api.isIdentifier(d.name)) out.add(d.name.text)
    } else if (
      api.isFunctionDeclaration(st) ||
      api.isClassDeclaration(st) ||
      api.isInterfaceDeclaration(st) ||
      api.isTypeAliasDeclaration(st) ||
      api.isEnumDeclaration(st) ||
      api.isModuleDeclaration(st)
    ) {
      const n = st.name && propName(api, st.name)
      if (n) out.add(n)
    }
  }
  return out
}

export const SOURCE_EXT = /\.(?:[cm]?[jt]sx?)$/
const TEST_BASENAME = /\.(?:test|spec)\.[cm]?[jt]sx?$/
const JS_TO_TS: Readonly<Record<string, string>> = {
  '.js': '.ts',
  '.mjs': '.mts',
  '.cjs': '.cts',
  '.jsx': '.tsx',
}
const RESOLVE_EXTS = ['.ts', '.tsx', '.mts', '.cts', '.js', '.mjs', '.cjs', '.jsx']

export function isTestPath(rel: string): boolean {
  const segs = rel.split('/')
  return (
    segs.includes('tests') || segs.includes('__tests__') || TEST_BASENAME.test(segs.at(-1) ?? '')
  )
}

/** True when relative `spec` imported from `importer` names repo-relative `target` (TS module resolution shapes). */
function specifierResolvesTo(importer: string, spec: string, target: string): boolean {
  if (!spec.startsWith('./') && !spec.startsWith('../')) return false
  const base = posix.normalize(posix.join(posix.dirname(importer), spec))
  if (base === target) return true
  const ext = posix.extname(base)
  const mapped = JS_TO_TS[ext]
  if (mapped && base.slice(0, -ext.length) + mapped === target) return true
  return RESOLVE_EXTS.some(e => `${base}${e}` === target || `${base}/index${e}` === target)
}

/** Whether a `production_caller` export is a pure type (interface / type alias) or carries a value. */
type ExportKind = 'type' | 'value'

/** Local top-level declarations named `name` in `sf`, classified (merged declarations collect every kind). */
function localDeclKinds(api: TsApi, sf: ts.SourceFile, name: string): Set<ExportKind> {
  const kinds = new Set<ExportKind>()
  for (const st of sf.statements) {
    if (api.isInterfaceDeclaration(st) || api.isTypeAliasDeclaration(st)) {
      if (st.name.text === name) kinds.add('type')
    } else if (
      api.isFunctionDeclaration(st) ||
      api.isClassDeclaration(st) ||
      api.isEnumDeclaration(st) ||
      api.isModuleDeclaration(st)
    ) {
      if (st.name && propName(api, st.name) === name) kinds.add('value')
    } else if (api.isVariableStatement(st)) {
      for (const d of st.declarationList.declarations)
        if (api.isIdentifier(d.name) && d.name.text === name) kinds.add('value')
    } else if (api.isImportDeclaration(st) && st.importClause) {
      // A re-exported import: type-only when the clause or element is `type`; else unknown (fail closed: value).
      const c = st.importClause
      if (c.name?.text === name) kinds.add(c.isTypeOnly ? 'type' : 'value')
      const nb = c.namedBindings
      if (nb && api.isNamespaceImport(nb) && nb.name.text === name)
        kinds.add(c.isTypeOnly ? 'type' : 'value')
      else if (nb && api.isNamedImports(nb))
        for (const el of nb.elements)
          if (el.name.text === name) kinds.add(c.isTypeOnly || el.isTypeOnly ? 'type' : 'value')
    }
  }
  return kinds
}

/** `'type'` when every declaration of export `name` in the declaring file is an interface / type alias or a
 * type-only (re-)export; otherwise `'value'` (an unresolvable `export { x } from './y'` fails closed as a value). */
function exportKind(api: TsApi, sf: ts.SourceFile, name: string): ExportKind {
  const kinds = new Set<ExportKind>()
  for (const st of sf.statements) {
    if (!api.isExportDeclaration(st) || !st.exportClause || !api.isNamedExports(st.exportClause))
      continue
    for (const el of st.exportClause.elements) {
      if (el.name.text !== name) continue
      if (st.isTypeOnly || el.isTypeOnly) kinds.add('type')
      else if (st.moduleSpecifier) kinds.add('value')
      else for (const k of localDeclKinds(api, sf, (el.propertyName ?? el.name).text)) kinds.add(k)
    }
  }
  for (const k of localDeclKinds(api, sf, name)) kinds.add(k)
  return kinds.size > 0 && [...kinds].every(k => k === 'type') ? 'type' : 'value'
}

type Bindings = { readonly locals: Set<string>; readonly namespaces: Set<string>; direct: number }

/** Bindings of `rule.export` from `rule.file` that `sf` (at repo path `rel`) imports. */
function importBindings(
  api: TsApi,
  unwrap: Unwrap,
  sf: ts.SourceFile,
  rel: string,
  rule: ProductionCallerRule,
  kind: ExportKind,
): Bindings {
  const typeExport = kind === 'type'
  const b: Bindings = { locals: new Set(), namespaces: new Set(), direct: 0 }
  const resolves = (lit: ts.Expression | undefined): boolean =>
    lit !== undefined &&
    api.isStringLiteralLike(lit) &&
    specifierResolvesTo(rel, lit.text, rule.file)
  const visit = (node: ts.Node): void => {
    if (api.isImportDeclaration(node)) {
      const clause = node.importClause
      if (!clause || (clause.isTypeOnly && !typeExport) || !resolves(node.moduleSpecifier)) return
      if (clause.name && rule.export === 'default') b.locals.add(clause.name.text)
      const nb = clause.namedBindings
      if (nb && api.isNamespaceImport(nb)) b.namespaces.add(nb.name.text)
      else if (nb)
        for (const el of nb.elements)
          if ((typeExport || !el.isTypeOnly) && (el.propertyName ?? el.name).text === rule.export)
            b.locals.add(el.name.text)
      return
    }
    // `import('./file').T` in a type position references a type export directly.
    if (typeExport && api.isImportTypeNode(node)) {
      const q = node.qualifier
      const arg = node.argument
      if (
        q !== undefined &&
        api.isIdentifier(q) &&
        q.text === rule.export &&
        api.isLiteralTypeNode(arg) &&
        resolves(arg.literal)
      )
        b.direct += 1
    }
    // `(await import(x)).export` (direct reference) or `const ... = await import(x)` (bindings).
    if (api.isPropertyAccessExpression(node) && node.name.text === rule.export) {
      if (isResolvedImportCall(api, unwrap, node.expression, resolves)) b.direct += 1
    } else if (api.isVariableDeclaration(node) && node.initializer) {
      if (isResolvedImportCall(api, unwrap, node.initializer, resolves))
        bindDynamicImport(api, node.name, rule, b)
    }
    api.forEachChild(node, visit)
  }
  visit(sf)
  return b
}

/** `e` is `import(x)` / `await import(x)` (wrappers peeled) whose specifier resolves to the rule's file. */
function isResolvedImportCall(
  api: TsApi,
  unwrap: Unwrap,
  e: ts.Expression,
  resolves: (lit: ts.Expression | undefined) => boolean,
): boolean {
  const outer = unwrap(e)
  const call = api.isAwaitExpression(outer) ? unwrap(outer.expression) : outer
  return (
    api.isCallExpression(call) &&
    call.expression.kind === api.SyntaxKind.ImportKeyword &&
    resolves(call.arguments[0])
  )
}

/** `const { export: y } = await import(x)` binds `y`; `const ns = await import(x)` binds namespace `ns`. */
function bindDynamicImport(
  api: TsApi,
  name: ts.BindingName,
  rule: ProductionCallerRule,
  b: Bindings,
): void {
  if (api.isIdentifier(name)) b.namespaces.add(name.text)
  else if (api.isObjectBindingPattern(name))
    for (const el of name.elements) {
      const key = el.propertyName ?? el.name
      if (api.isIdentifier(key) && key.text === rule.export && api.isIdentifier(el.name))
        b.locals.add(el.name.text)
    }
}

/** 1-based line of the first counted reference to a binding (value positions; for a type export also type
 * references `T` / `ns.T`), or null. */
function firstReference(
  api: TsApi,
  sf: ts.SourceFile,
  b: Bindings,
  exportName: string,
  kind: ExportKind,
): number | null {
  let hit: ts.Node | null = null
  const typeExport = kind === 'type'
  const isValueRef = (id: ts.Identifier): boolean => {
    const p = id.parent
    if (b.namespaces.has(id.text))
      return (
        (api.isPropertyAccessExpression(p) && p.expression === id && p.name.text === exportName) ||
        (typeExport && api.isQualifiedName(p) && p.left === id && p.right.text === exportName)
      )
    if (!b.locals.has(id.text)) return false
    if (api.isImportSpecifier(p) || api.isImportClause(p) || api.isBindingElement(p)) return false
    if (api.isPropertyAccessExpression(p) && p.name === id) return false
    if ((api.isPropertyAssignment(p) || api.isMethodDeclaration(p)) && p.name === id) return false
    if (typeExport && api.isTypeReferenceNode(p) && p.typeName === id) return true
    return !(api.isTypeReferenceNode(p) || api.isQualifiedName(p) || api.isTypeQueryNode(p))
  }
  const visit = (node: ts.Node): void => {
    if (hit || api.isImportDeclaration(node)) return
    if (api.isIdentifier(node) && isValueRef(node)) {
      hit = node
      return
    }
    api.forEachChild(node, visit)
  }
  visit(sf)
  const at = hit as ts.Node | null
  return at === null ? null : sf.getLineAndCharacterOfPosition(at.getStart(sf)).line + 1
}

/** True when `node` is the target of a plain / compound assignment (a write, never a read). */
function isAssignmentTarget(api: TsApi, node: ts.Node): boolean {
  const p = node.parent
  return (
    api.isBinaryExpression(p) &&
    p.left === node &&
    p.operatorToken.kind >= api.SyntaxKind.FirstAssignment &&
    p.operatorToken.kind <= api.SyntaxKind.LastAssignment
  )
}

/** The shared wrapper peel (`./ts-unwrap-expression.mts`), required lazily: it loads `typescript-v6`, which this
 * module (statically imported by the deliverable check) only receives as the injected `api`. */
let peelUntil: UnwrapUntil | null = null
type UnwrapUntil = typeof import('./ts-unwrap-expression.mts').unwrapExpressionUntil
function peelUntilCast(): UnwrapUntil {
  peelUntil ??= (
    createRequire(import.meta.url)(
      './ts-unwrap-expression.mts',
    ) as typeof import('./ts-unwrap-expression.mts')
  ).unwrapExpressionUntil
  return peelUntil
}

/** What a receiver expression is statically bound to: the container value itself, a declared type node, or unknown. */
type Receiver =
  | { readonly kind: 'container' }
  | { readonly kind: 'type'; readonly node: ts.TypeNode }
  | null

const CONTAINER: Receiver = { kind: 'container' }

/** `name`'s declaration under a binding name (identifier or destructuring pattern) owned by `owner`, or null. */
function bindingDecl(api: TsApi, bn: ts.BindingName, name: string, owner: ts.Node): ts.Node | null {
  if (api.isIdentifier(bn)) return bn.text === name ? owner : null
  for (const el of bn.elements) {
    if (api.isOmittedExpression(el)) continue
    const hit = bindingDecl(api, el.name, name, el)
    if (hit) return hit
  }
  return null
}

/** `name` declared by one statement of a block-like scope (variable, function, class, import binding), or null. */
function statementDecl(api: TsApi, st: ts.Statement, name: string): ts.Node | null {
  if (api.isVariableStatement(st)) {
    for (const d of st.declarationList.declarations) {
      const hit = bindingDecl(api, d.name, name, d)
      if (hit) return hit
    }
    return null
  }
  if ((api.isFunctionDeclaration(st) || api.isClassDeclaration(st)) && st.name?.text === name)
    return st
  if (!api.isImportDeclaration(st) || !st.importClause) return null
  const clause = st.importClause
  if (clause.name?.text === name) return clause
  const nb = clause.namedBindings
  if (nb && api.isNamespaceImport(nb)) return nb.name.text === name ? nb : null
  return nb?.elements.find(el => el.name.text === name) ?? null
}

/** Lexical declaration of identifier `id` (nearest enclosing scope wins), or null when it is not declared in `sf`. */
function declOf(api: TsApi, id: ts.Identifier): ts.Node | null {
  const name = id.text
  for (let n: ts.Node | undefined = id.parent; n; n = n.parent) {
    let hit: ts.Node | null = null
    if (api.isFunctionLike(n))
      for (const p of n.parameters) hit ??= bindingDecl(api, p.name, name, p)
    else if (
      api.isBlock(n) ||
      api.isSourceFile(n) ||
      api.isModuleBlock(n) ||
      api.isCaseOrDefaultClause(n)
    )
      for (const st of n.statements) hit ??= statementDecl(api, st, name)
    else if (
      (api.isForStatement(n) || api.isForOfStatement(n) || api.isForInStatement(n)) &&
      n.initializer &&
      api.isVariableDeclarationList(n.initializer)
    )
      for (const d of n.initializer.declarations) hit ??= bindingDecl(api, d.name, name, d)
    else if (api.isCatchClause(n) && n.variableDeclaration)
      hit = bindingDecl(api, n.variableDeclaration.name, name, n.variableDeclaration)
    if (hit) return hit
  }
  return null
}

/** Resolves member-read receivers in one caller file against `rule.container` imported from `rule.file`. */
function containerBinder(api: TsApi, sf: ts.SourceFile, rel: string, rule: MemberCallerRule) {
  const resolves = (lit: ts.Node | undefined): boolean =>
    lit !== undefined &&
    api.isStringLiteralLike(lit) &&
    specifierResolvesTo(rel, lit.text, rule.file)
  /** Import specifiers binding the container and namespace imports of `rule.file` (node identity, not names). */
  const containerImports = new Set<ts.Node>()
  const namespaceImports = new Set<ts.Node>()
  for (const st of sf.statements) {
    if (!api.isImportDeclaration(st) || !st.importClause || !resolves(st.moduleSpecifier)) continue
    const nb = st.importClause.namedBindings
    if (nb && api.isNamespaceImport(nb)) namespaceImports.add(nb)
    else if (nb)
      for (const el of nb.elements)
        if ((el.propertyName ?? el.name).text === rule.container) containerImports.add(el)
  }
  const topLevel = (name: string, pick: (st: ts.Statement) => boolean): ts.Statement[] =>
    sf.statements.filter(
      st =>
        pick(st) &&
        (api.isInterfaceDeclaration(st) ||
          api.isTypeAliasDeclaration(st) ||
          api.isClassDeclaration(st)) &&
        st.name?.text === name,
    )
  const isContainerName = (n: ts.EntityName): boolean => {
    if (api.isIdentifier(n)) {
      const d = statementDeclTop(n.text)
      return d !== null && containerImports.has(d)
    }
    if (n.right.text !== rule.container || !api.isIdentifier(n.left)) return false
    const d = statementDeclTop(n.left.text)
    return d !== null && namespaceImports.has(d)
  }
  /** Type-space names resolve at module scope (imports / local interfaces and aliases). */
  function statementDeclTop(name: string): ts.Node | null {
    for (const st of sf.statements) {
      const hit = statementDecl(api, st, name)
      if (hit) return hit
    }
    return null
  }
  const nonNullish = (types: readonly ts.TypeNode[]): ts.TypeNode[] =>
    types.filter(
      t =>
        t.kind !== api.SyntaxKind.UndefinedKeyword &&
        t.kind !== api.SyntaxKind.NullKeyword &&
        !(api.isLiteralTypeNode(t) && t.literal.kind === api.SyntaxKind.NullKeyword),
    )

  function isContainerType(t: ts.TypeNode, seen: Set<ts.Node>): boolean {
    if (seen.has(t)) return false
    seen.add(t)
    if (api.isParenthesizedTypeNode(t)) return isContainerType(t.type, seen)
    if (api.isUnionTypeNode(t)) {
      const live = nonNullish(t.types)
      return live.length > 0 && live.every(x => isContainerType(x, seen))
    }
    if (api.isIntersectionTypeNode(t)) return t.types.some(x => isContainerType(x, seen))
    if (api.isImportTypeNode(t))
      return (
        t.qualifier !== undefined &&
        api.isIdentifier(t.qualifier) &&
        t.qualifier.text === rule.container &&
        api.isLiteralTypeNode(t.argument) &&
        resolves(t.argument.literal)
      )
    if (!api.isTypeReferenceNode(t)) return false
    if (isContainerName(t.typeName)) return true
    if (!api.isIdentifier(t.typeName)) return false
    return topLevel(t.typeName.text, api.isTypeAliasDeclaration).some(
      a => api.isTypeAliasDeclaration(a) && isContainerType(a.type, seen),
    )
  }

  /** Declared type of member `name` on a locally declared type (literal, interface, alias, class), or null. */
  function memberType(t: ts.TypeNode, name: string, seen: Set<ts.Node>): ts.TypeNode | null {
    if (seen.has(t)) return null
    seen.add(t)
    if (api.isParenthesizedTypeNode(t)) return memberType(t.type, name, seen)
    if (api.isTypeLiteralNode(t)) return elementType(t.members, name)
    if (api.isIntersectionTypeNode(t)) {
      for (const x of t.types) {
        const hit = memberType(x, name, seen)
        if (hit) return hit
      }
      return null
    }
    if (api.isUnionTypeNode(t)) {
      const live = nonNullish(t.types)
      return live.length === 1 && live[0] ? memberType(live[0], name, seen) : null
    }
    if (!api.isTypeReferenceNode(t) || !api.isIdentifier(t.typeName)) return null
    for (const d of topLevel(t.typeName.text, () => true)) {
      const hit = api.isInterfaceDeclaration(d)
        ? elementType(d.members, name)
        : api.isTypeAliasDeclaration(d)
          ? memberType(d.type, name, seen)
          : api.isClassDeclaration(d)
            ? classMemberType(d, name)
            : null
      if (hit) return hit
    }
    return null
  }
  function elementType(els: readonly ts.TypeElement[], name: string): ts.TypeNode | null {
    for (const el of els)
      if (api.isPropertySignature(el) && el.type && propName(api, el.name) === name) return el.type
    return null
  }
  function classMemberType(c: ts.ClassLikeDeclaration, name: string): ts.TypeNode | null {
    for (const m of c.members) {
      if (api.isPropertyDeclaration(m) && m.type && propName(api, m.name) === name) return m.type
      if (api.isConstructorDeclaration(m))
        for (const p of m.parameters)
          if (p.type && api.canHaveModifiers(p) && (api.getModifiers(p) ?? []).length > 0)
            if (api.isIdentifier(p.name) && p.name.text === name) return p.type
    }
    return null
  }

  const viaType = (r: Receiver, name: string, seen: Set<ts.Node>): Receiver => {
    if (r?.kind !== 'type') return null
    const t = memberType(r.node, name, seen)
    return t ? { kind: 'type', node: t } : null
  }

  /** Receiver of `this.name`: the enclosing class's declared property (arrow functions keep `this`). */
  function thisMember(at: ts.Node, name: string): Receiver {
    for (let n: ts.Node | undefined = at.parent; n; n = n.parent) {
      if (api.isClassDeclaration(n) || api.isClassExpression(n)) {
        const t = classMemberType(n, name)
        return t ? { kind: 'type', node: t } : null
      }
      if (api.isFunctionDeclaration(n) || api.isFunctionExpression(n)) return null
    }
    return null
  }

  /** Return type of a locally declared callee (`function f(): T`, `const f = (): T =>`), or null. */
  function returnType(callee: ts.Expression): Receiver {
    if (!api.isIdentifier(callee)) return null
    const d = declOf(api, callee)
    const fn =
      d && api.isVariableDeclaration(d) && d.initializer && api.isFunctionLike(d.initializer)
        ? d.initializer
        : d
    return fn &&
      (api.isFunctionDeclaration(fn) || api.isArrowFunction(fn) || api.isFunctionExpression(fn)) &&
      fn.type
      ? { kind: 'type', node: fn.type }
      : null
  }

  function patternSource(pattern: ts.ObjectBindingPattern, seen: Set<ts.Node>): Receiver {
    const owner = pattern.parent
    if (api.isVariableDeclaration(owner))
      return owner.type
        ? { kind: 'type', node: owner.type }
        : owner.initializer
          ? typeOf(owner.initializer, seen)
          : null
    if (api.isParameter(owner)) return owner.type ? { kind: 'type', node: owner.type } : null
    if (api.isBindingElement(owner) && api.isObjectBindingPattern(owner.parent)) {
      const key = propName(api, owner.propertyName ?? owner.name)
      return key === null ? null : viaType(patternSource(owner.parent, seen), key, seen)
    }
    return null
  }

  function declType(d: ts.Node, seen: Set<ts.Node>): Receiver {
    if (seen.has(d)) return null
    seen.add(d)
    if (containerImports.has(d)) return CONTAINER
    if (api.isVariableDeclaration(d) || api.isParameter(d))
      return d.type
        ? { kind: 'type', node: d.type }
        : d.initializer
          ? typeOf(d.initializer, seen)
          : null
    if (api.isBindingElement(d) && api.isObjectBindingPattern(d.parent)) {
      const key = propName(api, d.propertyName ?? d.name)
      return key === null ? null : viaType(patternSource(d.parent, seen), key, seen)
    }
    return null
  }

  function memberOf(recv: ts.Expression, name: string, seen: Set<ts.Node>): Receiver {
    if (recv.kind === api.SyntaxKind.ThisKeyword) return thisMember(recv, name)
    if (api.isIdentifier(recv) && name === rule.container) {
      const d = declOf(api, recv)
      if (d && namespaceImports.has(d)) return CONTAINER
    }
    return viaType(typeOf(recv, seen), name, seen)
  }

  /** What expression `e` is statically bound to (fail closed: null when unresolvable). */
  function typeOf(raw: ts.Expression, seen: Set<ts.Node>): Receiver {
    // Peel `(x)` / `x!` / `x satisfies T` through the shared primitive, stopping at a cast whose `.type` binds `x`.
    const e = peelUntilCast()(raw, w => api.isAsExpression(w) || api.isTypeAssertionExpression(w))
    if (api.isAsExpression(e) || api.isTypeAssertionExpression(e))
      return { kind: 'type', node: e.type }
    if (api.isAwaitExpression(e)) {
      const r = typeOf(e.expression, seen)
      if (r?.kind !== 'type' || !api.isTypeReferenceNode(r.node)) return r
      const promised = api.isIdentifier(r.node.typeName) && r.node.typeName.text === 'Promise'
      const arg = r.node.typeArguments?.[0]
      return promised ? (arg ? { kind: 'type', node: arg } : null) : r
    }
    if (api.isIdentifier(e)) {
      const d = declOf(api, e)
      return d ? declType(d, seen) : null
    }
    if (api.isPropertyAccessExpression(e)) return memberOf(e.expression, e.name.text, seen)
    if (api.isElementAccessExpression(e) && api.isStringLiteralLike(e.argumentExpression))
      return memberOf(e.expression, e.argumentExpression.text, seen)
    if (api.isNewExpression(e))
      return typeOf(e.expression, seen)?.kind === 'container' ? CONTAINER : null
    if (api.isCallExpression(e)) return returnType(e.expression)
    return null
  }

  const bound = (r: Receiver): boolean =>
    r !== null && (r.kind === 'container' || isContainerType(r.node, new Set()))
  return {
    receiverBound: (recv: ts.Expression): boolean => bound(typeOf(recv, new Set())),
    patternBound: (pattern: ts.ObjectBindingPattern): boolean =>
      bound(patternSource(pattern, new Set())),
  }
}

/** 1-based line of the first read of member `rule.name` (`x.name`, `x?.name`, `x['name']`, `{ name } = x`) whose
 * receiver is bound to `rule.container` from `rule.file`, or null (unresolvable receivers fail closed). */
function firstMemberRead(
  api: TsApi,
  sf: ts.SourceFile,
  rel: string,
  rule: MemberCallerRule,
): number | null {
  const name = rule.name
  let binder: ReturnType<typeof containerBinder> | null = null
  const bind = () => (binder ??= containerBinder(api, sf, rel, rule))
  let hit: ts.Node | null = null
  const isRead = (node: ts.Node): boolean => {
    if (api.isPropertyAccessExpression(node))
      return (
        node.name.text === name &&
        !isAssignmentTarget(api, node) &&
        bind().receiverBound(node.expression)
      )
    if (api.isElementAccessExpression(node))
      return (
        api.isStringLiteralLike(node.argumentExpression) &&
        node.argumentExpression.text === name &&
        !isAssignmentTarget(api, node) &&
        bind().receiverBound(node.expression)
      )
    if (api.isBindingElement(node) && api.isObjectBindingPattern(node.parent))
      return (
        propName(api, node.propertyName ?? node.name) === name && bind().patternBound(node.parent)
      )
    return false
  }
  const visit = (node: ts.Node): void => {
    if (hit || api.isImportDeclaration(node)) return
    if (isRead(node)) {
      hit = node
      return
    }
    api.forEachChild(node, visit)
  }
  visit(sf)
  const at = hit as ts.Node | null
  return at === null ? null : sf.getLineAndCharacterOfPosition(at.getStart(sf)).line + 1
}

/** 1-based line of `sf`'s first reference the caller rule counts (0 = a direct dynamic-import access), or null. */
function firstCallerLine(
  api: TsApi,
  unwrap: Unwrap,
  sf: ts.SourceFile,
  rel: string,
  rule: CallerRule,
  kind: ExportKind,
): number | null {
  if (rule.kind === 'member_caller') return firstMemberRead(api, sf, rel, rule)
  const b = importBindings(api, unwrap, sf, rel, rule, kind)
  if (b.direct > 0) return 0
  if (b.locals.size === 0 && b.namespaces.size === 0) return null
  return firstReference(api, sf, b, rule.export, kind)
}

/** Scan every source file `rule.callerGlob` matches in `repo` (the declaring file excluded) for production (and
 * test-only) callers of a `production_caller` export / `member_caller` member. `declaring` is the parsed
 * `rule.file` (classifies a `production_caller` export as type or value; `member_caller` ignores it). */
export function findProductionCallers(
  api: TsApi,
  unwrap: Unwrap,
  repo: string,
  rule: CallerRule,
  declaring: ts.SourceFile,
): ProductionCallerSearch {
  const kind: ExportKind =
    rule.kind === 'production_caller' ? exportKind(api, declaring, rule.export) : 'value'
  const files = globSync(rule.callerGlob, {
    cwd: repo,
    exclude: (p: string) => /(?:^|[/\\])(?:node_modules|\.git)$/.test(String(p)),
  })
    .map(f => f.split(sep).join('/'))
    .filter(
      f =>
        f !== rule.file &&
        SOURCE_EXT.test(f) &&
        existsSync(join(repo, f)) &&
        statSync(join(repo, f)).isFile(),
    )
    .sort()
  const prod = files.filter(f => !isTestPath(f))
  if (prod.length === 0) return { kind: 'no-files' }
  const callers: string[] = []
  const testOnlyCallers: string[] = []
  for (const rel of files) {
    const sf = api.createSourceFile(
      rel,
      readFileSync(join(repo, rel), 'utf8'),
      api.ScriptTarget.Latest,
      true,
    )
    const line = firstCallerLine(api, unwrap, sf, rel, rule, kind)
    if (line === null) continue
    ;(isTestPath(rel) ? testOnlyCallers : callers).push(line > 0 ? `${rel}:${line}` : rel)
  }
  return { kind: 'scanned', scanned: prod.length, callers, testOnlyCallers }
}
