/**
 * deliverable-production-caller.mts — the `production_caller` / `member_caller` `## Deliverable Check` rules' caller
 * search plus the declaration AST helpers (`exportedNames`, `findContainer`) every rule reads
 * (scripts/lib/cutover-manifest-check.mts owns the schema, rule evaluation and the failure line).
 *
 * A production caller is a non-test source file matching the rule's `callerGlob` that (1) imports `export` from
 * `file` — static `import { x }` / `import x` / `import * as ns`, or dynamic `await import('...')` destructured or
 * property-accessed — through a relative specifier that resolves to `file`, and (2) references that binding outside
 * the import itself in a value position (call, argument, property value, ...). Type-only imports and type
 * references never count. Test files (`tests/` / `__tests__/` segments, `*.test.*` / `*.spec.*`) are reported
 * separately so a symbol wired only in tests fails with an actionable diagnostic. Pure TypeScript AST per file
 * (`createSourceFile`, no program / type checker).
 *
 * A member caller (`member_caller`) is a non-test `callerGlob` file (the declaring file excluded) that READS the
 * member through a property access: `x.name` / `x?.name` (not as an assignment target), `x['name']`, or a destructuring
 * `{ name } = x` / `({ name }) =>`. Without a type checker the receiver type is not resolved: a same-named member of
 * another type counts too, so the brief lint pairs it with the whole-manifest DELIVERABLE_VACUOUS_ON_BASE check.
 */
import { existsSync, globSync, readFileSync, statSync } from 'node:fs'
import { join, posix, sep } from 'node:path'
import type ts from 'typescript-v6'
import type { CallerRule, ProductionCallerRule } from './cutover-manifest-check.mts'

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

const SOURCE_EXT = /\.(?:[cm]?[jt]sx?)$/
const TEST_BASENAME = /\.(?:test|spec)\.[cm]?[jt]sx?$/
const JS_TO_TS: Readonly<Record<string, string>> = {
  '.js': '.ts',
  '.mjs': '.mts',
  '.cjs': '.cts',
  '.jsx': '.tsx',
}
const RESOLVE_EXTS = ['.ts', '.tsx', '.mts', '.cts', '.js', '.mjs', '.cjs', '.jsx']

function isTestPath(rel: string): boolean {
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

type Bindings = { readonly locals: Set<string>; readonly namespaces: Set<string>; direct: number }

/** Bindings of `rule.export` from `rule.file` that `sf` (at repo path `rel`) imports. */
function importBindings(
  api: TsApi,
  unwrap: Unwrap,
  sf: ts.SourceFile,
  rel: string,
  rule: ProductionCallerRule,
): Bindings {
  const b: Bindings = { locals: new Set(), namespaces: new Set(), direct: 0 }
  const resolves = (lit: ts.Expression | undefined): boolean =>
    lit !== undefined &&
    api.isStringLiteralLike(lit) &&
    specifierResolvesTo(rel, lit.text, rule.file)
  const visit = (node: ts.Node): void => {
    if (api.isImportDeclaration(node)) {
      const clause = node.importClause
      if (!clause || clause.isTypeOnly || !resolves(node.moduleSpecifier)) return
      if (clause.name && rule.export === 'default') b.locals.add(clause.name.text)
      const nb = clause.namedBindings
      if (nb && api.isNamespaceImport(nb)) b.namespaces.add(nb.name.text)
      else if (nb)
        for (const el of nb.elements)
          if (!el.isTypeOnly && (el.propertyName ?? el.name).text === rule.export)
            b.locals.add(el.name.text)
      return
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

/** 1-based line of the first value-position reference to a binding, or null. */
function firstReference(
  api: TsApi,
  sf: ts.SourceFile,
  b: Bindings,
  exportName: string,
): number | null {
  let hit: ts.Node | null = null
  const isValueRef = (id: ts.Identifier): boolean => {
    const p = id.parent
    if (b.namespaces.has(id.text))
      return api.isPropertyAccessExpression(p) && p.expression === id && p.name.text === exportName
    if (!b.locals.has(id.text)) return false
    if (api.isImportSpecifier(p) || api.isImportClause(p) || api.isBindingElement(p)) return false
    if (api.isPropertyAccessExpression(p) && p.name === id) return false
    if ((api.isPropertyAssignment(p) || api.isMethodDeclaration(p)) && p.name === id) return false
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

/** 1-based line of the first read of member `name` (`x.name`, `x?.name`, `x['name']`, `{ name } = x`), or null. */
function firstMemberRead(api: TsApi, sf: ts.SourceFile, name: string): number | null {
  let hit: ts.Node | null = null
  const isRead = (node: ts.Node): boolean => {
    if (api.isPropertyAccessExpression(node))
      return node.name.text === name && !isAssignmentTarget(api, node)
    if (api.isElementAccessExpression(node))
      return (
        api.isStringLiteralLike(node.argumentExpression) &&
        node.argumentExpression.text === name &&
        !isAssignmentTarget(api, node)
      )
    if (api.isBindingElement(node) && api.isObjectBindingPattern(node.parent))
      return propName(api, node.propertyName ?? node.name) === name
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
): number | null {
  if (rule.kind === 'member_caller') return firstMemberRead(api, sf, rule.name)
  const b = importBindings(api, unwrap, sf, rel, rule)
  if (b.direct > 0) return 0
  if (b.locals.size === 0 && b.namespaces.size === 0) return null
  return firstReference(api, sf, b, rule.export)
}

/** Scan every source file `rule.callerGlob` matches in `repo` (the declaring file excluded) for production (and
 * test-only) callers of a `production_caller` export / `member_caller` member. */
export function findProductionCallers(
  api: TsApi,
  unwrap: Unwrap,
  repo: string,
  rule: CallerRule,
): ProductionCallerSearch {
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
    const line = firstCallerLine(api, unwrap, sf, rel, rule)
    if (line === null) continue
    ;(isTestPath(rel) ? testOnlyCallers : callers).push(line > 0 ? `${rel}:${line}` : rel)
  }
  return { kind: 'scanned', scanned: prod.length, callers, testOnlyCallers }
}
