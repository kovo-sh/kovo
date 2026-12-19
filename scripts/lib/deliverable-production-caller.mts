/**
 * deliverable-production-caller.mts — the `production_caller` `## Deliverable Check` rule's caller search
 * (scripts/lib/cutover-manifest-check.mts owns the schema, the export check and the failure line).
 *
 * A production caller is a non-test source file matching the rule's `callerGlob` that (1) imports `export` from
 * `file` — static `import { x }` / `import x` / `import * as ns`, or dynamic `await import('...')` destructured or
 * property-accessed — through a relative specifier that resolves to `file`, and (2) references that binding outside
 * the import itself in a value position (call, argument, property value, ...). Type-only imports and type
 * references never count. Test files (`tests/` / `__tests__/` segments, `*.test.*` / `*.spec.*`) are reported
 * separately so a symbol wired only in tests fails with an actionable diagnostic. Pure TypeScript AST per file
 * (`createSourceFile`, no program / type checker).
 */
import { existsSync, globSync, readFileSync, statSync } from 'node:fs'
import { join, posix, sep } from 'node:path'
import type ts from 'typescript-v6'
import type { ProductionCallerRule } from './cutover-manifest-check.mts'

type TsApi = typeof ts
type Unwrap = (e: ts.Expression) => ts.Expression

export type ProductionCallerSearch =
  | { readonly kind: 'no-files' }
  | {
      readonly kind: 'scanned'
      /** Non-test files matched by `callerGlob` (the exporting file excluded). */
      readonly scanned: number
      /** `path:line` of the first value reference in each production caller. */
      readonly callers: readonly string[]
      /** `path:line` of test files matched by `callerGlob` that reference the export (diagnostic only). */
      readonly testOnlyCallers: readonly string[]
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

/** Scan every source file `rule.callerGlob` matches in `repo` for production (and test-only) callers. */
export function findProductionCallers(
  api: TsApi,
  unwrap: Unwrap,
  repo: string,
  rule: ProductionCallerRule,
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
    const b = importBindings(api, unwrap, sf, rel, rule)
    if (b.direct === 0 && b.locals.size === 0 && b.namespaces.size === 0) continue
    const line = b.direct > 0 ? 0 : firstReference(api, sf, b, rule.export)
    if (line === null) continue
    ;(isTestPath(rel) ? testOnlyCallers : callers).push(line > 0 ? `${rel}:${line}` : rel)
  }
  return { kind: 'scanned', scanned: prod.length, callers, testOnlyCallers }
}
