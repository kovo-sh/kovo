/**
 * Split-file tRPC router key resolution for the policy model.
 *
 * Split-file tRPC routers mount an imported procedure under a router key that need not match the procedure's
 * exported name (`envelopeRouter = router({ get: getEnvelopeRoute })` serves `envelope.get`, not
 * `envelope.getEnvelope`). This pass reads the router object literals (TypeScript AST only, no app identifiers) and
 * maps each mounted procedure identifier to its full dotted procedure path, composing nested routers (`appRouter =
 * router({ envelope: envelopeRouter })`). Identifiers mounted at two different paths are ambiguous and left unmapped.
 * Also composed: `export default router({..})` (bound through each relative default import), `mergeRouters(a, b)` (children
 * keep the parent's prefix), aliased imports (`import { teamRouter as team }`), and barrel re-exports (`export { default as
 * teamRouter } from './team'`); an alias naming two different routers stays unresolved.
 */
import ts from 'typescript-v6'
import { parseTsSource } from './ts-parse-memo.ts'

interface RouterEdge {
  readonly router: string
  readonly key: string
  readonly ident: string
  /** `mergeRouters(a, b)`: the child's procedures sit at the parent's own prefix (no key segment). */
  readonly merge?: boolean
}

const ROUTER_CALLEES = new Set(['router', 'createTRPCRouter', 'createRouter'])
// @syntactic-regex: match TS/JS source-file extensions
const TS_EXT_RE = /\.(?:[cm]?[jt]sx?)$/
const MODULE_EXTS = [
  '',
  '.ts',
  '.tsx',
  '.js',
  '.mts',
  '/index.ts',
  '/index.tsx',
  '/index.js',
] as const
/** Router const name without its `Router` / `-router` suffix (`envelopeRouter` -> `envelope`). */
export function trpcRouterStem(raw: string): string {
  // @syntactic-regex: strip the camel-case router suffix from the procedure path stem
  const stem = raw.replace(/Router$/, '')
  // @syntactic-regex: strip delimited router suffixes from the procedure path stem
  return stem.replace(/[-_](?:router|routes?)$/i, '')
}

/** Canonical name of a file's default-exported router (`team.router.ts` -> `team-router#<rel>`), stem-compatible. */
function defaultRouterName(rel: string): string {
  const filename = rel.split('/').pop() ?? rel
  // @syntactic-regex: strip the final filename extension
  const stem = filename.replace(/\.[^.]+$/, '')
  // @syntactic-regex: convert dotted filename separators to hyphens in the path stem
  const normalized = stem.replace(/\./g, '-')
  return `${normalized}#${rel}`
}
// @syntactic-regex: remove the source path from the synthetic default router name
const stemOf = (router: string): string => trpcRouterStem(router.replace(/#.*$/, ''))

/** Repo-relative module a relative import specifier names (extension / `index` probing), else `undefined`. */
function resolveModule(
  fromRel: string,
  spec: string,
  rels: ReadonlySet<string>,
): string | undefined {
  if (!spec.startsWith('.')) return undefined
  const parts = fromRel.split('/').slice(0, -1)
  for (const seg of spec.split('/')) {
    if (seg === '..') parts.pop()
    else if (seg !== '.' && seg) parts.push(seg)
  }
  // @syntactic-regex: strip JS import-specifier extensions before probing source filenames
  const base = parts.join('/').replace(/\.[cm]?js$/, '')
  return MODULE_EXTS.map(e => `${base}${e}`).find(c => rels.has(c))
}

function keyText(name: ts.PropertyName): string | undefined {
  if (ts.isIdentifier(name) || ts.isStringLiteral(name) || ts.isNumericLiteral(name))
    return name.text
  return undefined
}

function collectEntries(
  obj: ts.ObjectLiteralExpression,
  router: string,
  prefix: string,
  out: RouterEdge[],
): void {
  for (const p of obj.properties) {
    if (ts.isShorthandPropertyAssignment(p)) {
      out.push({ router, key: `${prefix}${p.name.text}`, ident: p.name.text })
      continue
    }
    if (!ts.isPropertyAssignment(p)) continue
    const key = keyText(p.name)
    if (key === undefined) continue
    const v = p.initializer
    if (ts.isIdentifier(v)) out.push({ router, key: `${prefix}${key}`, ident: v.text })
    else if (ts.isObjectLiteralExpression(v)) collectEntries(v, router, `${prefix}${key}.`, out)
  }
}

interface NamedReexport {
  readonly name: string
  readonly target: string
  readonly spec: string
}

interface FileRouters {
  readonly edges: RouterEdge[]
  /** Local binding -> imported binding (`import { a as b }`) or a default-import module (`import b from './m'`). */
  readonly imports: Map<string, { readonly name: string } | { readonly module: string }>
  readonly reexports: NamedReexport[]
  defaultRouter?: string
  /** `export default teamRouter`: the default export is an existing router binding. */
  defaultIdent?: string
}

/** Router declarations (`const x = router({..})`, `mergeRouters(..)`, `export default ..`) and import bindings of one file. */
function routerFileOf(
  rel: string,
  text: string,
  routers: Set<string>,
  rels: ReadonlySet<string>,
): FileRouters {
  const sf = parseTsSource(rel, text, false)
  const file: FileRouters = { edges: [], imports: new Map(), reexports: [] }
  const declare = (name: string, init: ts.Expression): boolean => {
    if (!ts.isCallExpression(init)) return false
    const expr = init.expression
    if (!(ts.isIdentifier(expr) || ts.isPropertyAccessExpression(expr))) return false
    const callee = ts.isIdentifier(expr) ? expr.text : expr.name.text
    const arg = init.arguments[0]
    if (ROUTER_CALLEES.has(callee) && arg && ts.isObjectLiteralExpression(arg)) {
      routers.add(name)
      collectEntries(arg, name, '', file.edges)
      return true
    }
    if (callee !== 'mergeRouters') return false
    routers.add(name)
    for (const a of init.arguments)
      if (ts.isIdentifier(a)) file.edges.push({ router: name, key: '', ident: a.text, merge: true })
    return true
  }
  for (const st of sf.statements) {
    if (ts.isImportDeclaration(st) && ts.isStringLiteral(st.moduleSpecifier) && st.importClause) {
      const module = resolveModule(rel, st.moduleSpecifier.text, rels),
        clause = st.importClause
      if (clause.isTypeOnly) continue
      if (clause.name && module) file.imports.set(clause.name.text, { module })
      const named = clause.namedBindings
      if (named && ts.isNamedImports(named))
        for (const el of named.elements)
          if (!el.isTypeOnly && el.propertyName)
            file.imports.set(el.name.text, { name: el.propertyName.text })
    } else if (ts.isExportDeclaration(st) && !st.isTypeOnly) {
      const { exportClause, moduleSpecifier } = st
      if (
        !exportClause ||
        !ts.isNamedExports(exportClause) ||
        !moduleSpecifier ||
        !ts.isStringLiteral(moduleSpecifier)
      )
        continue
      for (const el of exportClause.elements) {
        if (el.isTypeOnly || !el.propertyName) continue
        file.reexports.push({
          name: el.name.text,
          target: el.propertyName.text,
          spec: moduleSpecifier.text,
        })
      }
    } else if (ts.isExportAssignment(st) && !st.isExportEquals) {
      if (ts.isIdentifier(st.expression)) file.defaultIdent = st.expression.text
      else if (declare(defaultRouterName(rel), st.expression))
        file.defaultRouter = defaultRouterName(rel)
    }
  }
  const visit = (n: ts.Node): void => {
    if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && n.initializer)
      declare(n.name.text, n.initializer)
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return file
}

/**
 * Map every split-file mounted tRPC procedure identifier to its dotted procedure path. A router mounted by no other
 * router is a root when it mounts routers itself (paths start at its keys), else it is prefixed by its stem.
 */
export function collectTrpcRouterKeys(
  files: readonly { readonly rel: string; readonly text: string }[],
): ReadonlyMap<string, string> {
  const routers = new Set<string>()
  const rels = new Set(files.map(f => f.rel))
  const parsed = new Map<string, FileRouters>()
  for (const f of files) {
    if (TS_EXT_RE.test(f.rel)) parsed.set(f.rel, routerFileOf(f.rel, f.text, routers, rels))
  }
  // Barrel re-exports (`export { teamRouter as team }`, `export { default as teamRouter } from './team'`): one global alias each.
  const reexports = new Map<string, Set<string>>()
  const addAlias = (alias: string, target: string): void => {
    if (alias !== target) reexports.set(alias, (reexports.get(alias) ?? new Set()).add(target))
  }
  const defaultOf = (module: string): string | undefined => {
    const f = parsed.get(module)
    return f?.defaultRouter ?? f?.defaultIdent
  }
  for (const [rel, file] of parsed) {
    for (const spec of file.reexports) {
      const module = resolveModule(rel, spec.spec, rels)
      const target =
        spec.target === 'default' ? (module ? defaultOf(module) : undefined) : spec.target
      if (target) addAlias(spec.name, target)
    }
  }
  const resolveIdent = (file: FileRouters, ident: string): string => {
    const imp = file.imports.get(ident)
    let name = imp ? ('name' in imp ? imp.name : (defaultOf(imp.module) ?? ident)) : ident
    const alias = reexports.get(name)
    if (!routers.has(name) && alias?.size === 1) name = [...alias][0]!
    return name
  }
  const edges = [...parsed.values()].flatMap(f =>
    f.edges.map(e => ({ ...e, ident: resolveIdent(f, e.ident) })),
  )
  const parentsOf = new Map<string, RouterEdge[]>()
  for (const e of edges) parentsOf.set(e.ident, [...(parentsOf.get(e.ident) ?? []), e])
  const mountsRouter = new Set(edges.filter(e => routers.has(e.ident)).map(e => e.router))
  const prefixMemo = new Map<string, readonly string[]>()
  const prefixesOf = (router: string, seen: ReadonlySet<string>): readonly string[] => {
    const hit = prefixMemo.get(router)
    if (hit) return hit
    if (seen.has(router)) return []
    const parents = (parentsOf.get(router) ?? []).filter(e => routers.has(e.router))
    const next = new Set([...seen, router])
    const res =
      parents.length > 0
        ? parents.flatMap(e => prefixesOf(e.router, next).map(p => (e.merge ? p : `${p}${e.key}.`)))
        : [mountsRouter.has(router) ? '' : `${stemOf(router)}.`]
    prefixMemo.set(router, res)
    return res
  }
  const paths = new Map<string, Set<string>>()
  for (const e of edges) {
    if (routers.has(e.ident) || e.merge) continue
    for (const p of prefixesOf(e.router, new Set())) {
      paths.set(e.ident, (paths.get(e.ident) ?? new Set()).add(`${p}${e.key}`))
    }
  }
  const out = new Map<string, string>()
  for (const [ident, set] of paths) if (set.size === 1) out.set(ident, [...set][0]!)
  return out
}
