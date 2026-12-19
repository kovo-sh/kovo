/**
 * Java JAX-RS resource grammar for the policy model extractor (framework grammar only, no target-app identifiers),
 * read from the polyglot syntax IR (`PolyglotFileIR`): type / member declarations and their annotations.
 *
 *   - Resource types: `@Path` on a class or interface (string literals and `Type.CONST` / `CONST` String constants
 *     concatenated), resource methods carrying `@GET` / `@PUT` / `@POST` / `@DELETE` / `@PATCH` / `@HEAD` / `@OPTIONS`
 *     plus an optional method-level `@Path`, resolve to one canonical `METHOD /joined/path` template.
 *   - The JAX-RS application base path (`@ApplicationPath` on the `Application` subclass, same constant resolution, a
 *     trailing `/*` servlet wildcard dropped) mounts every resource path. Only ONE distinct resolved application path in
 *     the index mounts: several (resource-to-application assignment is runtime registration) or an unresolvable value
 *     mount nothing, so resource paths stay as declared and no prefix is ever guessed.
 *   - Interface-declared resources bind to the same-named method body of every class that `implements` the interface
 *     (one body per class; overloads never bind). Brace-on-next-line (Allman) bodies are first-class.
 *   - Guards are NOT parsed here: the extractor reads standard `@RolesAllowed` / `@Secured` / `@PreAuthorize`
 *     annotations on the bound method head and on the class. App-specific body checks are never interpreted.
 */
import type { RepoSourceFile } from './data-access-obligations.ts'
import type { PolicySyntaxOf } from './policy-model-types.ts' // the extraction's injected IR reader
import type { Annotation, Decl, Expr, ParsedSyntaxFile } from '../syntax/polyglot-ir.ts'

/** One JAX-RS resource method bound to its implementing body. */
export interface JaxRsMethodBinding {
  readonly method: string
  readonly path: string
  readonly symbol: string
  readonly cls: string
  readonly file: string
  /** 1-based line of the implementing `class` declaration (class-level guards sit above it). */
  readonly classLine: number
  /** 1-based lines in `file`: first annotation / modifier, signature, closing brace. */
  readonly deco: number
  readonly start: number
  readonly end: number
}

type TypeDecl = Extract<Decl, { kind: 'type' }>
type FunctionDecl = Extract<Decl, { kind: 'function' }>
interface JavaType {
  readonly decl: TypeDecl
  readonly rel: string
  readonly text: string
}

const VERBS = new Set(['GET', 'PUT', 'POST', 'DELETE', 'PATCH', 'HEAD', 'OPTIONS'])
const JAX_RS_PACKAGES = new Set(['', 'javax.ws.rs.', 'jakarta.ws.rs.'])
/** Parse-admission prefilter: only files spelling a `@Path` annotation can declare a resource type. */
const PATH_TOKEN_RE = /@(?:javax\.ws\.rs\.|jakarta\.ws\.rs\.)?Path\s*\(/

const joinPath = (...parts: readonly string[]): string =>
  `/${parts
    .flatMap(p => p.split('/'))
    .filter(Boolean)
    .join('/')}`
/** JAX-RS template params with a regex (`{id: [0-9]+}`) keep only their name. */
const normTemplate = (p: string): string => p.replace(/\{\s*(\w+)\s*:[^}]*\}/g, '{$1}')

/** The JAX-RS annotation `simple` (`Path`, `GET`) as written, bare or package-qualified. */
const isJaxRs = (a: Annotation, simple: string): boolean => {
  const at = a.name.length - simple.length
  return a.name.endsWith(simple) && JAX_RS_PACKAGES.has(a.name.slice(0, at))
}
const verbOf = (as: readonly Annotation[]): string | undefined =>
  [...VERBS].find(v => as.some(a => isJaxRs(a, v)))
const pathAnnotation = (as: readonly Annotation[]): Annotation | undefined =>
  as.find(a => isJaxRs(a, 'Path'))

/** Every type declaration in a file, nested member types included. */
function fileTypes(sf: ParsedSyntaxFile, text: string): JavaType[] {
  const out: JavaType[] = []
  const visit = (decls: readonly Decl[]): void => {
    for (const d of decls) {
      if (d.kind !== 'type') continue
      out.push({ decl: d, rel: sf.rel, text })
      visit(d.members)
    }
  }
  visit(sf.decls)
  return out
}
const methodsOf = (t: JavaType): FunctionDecl[] =>
  t.decl.members.flatMap(m => (m.kind === 'function' ? [m] : []))
/** Simple name of a supertype as written (`a.b.Api<T>` -> `Api`). */
const baseName = (e: Expr, text: string): string =>
  text
    .slice(e.span.startOffset, e.span.endOffset)
    .replace(/<[\s\S]*$/, '')
    .split('.')
    .at(-1)!
    .trim()

/** Owner types of `Owner.CONST` segments in a type's own and its methods' `@Path` annotations. */
function constOwners(t: TypeDecl): string[] {
  const out: string[] = []
  const visit = (e: Expr): void => {
    if (e.kind === 'binary') [e.left, e.right].forEach(visit)
    if (e.kind === 'member' && e.object.kind === 'ident') out.push(e.object.name)
  }
  const annotations = [
    t.annotations,
    ...t.members.map(m => (m.kind === 'function' ? m.annotations : [])),
  ]
  for (const a of annotations.flat())
    if (isJaxRs(a, 'Path')) for (const arg of a.args) visit(arg.value)
  return out
}

/** Value of a `@Path(...)` annotation, resolving `"a" + Type.CONST + "b"` through String constants; never guesses. */
function pathValue(a: Annotation, consts: ReadonlyMap<string, string>): string | undefined {
  const arg = a.args.find(x => x.name === null || x.name === 'value')
  const value = (e: Expr): string | undefined => {
    switch (e.kind) {
      case 'string':
        return e.value
      case 'binary': {
        if (e.op !== '+') return undefined
        const [l, r] = [value(e.left), value(e.right)]
        return l === undefined || r === undefined ? undefined : l + r
      }
      case 'ident':
        return consts.get(e.name)
      case 'member':
        return e.object.kind === 'ident' ? consts.get(`${e.object.name}.${e.property}`) : undefined
      default:
        return undefined // unresolvable path segment: never guess a route
    }
  }
  return arg === undefined ? undefined : value(arg.value)
}

/**
 * The one application base path every resource mounts under (`''` when none): every `@ApplicationPath` on a class in
 * `appTypes` must resolve, and to one value; otherwise `''` (never a guessed prefix).
 */
function applicationBase(
  appTypes: readonly JavaType[],
  scopeOf: (type: string) => ReadonlyMap<string, string>,
): string {
  const values = new Set<string | undefined>()
  for (const t of appTypes) {
    if (t.decl.form !== 'class') continue
    const scope = scopeOf(t.decl.name)
    for (const a of t.decl.annotations)
      if (isJaxRs(a, 'ApplicationPath')) values.add(pathValue(a, scope))
  }
  const [only] = values
  // @syntactic-regex: drop the trailing `/*` servlet-mapping wildcard of an application path
  return values.size === 1 && only !== undefined ? only.replace(/\/\*$/, '') : ''
}

/** Every JAX-RS resource method in the index bound to its implementing body (interface methods via `implements`). */
export function collectJaxRsRoutes(
  files: readonly RepoSourceFile[],
  syntaxOf: PolicySyntaxOf,
): JaxRsMethodBinding[] {
  const javaFiles = files.filter(f => f.ext === '.java')
  const resourceFiles = javaFiles.filter(f => PATH_TOKEN_RE.test(f.text))
  if (!resourceFiles.length) return []
  return jaxRsRoutes(javaFiles, resourceFiles, syntaxOf)
}

function jaxRsRoutes(
  javaFiles: readonly RepoSourceFile[],
  resourceFiles: readonly RepoSourceFile[],
  syntaxOf: PolicySyntaxOf,
): JaxRsMethodBinding[] {
  const typesOf = (f: RepoSourceFile): JavaType[] => {
    const sf = syntaxOf(f)
    return sf === null ? [] : fileTypes(sf, f.text)
  }
  const types = resourceFiles.flatMap(typesOf)
  const appFiles = javaFiles.filter(
    // Parse-admission prefilter only: the syntax IR decides which annotation is a JAX-RS `@ApplicationPath`.
    f => !resourceFiles.includes(f) && f.text.includes('ApplicationPath'),
  )
  const appTypes = [...types, ...appFiles.flatMap(typesOf)].filter(t =>
    t.decl.annotations.some(a => isJaxRs(a, 'ApplicationPath')),
  )
  const ifaces = types.filter(t => t.decl.form === 'interface').map(t => t.decl.name)
  const implFiles = javaFiles.filter(
    f =>
      !resourceFiles.includes(f) &&
      f.text.includes('implements') &&
      ifaces.some(i => f.text.includes(i)),
  )
  types.push(
    ...implFiles
      .flatMap(typesOf)
      .filter(t => t.decl.bases.some(b => ifaces.includes(baseName(b, t.text)))),
  )
  // `Owner.CONST` path segments: a public top-level Java type lives in `Owner.java`, so its constants parse from there.
  const owners = new Set(types.flatMap(t => constOwners(t.decl)))
  const ownerFiles = javaFiles.filter(
    f =>
      !resourceFiles.includes(f) &&
      !implFiles.includes(f) &&
      !appFiles.includes(f) &&
      owners.has(
        f.rel
          .split('/')
          .at(-1)!
          .replace(/\.java$/, ''),
      ),
  )
  const consts = new Map<string, string>()
  const constsByType = new Map<string, Map<string, string>>()
  for (const f of [...resourceFiles, ...implFiles, ...appFiles, ...ownerFiles]) {
    for (const c of syntaxOf(f)?.consts ?? []) {
      if (c.scope === null || c.value.kind !== 'string') continue
      consts.set(`${c.scope}.${c.name}`, c.value.value)
      const local = constsByType.get(c.scope) ?? new Map<string, string>()
      constsByType.set(c.scope, local.set(c.name, c.value.value))
    }
  }
  const implementors = new Map<string, JavaType[]>()
  for (const t of types) {
    if (t.decl.form !== 'class') continue
    for (const b of t.decl.bases) {
      const name = baseName(b, t.text)
      implementors.set(name, [...(implementors.get(name) ?? []), t])
    }
  }
  // A type reads its own constants unqualified, every String constant in the index as `Owner.CONST`.
  const scopeOf = (type: string): ReadonlyMap<string, string> =>
    new Map([...consts, ...(constsByType.get(type) ?? [])])
  const app = applicationBase(appTypes, scopeOf)
  const out: JaxRsMethodBinding[] = []
  for (const t of types) {
    const scope = scopeOf(t.decl.name)
    const classPath = pathAnnotation(t.decl.annotations)
    const base = classPath === undefined ? undefined : pathValue(classPath, scope)
    if (classPath !== undefined && base === undefined) continue // unresolvable resource path: never guess a route
    for (const m of methodsOf(t)) {
      const verb = verbOf(m.annotations)
      const ownPath = pathAnnotation(m.annotations)
      if (!verb || (base === undefined && ownPath === undefined)) continue
      const own = ownPath === undefined ? '' : pathValue(ownPath, scope)
      if (own === undefined) continue
      const path = normTemplate(joinPath(app, base ?? '', own))
      const impls =
        m.body !== null
          ? [{ t, m }]
          : (implementors.get(t.decl.name) ?? []).flatMap(c => {
              const same = methodsOf(c).filter(x => x.name === m.name && x.body !== null)
              return same.length === 1 ? [{ t: c, m: same[0]! }] : []
            })
      for (const { t: it, m: im } of impls) {
        out.push({
          method: verb,
          path,
          symbol: im.name,
          cls: it.decl.name,
          file: it.rel,
          classLine: it.decl.nameSpan.startLine,
          deco: im.span.startLine,
          start: im.nameSpan.startLine,
          end: im.span.endLine,
        })
      }
    }
  }
  return out
}
