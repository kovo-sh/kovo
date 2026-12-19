/**
 * Framework mount prefixes for NestJS controller route keys: `app.setGlobalPrefix('rest', { exclude })` and
 * `RouterModule.register([{ path, module, children }])` over `@Module({ controllers: [..] })`, so `@Controller('a/b')`
 * + `@Patch(':id')` binds the concrete wire key `PATCH /<prefix>/a/b/:id`. A global prefix binds the app whose root (the
 * declaring file's directory, a trailing `src` dropped) is the longest ancestor of the controller file. Fail-closed: two
 * prefixes for one app, a dynamic prefix / exclude list, or two module paths for one controller yield `undefined` (the caller
 * emits no route key). Grammar only, zero app identifiers.
 */
import ts from 'typescript-v6'

type PrefixSource = { readonly rel: string; readonly text: string }
/** Mount prefix (`'rest/admin'`, `''` when none) of one controller class route, or `undefined` when ambiguous / dynamic. */
type MountPrefixResolver = (rel: string, controller: string, path: string) => string | undefined

// @syntactic-regex: trim slash delimiters from a route path segment
const trimSlashes = (s: string): string => s.replace(/^\/+|\/+$/g, '')
const joinPath = (...parts: readonly string[]): string =>
  parts.map(trimSlashes).filter(Boolean).join('/')
const staticString = (node: ts.Expression | undefined): string | undefined =>
  node && ts.isStringLiteralLike(node) ? node.text : undefined

type NamedProperties = ReadonlyMap<string, ts.ObjectLiteralElementLike>
function namedProperties(expr: ts.Expression | undefined): NamedProperties | undefined {
  if (!expr || !ts.isObjectLiteralExpression(expr)) return undefined
  const props = new Map<string, ts.ObjectLiteralElementLike>()
  for (const prop of expr.properties) {
    const name = prop.name
    if (!name || !(ts.isIdentifier(name) || ts.isStringLiteral(name)) || props.has(name.text))
      return undefined
    props.set(name.text, prop)
  }
  return props
}

function propertyValue(props: NamedProperties | undefined, key: string): ts.Expression | undefined {
  const prop = props?.get(key)
  return prop && ts.isPropertyAssignment(prop) ? prop.initializer : undefined
}

const appRootOf = (rel: string): string => {
  const dir = rel.split('/').slice(0, -1)
  if (dir.at(-1) === 'src') dir.pop()
  return dir.join('/')
}

/** `prefix` undefined: a dynamic prefix / exclude list (fail closed for every controller of that app). */
type GlobalPrefix = {
  readonly root: string
  readonly prefix: string | undefined
  readonly exclude: readonly string[]
}

function globalPrefixOf(call: ts.CallExpression, root: string): GlobalPrefix {
  const [value, options] = call.arguments
  const prefix = staticString(value)
  const exclude: string[] = []
  const dynamic = { root, prefix: undefined, exclude: [] }
  if (prefix === undefined || call.arguments.length > 2) return dynamic
  if (options) {
    const list = propertyValue(namedProperties(options), 'exclude')
    if (!list || !ts.isArrayLiteralExpression(list)) return dynamic
    for (const item of list.elements) {
      const path = staticString(item) ?? staticString(propertyValue(namedProperties(item), 'path'))
      if (path === undefined) return dynamic
      exclude.push(path)
    }
  }
  return { root, prefix, exclude }
}

/** Record module mounts through each static array, including children of an unknown path. */
function routerModulePrefixes(
  list: ts.ArrayLiteralExpression,
  base: string | undefined,
  out: Map<string, Set<string | undefined>>,
): void {
  for (const item of list.elements) {
    const props = namedProperties(item)
    const seg = staticString(propertyValue(props, 'path'))
    const full = base === undefined || seg === undefined ? undefined : joinPath(base, seg)
    const mod = propertyValue(props, 'module')
    if (mod && ts.isIdentifier(mod)) out.set(mod.text, (out.get(mod.text) ?? new Set()).add(full))
    const children = propertyValue(props, 'children')
    if (children && ts.isArrayLiteralExpression(children)) routerModulePrefixes(children, full, out)
  }
}

function routeList(arg: ts.Expression | undefined): ts.ArrayLiteralExpression | undefined {
  while (
    arg &&
    (ts.isAsExpression(arg) || ts.isSatisfiesExpression(arg) || ts.isParenthesizedExpression(arg))
  )
    arg = arg.expression
  return arg && ts.isArrayLiteralExpression(arg) ? arg : undefined
}

/** The module decorator call, including a qualified decorator such as `@nest.Module(..)`. */
function moduleDecoratorCall(decorator: ts.Decorator): ts.CallExpression | undefined {
  const call = decorator.expression
  if (!ts.isCallExpression(call)) return undefined
  const callee = call.expression
  const name = ts.isIdentifier(callee)
    ? callee.text
    : ts.isPropertyAccessExpression(callee)
      ? callee.name.text
      : undefined
  return name === 'Module' ? call : undefined
}

function declaredRouteLists(
  sf: ts.SourceFile,
): ReadonlyMap<string, ts.ArrayLiteralExpression | undefined> {
  const lists = new Map<string, ts.ArrayLiteralExpression | undefined>()
  for (const st of sf.statements) {
    if (!ts.isVariableStatement(st)) continue
    const isConst = (st.declarationList.flags & ts.NodeFlags.Const) !== 0
    for (const decl of st.declarationList.declarations) {
      if (!ts.isIdentifier(decl.name)) continue
      const name = decl.name.text
      lists.set(name, !lists.has(name) && isConst ? routeList(decl.initializer) : undefined)
    }
  }
  return lists
}
/**
 * `controllers: [A, B]` of a `@Module({ .. })` argument (`[]` when the key is absent): identifiers only, `undefined` for a
 * non-literal argument, a spread, a computed / shorthand key, or any dynamic entry.
 */
function moduleControllers(arg: ts.Expression | undefined): string[] | undefined {
  if (!arg) return [] // `@Module()` declares no controllers
  const props = namedProperties(arg)
  if (!props) return undefined
  if (!props.has('controllers')) return []
  const list = propertyValue(props, 'controllers')
  if (!list || !ts.isArrayLiteralExpression(list)) return undefined
  const names = list.elements.flatMap(e => (ts.isIdentifier(e) ? [e.text] : []))
  return names.length === list.elements.length ? names : undefined
}
/** One resolver over the whole source index (global prefixes per app root, RouterModule module paths). */
export function buildMountPrefixResolver(files: readonly PrefixSource[]): MountPrefixResolver {
  const globals: GlobalPrefix[] = [],
    modulePaths = new Map<string, Set<string | undefined>>(),
    ctrlModules = new Map<string, Set<string>>()
  let dynamicControllers = false
  for (const f of files) {
    if (!f.text.includes('setGlobalPrefix') && !f.text.includes('Module')) continue
    const sf = ts.createSourceFile(f.rel, f.text, ts.ScriptTarget.Latest, false)
    const root = appRootOf(f.rel)
    const lists = declaredRouteLists(sf)
    const visit = (node: ts.Node, fileScope: boolean): void => {
      if (ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression)) {
        const callee = node.expression
        if (callee.name.text === 'setGlobalPrefix') globals.push(globalPrefixOf(node, root))
        if (
          callee.name.text === 'register' &&
          ts.isIdentifier(callee.expression) &&
          callee.expression.text === 'RouterModule'
        ) {
          const arg = node.arguments[0]
          const list =
            arg && fileScope && ts.isIdentifier(arg) ? lists.get(arg.text) : routeList(arg)
          if (list && list.end <= node.end) routerModulePrefixes(list, '', modulePaths)
        }
      }
      if (ts.isClassLike(node)) {
        for (const d of ts.getDecorators(node) ?? []) {
          const call = moduleDecoratorCall(d)
          if (!call) continue
          const controllers = moduleControllers(call.arguments[0])
          if (!controllers) {
            dynamicControllers = true
            continue
          }
          for (const controller of controllers)
            ctrlModules.set(
              controller,
              (ctrlModules.get(controller) ?? new Set()).add(node.name?.text ?? ''),
            )
        }
      }
      const childFileScope =
        fileScope && !ts.isBlock(node) && !ts.isFunctionLike(node) && !ts.isModuleBlock(node)
      ts.forEachChild(node, child => visit(child, childFileScope))
    }
    visit(sf, true)
  }
  return (rel, controller, path) => {
    const owning = globals.filter(g => !g.root || rel === g.root || rel.startsWith(`${g.root}/`))
    const longest = Math.max(-1, ...owning.map(g => g.root.length))
    const app = owning.filter(g => g.root.length === longest)
    if (app.some(g => g.prefix === undefined) || new Set(app.map(g => g.prefix)).size > 1)
      return undefined
    const route = trimSlashes(path)
    const excluded = app[0]?.exclude.some(e => {
      const exact = trimSlashes(e)
      // @syntactic-regex: trim a Nest route exclusion at the first wildcard or parameter segment
      const head = trimSlashes(exact.replace(/[(*:].*$/, '')) // `auth/(.*)` / `auth/*` exclude a whole subtree
      return route === exact || (head !== exact && (route === head || route.startsWith(`${head}/`)))
    })
    const global = app[0] && !excluded ? app[0].prefix! : ''
    // Every declaring module must agree on one mount (an unregistered module mounts at `''`); an anonymous module class,
    // a dynamic `@Module(..)` list while module paths exist, or two different mounts is ambiguous (fail closed).
    const declaring = [...(ctrlModules.get(controller) ?? [])]
    if (modulePaths.size > 0 && (dynamicControllers || declaring.includes(''))) return undefined
    const own = declaring.flatMap(m => [...(modulePaths.get(m) ?? [''])])
    if (own.some(m => m === undefined) || new Set(own).size > 1) return undefined
    return joinPath(global, own[0] ?? '')
  }
}
