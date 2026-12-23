/**
 * One Kovo server process holds two copies of `src/`: the native one that composes the `AppRuntime` and its services
 * (`scripts/serve.ts`), and the SSR bundle whose RPC handlers and run engine call those services. A typed error that a
 * service throws is an instance of the native class, so a plain `instanceof` in the bundle never matches (a throttled or
 * rejected sign-in read as an untyped failure).
 *
 * Flagged: an `Error` subclass constructed in a module a runtime-owned service reaches and matched by `instanceof` in
 * another module the bundle reaches without going through a service, unless the class carries a process-wide tag
 * (`brandAcrossModuleCopies(this, '<ClassName>')` in its static block, `src/server/core/js/module-copy-brand.ts`). The services
 * are read from the composition roots: what they construct, and the member types of `ExecutionServices`. Only classes
 * declared under `src/server/` are judged: `src/domain/` is shared with the browser and imports no server module, and the
 * one error class matched there (seed recipe drift) is thrown and matched inside one `runtime/lab/` call.
 */
import ts from 'typescript-v6'
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'

const APP_RUNTIME = 'src/server/app-runtime.ts'
const COMPOSE_APP = 'src/server/app/compose/compose-app.ts'
const COMPOSE_RUN = 'src/server/app/compose/compose-run.ts'
const SERVICES = 'ExecutionServices'
const BUNDLE_ENTRY = 'src/server.ts'
const ROUTES = 'src/routes/'
const SERVER = 'src/server/'
const BRAND = 'brandAcrossModuleCopies'
const BUILT_IN_ERRORS: ReadonlySet<string> = new Set([
  'Error',
  'AggregateError',
  'TypeError',
  'RangeError',
])

interface ErrorClass {
  readonly name: string
  readonly file: string
  readonly base: string
  readonly tag: string | null
}

function walk(node: ts.Node, visit: (node: ts.Node) => void): void {
  visit(node)
  ts.forEachChild(node, child => walk(child, visit))
}

/** The tag a class's static block registers, null without one. */
function tagOf(cls: ts.ClassDeclaration): string | null {
  let tag: string | null = null
  for (const block of cls.members.filter(ts.isClassStaticBlockDeclaration)) {
    walk(block, n => {
      if (!ts.isCallExpression(n) || !ts.isIdentifier(n.expression) || n.expression.text !== BRAND)
        return
      const name = n.arguments[1]
      if (name && ts.isStringLiteral(name)) tag = name.text
    })
  }
  return tag
}

/** Modules of the runtime-owned services: what the composition roots construct, and what `ExecutionServices` holds. */
function serviceModules(ctx: RepoInvariantContext): Set<string> {
  const out = new Set<string>()
  for (const root of [APP_RUNTIME, COMPOSE_APP, COMPOSE_RUN]) {
    const names = new Set<string>()
    const source = ctx.sourceFile(root)
    walk(source, n => {
      if (ts.isNewExpression(n) && ts.isIdentifier(n.expression)) names.add(n.expression.text)
      if (!ts.isInterfaceDeclaration(n) || n.name.text !== SERVICES) return
      walk(n, m => {
        if (ts.isTypeReferenceNode(m) && ts.isIdentifier(m.typeName)) names.add(m.typeName.text)
      })
    })
    const resolved = new Map(
      ctx.imports(root).map(e => [e.specifier, e.isLocal ? e.resolved : null]),
    )
    for (const s of source.statements) {
      if (!ts.isImportDeclaration(s) || !ts.isStringLiteral(s.moduleSpecifier)) continue
      const bindings = s.importClause?.namedBindings
      if (!bindings || !ts.isNamedImports(bindings)) continue
      const module = resolved.get(s.moduleSpecifier.text)
      if (module && bindings.elements.some(e => names.has(e.name.text))) out.add(module)
    }
  }
  return out
}

/** Every module value-imported from `from`, transitively, never entering `except`. */
function reach(
  ctx: RepoInvariantContext,
  from: Iterable<string>,
  except: ReadonlySet<string>,
): Set<string> {
  const seen = new Set<string>()
  const queue = [...from]
  for (let file = queue.pop(); file !== undefined; file = queue.pop()) {
    if (seen.has(file) || except.has(file) || !/\.tsx?$/.test(file)) continue
    seen.add(file)
    for (const e of ctx.imports(file))
      if (e.isLocal && e.resolved && e.kind === 'value') queue.push(e.resolved)
  }
  return seen
}

function check(ctx: RepoInvariantContext): readonly string[] {
  const services = serviceModules(ctx)
  if (services.size === 0) return [`no runtime service found in ${COMPOSE_APP}`]
  const thrower = reach(ctx, services, new Set())
  const routes = ctx.files('src').filter(f => f.startsWith(ROUTES) && /\.tsx?$/.test(f))
  const matcher = reach(ctx, [BUNDLE_ENTRY, ...routes], services)

  const classes = new Map<string, ErrorClass[]>()
  const constructed: { readonly name: string; readonly file: string }[] = []
  const matched: { readonly name: string; readonly file: string }[] = []
  for (const file of new Set([...thrower, ...matcher])) {
    walk(ctx.sourceFile(file), n => {
      if (ts.isClassDeclaration(n) && n.name) {
        const base = n.heritageClauses?.find(h => h.token === ts.SyntaxKind.ExtendsKeyword)
          ?.types[0]
        const name = n.name.text
        if (base)
          classes.set(name, [
            ...(classes.get(name) ?? []),
            { name, file, base: base.expression.getText(), tag: tagOf(n) },
          ])
      } else if (ts.isNewExpression(n) && ts.isIdentifier(n.expression)) {
        if (thrower.has(file)) constructed.push({ name: n.expression.text, file })
      } else if (
        ts.isBinaryExpression(n) &&
        n.operatorToken.kind === ts.SyntaxKind.InstanceOfKeyword &&
        ts.isIdentifier(n.right) &&
        matcher.has(file)
      )
        matched.push({ name: n.right.text, file })
    })
  }
  /** The classes `name` can mean in `file`: its own, else the ones it imports directly, else every one so named. */
  const meant = (name: string, file: string): readonly ErrorClass[] => {
    const all = classes.get(name) ?? []
    if (all.length < 2) return all
    const own = all.filter(c => c.file === file)
    if (own.length > 0) return own
    const imported = all.filter(c => ctx.imports(file).some(e => e.resolved === c.file))
    return imported.length > 0 ? imported : all
  }
  const isError = (name: string, file: string): boolean =>
    BUILT_IN_ERRORS.has(name) || meant(name, file).some(c => isError(c.base, c.file))
  const out: string[] = []
  const tagged = new Map<string, string>()
  for (const cls of [...classes.values()].flat()) {
    const { name } = cls
    if (cls.tag !== null) {
      const other = tagged.get(cls.tag)
      if (other !== undefined)
        out.push(`${cls.file}: ${name} reuses the tag '${cls.tag}' of a class in ${other}`)
      tagged.set(cls.tag, cls.file)
      continue
    }
    if (!cls.file.startsWith(SERVER) || !isError(name, cls.file)) continue
    const uses = (list: typeof matched) =>
      new Set(
        list.filter(u => u.name === name && meant(name, u.file).includes(cls)).map(u => u.file),
      )
    const from = [...uses(constructed)]
    const at = [...uses(matched)].filter(file => from.some(f => f !== file))
    if (at.length === 0) continue
    out.push(
      `${cls.file}: ${name} is thrown by a runtime service and matched by instanceof in ${at.sort().join(', ')}, ` +
        `which may hold another module copy: add \`static { ${BRAND}(this, '${name}') }\``,
    )
  }
  return out.sort()
}

const composition = {
  [APP_RUNTIME]: "import { Store } from './store.ts'\nexport const s = new Store()\n",
  'src/server/store.ts': 'export class Store {}\n',
  [COMPOSE_APP]:
    "import type { Auth } from '../../auth.ts'\nexport interface ExecutionServices { readonly auth: Auth }\n",
  [COMPOSE_RUN]: 'export const run = 1\n',
  'src/server/auth.ts':
    "import { Refused } from './refused.ts'\nexport class Auth { signIn() { throw new Refused() } }\n",
  [BUNDLE_ENTRY]: "import { probe } from './server/probe.ts'\nexport default probe\n",
  'src/server/probe.ts':
    "import { Refused } from './refused.ts'\nexport const probe = (e: unknown) => e instanceof Refused\n",
}

export const invariant: RepoInvariant = {
  id: 'typed-errors-across-module-copies',
  description:
    'an error class a runtime service throws and the SSR bundle matches by instanceof carries a process-wide tag',
  check,
  fixtures: {
    clean: {
      ...composition,
      'src/server/refused.ts':
        "import { brandAcrossModuleCopies } from './core/js/module-copy-brand.ts'\n" +
        "export class Refused extends Error { static { brandAcrossModuleCopies(this, 'Refused') } }\n",
      'src/server/core/js/module-copy-brand.ts':
        'export function brandAcrossModuleCopies(_c: unknown, _t: string): void {}\n',
    },
    violating: {
      ...composition,
      'src/server/refused.ts': 'export class Refused extends Error {}\n',
    },
  },
}
