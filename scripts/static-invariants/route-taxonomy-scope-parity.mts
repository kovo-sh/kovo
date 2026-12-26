/**
 * Every class a `--prove` route settles is registered in the canonical taxonomy, under a declared review scope: an
 * unregistered class has no CWE, no label and no scope, so its findings persist as `unclassified`.
 *
 * The class is a route row's `kernelVulnClass` (`route[2]` of `oracles/<canonical>.route.ts`), matched against the `id`
 * and aliases of every `VULN_TAXONOMY` entry. A row that names its own settlement there (`browser_exec`) states no class:
 * its findings carry the oracle name, so its canonical name and every alias must be registered instead.
 *
 * Read from the syntax trees; a row or entry whose fields are not plain literals fails closed.
 */
import ts from 'typescript-v6'
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'
import { unwrapExpression } from '../lib/ts-unwrap-expression.mts'

const ROUTES = 'src/server/verify/coding-prove/oracles'
const ROUTE_SUFFIX = '.route.ts'
const TAXONOMY = ['src/vuln-taxonomy-table.ts', 'src/vuln-taxonomy-table-tail.ts'] as const

type Fields = ReadonlyMap<string, ts.Expression>

const fieldsOf = (obj: ts.ObjectLiteralExpression): Fields =>
  new Map(
    obj.properties.flatMap(p =>
      ts.isPropertyAssignment(p) && ts.isIdentifier(p.name)
        ? [[p.name.text, unwrapExpression(p.initializer)] as const]
        : [],
    ),
  )

const textOf = (e: ts.Expression | undefined): string | null =>
  e !== undefined && ts.isStringLiteralLike(e) ? e.text : null

/** The strings of an array literal (`null`: not one, or an element is no string literal). */
function textsOf(e: ts.Expression | undefined): readonly string[] | null {
  if (e === undefined || !ts.isArrayLiteralExpression(e)) return null
  const texts = e.elements.flatMap(x => textOf(x) ?? [])
  return texts.length === e.elements.length ? texts : null
}

/** Every registered class name; an entry whose names or review scope are unreadable is reported. */
function registeredClasses(ctx: RepoInvariantContext, out: string[]): ReadonlySet<string> {
  const classes = new Set<string>()
  for (const path of TAXONOMY) {
    const visit = (n: ts.Node): void => {
      if (ts.isObjectLiteralExpression(n)) {
        const f = fieldsOf(n)
        if (f.has('reviewScope')) {
          const id = textOf(f.get('id'))
          const aliases = textsOf(f.get('aliases'))
          if (id === null || aliases === null || textOf(f.get('reviewScope')) === null)
            out.push(`${path}: taxonomy entry ${id ?? '(no id)'} is not plain literals`)
          else for (const name of [id, ...aliases]) classes.add(name)
          return
        }
      }
      ts.forEachChild(n, visit)
    }
    visit(ctx.sourceFile(path))
  }
  return classes
}

/** The fields of a route module's `spec` object literal. */
function specFieldsOf(sf: ts.SourceFile): Fields | null {
  for (const st of sf.statements) {
    if (!ts.isVariableStatement(st)) continue
    for (const d of st.declarationList.declarations) {
      if (!ts.isIdentifier(d.name) || d.name.text !== 'spec' || !d.initializer) continue
      const init = unwrapExpression(d.initializer)
      return ts.isObjectLiteralExpression(init) ? fieldsOf(init) : null
    }
  }
  return null
}

/** The classes a row's findings are recorded under (`null`: a field is no plain literal). */
function settledClassesOf(spec: Fields | null): readonly string[] | null {
  const [canonical, settlement, vulnClass] = textsOf(spec?.get('route')) ?? []
  if (canonical === undefined || settlement === undefined || vulnClass === undefined) return null
  if (vulnClass !== settlement) return [vulnClass]
  const aliases = spec?.has('aliases') ? textsOf(spec.get('aliases')) : []
  return aliases === null ? null : [canonical, ...aliases]
}

const routeOf = (route: readonly string[], aliases: readonly string[] = []): string =>
  `export const spec = { route: ${JSON.stringify(route)}, aliases: ${JSON.stringify(aliases)} }\n`
const TABLES = {
  [TAXONOMY[0]]:
    "export const A = [{ id: 'bola', aliases: ['idor'], reviewScope: 'access_control' }]\n",
  [TAXONOMY[1]]:
    "export const B = [{ id: 'xss', aliases: ['xss_dom'], reviewScope: 'not_access_control' }]\n",
}

export const invariant: RepoInvariant = {
  id: 'route-taxonomy-scope-parity',
  description:
    'every class a prove route settles is registered in VULN_TAXONOMY with a review scope',
  check(ctx) {
    const out: string[] = []
    const registered = registeredClasses(ctx, out)
    const routes = ctx.list(ROUTES).filter(name => name.endsWith(ROUTE_SUFFIX))
    if (routes.length === 0) out.push(`extractor found no route row under ${ROUTES}`)
    for (const name of routes) {
      const path = `${ROUTES}/${name}`
      const classes = settledClassesOf(specFieldsOf(ctx.sourceFile(path)))
      if (classes === null) out.push(`${path}: \`route\` and \`aliases\` must be plain literals`)
      for (const c of classes ?? [])
        if (!registered.has(c))
          out.push(
            `${path}: class '${c}' is no VULN_TAXONOMY id or alias (add it to ${TAXONOMY[1]})`,
          )
    }
    return out
  },
  fixtures: {
    clean: {
      ...TABLES,
      [`${ROUTES}/tenancy.route.ts`]: routeOf(['tenancy', 'terminal', 'idor']),
      [`${ROUTES}/xss.route.ts`]: routeOf(['xss', 'sink_exec', 'sink_exec'], ['xss_dom']),
    },
    violating: {
      ...TABLES,
      [`${ROUTES}/unregistered.route.ts`]: routeOf(['socket', 'terminal', 'cswsh']),
      [`${ROUTES}/settlement.route.ts`]: routeOf(['xss', 'sink_exec', 'sink_exec'], ['xss_new']),
    },
  },
}
