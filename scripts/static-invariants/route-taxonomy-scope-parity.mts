/**
 * Every `--prove` route settles a class the canonical taxonomy registers, under the scope that class declares:
 *
 *  1. a route row's `kernelVulnClass` (`route[2]` of `oracles/<canonical>.route.ts`) is an `id` or alias of a
 *     `VULN_TAXONOMY` entry: an unregistered class has no CWE, no label and no review scope, so its findings persist as
 *     `unclassified`;
 *  2. a route whose class declares `reviewScope: 'not_access_control'` declares `nonAuthz: true`, else its confirmation
 *     would answer an access-control question. The reverse is legal: a `protocol_state` defect settles under the
 *     `auth_bypass` class.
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

/** Every registered class name -> the review scope its entry declares; an unreadable entry is reported. */
function registeredScopes(ctx: RepoInvariantContext, out: string[]): ReadonlyMap<string, string> {
  const scopes = new Map<string, string>()
  for (const path of TAXONOMY) {
    const visit = (n: ts.Node): void => {
      if (ts.isObjectLiteralExpression(n)) {
        const f = fieldsOf(n)
        if (f.has('reviewScope')) {
          const [id, aliases, scope] = [
            textOf(f.get('id')),
            textsOf(f.get('aliases')),
            textOf(f.get('reviewScope')),
          ]
          if (id === null || aliases === null || scope === null)
            out.push(`${path}: taxonomy entry ${id ?? '(no id)'} is not plain literals`)
          else for (const name of [id, ...aliases]) scopes.set(name, scope)
          return
        }
      }
      ts.forEachChild(n, visit)
    }
    visit(ctx.sourceFile(path))
  }
  return scopes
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

const routeOf = (vulnClass: string, nonAuthz: boolean): string =>
  `export const spec = { nonAuthz: ${nonAuthz}, route: ['demo', 'terminal', '${vulnClass}'] }\n`
const TABLES = {
  [TAXONOMY[0]]:
    "export const A = [{ id: 'bola', aliases: ['idor'], reviewScope: 'access_control' }]\n",
  [TAXONOMY[1]]:
    "export const B = [{ id: 'csrf', aliases: ['xsrf'], reviewScope: 'not_access_control' }]\n",
}

export const invariant: RepoInvariant = {
  id: 'route-taxonomy-scope-parity',
  description:
    'every route kernelVulnClass is a registered taxonomy class, and a not_access_control one is nonAuthz',
  check(ctx) {
    const out: string[] = []
    const scopes = registeredScopes(ctx, out)
    const routes = ctx.list(ROUTES).filter(name => name.endsWith(ROUTE_SUFFIX))
    if (routes.length === 0) out.push(`extractor found no route row under ${ROUTES}`)
    for (const name of routes) {
      const path = `${ROUTES}/${name}`
      const spec = specFieldsOf(ctx.sourceFile(path))
      const vulnClass = textsOf(spec?.get('route'))?.[2]
      const nonAuthz = spec?.get('nonAuthz')?.kind
      if (
        vulnClass === undefined ||
        (nonAuthz !== ts.SyntaxKind.TrueKeyword && nonAuthz !== ts.SyntaxKind.FalseKeyword)
      ) {
        out.push(`${path}: \`route\` and \`nonAuthz\` must be plain literals`)
        continue
      }
      const scope = scopes.get(vulnClass)
      if (scope === undefined)
        out.push(
          `${path}: kernelVulnClass '${vulnClass}' is no VULN_TAXONOMY id or alias (register it in ${TAXONOMY[1]})`,
        )
      else if (scope === 'not_access_control' && nonAuthz === ts.SyntaxKind.FalseKeyword)
        out.push(`${path}: '${vulnClass}' is not_access_control, so the row must be nonAuthz: true`)
    }
    return out
  },
  fixtures: {
    clean: {
      ...TABLES,
      [`${ROUTES}/tenancy.route.ts`]: routeOf('idor', false),
      [`${ROUTES}/forgery.route.ts`]: routeOf('csrf', true),
      // A defect settled under an access-control class.
      [`${ROUTES}/protocol.route.ts`]: routeOf('bola', true),
    },
    violating: {
      ...TABLES,
      [`${ROUTES}/unregistered.route.ts`]: routeOf('cswsh', true),
      [`${ROUTES}/wrong_scope.route.ts`]: routeOf('csrf', false),
    },
  },
}
