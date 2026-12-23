/**
 * Clean 3-part proving layer: an oracle judges one frozen transcript, and only the host tactic loop sends.
 *
 *   - `oracles/<family>.projector.ts` and `projector/**` are pure and synchronous: no `async`, `await`, `Promise` or
 *     dynamic `import()`, and no value import of a host module that sends ({@link SENDING_MODULES}), so evaluating one
 *     universal candidate can never change the transcript the next one reads;
 *   - no new async settlement adapter (`*.settle.ts`, or an exported `settle` typed `RouteSettle` under any other name)
 *     under `oracles/**`. {@link ASYNC_ADAPTER_DEBT} lists the ones still live, shrink-only: each still sends or drains
 *     mid-settlement and has no live builder of its projector's custody yet. A deleted adapter's entry must go with it;
 *   - Debt D1: the legacy script replay shim (`retest-prove-script.ts`) is imported only by the customer retest path
 *     ({@link RETEST_CALLER_ROOTS}), never by the live proving layer.
 */
import { posix } from 'node:path'
import ts from 'typescript-v6'
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'

const PROVE = 'src/server/verify/coding-prove'
const ORACLES = `${PROVE}/oracles`
const RETEST_SHIM = `${PROVE}/retest-prove-script.ts`
const RETEST_CALLER_ROOTS = ['src/server/remediation/', 'src/server/verify/replay/'] as const
/** Host modules whose value exports put a request on the wire or run a round. */
const SENDING_MODULES: ReadonlySet<string> = new Set(
  ['prove-host', 'prove-host-core', 'prove-host-dispatch', 'prove-control-replay'].map(
    m => `${PROVE}/${m}.ts`,
  ),
)

/** Shrink-only: the async settlement adapters still live, by basename under `oracles/`. */
const ASYNC_ADAPTER_DEBT: ReadonlySet<string> = new Set([
  'auth-state-machine.settle.ts',
  'blind-exec-sentinel.settle.ts',
  'browser-exec.settle.ts',
  'compute-expr.settle.ts',
  'egress-exfil.settle.ts',
  'field-scope-rls.settle.ts',
  'file-boundary.settle.ts',
  'header-contract.settle.ts',
  'intra-tenant-rbac.settle.ts',
  'missing-authentication.settle.ts',
  'protocol-state.settle.ts',
  'query-differential.settle.ts',
  'signed-url-upload-policy.settle.ts',
  'tenancy.settle.ts',
  'terminal.settle.ts',
  'timing-dose.settle.ts',
])

const isPure = (rel: string): boolean =>
  rel.endsWith('.projector.ts') || rel.startsWith(`${PROVE}/projector/`)

const lineOf = (sf: ts.SourceFile, n: ts.Node): number =>
  sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1

/** Every asynchronous construct of a module that must be synchronous. */
function asyncSites(sf: ts.SourceFile): readonly string[] {
  const out: string[] = []
  const visit = (n: ts.Node): void => {
    if (n.kind === ts.SyntaxKind.AsyncKeyword) out.push(`${lineOf(sf, n)} async`)
    else if (ts.isAwaitExpression(n)) out.push(`${lineOf(sf, n)} await`)
    else if (ts.isIdentifier(n) && n.text === 'Promise') out.push(`${lineOf(sf, n)} Promise`)
    else if (ts.isCallExpression(n) && n.expression.kind === ts.SyntaxKind.ImportKeyword)
      out.push(`${lineOf(sf, n)} import()`)
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return out
}

/** Whether a module exports a `settle` declared `RouteSettle` (an adapter, whatever its file is called). */
const exportsRouteSettle = (sf: ts.SourceFile): boolean =>
  sf.statements.some(
    s =>
      ts.isVariableStatement(s) &&
      (s.modifiers?.some(m => m.kind === ts.SyntaxKind.ExportKeyword) ?? false) &&
      s.declarationList.declarations.some(d => d.type?.getText(sf) === 'RouteSettle'),
  )

/** The repo-relative modules `sf` imports at runtime (type-only imports send nothing). */
const valueImports = (rel: string, sf: ts.SourceFile): readonly string[] =>
  sf.statements.flatMap(s => {
    if (!ts.isImportDeclaration(s) || !ts.isStringLiteral(s.moduleSpecifier)) return []
    if (s.importClause?.isTypeOnly || !s.moduleSpecifier.text.startsWith('.')) return []
    const named = s.importClause?.namedBindings
    if (named && ts.isNamedImports(named) && named.elements.every(e => e.isTypeOnly)) return []
    return [posix.join(posix.dirname(rel), s.moduleSpecifier.text)]
  })

function check(ctx: RepoInvariantContext): string[] {
  const out: string[] = []
  const live = new Set<string>()
  for (const rel of ctx.exists(PROVE) ? ctx.files(PROVE) : []) {
    if (!rel.endsWith('.ts') || rel.endsWith('.d.ts')) continue
    if (isPure(rel)) {
      const sf = ctx.sourceFile(rel)
      for (const site of asyncSites(sf))
        out.push(`${rel}:${site} in a projector: it must be pure and synchronous`)
      for (const m of valueImports(rel, sf))
        if (SENDING_MODULES.has(m)) out.push(`${rel} imports the sending host module ${m}`)
      continue
    }
    if (!rel.startsWith(`${ORACLES}/`)) continue
    const adapter = rel.endsWith('.settle.ts') || exportsRouteSettle(ctx.sourceFile(rel))
    if (!adapter) continue
    const name = rel.slice(ORACLES.length + 1)
    live.add(name)
    if (!ASYNC_ADAPTER_DEBT.has(name))
      out.push(
        `${rel} is a new async oracle settlement adapter: project the family in ` +
          `oracles/<family>.projector.ts and let the host tactic loop send its controls`,
      )
  }
  // The debt is this repo's: a tree holding none of the adapters' directory has no stale entries to report.
  if (ctx.exists(`${ORACLES}/generated-oracle-settlements.ts`))
    for (const name of ASYNC_ADAPTER_DEBT)
      if (!live.has(name)) out.push(`stale ASYNC_ADAPTER_DEBT entry '${name}': drop it`)
  for (const rel of ctx.exists('src/server') ? ctx.files('src/server') : []) {
    if (!rel.endsWith('.ts') || RETEST_CALLER_ROOTS.some(r => rel.startsWith(r))) continue
    if (!ctx.read(rel).includes('retest-prove-script')) continue
    if (ctx.imports(rel).some(e => e.resolved === RETEST_SHIM))
      out.push(`${rel} imports the legacy replay shim ${RETEST_SHIM} (customer retest path only)`)
  }
  return out
}

const PURE = 'export const projector = { project: (input) => input }\n'

export const invariant: RepoInvariant = {
  id: 'no-async-oracle-adapters',
  description:
    'oracle projectors are pure and synchronous, no new async settlement adapter lands, and the legacy retest shim stays isolated',
  check,
  fixtures: {
    clean: {
      [`${ORACLES}/tenancy_canary.projector.ts`]: PURE,
      [`${ORACLES}/tenancy.settle.ts`]: 'export const settle: RouteSettle = async ctx => ctx\n',
      'src/server/remediation/gate.ts':
        "import { retestProveScript } from '../verify/coding-prove/retest-prove-script.ts'\n",
      [RETEST_SHIM]: 'export const retestProveScript = () => null\n',
    },
    violating: {
      [`${ORACLES}/fresh_family.settle.ts`]: 'export const settle = async ctx => ctx\n',
      [`${ORACLES}/renamed.adapter.ts`]: 'export const settle: RouteSettle = async ctx => ctx\n',
      [`${ORACLES}/tenancy_canary.projector.ts`]:
        "import { dispatchExchange } from '../prove-host-dispatch.ts'\n" +
        'export const projector = { project: async (input) => await dispatchExchange(input) }\n',
      [`${PROVE}/prove-live.ts`]: "import { retestProveScript } from './retest-prove-script.ts'\n",
      [RETEST_SHIM]: 'export const retestProveScript = () => null\n',
    },
  },
}
