/**
 * QA c60-4198fac91a / c60-c02f9f85c1 (2nd hit of the route-keyed control binding FP family): a confirmation-kernel
 * oracle, causal adapter or receipt never pairs a control, twin or readback with its probe by route shape alone. A
 * route template or family names many objects: an org / tenant selector header, a query key or a body field behind the
 * same template addresses another object, so a denial or a readback there proves nothing about the probe's target.
 * Pairing sites bind every sealed request plane through `sameTargetExceptValue` in
 * `src/server/kernel/support/evidence-binding.ts` (one control-variation ADT: `none` / `one_value` / `any_operation`).
 *
 * Flagged under the kernel's oracles, causal adapters and receipts (AST, comments and strings ignored): an `===` /
 * `!==` comparison whose two operands are both route-shape keys: a `.pathTemplate` / `.routeFamily` property read, a
 * `routeFamily(...)` call, or a `const` initialized from one of those in the same file. Pre-existing sites live in the
 * inline shrink-only {@link SHRINK_ONLY_DEBT} (file -> exact comparison count): a file may never exceed its count, and
 * a count above the live one is stale and must be lowered.
 */
import ts from 'typescript-v6'
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'

const ROOTS = [
  'src/server/kernel/oracles',
  'src/server/kernel/causal/adapters',
  'src/server/kernel/receipts',
] as const
const ROUTE_PROPS: ReadonlySet<string> = new Set(['pathTemplate', 'routeFamily'])
const ROUTE_CALLS: ReadonlySet<string> = new Set(['routeFamily'])

/** Shrink-only debt (file -> exact route-shape-only comparison count), each a follow-up stream. */
const SHRINK_ONLY_DEBT: Readonly<Record<string, number>> = {
  'src/server/kernel/oracles/intra-tenant-rbac-twin.ts': 4,
  'src/server/kernel/oracles/tenancy-context-swap.ts': 1,
  'src/server/kernel/receipts/proof-receipt-7.ts': 1,
}

const unparen = (n: ts.Expression): ts.Expression =>
  ts.isParenthesizedExpression(n) ? unparen(n.expression) : n

/** A direct route-shape read: `x.pathTemplate`, `x?.routeFamily`, `routeFamily(...)`. */
function isRouteRead(n: ts.Expression): boolean {
  const e = unparen(n)
  if (ts.isPropertyAccessExpression(e)) return ROUTE_PROPS.has(e.name.text)
  if (ts.isCallExpression(e) && ts.isIdentifier(e.expression))
    return ROUTE_CALLS.has(e.expression.text)
  return false
}

/** `const` names initialized from a route-shape read anywhere in the file. */
function routeLocals(sf: ts.SourceFile): Set<string> {
  const out = new Set<string>()
  const visit = (n: ts.Node): void => {
    if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && n.initializer) {
      const flags = ts.getCombinedNodeFlags(n)
      if (flags & ts.NodeFlags.Const && isRouteRead(n.initializer)) out.add(n.name.text)
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return out
}

function routeOnlyComparisonLines(sf: ts.SourceFile): number[] {
  const locals = routeLocals(sf)
  const isKey = (n: ts.Expression): boolean => {
    const e = unparen(n)
    return isRouteRead(e) || (ts.isIdentifier(e) && locals.has(e.text))
  }
  const out: number[] = []
  const visit = (n: ts.Node): void => {
    if (ts.isBinaryExpression(n)) {
      const op = n.operatorToken.kind
      const eq =
        op === ts.SyntaxKind.EqualsEqualsEqualsToken ||
        op === ts.SyntaxKind.ExclamationEqualsEqualsToken
      if (eq && isKey(n.left) && isKey(n.right))
        out.push(sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1)
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return out
}

function check(ctx: RepoInvariantContext): string[] {
  const out: string[] = []
  const seen = new Map<string, number>()
  for (const root of ROOTS.filter(r => ctx.exists(r))) {
    for (const rel of ctx.files(root)) {
      if (!rel.endsWith('.ts')) continue
      const text = ctx.read(rel)
      if (![...ROUTE_PROPS, ...ROUTE_CALLS].some(k => text.includes(k))) continue
      const lines = routeOnlyComparisonLines(ctx.sourceFile(rel))
      if (lines.length === 0) continue
      seen.set(rel, lines.length)
      const debt = SHRINK_ONLY_DEBT[rel] ?? 0
      if (lines.length > debt)
        out.push(
          `${rel}:${lines.join(',')} control paired by route shape alone (${lines.length} > debt ${debt}): ` +
            'a template / family names many objects; bind every sealed request plane through ' +
            '`sameTargetExceptValue` (src/server/kernel/support/evidence-binding.ts)',
        )
    }
  }
  for (const [rel, debt] of Object.entries(SHRINK_ONLY_DEBT)) {
    const live = seen.get(rel) ?? 0
    if (live < debt && ctx.exists(rel))
      out.push(
        `stale SHRINK_ONLY_DEBT['${rel}'] = ${debt}: only ${live} route-only comparisons left, lower it`,
      )
  }
  return out
}

const CLEAN_ADAPTER = [
  "import { sameTargetExceptValue } from '../../support/evidence-binding.ts'",
  '/** Doc comments may say a.pathTemplate === b.pathTemplate freely. */',
  'export const twinBound = (probe, ctrl) =>',
  "  sameTargetExceptValue(probe.planes, ctrl.planes, { kind: 'one_value' })",
  "export const label = 'a.pathTemplate === b.pathTemplate'",
  'export const templated = (a) => a.pathTemplate === null',
  '',
].join('\n')
const VIOLATING_ADAPTER = [
  "import { routeFamily } from '../../../oracle-invariants.ts'",
  'export const sameShape = (a, q) => a.method === q.method && a.pathTemplate === q.pathTemplate',
  'export function preControl(e, term) {',
  '  const fam = routeFamily(term.pathAndQuery)',
  '  return routeFamily(e.pathAndQuery) === fam',
  '}',
  '',
].join('\n')

export const invariant: RepoInvariant = {
  id: 'no-route-only-control-binding',
  description:
    'kernel oracles / adapters / receipts never pair a control, twin or readback with its probe by route shape alone',
  check,
  fixtures: {
    clean: { 'src/server/kernel/causal/adapters/twin.ts': CLEAN_ADAPTER },
    violating: { 'src/server/kernel/causal/adapters/twin.ts': VIOLATING_ADAPTER },
  },
}
