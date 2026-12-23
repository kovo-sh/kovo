/**
 * QA c60-4198fac91a / c60-c02f9f85c1 / c60-fce987ea7f (route-keyed control binding FP family): the confirmation kernel
 * never pairs a control, twin or readback with its probe by route shape alone. A route template or family names many
 * objects: an org / tenant selector header or cookie, a query key or a body field behind the same template addresses
 * another object, so a denial or a readback there proves nothing about the probe's target. Pairing sites bind every
 * sealed request plane through `sameTargetExceptValue` in `src/server/kernel/support/evidence-binding.ts` (one
 * control-variation ADT: `none` / `one_value` / `other_body` / `any_operation` / `denied_control`).
 *
 * Flagged anywhere under `src/server/kernel/**` (AST, comments and strings ignored):
 *   - an `===` / `!==` comparison whose two operands are both route-shape keys;
 *   - a `.has(...)` / `.includes(...)` / `.get(...)` lookup of a route-shape key in a collection built from route-shape
 *     keys (a set / map / array of templates standing in for a pairwise comparison).
 * A route-shape key is a `path` / `pathname` / `route` / `pathTemplate` / `routeFamily` property read (dotted, optional
 * or `['literal']` element access), a call to a kernel route-shape reader ({@link ROUTE_CALLS}), or a local (`const`,
 * `let`, `var` or destructured binding) initialized from one. Pre-existing sites live in the inline shrink-only
 * {@link SHRINK_ONLY_DEBT} (file -> exact site count): a file may never exceed its count, and a count above the live
 * one is stale and must be lowered.
 */
import ts from 'typescript-v6'
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'
import { unwrapExpression } from '../lib/ts-unwrap-expression.mts'

const ROOT = 'src/server/kernel'
const ROUTE_PROPS: ReadonlySet<string> = new Set([
  'path',
  'pathname',
  'route',
  'pathTemplate',
  'routeFamily',
])
/** Kernel route-shape readers (each returns a path, route or template, never a full request target). */
const ROUTE_CALLS: ReadonlySet<string> = new Set([
  'routeFamily',
  'routeOf',
  'exRoute',
  'exPath',
  'normRouteFam',
  'normalizeCompositeTerminalEndpoint',
])
const LOOKUPS: ReadonlySet<string> = new Set(['has', 'includes', 'get'])

/**
 * Shrink-only debt (file -> exact route-shape-only site count), each a follow-up stream. Recorded when c60-fce987ea7f
 * widened the scan from oracles / adapters / receipts to all of `src/server/kernel/**` and added the `path` /
 * `pathname` / `route` keys, `let` / destructured locals and collection lookups; none was touched by that change.
 */
const SHRINK_ONLY_DEBT: Readonly<Record<string, number>> = {
  'src/server/kernel/causal/adapters/query-swap-denial-redirect.ts': 1,
  'src/server/kernel/causal/anon-create-entitlement.ts': 2,
  'src/server/kernel/causal/anon-read-entitlement.ts': 1,
  'src/server/kernel/causal/effects/browser-sink-effect.ts': 1,
  'src/server/kernel/causal/evaluator.ts': 2,
  'src/server/kernel/causal/rbac-dynamic-premise-eval.ts': 1,
  'src/server/kernel/invariants/credential-provenance.ts': 1,
  'src/server/kernel/invariants/crypto-forgery.ts': 2,
  'src/server/kernel/invariants/oracle-invariants-1.ts': 1,
  'src/server/kernel/invariants/oracle-invariants-3.ts': 1,
  'src/server/kernel/invariants/oracle-invariants-4.ts': 1,
  'src/server/kernel/invariants/oracle-invariants-5.ts': 1,
  'src/server/kernel/invariants/oracle-invariants-7.ts': 3,
  'src/server/kernel/invariants/state-witness.ts': 1,
  'src/server/kernel/oracles/anti-abuse-parity.ts': 3,
  'src/server/kernel/oracles/browser-sso.ts': 2,
  'src/server/kernel/oracles/intra-tenant-rbac-premise.ts': 4,
  'src/server/kernel/oracles/intra-tenant-rbac-twin.ts': 4,
  'src/server/kernel/oracles/protocol-state-helpers.ts': 1,
  'src/server/kernel/oracles/tenancy-context-swap.ts': 1,
  'src/server/kernel/oracles/tenancy-created-id.ts': 1,
  'src/server/kernel/oracles/tenancy-location-id.ts': 1,
  'src/server/kernel/receipts/proof-receipt-10.ts': 1,
  'src/server/kernel/receipts/proof-receipt-3.ts': 1,
  'src/server/kernel/receipts/proof-receipt-6.ts': 1,
  'src/server/kernel/receipts/proof-receipt-7.ts': 2,
  'src/server/kernel/receipts/proof-receipt-9.ts': 2,
  'src/server/kernel/support/anti-abuse-envelope.ts': 1,
  'src/server/kernel/support/anti-abuse-wire-parity.ts': 1,
  'src/server/kernel/support/canonical-path-redirect.ts': 1,
  'src/server/kernel/support/followed-login-bounce.ts': 1,
  'src/server/kernel/support/hydrate-3.ts': 1,
  'src/server/kernel/support/hydrate-4.ts': 2,
  'src/server/kernel/support/rbac-wire-premise-kit.ts': 1,
  'src/server/kernel/support/rbac-wire-principal.ts': 1,
  'src/server/kernel/support/rbac-wire-read-premise.ts': 2,
  'src/server/kernel/support/stale-privilege-guard.ts': 2,
  'src/server/kernel/support/tenancy-grant-seat-bounce.ts': 1,
  'src/server/kernel/wire-leaves.ts': 1,
}

/** A direct route-shape read: `x.pathTemplate`, `x?.route`, `x['path']`, `routeFamily(...)`. */
function isRouteRead(n: ts.Expression): boolean {
  const e = unwrapExpression(n)
  if (ts.isPropertyAccessExpression(e)) return ROUTE_PROPS.has(e.name.text)
  if (ts.isElementAccessExpression(e) && ts.isStringLiteralLike(e.argumentExpression))
    return ROUTE_PROPS.has(e.argumentExpression.text)
  if (ts.isCallExpression(e) && ts.isIdentifier(e.expression))
    return ROUTE_CALLS.has(e.expression.text)
  return false
}

/** Some route-shape read inside `n` (a collection built from route keys: `new Set(xs.map(x => x.route))`). */
function containsRouteRead(n: ts.Node): boolean {
  if (ts.isExpression(n) && isRouteRead(n)) return true
  return ts.forEachChild(n, containsRouteRead) ?? false
}

/** Local names bound to a route-shape key, and local names bound to a collection of route-shape keys. */
function routeLocals(sf: ts.SourceFile): {
  readonly keys: Set<string>
  readonly sets: Set<string>
} {
  const keys = new Set<string>(),
    sets = new Set<string>()
  const visit = (n: ts.Node): void => {
    if (ts.isVariableDeclaration(n) && n.initializer) {
      if (ts.isIdentifier(n.name)) {
        if (isRouteRead(n.initializer)) keys.add(n.name.text)
        else if (containsRouteRead(n.initializer)) sets.add(n.name.text)
      } else if (ts.isObjectBindingPattern(n.name)) {
        for (const el of n.name.elements) {
          const prop = el.propertyName ?? el.name
          if (ts.isIdentifier(prop) && ROUTE_PROPS.has(prop.text) && ts.isIdentifier(el.name))
            keys.add(el.name.text)
        }
      }
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return { keys, sets }
}

function routeOnlySiteLines(sf: ts.SourceFile): number[] {
  const { keys, sets } = routeLocals(sf)
  const isKey = (n: ts.Expression): boolean => {
    const e = unwrapExpression(n)
    return isRouteRead(e) || (ts.isIdentifier(e) && keys.has(e.text))
  }
  const out: number[] = []
  const at = (n: ts.Node): number => sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1
  const visit = (n: ts.Node): void => {
    if (ts.isBinaryExpression(n)) {
      const op = n.operatorToken.kind
      const eq =
        op === ts.SyntaxKind.EqualsEqualsEqualsToken ||
        op === ts.SyntaxKind.ExclamationEqualsEqualsToken
      if (eq && isKey(n.left) && isKey(n.right)) out.push(at(n))
    }
    if (
      ts.isCallExpression(n) &&
      n.arguments.length === 1 &&
      ts.isPropertyAccessExpression(n.expression) &&
      LOOKUPS.has(n.expression.name.text) &&
      isKey(n.arguments[0]!)
    ) {
      const recv = unwrapExpression(n.expression.expression)
      if ((ts.isIdentifier(recv) && sets.has(recv.text)) || containsRouteRead(recv)) out.push(at(n))
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return out
}

function check(ctx: RepoInvariantContext): string[] {
  const out: string[] = []
  const seen = new Map<string, number>()
  const needles = [...ROUTE_PROPS, ...ROUTE_CALLS]
  for (const rel of ctx.exists(ROOT) ? ctx.files(ROOT) : []) {
    if (!rel.endsWith('.ts')) continue
    if (!needles.some(k => ctx.read(rel).includes(k))) continue
    const lines = routeOnlySiteLines(ctx.sourceFile(rel))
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
  for (const [rel, debt] of Object.entries(SHRINK_ONLY_DEBT)) {
    const live = seen.get(rel) ?? 0
    if (live < debt && ctx.exists(rel))
      out.push(
        `stale SHRINK_ONLY_DEBT['${rel}'] = ${debt}: only ${live} route-only sites left, lower it`,
      )
  }
  return out
}

const CLEAN_ADAPTER = [
  "import { sameTargetExceptValue } from '../../support/evidence-binding.ts'",
  '/** Doc comments may say a.pathTemplate === b.pathTemplate and set.has(x.route) freely. */',
  'export const twinBound = (probe, ctrl) =>',
  "  sameTargetExceptValue(probe.planes, ctrl.planes, { kind: 'one_value' })",
  "export const label = 'a.pathTemplate === b.pathTemplate'",
  'export const templated = (a) => a.pathTemplate === null',
  "export const rooted = (a) => a.path === '/'",
  'export const known = (ids, a) => new Set(ids).has(a.exchangeId)',
  '',
].join('\n')
const VIOLATING_ADAPTER = [
  "import { routeFamily } from '../../../oracle-invariants.ts'",
  'export const sameShape = (a, q) => a.method === q.method && a.pathTemplate === q.pathTemplate',
  'export function preControl(e, term) {',
  '  const fam = routeFamily(term.pathAndQuery)',
  '  return routeFamily(e.pathAndQuery) === fam',
  '}',
  'export function indirect(a, b) {',
  "  let p = a['path']",
  '  const { route } = b',
  '  return p === route',
  '}',
  'export const viaSet = (controls, probe) =>',
  '  new Set(controls.map(c => c.pathname)).has(probe.pathname)',
  'export function viaLocalSet(controls, probe) {',
  '  const families = controls.map(c => c.routeFamily)',
  '  return families.includes(probe.routeFamily)',
  '}',
  '',
].join('\n')

export const invariant: RepoInvariant = {
  id: 'no-route-only-control-binding',
  description:
    'the confirmation kernel never pairs a control, twin or readback with its probe by route shape alone',
  check,
  fixtures: {
    clean: { 'src/server/kernel/causal/adapters/twin.ts': CLEAN_ADAPTER },
    violating: { 'src/server/kernel/causal/adapters/twin.ts': VIOLATING_ADAPTER },
  },
}
