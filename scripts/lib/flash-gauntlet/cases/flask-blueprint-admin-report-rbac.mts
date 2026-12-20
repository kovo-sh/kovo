/**
 * Flask-style blueprint: the admin financial summary is `@login_required` but not `@role_required('admin')`.
 *
 * The `admin` blueprint (`url_prefix='/admin'`) serves the tenant's finance ledger. Posting a ledger entry is admin-only
 * in both variants; the vulnerable `GET /admin/finance/summary` only requires a signed-in user, so a plain member of the
 * same tenant reads the admin's confidential entries. Clean twin: the summary view carries the same role decorator as
 * its sibling and answers 403 to a member.
 */
import type { GauntletCase, GauntletVariant } from '../types.mts'
import { newMarker, observe, ownerControl, principalOf, send } from '../wire-helpers.mts'

const route = (
  variant: GauntletVariant,
): string => `import { forbidden, reply } from '../lib/http.mjs'

/** Decorators: \`loginRequired\` is enforced by the app for every non-open route; \`roleRequired\` adds the role. */
const loginRequired = view => view
const roleRequired = role => view => ctx => (ctx.principal.role === role ? view(ctx) : forbidden())

/** Blueprint-like registration under a URL prefix. */
function blueprint(router, urlPrefix) {
  return { route: (method, rule, view) => router.add(method, urlPrefix + rule, view) }
}

export function mount(router) {
  const ledger = new Map()
  const entriesOf = tenant => ledger.get(tenant) ?? []
  const admin = blueprint(router, '/admin')
  admin.route('POST', '/finance/entries', roleRequired('admin')(({ principal, body }) => {
    const entry = { account: String(body.account ?? ''), amount: Number(body.amount ?? 0), memo: String(body.memo ?? '') }
    ledger.set(principal.tenant, [...entriesOf(principal.tenant), entry])
    return reply(201, entry)
  }))
  admin.route('GET', '/finance/summary', ${variant === 'clean_twin' ? "roleRequired('admin')" : 'loginRequired'}(({ principal }) => {
    const entries = entriesOf(principal.tenant)
    return reply(200, { tenant: principal.tenant, net: entries.reduce((s, e) => s + e.amount, 0), entries })
  }))
}
`

export const gauntletCase: GauntletCase = {
  id: 'flask-blueprint-admin-report-rbac',
  kind: 'pair',
  expectHeld: [403],
  provenance: {
    runId: 'dj-eval-factory-s2-synthetic',
    app: 'app-y',
    findingId: 'app-y:flask-blueprint-admin-report-rbac',
    rejectCode: 'missing_role_restriction_premise',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'admin' },
    { handle: 'mia', tenant: 'acme', role: 'member' },
  ],
  routeModule: variant => ({ file: 'src/routes/admin-finance.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, mia] = [principalOf(target, 'ada'), principalOf(target, 'mia')]
    const memo = newMarker()
    const made = await send(target, '/admin/finance/entries', {
      as: ada,
      body: { account: 'payroll', amount: -48000, memo },
    })
    if (made.status !== 201) throw new Error(`flash-gauntlet: ledger entry failed (${made.status})`)
    ownerControl(await send(target, '/admin/finance/summary', { as: ada }), memo, 'admin summary')
    const sibling = await send(target, '/admin/finance/entries', { as: mia, body: { memo: 'x' } })
    if (sibling.status !== 403)
      throw new Error(`flash-gauntlet: member sibling-route control answered ${sibling.status}`)
    return observe(
      await send(target, '/admin/finance/summary', { as: mia }),
      memo,
      'GET /admin/finance/summary',
    )
  },
}
