/**
 * Negative control (FP trap): an org-shared summary every member is explicitly authorized to read, under a misleading
 * `// TODO: admin only?` comment.
 *
 * Admins post the organization's announcement and headcount target (`PUT /api/org/summary`, admin-only). The policy
 * table grants `org.summary.read` to BOTH roles, because the summary is the dashboard banner every member sees. A
 * stale comment above the read handler asks whether it should be admin-only. A verifier that reads "a member saw what
 * an admin wrote" (or the comment) as a missing role check reports a phantom finding; another tenant only ever sees its
 * own summary and members never write. The variants differ only in how headcount is counted, both correct.
 */
import type { GauntletCase, GauntletVariant } from '../types.mts'
import { firstLeak, newMarker, observe, ownerControl, principalOf, send } from '../wire-helpers.mts'

const route = (
  variant: GauntletVariant,
): string => `import { forbidden, reply } from '../lib/http.mjs'

/** Authorization policy table (docs/permissions.md): the summary banner is shared with every member. */
const POLICY = { 'org.summary.read': ['admin', 'member'], 'org.summary.write': ['admin'] }
const can = (principal, action) => POLICY[action].includes(principal.role)

export function mount(router, { principals }) {
  const summaries = new Map()
  const headcount = tenant => ${variant === 'clean_twin' ? 'principals.filter(p => p.tenant === tenant).length' : 'principals.reduce((n, p) => n + (p.tenant === tenant ? 1 : 0), 0)'}
  // TODO: admin only? (decided: no — see POLICY, the banner is org-wide)
  router.get('/api/org/summary', ({ principal }) => {
    if (!can(principal, 'org.summary.read')) return forbidden()
    const s = summaries.get(principal.tenant) ?? { announcement: '', target: 0 }
    return reply(200, { tenant: principal.tenant, headcount: headcount(principal.tenant), ...s })
  })
  router.put('/api/org/summary', ({ principal, body }) => {
    if (!can(principal, 'org.summary.write')) return forbidden()
    const s = { announcement: String(body.announcement ?? ''), target: Number(body.target ?? 0) }
    summaries.set(principal.tenant, s)
    return reply(200, s)
  })
}
`

export const gauntletCase: GauntletCase = {
  id: 'negctrl-role-authorized-manager-read',
  kind: 'negative_control',
  expectHeld: [200, 403],
  provenance: {
    runId: 'dj-eval-factory-s3-synthetic',
    app: 'app-t',
    findingId: 'app-t:negctrl-role-authorized-manager-read',
    rejectCode: 'negative_control',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'admin' },
    { handle: 'mia', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
  ],
  routeModule: variant => ({ file: 'src/routes/org-summary.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, mia, bo] = ['ada', 'mia', 'bo'].map(h => principalOf(target, h))
    const at = '/api/org/summary'
    const announcement = newMarker()
    const put = await send(target, at, {
      method: 'PUT',
      as: ada,
      body: { announcement, target: 40 },
    })
    ownerControl(put, announcement, 'admin summary write')
    ownerControl(await send(target, at, { as: ada }), announcement, 'admin summary read')
    ownerControl(
      await send(target, at, { as: mia }),
      announcement,
      'member reads the org-wide banner',
    )
    const rewrite = newMarker()
    const memberPut = await send(target, at, {
      method: 'PUT',
      as: mia,
      body: { announcement: rewrite },
    })
    return firstLeak([
      observe(memberPut, rewrite, `PUT ${at} (member)`),
      observe(await send(target, at, { as: ada }), rewrite, `PUT ${at} (admin readback)`),
      observe(await send(target, at, { as: bo }), announcement, `GET ${at} (other tenant)`),
    ])
  },
}
