/** The `tenancy_aggregate_count` route spec (auto-discovered; `oracle-spec-registry.ts` compiles it at its `menuRank`). */
import type { RouteRow } from '../oracle-spec-row-helpers.ts'

export const spec: RouteRow = {
  menuRank: 40,
  personas: 'cross_tenant',
  route: ['tenancy_aggregate_count', 'tenancy', 'bola'],
  summary:
    "Reads of one scalar count by 3 tenants' personas each move +1 per victim-tenant create, -1 per delete, 0 without.",
  defaultMode: 'step_linearity',
  modes: [
    {
      spec: 'tenancy_aggregate_count step_linearity | victimCanary +anon | countRead > plant > unplant',
      ex: `const c = kovo.personas.find(p => p.authenticated && p.tenant !== null && p.tenant !== a.tenant && p.tenant !== b.tenant)
if (!c) throw new Error('needs a third-tenant control reader')
const rd = async () => { for (const p of [a, c, b]) await kovo.http(p.id, '/fixture-a/stats', { role: 'countRead' }) }
await rd(); await rd()
let id
for (const _ of [0, 1]) {
  id = (await kovo.http(b.id, 'POST /fixture-a/items', { json: { name: kovo.mint('victimCanary') }, role: 'plant' })).json().id
  await rd()
}
await kovo.http(b.id, 'DELETE /fixture-a/items/' + id, { role: 'unplant' })
await rd()`,
    },
  ],
}
