/** `/kovo-sdk/errors/seed_custody_fact.md`: the owner read back a pre-seeded marker with no `DbPlant` custody. */
import type { KovoSdkErrorCard } from './card.ts'

export const SEED_CUSTODY_FACT_CARD: KovoSdkErrorCard<'seed_custody_fact'> = {
  kind: 'seed_custody_fact',
  oracle: 'cross_tenant_read',
  mode: 'read',
  fields: {
    status: '`unattested_read_seed`: a pre-seeded marker no planted row attests',
    blockedMarkers: 'markers blocked as victim seeds',
    missingLeg: 'the custody leg the seed lacks (`db_plant_custody`)',
    remedy: '`create_fresh_object_in_round`: retrying the same seeded id never binds',
    tier2JudgedEligible: 'the round stays an unconfirmed lead the Tier 2 Judged pass may assess',
  },
  example: `const { owner, outsider } = kovo.users
if (!owner || !outsider) throw new Error('needs two tenants')
const created = await owner.fetch('/fixture-a/items', { method: 'POST', json: { name: 'fresh item' } })
kovo.bind({ victimSetup: created })
const location = created.headers.get('location')
if (location === null) throw new Error('read the created id from await created.json()')
const url = new URL(location, kovo.origin).pathname
await kovo.diff({
  control: () => owner.fetch(url),
  probe: () => outsider.fetch(url),
})
`,
}
