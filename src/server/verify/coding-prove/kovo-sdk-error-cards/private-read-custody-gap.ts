/** `/kovo-sdk/errors/private_read_custody_gap.md`: a read round bound no private-read custody. */
import type { KovoSdkErrorCard } from './card.ts'

export const PRIVATE_READ_CUSTODY_GAP_CARD: KovoSdkErrorCard<'private_read_custody_gap'> = {
  kind: 'private_read_custody_gap',
  oracle: 'cross_tenant_read',
  mode: 'read',
  fields: {
    ownerResponseSteps: "steps of the owner's 2xx exchanges outside the probe",
    probeStep: 'step of the probe (`null`: none tagged)',
    adoptedValues: '`kovo.bind` values the round adopted',
  },
  example: `const { owner, outsider } = kovo.users
if (!owner || !outsider) throw new Error('needs two tenants')
const created = await owner.fetch('/fixture-a/items', { method: 'POST', json: { name: 'fixture item' } })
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
