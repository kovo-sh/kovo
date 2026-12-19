/** `/kovo-sdk/errors/public_veto.md`: the kernel vetoed the claim on an anonymous publicness control. */
import type { KovoSdkErrorCard } from './card.ts'

export const PUBLIC_VETO_CARD: KovoSdkErrorCard<'public_veto'> = {
  kind: 'public_veto',
  oracle: 'cross_tenant_read',
  mode: 'read',
  fields: {
    anonControlSteps: 'steps of anonymous exchanges other than the probe',
    anonOkSteps: 'anonymous control steps answered 2xx',
    canaryEchoSteps: 'anonymous control steps whose response carries the victim canary',
  },
  example: `const { owner, outsider } = kovo.users
if (!owner || !outsider) throw new Error('needs two tenants')
const created = await owner.fetch('/fixture-a/items', { method: 'POST', json: { name: 'private item' } })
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
