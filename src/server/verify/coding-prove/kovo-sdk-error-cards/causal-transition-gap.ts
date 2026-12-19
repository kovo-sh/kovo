/** `/kovo-sdk/errors/causal_transition_gap.md`: the host could not arm a canary-less write's causal transition. */
import type { KovoSdkErrorCard } from './card.ts'

export const CAUSAL_TRANSITION_GAP_CARD: KovoSdkErrorCard<'causal_transition_gap'> = {
  kind: 'causal_transition_gap',
  oracle: 'cross_tenant_write',
  mode: 'write',
  fields: {
    reason: 'the host producer that missed (e.g. `owner_readback_missing`)',
    probeStep: 'step of the probe write',
    ownerReadSteps: "steps of the owner's `beforeRead` / `afterRead` reads",
  },
  example: `const { owner, outsider, anon } = kovo.users
if (!owner || !outsider || !anon) throw new Error('needs two tenants')
const created = await owner.fetch('/fixture-a/items', { method: 'POST', json: { name: 'fixture item' } })
kovo.bind({ victimSetup: created })
const location = created.headers.get('location')
if (location === null) throw new Error('read the created id from await created.json()')
const url = new URL(location, kovo.origin).pathname
const patch = { method: 'PATCH', json: { archived: true } }
await kovo.diff({
  control: () => anon.fetch(url, patch),
  observe: () => owner.fetch(url),
  probe: () => outsider.fetch(url, patch),
})
`,
}
