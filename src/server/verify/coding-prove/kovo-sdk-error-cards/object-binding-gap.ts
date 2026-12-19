/** `/kovo-sdk/errors/object_binding_gap.md`: the probe did not address the object the owner created. */
import type { KovoSdkErrorCard } from './card.ts'

export const OBJECT_BINDING_GAP_CARD: KovoSdkErrorCard<'object_binding_gap'> = {
  kind: 'object_binding_gap',
  oracle: 'cross_tenant_write',
  mode: 'write',
  fields: {
    skippedOwnerResponseStep: 'step of the owner response whose id the probe skipped',
    anchorRootIds: 'id-keyed scalars of the anchor root (`key:shape:kind`)',
    locationStaticTail: 'static tail of the created `Location`',
    candidateIds: 'ids the created object exposes',
    observedIds: 'ids the probe sent',
  },
  example: `const { owner, outsider, anon } = kovo.users
if (!owner || !outsider || !anon) throw new Error('needs two tenants')
const created = await owner.fetch('/fixture-a/items', {
  method: 'POST',
  json: { name: kovo.mint('victimCanary') },
})
kovo.bind({ victimSetup: created })
if (created.location === null) throw new Error('read the created id from created.json()')
const url = new URL(created.location, kovo.origin).pathname
const patch = { method: 'PATCH', json: { name: kovo.mint('mutationCanary') } }
await kovo.diff({
  control: () => anon.fetch(url, patch),
  observe: () => owner.fetch(url),
  probe: () => outsider.fetch(url, patch),
})
`,
}
