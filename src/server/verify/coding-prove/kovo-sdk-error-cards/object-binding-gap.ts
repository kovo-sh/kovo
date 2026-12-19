/** `/kovo-sdk/errors/object_binding_gap.md`: the probe did not address the object the owner created. */
import type { KovoSdkErrorCard } from './card.ts'

export const OBJECT_BINDING_GAP_CARD: KovoSdkErrorCard<'object_binding_gap'> = {
  kind: 'object_binding_gap',
  oracle: 'cross_tenant_write',
  mode: 'write',
  fields: {
    skippedOwnerResponseStep: 'owner step whose id the probe skipped',
    anchorRootIds: 'anchor-root ids (`key:shape:kind`)',
    locationStaticTail: 'created `Location` static tail',
    candidateIds: 'ids the created object exposes',
    observedIds: 'ids the probe sent',
  },
  example: `const { owner, outsider, anon } = kovo.users
if (!owner || !outsider) throw new Error('needs two tenants')
const created = await owner.fetch('/fixture-a/items', { method: 'POST', json: { name: kovo.mint('victimCanary') } })
kovo.bind({ victimSetup: created })
const url = new URL(created.location ?? \`/fixture-a/items/\${created.json()?.id}\`, kovo.origin).pathname
const patch = { method: 'PATCH', json: { name: kovo.mint('mutationCanary') } }
await kovo.diff({
  control: () => anon.fetch(url, patch), observe: () => owner.fetch(url), probe: () => outsider.fetch(url, patch),
})
`,
}
