/** `/kovo-sdk/errors/object_binding_gap.md`: the probe did not address the object the owner created. */
import type { KovoSdkErrorCard } from './card.ts'

export const OBJECT_BINDING_GAP_CARD: KovoSdkErrorCard<'object_binding_gap'> = {
  kind: 'object_binding_gap',
  oracle: 'cross_tenant_write',
  mode: 'write',
  fields: {
    skippedOwnerResponseStep: 'unused owner step',
    anchorRootIds: '`key:shape:kind`',
    locationStaticTail: '`Location` tail',
    candidateIds: 'ids shown',
    observedIds: 'ids sent',
  },
  // The host arms the post-probe anonymous control inside `kovo.diff` (`prove-diff.ts`): no `anon` arm to write.
  example: `const { owner, outsider } = kovo.users
if (!owner || !outsider) throw new Error('2 orgs')
const list = '/fixture-a/items', patch = { method: 'PATCH', json: { n: kovo.mint('mutationCanary') } }
await owner.fetch(list) // Pattern A: L0 -> victimSetup -> L1
const created = await owner.fetch(list, { method: 'POST', json: { n: kovo.mint('victimCanary') } })
kovo.bind({ victimSetup: created })
await owner.fetch(list)
const url = created.location ?? \`\${list}/\${created.json().id}\`
// Pattern B, query slot: kovo.bind({ attackerBaseline: await outsider.fetch(scoped) })
await kovo.diff({ observe: () => owner.fetch(url), probe: () => outsider.fetch(url, patch) })
`,
}
