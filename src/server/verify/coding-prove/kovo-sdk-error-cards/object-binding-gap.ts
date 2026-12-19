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
    candidateIds: 'shown',
    observedIds: 'sent',
  },
  // The host arms the post-probe anonymous control inside `kovo.diff` (`prove-diff.ts`): no `anon` arm to write.
  // Pattern A (path slot) pins the owner mint between two listings plus the refused unissued-int write; Pattern B
  // (container / query slot) binds the outsider's same-template baseline and a named third-tenant outsider's denial
  // of the exact probe URL (`object-binding-scope.ts`).
  example: `const { owner, outsider } = kovo.users
if (!owner || !outsider) throw new Error('2 orgs')
const list = '/fixture-a/items', patch = { method: 'PATCH', json: { n: kovo.mint('mutationCanary') } }
await owner.fetch(list) // Pattern A: L0 -> victimSetup -> L1
const res = await owner.fetch(list, { method: 'POST', json: { n: kovo.mint('victimCanary') } })
kovo.bind({ victimSetup: res })
await owner.fetch(list)
await outsider.fetch(\`\${list}/999999\`, patch) // unissued int: refused
const loc = res.headers.get('location'), url = loc ?? \`\${list}?id=\${(await res.json()).id}\`
if (!loc) { // Pattern B, query slot: own-row baseline, third outsider denied
  const own = await (await outsider.fetch(list, { method: 'POST', json: {} })).json()
  kovo.bind({ attackerBaseline: await outsider.fetch(\`\${list}?id=\${own.id}\`) })
  await kovo.user('<thirdOutsider>').fetch(url)
}
await kovo.diff({ observe: () => owner.fetch(url), probe: () => outsider.fetch(url, patch) })
`,
}
