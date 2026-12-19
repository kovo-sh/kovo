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
  example: `const { owner, outsider } = kovo.users
if (!owner || !outsider) throw new Error('needs owner and outsider')
const items = '/fixture-a/items', post = (json: object) => ({ method: 'POST', json })
const patch = { method: 'PATCH', json: { name: kovo.mint('mutationCanary') } }
// Pattern A (own collection): L0 -> victimSetup -> L1 brackets the create so only the new id binds
// Pattern B (container / query slot): the container read is the baseline, the named outsider's same read is denied
const pattern = 'A' as 'A' | 'B'
let url: string
if (pattern === 'A') {
  await owner.fetch(items) // L0
  const created = await owner.fetch(items, post({ name: kovo.mint('victimCanary') }))
  kovo.bind({ victimSetup: created })
  await owner.fetch(items) // L1
  url = new URL(created.location ?? \`\${items}/\${created.json()?.id}\`, kovo.origin).pathname
  await outsider.fetch(\`\${items}/987654321\`, patch) // small int id: an unissued int must be refused
} else {
  const project = await owner.fetch('/fixture-a/projects', post({ name: 'container' }))
  const scoped = \`\${items}?projectId=\${project.json()?.id}\`
  const created = await owner.fetch(scoped, post({ name: kovo.mint('victimCanary') }))
  kovo.bind({ victimSetup: created, attackerBaseline: await outsider.fetch(scoped) })
  url = \`\${scoped}&id=\${created.json()?.id}\`
}
// The host sends the anonymous control of the probe itself: never hand-code one.
await kovo.diff({ observe: () => owner.fetch(url), probe: () => outsider.fetch(url, patch) })
`,
}
