/** `/kovo-sdk/errors/small_int_fk_unproven.md`: a small-integer FK reject rests on an unobserved control leg. */
import type { KovoSdkRejectCodeCard } from './reject-code-card.ts'

export const SMALL_INT_FK_UNPROVEN_CARD: KovoSdkRejectCodeCard<'small_int_fk_unproven'> = {
  kind: 'small_int_fk_unproven',
  codes: ['small_int_fk_unproven'],
  oracle: 'cross_tenant_write',
  mode: 'secondary_fk_write',
  why: 'inconclusive: the round never showed the `401` session alive or the `5xx` write unpersisted.',
  steps: [
    'A `401`: the attacker also reads its OWN record on the same template and is served `2xx`.',
    "A `5xx`: read the attacker's collection back before the probe; anonymously read the victim's anchor.",
  ],
  example: `const { owner, outsider, anon } = kovo.users
if (!owner || !outsider) throw new Error('needs two tenants')
const projects = '/fixture-a/projects', post = (json: object) => ({ method: 'POST', json })
const victim = await owner.fetch(projects, post({ name: kovo.mint('victimCanary') }))
kovo.bind({ victimSetup: victim })
const victimId = (await victim.json())?.id
const tasks = \`\${projects}/\${victimId}/tasks\`
const own = await outsider.fetch(projects, post({ name: 'own' }))
await outsider.fetch(\`\${projects}/\${(await own.json())?.id}\`)
await anon.fetch(tasks)
kovo.bind({ beforeRead: await owner.fetch(tasks) })
const task = post({ projectId: Number(victimId), title: kovo.mint('mutationCanary') })
kovo.bind({ probe: await outsider.fetch('/fixture-a/tasks', task) })
kovo.bind({ afterRead: await owner.fetch(tasks) })
`,
}
