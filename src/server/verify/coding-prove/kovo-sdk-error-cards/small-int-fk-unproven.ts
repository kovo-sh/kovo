/** `/kovo-sdk/errors/small_int_fk_unproven.md`: a small-integer FK reject rests on an unobserved control leg. */
import type { KovoSdkRejectCodeCard } from './reject-code-card.ts'

export const SMALL_INT_FK_UNPROVEN_CARD: KovoSdkRejectCodeCard<'small_int_fk_unproven'> = {
  kind: 'small_int_fk_unproven',
  codes: ['small_int_fk_unproven'],
  oracle: 'cross_tenant_write',
  mode: 'secondary_fk_write',
  why:
    'inconclusive, never refuted: the small-integer foreign-key denial pair is a `401` whose live session, or a ' +
    '`5xx` whose no-persist, the round never observed.',
  steps: [
    "A `401` on the victim's record: the attacker also reads its OWN record on the same route template and is " +
      'served `2xx` (its session was alive).',
    "A `5xx` on an unissued id: read the attacker's own collection back before the probe and show no row persisted.",
    "An anonymous `5xx`: add an anonymous read of the victim's read anchor (expect `302` / `401` / `403`) beside the " +
      'anonymous write replay.',
  ],
  example: `const { owner, outsider, anon } = kovo.users
if (!owner || !outsider) throw new Error('needs users of two tenants')
const victim = await owner.fetch('/fixture-a/projects', {
  method: 'POST',
  json: { name: kovo.mint('victimCanary') },
})
kovo.bind({ victimSetup: victim })
const victimTasks = \`/fixture-a/projects/\${victim.json()?.id}/tasks\`
const own = await outsider.fetch('/fixture-a/projects', { method: 'POST', json: { name: 'own' } })
await outsider.fetch(\`/fixture-a/projects/\${own.json()?.id}\`)
await anon.fetch(victimTasks)
kovo.bind({ beforeRead: await owner.fetch(victimTasks) })
const task = { projectId: Number(victim.json()?.id), title: kovo.mint('mutationCanary') }
kovo.bind({ probe: await outsider.fetch('/fixture-a/tasks', { method: 'POST', json: task }) })
kovo.bind({ afterRead: await owner.fetch(victimTasks) })
`,
}
