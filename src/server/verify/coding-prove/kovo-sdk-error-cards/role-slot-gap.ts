/** `/kovo-sdk/errors/role_slot_gap.md`: settlement role slots no recorded exchange filled. */
import type { KovoSdkErrorCard } from './card.ts'

export const ROLE_SLOT_GAP_CARD: KovoSdkErrorCard<'role_slot_gap'> = {
  kind: 'role_slot_gap',
  oracle: 'header_contract',
  mode: 'open_redirect',
  fields: {
    origin: 'how slots were filled: `role_tag`, `bind`, `host_arm`, `navigation`',
    missing: 'open slots',
    present: 'slots the round filled',
    personaCollisions: 'declared persona names used as slot names',
  },
  example: `const user = kovo.users.anon
if (!user) throw new Error('needs the anonymous user')
await kovo.diff({
  control: () => user.fetch('/fixture-a/go', { query: { next: '/fixture-a/home' } }),
  probe: () => user.fetch('/fixture-a/go', { query: { next: kovo.mint.redirect() } }),
})
`,
}
