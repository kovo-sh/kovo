/** `/kovo-sdk/errors/control_or_budget_gap.md`: a missing control leg, or a registered budget / timing boundary. */
import type { KovoSdkErrorCard } from './card.ts'

export const CONTROL_OR_BUDGET_GAP_CARD: KovoSdkErrorCard<'control_or_budget_gap'> = {
  kind: 'control_or_budget_gap',
  oracle: 'missing_authentication',
  mode: 'anonymous_state_creation',
  fields: {
    gap: '`missing_leg` (`anon` / `outsider` / `control`), `budget_exhausted` or `timing_window`',
  },
  example: `const { owner, anon } = kovo.users
if (!owner || !anon) throw new Error('needs an owner and the anonymous user')
const create = { method: 'POST', json: { title: 'fixture' } }
await kovo.diff({
  control: () => owner.fetch('/fixture-a/notes', create),
  probe: () => anon.fetch('/fixture-a/notes', create),
})
`,
}
