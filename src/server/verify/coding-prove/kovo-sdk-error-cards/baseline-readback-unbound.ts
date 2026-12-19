/** `/kovo-sdk/errors/baseline_readback_unbound.md`: no recorded read bound as the pre-action baseline. */
import type { KovoSdkErrorCard } from './card.ts'

export const BASELINE_READBACK_UNBOUND_CARD: KovoSdkErrorCard<'baseline_readback_unbound'> = {
  kind: 'baseline_readback_unbound',
  oracle: 'auth_state_machine',
  mode: 'state_transition',
  fields: {
    candidateReadSteps: 'steps of the reads considered',
    failedPredicate:
      '`not_recorded`, `status_not_ok`, `not_a_read`, `not_before_action` or `route_mismatch`',
  },
  example: `const { owner, anon } = kovo.users
if (!owner || !anon) throw new Error('needs an owner and the anonymous user')
const url = '/fixture-a/orders/fixture-1'
const transition = { method: 'POST', json: { state: 'shipped' } }
kovo.bind({ baseline: await owner.fetch(url) })
await kovo.diff({
  control: () => anon.fetch(url + '/transition', transition),
  probe: () => owner.fetch(url + '/transition', transition),
})
kovo.bind({ afterRead: await owner.fetch(url) })
`,
}
