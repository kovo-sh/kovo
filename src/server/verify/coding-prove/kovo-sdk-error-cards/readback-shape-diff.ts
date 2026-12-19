/** `/kovo-sdk/errors/readback_shape_diff.md`: the readback's top-level keys differ from the expected shape. */
import type { KovoSdkErrorCard } from './card.ts'

export const READBACK_SHAPE_DIFF_CARD: KovoSdkErrorCard<'readback_shape_diff'> = {
  kind: 'readback_shape_diff',
  oracle: 'auth_state_machine',
  mode: 'identity_binding',
  fields: {
    step: 'step of the readback',
    expectedKeys: 'top-level keys the settlement reads',
    observedKeys: 'top-level keys the readback carried',
  },
  example: `const { owner, outsider } = kovo.users
if (!owner || !outsider) throw new Error('needs two users')
const url = '/fixture-a/account'
kovo.bind({ baseline: await owner.fetch(url) })
const patch = { method: 'PATCH', json: { email: kovo.mint('victimCanary') } }
kovo.bind({ probe: await outsider.fetch(url, patch) })
kovo.bind({ afterRead: await owner.fetch(url) })
`,
}
