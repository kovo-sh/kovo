/** `/kovo-sdk/errors/protocol_custody_gap.md`: a `protocol_state` contract slot the round left open. */
import type { KovoSdkErrorCard } from './card.ts'

export const PROTOCOL_CUSTODY_GAP_CARD: KovoSdkErrorCard<'protocol_custody_gap'> = {
  kind: 'protocol_custody_gap',
  oracle: 'protocol_state',
  mode: 'csrf_bypass',
  fields: {
    subOracle: 'the `protocol_state` sub-oracle',
    subGap:
      '`gap` tag: sub-oracle, role arm, mint, param, token custody, arm target / order or credential',
  },
  example: `const { owner, anon } = kovo.users
if (!owner || !anon) throw new Error('needs an owner and the anonymous user')
const url = '/fixture-a/profile'
const form = { name: kovo.mint('mutationCanary') }
// unauthControl is a csrf_bypass contract role the host never synthesizes: bind it.
kovo.bind({ unauthControl: await anon.fetch(url, { method: 'POST', form }) })
await kovo.diff({
  control: () => owner.fetch(url, { method: 'POST', form, headers: { origin: kovo.origin } }),
  observe: () => owner.fetch(url),
  probe: () => owner.fetch(url, { method: 'POST', form, headers: { origin: kovo.mint.origin() } }),
})
`,
}
