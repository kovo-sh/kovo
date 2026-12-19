/** `/kovo-sdk/errors/protocol_custody_gap.md`: a `protocol_state` contract slot the round left open. */
import type { KovoSdkErrorCard } from './card.ts'

export const PROTOCOL_CUSTODY_GAP_CARD: KovoSdkErrorCard<'protocol_custody_gap'> = {
  kind: 'protocol_custody_gap',
  oracle: 'protocol_state',
  mode: 'csrf_bypass',
  fields: {
    subOracle: 'the `protocol_state` sub-oracle',
    subGap:
      '`gap`: sub-oracle, missing slot arm, mint, param, token custody, arm target / order or credential',
  },
  // `csrf: 'omit'`: a probe the host may have bound the jar's token onto settles as carrying a valid token.
  example: `const { owner, anon } = kovo.users
if (!owner) throw new Error('needs an owner')
const url = '/fixture-a/profile', form = { name: kovo.mint('mutationCanary') }
kovo.bind({ unauthControl: await anon.fetch(url, { method: 'POST', form }) })
await kovo.diff({
  control: () => owner.fetch(url, { method: 'POST', form }),
  observe: () => owner.fetch(url),
  probe: () => owner.fetch(url, { method: 'POST', form, csrf: 'omit', headers: { origin: kovo.mint.origin() } }),
})
`,
}
