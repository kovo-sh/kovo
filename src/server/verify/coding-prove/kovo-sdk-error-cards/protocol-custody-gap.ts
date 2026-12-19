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
  // `csrf: 'omit'`: a probe the host may have bound the jar's token onto settles as carrying a valid token. Only the
  // probe carries the mutation canary (a control carrying it rejects as `control_carries_canary`).
  example: `const { owner, anon } = kovo.users
if (!owner) throw new Error('needs an owner')
const url = '/fixture-a/profile', name = kovo.mint('mutationCanary')
// unauthControl is a csrf_bypass contract slot the host never synthesizes: bind it.
kovo.bind({ unauthControl: await anon.fetch(url, { method: 'POST', form: { name: 'anon-name' } }) })
await kovo.diff({
  control: () => owner.fetch(url, { method: 'POST', form: { name: 'ctl-name' } }),
  observe: () => owner.fetch(url),
  probe: () => owner.fetch(url, { method: 'POST', form: { name }, csrf: 'omit', headers: { origin: kovo.mint.origin() } }),
})
`,
}
