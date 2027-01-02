/** The claim a sealed capsule of `oracle` states, for tests that ask the confirmation rule about a lead by its name. */
import type { LeadClaim } from '../../src/server/verify/leads/lead-claim.ts'
import { nonCodecClaimOf } from '../../src/server/verify/replay/kis-host-gap-capsule.ts'

export const sealedClaim = (oracle: string): LeadClaim => ({
  kind: 'sealed',
  claim: nonCodecClaimOf(oracle),
})
