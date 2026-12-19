/**
 * Test-only route to the single `HostVerifiedPremise` minter (`attestHostVerifiedPremise`,
 * `src/server/core/host-verified-premise.ts`). Fixtures write their premises' `hostVerified` flag through the
 * production minter (the literal `true` at runtime), so tests never forge the brand with a cast.
 */
import { attestHostVerifiedPremise } from '../../src/server/core/host-verified-premise.ts'

export function hostVerifiedPremiseForTest() {
  return attestHostVerifiedPremise('test_fixture')
}
