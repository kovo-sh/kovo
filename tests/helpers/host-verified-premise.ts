/**
 * Test-only route to the single `HostVerifiedPremise` minter (`attestHostVerifiedPremise`,
 * `src/server/core/host-verified-premise.ts`). Fixtures write their premises' `hostVerified` flag through the
 * production minter (the literal `true` at runtime), so tests never forge the brand with a cast. The kind is the one the
 * fixture's field declares (inferred from its type), so a premise of another kind stays unassignable.
 */
import { attestHostVerifiedPremise } from '../../src/server/core/host-verified-premise.ts'
import type { HostVerifiedPremise } from '../../src/shared/brands.ts'

export function hostVerifiedPremiseForTest<K extends string>(): true & HostVerifiedPremise<K> {
  return attestHostVerifiedPremise<K>('test_fixture' as K)
}
