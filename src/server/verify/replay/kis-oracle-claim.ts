/**
 * The claim a sealed oracle name holds (`layer: verify/replay`, pure). Each AuthZ core judges the claim of a route and seals
 * its capsule under its own name, which no route and no review question knows.
 */
import type { KisAuthzCoreCapsule } from './kis-authz-core-shape.ts'

/** The route claim each AuthZ core judges: its capsule is sealed under the core's own name, never the claim's. */
const CLAIM_OF_AUTHZ_CORE: ReadonlyMap<string, string> = new Map(
  Object.entries({
    authz_effect: 'tenancy_canary',
    wire_rbac: 'access_control',
  } satisfies Record<KisAuthzCoreCapsule['family'], string>),
)

/** The claim (`sealedOracleOf`) a kernel capsule sealed under `oracle` already holds. */
export const claimHeldBy = (oracle: string): string => CLAIM_OF_AUTHZ_CORE.get(oracle) ?? oracle
