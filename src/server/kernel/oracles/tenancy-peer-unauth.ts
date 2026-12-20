/**
 * R3-05 `tenancy_canary` peer / CWE-306 boundary extensions: a pure re-export shim. The code lives in four acyclic
 * modules (`scripts/path-moves.d/wru-gap1-tenancy-peer-unauth-strangler.json`):
 * `support/missing-authentication-request-authority.ts` (shared k2 leaf) -> `missing-authentication-unauth-tokens.ts`
 * (ORACLE-SHAPE-C probe-token provenance) -> `missing-authentication-unauth-read.ts` (the CWE-306
 * `unauthenticated_private_canary` claim + private-object witness `missing_authentication --mode read` settles through),
 * and `tenancy-peer-isolation.ts` (same-tenant peer isolation). Callers keep importing this path until `wru-gap1-s2`.
 */
export {
  assessPeerIsolation,
  assessPeerTier,
  sameRequestPlane,
  type PeerIsolationInput,
} from './tenancy-peer-isolation.ts'
export {
  assessUnauthClaim,
  assessUnauthPrivateWitness,
} from './missing-authentication-unauth-read.ts'
