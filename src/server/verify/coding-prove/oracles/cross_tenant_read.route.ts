/** The `cross_tenant_read` route spec (auto-discovered; `oracle-spec-registry.ts` compiles it at its `menuRank`). */
import { AUTHZ_ROUTE_ROWS } from '../oracle-spec-authz-rows.ts'
import type { RouteRow } from '../oracle-spec-row-helpers.ts'
import type { RouteCanSettle } from '../oracle-module-contract.ts'
import {
  hasExclusiveNonAuthzMint,
  minted,
  singleProbe,
  singleTenantRound,
  unwitnessed,
  type SealedRoundFacts,
} from '../prove-sealed-round-facts.ts'

export const spec: RouteRow = {
  ...AUTHZ_ROUTE_ROWS.cross_tenant_read,
  menuRank: 10,
  isolation: { kind: 'quiet_window', hold: 'exclusive_prove' },
  nonAuthz: false,
  effectPlane: 'state',
  anonControlPolicy: 'host_replay',
  preProbeIntent: 'tenancy',
  sealedAs: 'tenancy_canary',
}

/**
 * A `POST` probe claiming a disclosure: the round planted an owner canary and minted no write canary, so the claim is
 * what the response shows (a persisted GraphQL document, a JSON-RPC read, a `POST` search), whatever the protocol.
 */
const postDisclosure = (f: SealedRoundFacts): boolean =>
  f.arms.kind === 'one' &&
  f.arms.probe.method.toUpperCase() === 'POST' &&
  minted(f, 'victimCanary') &&
  !minted(f, 'mutationCanary')

/**
 * Universal `kovo-run --prove` candidate (auto): a read probe (owner canary or host delta-mint foreign plant) or a
 * {@link postDisclosure} probe, in a round with a foreign-tenant actor or an equal-rank same-tenant object owner; the
 * kernel judges the tenancy. A round whose mints name a non-AuthZ claim alone is never one.
 */
export const canSettle: RouteCanSettle = f =>
  unwitnessed(f) &&
  !hasExclusiveNonAuthzMint(f) &&
  !singleTenantRound(f) &&
  (singleProbe(f)?.read === true || (singleProbe(f) !== null && postDisclosure(f)))
