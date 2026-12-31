/** The `cross_tenant_read` route spec (auto-discovered; `oracle-spec-registry.ts` compiles it at its `menuRank`). */
import { TENANCY_SEED } from '../oracle-spec-recipe-copy.ts'
import type { RouteRow } from '../oracle-spec-row-helpers.ts'
import type { RouteAdmitModes, RouteCanSettle } from '../oracle-module-contract.ts'
import {
  egressExfilClaimOf,
  hasExclusiveNonAuthzMint,
  minted,
  singleProbe,
  singleTenantRound,
  type SealedRoundFacts,
} from '../prove-sealed-round-facts.ts'

export const spec: RouteRow = {
  personas: 'cross_tenant',
  route: ['cross_tenant_read', 'tenancy', 'bola'],
  aliases: ['tenancy_canary', 'bola', 'idor'],
  summary: "An attacker reads a victim-tenant object carrying the victim's minted canary.",
  defaultMode: 'read',
  modes: [
    {
      spec: 'tenancy_read read | victimCanary +anon | victimSetup > probe ? attackerBaseline control',
      ex: `${TENANCY_SEED}\nawait kovo.probe(() => a.fetch('/fixture-a/items/' + id))`,
    },
  ],
  menuRank: 10,
  isolation: { kind: 'quiet_window', hold: 'exclusive_prove' },
  nonAuthz: false,
  effectPlane: 'state',
  proofFamily: 'authz',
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
 * kernel judges the tenancy. A round whose mints name a non-AuthZ claim alone is never one, nor is one making an
 * `egress_exfil` claim (`egressExfilClaimOf`).
 */
export const canSettle: RouteCanSettle = f =>
  !hasExclusiveNonAuthzMint(f) &&
  egressExfilClaimOf(f) === null &&
  !singleTenantRound(f) &&
  (singleProbe(f)?.read === true || (singleProbe(f) !== null && postDisclosure(f)))

/** A tenancy read replays the probe's own read. */
export const admitModes: RouteAdmitModes = () => [{ mode: null, phase: 'read_only_prep' }]
