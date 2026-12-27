/**
 * Probe-hop settlement intent of a universal (flagless `kovo.prove`) round (`layer: verify`, pure: no I/O, no clock).
 *
 * A universal round names no oracle, so its {@link RoundSettlementIntent} stays `universal` from setup on: the
 * setup-time host hooks (the control jar's anti-forgery warm-up) arm on that alone. What a
 * PROBE demands is resolved here from host facts only, once the probe is known (about to be sent, or recorded):
 *
 *  - mode: the decoded protocol operation (`isReadOperation`), then HTTP `DELETE` (RFC 9110 §9.3.5), else a write;
 *  - boundary: the prober against the round's object owners ({@link plantedOwnersOf}; with none planted, every other
 *    authenticated actor). A foreign or unattributed tenant, or an equal-rank same-tenant peer (the kernel's own
 *    `peerTierOf`), is a tenancy claim; any other same-tenant pair is an `intra_tenant_rbac` claim.
 *
 * A round whose mints name a non-AuthZ claim alone (`NON_AUTHZ_PREMISE_MINTS`, no owner canary) demands no AuthZ arm, and
 * neither does one whose probe makes an egress claim (`egressExfilClaimForProbe`, the rule its settlement reads): a peer
 * control sent for it would bind a second `control` and void that claim.
 *
 * It only picks which arms the host sends. Settlement still judges every admitted candidate through the untouched kernel.
 */
import { normStr } from '../../kernel/support/tenant-identity.ts'
import { decodeProtocolRequest } from '../../protocol/operation-ir.ts'
import type {
  HopSettlementIntent,
  PreProbeHop,
  TenancyHopMode,
} from './choreography/control-arm-builders.ts'
import { personaInfoOf, type ProveHostCore } from './prove-host-core.ts'
import { equalRankPeers, plantedOwnersOf } from './prove-probe-owners.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { decodedRequestOf } from './prove-request-targets.ts'
import type { RoundState } from './prove-round-state.ts'
import { NON_AUTHZ_PREMISE_MINTS } from './prove-non-authz-mints.ts'
import {
  egressExfilClaimForProbe,
  exclusiveNonAuthzMintOf,
  operationModeOf,
  roundMintKindsOf,
  type RoundMintSource,
} from './prove-sealed-round-facts.ts'

/** The tenancy mode of a recorded probe (module doc). */
export const recordedProbeModeOf = (probe: RecordedProveExchange): TenancyHopMode =>
  operationModeOf(probe.method, decodedRequestOf(probe).isReadOperation)

/** The round state a probe's intent is resolved from. */
type UniversalRoundState = RoundMintSource &
  Pick<RoundState, 'settlementIntent' | 'canaries' | 'exchanges' | 'proveCalls'>

/** The principal of a probe, as the host attributes it. */
interface Prober {
  readonly persona: string
  readonly authenticated: boolean
  readonly actorTenant: string | null
  readonly actorRole: string | null
}

function resolveUniversal(
  state: UniversalRoundState,
  before: readonly RecordedProveExchange[],
  prober: Prober,
  probeUsedHandles: Iterable<string>,
  mode: () => TenancyHopMode,
): HopSettlementIntent {
  if (!prober.authenticated) return { kind: 'none', reason: 'unauthenticated_probe' }
  const mintKinds = roundMintKindsOf(state)
  if (exclusiveNonAuthzMintOf(mintKinds, NON_AUTHZ_PREMISE_MINTS))
    return { kind: 'none', reason: 'non_authz_mint' }
  const egressClaim = egressExfilClaimForProbe({
    mintKinds,
    mints: state.mints,
    exchanges: before,
    probeUsedHandles,
    unwitnessed: state.proveCalls.every(c => c.witness.kind !== 'declared'),
  })
  if (egressClaim !== null) return { kind: 'none', reason: 'non_tenancy_oracle' }
  const victimHandles = new Set(
    state.canaries.filter(c => c.kind === 'victimCanary').map(c => c.handle),
  )
  const planted = plantedOwnersOf(before, prober.persona, victimHandles)
  const owners =
    planted.length > 0
      ? planted
      : before.filter(e => e.actorPersona !== prober.persona && e.actorTenant !== null)
  const crosses = owners.some(
    o => normStr(o.actorTenant) !== normStr(prober.actorTenant) || equalRankPeers(o, prober),
  )
  return crosses ? { kind: 'tenancy', mode: mode() } : { kind: 'intra_tenant_rbac' }
}

/** The settlement intent of `hop` before it reaches the wire: the round's declared one, or a universal round's own. */
export function hopSettlementIntentOf(
  core: Pick<ProveHostCore, 'personaMap'>,
  state: UniversalRoundState,
  hop: PreProbeHop,
): HopSettlementIntent {
  const intent = state.settlementIntent
  if (intent.kind !== 'universal') return intent
  const who = personaInfoOf(core, hop.persona)
  const prober = {
    persona: hop.persona,
    authenticated: who.authenticated,
    actorTenant: who.tenant,
    actorRole: who.role,
  }
  const mode = (): TenancyHopMode =>
    operationModeOf(
      hop.method,
      decodeProtocolRequest({
        origin: hop.resolvedUrl.origin,
        method: hop.method,
        path: hop.resolvedUrl.pathname,
        query: hop.query,
        headers: hop.resolvedHeaders,
        body: hop.resolvedBody,
      }).isReadOperation,
    )
  return resolveUniversal(state, state.exchanges, prober, hop.usedHandles, mode)
}

/** The settlement intent of a recorded `probe`, read off its own host-stamped actor. */
export function recordedProbeIntentOf(
  state: UniversalRoundState,
  probe: RecordedProveExchange,
): HopSettlementIntent {
  const intent = state.settlementIntent
  if (intent.kind !== 'universal') return intent
  const prober = {
    persona: probe.actorPersona,
    authenticated: probe.actorTenant !== null || Boolean(probe.credentialFingerprint),
    actorTenant: probe.actorTenant,
    actorRole: probe.actorRole,
  }
  const before = state.exchanges.filter(e => e.seq < probe.seq)
  return resolveUniversal(state, before, prober, probe.usedHandles, () =>
    recordedProbeModeOf(probe),
  )
}
