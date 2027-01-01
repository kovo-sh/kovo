import { assertNever } from '../../../shared/run-status.ts'
import type { MintedCredentialReachWitness } from '../../core/ports/sealed-effect-witness.ts'
import type { KernelInputSnapshotV1, KisFact } from '../replay/kernel-input-snapshot.ts'
import {
  authorityGainEffectOf,
  contestedGainOf,
  type AuthorityGain,
  type ContestedGain,
} from './authority-gain.ts'
import { credentialTakeoverEffectOf } from './credential-takeover-effect.ts'
import { issuedHandleReachOf } from './issued-handle-reach.ts'
import { mintedReachEffectOf } from './minted-reach-effect.ts'
import { rowStateUniverseOf, sameUniverse, stateUniverseOf } from './fork-universe-scope.ts'
import { flipPollution, type PollutionFact, type RunAuthority } from './state-pollution.ts'
import type { ClaimAxes, ObtainedSettlement } from './thin-wire-effect.ts'

/**
 * A write that only answered, or whose changed state shows no more than a change, and that handed over another principal's
 * account. A refusal stands. So does an answer that disclosed data, which a sensor's no-op never refuted, and a gain of
 * access, which is reviewed beside the exchange that issued it.
 */
export function withCredentialTakeover(
  snapshot: KernelInputSnapshotV1,
  settled: ObtainedSettlement,
  probe: KisFact | undefined,
  { scope, plane }: ClaimAxes,
): ObtainedSettlement {
  if (settled.kind === 'refused') return settled
  if (settled.kind === 'source_only' && settled.witness.kind !== 'served_only') return settled
  if (settled.kind === 'obtained' && settled.effect.kind !== 'state_delta') return settled
  if (probe === undefined) return settled
  if (scope !== 'access_control' || plane !== 'state') return settled
  const effect = credentialTakeoverEffectOf(snapshot, probe)
  return effect === null ? settled : { kind: 'obtained', effect, bearing: settled.bearing }
}

/** What the probe's answer issued and a later request reached data with: a credential, else a request handle. */
const issuedReachOf = (
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
): MintedCredentialReachWitness | null =>
  mintedReachEffectOf(snapshot, probe) ?? issuedHandleReachOf(snapshot, probe)

/** The issued credential's reach, for the one kind of claim it can bear on: access control over state. */
export const mintedReachClaimOf = (
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
  { scope, plane }: ClaimAxes,
): MintedCredentialReachWitness | null =>
  scope === 'access_control' && plane === 'state' ? issuedReachOf(snapshot, probe) : null

/**
 * A request whose answer issued a credential that a later request reached another principal's data with. It says more than
 * a bare answer, and more than the row or the value the request itself changed. A refusal, a disclosure and every other
 * effect stand as they are.
 */
export function withMintedCredentialReach(
  snapshot: KernelInputSnapshotV1,
  settled: ObtainedSettlement,
  probe: KisFact | undefined,
  axes: ClaimAxes,
): ObtainedSettlement {
  if (settled.kind === 'refused') return settled
  if (settled.kind === 'source_only' && settled.witness.kind !== 'served_only') return settled
  if (settled.kind === 'obtained' && settled.effect.kind !== 'state_delta') return settled
  const effect = probe === undefined ? null : mintedReachClaimOf(snapshot, probe, axes)
  return effect === null ? settled : { kind: 'obtained', effect, bearing: settled.bearing }
}

/**
 * A withdrawal says only that another principal lost a read, so every effect that shows more of the same write stands instead:
 * a settled delta, an account it handed over, or what a credential it issued opened.
 */
const isOutranked = (
  snapshot: KernelInputSnapshotV1,
  settled: ObtainedSettlement,
  probe: KisFact,
  gain: AuthorityGain,
): boolean =>
  gain.change === 'read_withdrawn' &&
  (settled.kind === 'obtained' ||
    credentialTakeoverEffectOf(snapshot, probe) !== null ||
    issuedReachOf(snapshot, probe) !== null)

/**
 * A withdrawal or an opened write is not credited beside a read of the actor's own that a write before the probe may have
 * opened: that write may be what authorised the probe. An opened read is credited only when the probe alone explains it.
 */
function isUndercut(gain: AuthorityGain, contested: ContestedGain): boolean {
  switch (contested.kind) {
    case 'uncontested':
    case 'cause_in_doubt':
      return false
    case 'may_authorise_probe':
      return gain.change !== 'read_opened'
    default:
      return assertNever(contested, 'ContestedGain')
  }
}

/**
 * Attribute an authority gain to a served-only write or refine a same-fork state delta. A minted reach settled beside a
 * sensor's no-op is never refined, but a flip another write may explain pollutes it as it does a bare answer.
 */
export function withAuthorityGain(
  snapshot: KernelInputSnapshotV1,
  settled: ObtainedSettlement,
  probe: KisFact | undefined,
  run: RunAuthority,
): { readonly settled: ObtainedSettlement; readonly contested: PollutionFact | null } {
  if (probe === undefined || settled.kind === 'refused') return { settled, contested: null }
  if (settled.kind === 'source_only' && settled.witness.kind !== 'served_only')
    return { settled, contested: null }
  const isReach = settled.kind === 'obtained' && settled.effect.kind === 'minted_credential_reach'
  if (settled.kind === 'obtained' && settled.effect.kind !== 'state_delta' && !isReach)
    return { settled, contested: null }

  const record = run.record()
  if (settled.kind === 'obtained' && !isReach) {
    const row = record.rows.find(r => r.id === probe.exchangeId)
    if (
      row === undefined ||
      row.forkId === null ||
      !sameUniverse(stateUniverseOf(probe), rowStateUniverseOf(row.forkId))
    )
      return { settled, contested: null }
  }

  const input = { snapshot, probe, record }
  const gain = isReach ? null : authorityGainEffectOf(input)
  const contested: ContestedGain =
    run.pollution === 'set_aside' ? { kind: 'uncontested' } : contestedGainOf(input)
  if (
    gain !== null &&
    !isUndercut(gain, contested) &&
    !isOutranked(snapshot, settled, probe, gain)
  ) {
    const effect = { ...gain, probeExchangeId: gain.causeExchangeId }
    return { settled: { kind: 'obtained', effect, bearing: settled.bearing }, contested: null }
  }
  if ((settled.kind !== 'source_only' && !isReach) || contested.kind === 'uncontested')
    return { settled, contested: null }
  return { settled, contested: flipPollution(contested.flip, contested.otherWrites) }
}
