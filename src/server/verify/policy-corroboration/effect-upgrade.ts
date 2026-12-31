import type { KernelInputSnapshotV1, KisFact } from '../replay/kernel-input-snapshot.ts'
import { authorityGainEffectOf, contestedGainOf } from './authority-gain.ts'
import { credentialTakeoverEffectOf } from './credential-takeover-effect.ts'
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

/** Attribute an authority gain to a served-only write or refine a same-fork state delta. */
export function withAuthorityGain(
  snapshot: KernelInputSnapshotV1,
  settled: ObtainedSettlement,
  probe: KisFact | undefined,
  run: RunAuthority,
): { readonly settled: ObtainedSettlement; readonly contested: PollutionFact | null } {
  if (probe === undefined || settled.kind === 'refused') return { settled, contested: null }
  if (settled.kind === 'source_only' && settled.witness.kind !== 'served_only')
    return { settled, contested: null }
  if (settled.kind === 'obtained' && settled.effect.kind !== 'state_delta')
    return { settled, contested: null }

  const record = run.record()
  if (settled.kind === 'obtained') {
    const row = record.rows.find(r => r.id === probe.exchangeId)
    if (
      row === undefined ||
      row.forkId === null ||
      !sameUniverse(stateUniverseOf(probe), rowStateUniverseOf(row.forkId))
    )
      return { settled, contested: null }
  }

  const input = { snapshot, probe, record }
  const gain = authorityGainEffectOf(input)
  if (gain !== null) {
    const effect = { ...gain, probeExchangeId: gain.causeExchangeId }
    return { settled: { kind: 'obtained', effect, bearing: settled.bearing }, contested: null }
  }
  if (settled.kind !== 'source_only' || run.pollution === 'set_aside')
    return { settled, contested: null }
  const flip = contestedGainOf(input)
  if (flip === null) return { settled, contested: null }
  const others = flip.writesBetween.filter(id => id !== probe.exchangeId)
  return { settled, contested: flipPollution(flip, others) }
}
