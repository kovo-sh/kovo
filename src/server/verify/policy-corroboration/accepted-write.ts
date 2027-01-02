/**
 * The weakest live effect of an access-control claim on state: a write the application answered with a `2xx`, where nothing
 * recorded says whether it changed anything. It is no proof of a change and never reads as one: the reviewer is told so, and
 * settles from the handler's source whether the write was authorised and could have landed.
 *
 * Asked last, of a bare `served_only` answer alone: every refusal, every sensor no-op and every stronger effect stands. A read,
 * a redirect, and a `2xx` whose own envelope states a refusal or an error are no accepted write.
 */
import { assertNever } from '../../../shared/run-status.ts'
import type { AcceptedWriteWitness } from '../../core/ports/sealed-effect-witness.ts'
import { isServedOk } from '../coding-prove/support/wire-reading.ts'
import type { KisFact } from '../replay/kernel-input-snapshot.ts'
import type {
  ClaimAxes,
  LiveEffectWitness,
  ObtainedSettlement,
  ThinWireSettlement,
} from './thin-wire-effect.ts'
import { decodedRequestOf, outcomeExchangeOf } from './wire-facts.ts'

/** The accepted write behind a bare answer; `null`: the settlement says more, or the probe is no such write. */
export function acceptedWriteOf(
  settled: ObtainedSettlement,
  probe: KisFact,
  { scope, plane }: ClaimAxes,
): AcceptedWriteWitness | null {
  if (scope !== 'access_control' || plane !== 'state') return null
  if (settled.kind !== 'source_only' || settled.witness.kind !== 'served_only') return null
  if (decodedRequestOf(probe).isReadOperation || !isServedOk(outcomeExchangeOf(probe))) return null
  return { kind: 'accepted_write', probeExchangeId: probe.exchangeId, status: probe.status }
}

export function withAcceptedWrite(
  settled: ObtainedSettlement,
  probe: KisFact | undefined,
  axes: ClaimAxes,
): ObtainedSettlement {
  if (probe === undefined || settled.kind !== 'source_only') return settled
  const effect = acceptedWriteOf(settled, probe, axes)
  return effect === null ? settled : { kind: 'obtained', effect, bearing: settled.bearing }
}

/** Whether recorded evidence shows what the effect did, or only that the application accepted the write. */
export function isWitnessedEffect({ kind }: Pick<LiveEffectWitness, 'kind'>): boolean {
  switch (kind) {
    case 'accepted_write':
      return false
    case 'disclosure':
    case 'state_delta':
    case 'authority_gain':
    case 'credential_takeover':
    case 'minted_credential_reach':
    case 'stored_sink_execution':
    case 'cross_site_redirect_open':
      return true
    default:
      return assertNever(kind, 'LiveEffectWitness')
  }
}

/**
 * The settlement as the prover of the round reads it: an accepted write still lacks its effect on the wire, so the round is
 * asked for the readback that would show it, however the review later argues the write from source.
 */
export const unprovedAsServedOnly = (wire: ThinWireSettlement): ThinWireSettlement =>
  wire.kind === 'live_effect' && wire.effect.kind === 'accepted_write'
    ? {
        kind: 'source_only',
        witness: {
          ...{ kind: 'served_only', status: wire.effect.status },
          probeExchangeId: wire.effect.probeExchangeId,
        },
        bearing: wire.bearing,
      }
    : wire
