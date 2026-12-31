/**
 * How far a recorded probe got, read off its answer and any attested deletion. A sink claim (an outbound callback, an injected command)
 * rests on what the sink did, not on the answer: a handler that calls it and then fails answers `500` / `502`, or
 * redirects. An access-control claim needs a served answer or evidence that the probe changed state.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { carriesBrokerCutMark } from '../../core/http/stream-horizon.ts'
import { authDenialOf, foldOutcome } from '../../protocol/wire-outcome.ts'
import type { KernelInputSnapshotV1, KisFact } from '../replay/kernel-input-snapshot.ts'
import { configRankOrderOf } from '../replay/kis-config-roles.ts'
import { counterpartyDeletionOf } from './counterparty-deletion.ts'
import { comparableReadWith, stateUniverseOf } from './fork-universe-scope.ts'
import { sharesAccount } from './shared-account.ts'
import {
  dominatesOnWire,
  isAnonymousKisFact,
  isRefusedProbe,
  outcomeExchangeOf,
} from './wire-facts.ts'

export type ProbeReachability =
  | { readonly kind: 'served_2xx' }
  /** A redirect the caller proved to be a landed write (`lead-admission.ts#isLivePrgProbe`). */
  | { readonly kind: 'committed_prg' }
  | { readonly kind: 'attested_deletion' }
  /** The handler may have run: a validation refusal, a server error or a redirect that is no login bounce. */
  | { readonly kind: 'sink_reached_non_2xx' }
  | {
      readonly kind: 'unreached'
      readonly reason: 'auth_denial' | 'not_found_or_method' | 'throttled'
    }

/** A deletion read back under a distinct principal the prober does not outrank. */
export function attestedDeletionOf(snapshot: KernelInputSnapshotV1, probe: KisFact) {
  const actor = probe.actorPersona
  if (
    actor === null ||
    isAnonymousKisFact(snapshot, probe) ||
    stateUniverseOf(probe).kind === 'unattested' ||
    probe.sessionDoubt === true ||
    probe.evidenceInvalid !== undefined
  )
    return null
  return counterpartyDeletionOf(snapshot, probe, (before, after) => {
    const reader = before.actorPersona
    return (
      reader !== null &&
      before.sessionDoubt !== true &&
      after.sessionDoubt !== true &&
      before.evidenceInvalid === undefined &&
      after.evidenceInvalid === undefined &&
      !isRefusedProbe(before) &&
      !carriesBrokerCutMark(after.responseHeaders) &&
      !sharesAccount(snapshot, actor, reader) &&
      (probe.credentialFingerprint == null ||
        probe.credentialFingerprint !== before.credentialFingerprint) &&
      before.credentialFingerprint === after.credentialFingerprint &&
      configRankOrderOf(snapshot, probe, before) !== 'above' &&
      !dominatesOnWire(
        { ...snapshot, facts: snapshot.facts.filter(f => comparableReadWith(probe, f)) },
        actor,
        before,
      )
    )
  })
}

/** The answer alone unless the capsule attests that the probe deleted a counterparty's object. */
export function wireReachabilityOf(
  probe: KisFact,
  snapshot?: KernelInputSnapshotV1,
): Exclude<ProbeReachability, { readonly kind: 'committed_prg' }> {
  const outcome = foldOutcome(outcomeExchangeOf(probe), { envelope: false })
  if (
    outcome.kind !== 'ok' &&
    snapshot !== undefined &&
    attestedDeletionOf(snapshot, probe) !== null
  )
    return { kind: 'attested_deletion' }
  if (authDenialOf(outcome).kind === 'denied') return { kind: 'unreached', reason: 'auth_denial' }
  switch (outcome.kind) {
    case 'ok':
      return { kind: 'served_2xx' }
    case 'unauthenticated':
    case 'forbidden':
      return { kind: 'unreached', reason: 'auth_denial' }
    case 'throttled':
      return { kind: 'unreached', reason: 'throttled' }
    case 'not_found':
    // `405`, `415` and every other status with no exact reading: nothing says that a handler ran (fail closed).
    case 'ambiguous':
      return { kind: 'unreached', reason: 'not_found_or_method' }
    case 'refused':
    case 'redirect':
    case 'error':
      return { kind: 'sink_reached_non_2xx' }
    default:
      return assertNever(outcome, 'TypedOutcome')
  }
}

/** Whether a probe that got this far can carry a lead of the claim. */
export function reachesClaim(reached: ProbeReachability, isAccessControl: boolean): boolean {
  switch (reached.kind) {
    case 'served_2xx':
    case 'committed_prg':
      return true
    case 'attested_deletion':
      return isAccessControl
    case 'sink_reached_non_2xx':
      return !isAccessControl
    case 'unreached':
      return false
    default:
      return assertNever(reached, 'ProbeReachability')
  }
}
