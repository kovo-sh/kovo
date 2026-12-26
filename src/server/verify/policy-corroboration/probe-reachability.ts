/**
 * How far a recorded probe got, read off its wire status alone. A sink claim (an outbound callback, an injected command)
 * rests on what the sink did, not on the answer: a handler that calls it and then fails answers `500` / `502`, or
 * redirects. An access-control claim rests on the answer itself, so only a served or a committed probe carries one.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { authDenialOf, foldOutcome } from '../../protocol/wire-outcome.ts'
import type { KisFact } from '../replay/kernel-input-snapshot.ts'
import { outcomeExchangeOf } from './wire-facts.ts'

export type ProbeReachability =
  | { readonly kind: 'served_2xx' }
  /** A redirect the caller proved to be a landed write (`lead-admission.ts#isLivePrgProbe`). */
  | { readonly kind: 'committed_prg' }
  /** The handler may have run: a validation refusal, a server error or a redirect that is no login bounce. */
  | { readonly kind: 'sink_reached_non_2xx' }
  | {
      readonly kind: 'unreached'
      readonly reason: 'auth_denial' | 'not_found_or_method' | 'throttled'
    }

/** What the status says by itself: whether a redirect committed a write is no fact of the status. */
export function wireReachabilityOf(
  probe: KisFact,
): Exclude<ProbeReachability, { readonly kind: 'committed_prg' }> {
  const outcome = foldOutcome(outcomeExchangeOf(probe), { envelope: false })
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
    case 'sink_reached_non_2xx':
      return !isAccessControl
    case 'unreached':
      return false
    default:
      return assertNever(reached, 'ProbeReachability')
  }
}
