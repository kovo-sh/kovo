/**
 * What one decoded reply served, as the corroboration layer asks it. The protocol decode flattens "the host stopped
 * reading" (`host_ceiling`) into `hasSubstantiveData: false`, which reads like a refusal that carried no data; here an
 * unread reply is its own arm, so no reader can take the host's limit for the target's answer. Pure: zero I/O.
 */
import { assertNever } from '../../../shared/run-status.ts'
import type {
  DecodedResponse,
  HostCeilingFacts,
  TargetOutcome,
} from '../../protocol/operation-types.ts'

export type ReplyServing =
  /** A success, or data beside an error. */
  | { readonly kind: 'served' }
  /** The target stated a refusal or an error, with no data beside it. */
  | { readonly kind: 'data_free'; readonly outcome: Exclude<TargetOutcome, 'ok'> }
  /** The host stopped at its own ceiling: neither a refusal (no credit) nor proof that nothing was served (veto stands). */
  | { readonly kind: 'unread'; readonly ceiling: HostCeilingFacts['ceiling'] }

export function replyServingOf(d: DecodedResponse): ReplyServing {
  switch (d.outcome) {
    case 'ok':
      return { kind: 'served' }
    case 'host_ceiling':
      return { kind: 'unread', ceiling: d.ceiling }
    case 'denied':
    case 'not_found':
    case 'invalid':
    case 'error':
      return d.hasSubstantiveData ? { kind: 'served' } : { kind: 'data_free', outcome: d.outcome }
    default:
      return assertNever(d, 'DecodedResponse')
  }
}
