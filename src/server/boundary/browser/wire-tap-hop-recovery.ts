/**
 * A round page's broker send under the same origin recovery as the round's `user.fetch` (`origin-outage-recovery.ts`):
 * a refusal that wrote nothing (an open origin breaker, a restarting target's connect refusal) is waited out and sent
 * again, instead of failing the page's whole navigation on one transient outage. A page outside any round (a boot
 * crawl) sends once: it has no round signal, and a dead origin must not stall it.
 */
import type { HostRuntime } from '../../core/fx/host-runtime.ts'
import type { HopCustody, RuntimeHopRound } from '../../core/ports/kovo-scan-runtime-http.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { normalizeRunKey } from '../transport/broker-types.ts'
import {
  resendingExploreReset,
  resendScopeOf,
  resolveOriginRecoveryPolicies,
  sendThroughOriginRecovery,
} from '../transport/origin-outage-recovery.ts'

interface RecoverablePageHop {
  readonly runtime: () => HostRuntime
  readonly runId: string | null | undefined
  readonly origin: string
  readonly method: string
  readonly followRedirects: boolean
  readonly admission: { readonly hopCustody: HopCustody; readonly round: RuntimeHopRound }
  /** Ends a wait: the page closed, or its round or visit ended. */
  readonly signal: AbortSignal
  /** Called once per wait, with the failure being waited out. */
  readonly onWait: (err: unknown) => void
}

export function sendPageHop<T>(hop: RecoverablePageHop, send: () => Promise<T>): Promise<T> {
  const { method, signal, onWait } = hop
  const { hopCustody, round } = hop.admission
  switch (round.kind) {
    case 'no_round':
      return send()
    case 'round': {
      const policyOf = resolveOriginRecoveryPolicies(normalizeRunKey(hop.runId), hop.runtime())
      return sendThroughOriginRecovery(
        resendingExploreReset(send, { method, hopCustody }, signal, () => undefined),
        resendScopeOf(hop.followRedirects),
        signal,
        policyOf(hop.origin),
        onWait,
      )
    }
    default:
      return assertNever(round, 'RuntimeHopRound')
  }
}
