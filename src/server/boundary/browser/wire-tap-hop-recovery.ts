/**
 * A round page's broker send under the same origin recovery as the round's `user.fetch` (`origin-outage-recovery.ts`):
 * a refusal that wrote nothing (an open origin breaker, a restarting target's connect refusal) is waited out and sent
 * again, instead of failing the page's whole navigation on one transient outage. A page outside any round (a boot
 * crawl) sends once: it has no round signal, and a dead origin must not stall it. So does a hop the page loads from
 * another origin that never answered (a dead asset host): nothing shows it is restarting, and waiting for it would hold
 * the page's `load` event until the navigation times out.
 */
import type { HostRuntime } from '../../core/fx/host-runtime.ts'
import type {
  HopCustody,
  RuntimeForkDial,
  RuntimeHopRound,
} from '../../core/ports/kovo-scan-runtime-http.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { normalizeRunKey } from '../transport/broker-types.ts'
import type { TappedNavigation } from './browser-session-hydration.ts'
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
  /** The lab copy the page's hop dials (`null`: the live target). */
  readonly forkDial: RuntimeForkDial | null
  readonly pageOrigin: string
  readonly navigation: TappedNavigation
  readonly hasOriginAnswered: (origin: string) => boolean
  readonly method: string
  readonly admission: { readonly hopCustody: HopCustody; readonly round: RuntimeHopRound }
  /** Ends a wait: the page closed, or its round or visit ended. */
  readonly signal: AbortSignal
  /** Called once per wait, with the failure being waited out. */
  readonly onWait: (err: unknown) => void
}

/** The page cannot load without this hop's origin, or the origin was up before: its outage is worth waiting out. */
function worthWaitingFor(hop: RecoverablePageHop): boolean {
  switch (hop.navigation.kind) {
    case 'top_level_document':
      return true
    case 'not_top_level_document':
      return hop.origin === hop.pageOrigin || hop.hasOriginAnswered(hop.origin)
    default:
      return assertNever(hop.navigation, 'TappedNavigation')
  }
}

export function sendPageHop<T>(hop: RecoverablePageHop, send: () => Promise<T>): Promise<T> {
  const { method, signal, onWait } = hop
  const { hopCustody, round } = hop.admission
  switch (round.kind) {
    case 'no_round':
      return send()
    case 'round': {
      const sendHop = resendingExploreReset(send, { method, hopCustody }, signal, () => undefined)
      if (!worthWaitingFor(hop)) return sendHop()
      const policyOf = resolveOriginRecoveryPolicies(normalizeRunKey(hop.runId), hop.runtime())
      const args = [sendHop, resendScopeOf(false), signal, policyOf(hop), onWait] as const
      // The broker throws what it refuses, so a hop that settled was asked.
      return sendThroughOriginRecovery(...args, () => null)
    }
    default:
      return assertNever(round, 'RuntimeHopRound')
  }
}
