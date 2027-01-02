/**
 * Round custody over the run broker for the seam bridge's `kernel` port (split from `seam-kernel-port.ts`): the
 * lease-forwarding prove send, `kovo.ws` port, `kovo.browser` binding, round-end jar disposal and quiesce port.
 */
import type { CodingProveWsSend } from '../../verify/coding-prove/index.ts'
import type {
  ProveSessionEnd,
  ProveSessionEndingRoundPort,
} from '../../verify/coding-prove/prove-host-ports.ts'
import type {
  ProveBrowserBinding,
  ProveOriginQuiescePort,
  ProveWebsocketPort,
  QuiesceLeaseEnd,
} from '../../verify/coding-prove/prove-host-core.ts'
import type { V9ProveRoundBroker } from '../index.ts'
import type { HostRuntime } from '../../core/fx/host-runtime.ts'
import { assertNever } from '../../run-status.ts'
import { isErr } from '../../core/fx/result.ts'
import { noTurnText } from '../../boundary/transport/origin-quiesce-barrier.ts'
import type { BrowserQuiesceOf } from '../../boundary/browser/wire-tap.ts'
import { withBrowserQuiesce } from '../../boundary/browser/scoped-browser-grant.ts'
import type { ProveRedeemedTokenPort } from '../../verify/coding-prove/prove-redeemed-token-custody.ts'
import { roundSessionBrokerHandle } from '../../broker-session-isolation.ts'
import type { RequestBroker } from '../../boundary/transport/broker.ts'
import type { RedeemedForkScope } from '../../boundary/transport/broker-redeemed-tokens.ts'
import { roundEphemeralJarSessionKeys } from '../../boundary/transport/broker-jar-csrf-preflight.ts'
import {
  createRoundLeaseAttribution,
  roundHopAdmission,
  type RoundLeaseAttribution as RoundLeases,
  workerAssignmentIdOf,
} from './seam-worker-identity.ts'
import type { SeamKernelState, SeamProveSend } from './seam-kernel-port.ts'

/**
 * A proof round's broker custody: the lease-forwarding prove send, `kovo.ws` port and `kovo.browser` binding, the
 * round-end jar disposal, the quiesce port.
 */
export interface SeamRoundCustody {
  /** The run broker's runtime (its barrier's timebase); with no round broker there is no barrier: the run's own. */
  readonly runtime: HostRuntime
  readonly send: SeamProveSend
  readonly sendWebsocket: ProveWebsocketPort
  readonly browser: ProveBrowserBinding
  readonly endSession: ProveSessionEnd
  /** The run broker's session-ending shared-principal shield (`openSessionEndingRound`). */
  readonly sessionEndingRounds: ProveSessionEndingRoundPort
  /** redeemed-token registration on the run broker, scoped to the round's broker handle. */
  readonly redeemedTokens: ProveRedeemedTokenPort
  readonly originQuiesce: ProveOriginQuiescePort
  /** Bridge close: count the run barrier's distinct worker buckets (`broker.quiesce.distinct_worker_buckets`). */
  readonly reportQuiesceTelemetry: () => void
}

/** The seam's `kovo.ws` port: every conversation enters on its round admission ({@link roundHopAdmission}). */
function seamWebsocketPort(st: SeamKernelState, leases: RoundLeases | null): ProveWebsocketPort {
  const ws = st.seam.v9WebSocketTransport ?? null
  if (!ws) return { kind: 'unavailable', reason: 'seam_websocket_transport_absent' }
  const send: CodingProveWsSend = async (
    persona,
    req,
    quiesce,
    exchangeId,
    round,
    forkDial,
    caller,
  ) =>
    ws(
      persona,
      req,
      roundHopAdmission(quiesce, leases, 'kovo.ws'),
      exchangeId,
      round,
      forkDial,
      caller,
    )
  return { kind: 'bound', send }
}

/**
 * The seam's `kovo.browser` binding: each round opens the run's ONE broker-proxied `ScopedBrowser` on its own quiesce
 * admission and universe, so a page subrequest to an origin the round holds re-enters the round's lease ({@link roundHopAdmission})
 * instead of parking behind it until the visit aborts.
 */
function seamBrowserBinding(st: SeamKernelState, leases: RoundLeases | null): ProveBrowserBinding {
  const browser = st.seam.browser
  if (!browser) return { kind: 'unavailable', reason: 'seam_browser_absent' }
  const crossOriginRead = st.seam.v9CrossOriginRead ?? null
  return {
    kind: 'bound',
    forRound: (quiesceOf, universe) => {
      const admit: BrowserQuiesceOf = async origin => {
        // Every page hop carries its round's host stamps: its custody (a shared explore page write meets the recon
        // guard) and the round itself (the page's refusals latch with the round's, whichever jar the page rides).
        const quiesce = await quiesceOf(origin)
        return {
          ...roundHopAdmission(quiesce, leases, 'user.newPage'),
          hopCustody: quiesce.hopCustody,
          round: quiesce.round,
        }
      }
      return withBrowserQuiesce(browser, admit, universe)
    },
    // The CORS browser witness: the run browser's Mode 2 cross-site read, seeding only the read persona's own cookies.
    crossOriginRead: crossOriginRead
      ? { kind: 'bound', read: crossOriginRead }
      : { kind: 'unavailable', reason: 'seam_cross_origin_read_absent' },
    // `kovo.crossSite(routes?)`: the run browser's Mode 2 virtual cross-site origin opener.
    crossSite: st.seam.v9CrossSiteOrigin
      ? { kind: 'bound', open: st.seam.v9CrossSiteOrigin }
      : { kind: 'unavailable', reason: 'seam_cross_site_absent' },
  }
}

/**
 * Round custody over the run broker (`seam.v9ProveRoundBroker`). The prove host acquires each round's
 * `EXCLUSIVE_PROVE` lease per origin through `originQuiesce` (as the port's barrier worker); a hop carrying the round's
 * `leaseToken` forwards it as the broker hold, so the round never waits on itself. `endSession` releases the round's
 * session jar. Explore hops carry no token and hold nothing. A seam without the port is counted, never a silent hold.
 */
export function createSeamRoundCustody(
  st: SeamKernelState,
  proveSend: SeamProveSend,
): SeamRoundCustody {
  const port = st.seam.v9ProveRoundBroker ?? null
  if (!port) {
    st.bump('kernel.round_custody_unbound')
    return {
      runtime: st.seam.hostRuntime,
      send: proveSend,
      sendWebsocket: seamWebsocketPort(st, null),
      browser: seamBrowserBinding(st, null),
      endSession: () => st.bump('kernel.round_session_unreleased'),
      sessionEndingRounds: { kind: 'unavailable', reason: 'seam_prove_round_broker_absent' },
      redeemedTokens: { kind: 'unavailable', reason: 'seam_prove_round_broker_absent' },
      originQuiesce: { kind: 'unavailable', reason: 'seam_prove_round_broker_absent' },
      reportQuiesceTelemetry: () => undefined,
    }
  }
  const { workerId, broker } = port
  // C93 M1: each round lease opens under its caller's worker-scoped assignment; its hops re-enter it as that worker.
  const leases = createRoundLeaseAttribution(workerId, name => st.bump(name))
  const send: SeamProveSend = (persona, req, signal, custody) =>
    proveSend(
      persona,
      req,
      signal,
      custody,
      req.leaseToken !== undefined ? leases.holdOf(req.leaseToken) : undefined,
    )
  const originQuiesce: ProveOriginQuiescePort = {
    kind: 'bound',
    acquire: (origin, signal, hold, caller) =>
      leases.acquire(caller, assignmentId =>
        broker.acquireQuiesceHold({ runId: st.runId, assignmentId, origin }, signal, hold),
      ),
    snapshot: leaseToken => broker.snapshotQuiesceLease(st.runId, leaseToken),
    release: (leaseToken, end) => {
      leases.forget(leaseToken)
      const closed = closeRoundLease(broker, st.runId, leaseToken, end)
      // A torn-down run disposed its barrier (and the lease with it): reported here, counted by the prove host.
      if (isErr(closed))
        st.seam.storage.event(
          st.runId,
          'kernel.round_lease_release_failed',
          'Round lease not released',
          { error: noTurnText(closed.error) },
        )
      return closed
    },
    holdDeadline: leaseToken => broker.quiesceHoldDeadline(st.runId, leaseToken),
    renewHold: leaseToken => broker.renewQuiesceHold(st.runId, leaseToken),
    // The same mint `kovo.http` (live-egress) and `user.loginAs` (credential vault) key the round jar under.
    assignmentOf: caller => workerAssignmentIdOf(workerId, caller),
  }
  const endSession: ProveSessionEnd = session => {
    const jars = broker.releaseRoundSessionJar(st.runId, roundSessionBrokerHandle(session))
    st.bump('kernel.round_session_jars_released', jars)
    // C105 W0: the round's ephemeral anonymous control / closure jars die with it (never outlive its leases).
    for (const key of roundEphemeralJarSessionKeys(session)) {
      const n = broker.releaseRoundSessionJar(st.runId, roundSessionBrokerHandle(key))
      if (n > 0) st.bump('broker.control_jar_disposed', n)
    }
  }
  return {
    runtime: broker.runtime,
    send,
    sendWebsocket: seamWebsocketPort(st, leases),
    browser: seamBrowserBinding(st, leases),
    endSession,
    sessionEndingRounds: {
      kind: 'bound',
      open: sharedPersonas => broker.openSessionEndingRound(st.runId, sharedPersonas),
      addressesSharedPrincipal: (pathname, sharedPersonas) =>
        broker.addressesSharedPrincipal(st.runId, pathname, sharedPersonas),
      verifySessions: (session, leaseOn, signal) =>
        broker.verifyRoundSessions(st.runId, roundSessionBrokerHandle(session), leaseOn, signal),
    },
    redeemedTokens: redeemedTokenPort(broker, st.runId),
    originQuiesce,
    reportQuiesceTelemetry: () => {
      const { distinctWorkerBuckets } = broker.quiesceTelemetry(st.runId)
      st.bump('broker.quiesce.distinct_worker_buckets', distinctWorkerBuckets)
    },
  }
}

/** The run broker's redeemed-token registration and bearer binding, on each round's own broker handle. */
function redeemedTokenPort(
  broker: Pick<RequestBroker, 'registerRedeemedTokenDigests' | 'bindRedeemedBearer'>,
  runId: string,
): ProveRedeemedTokenPort {
  const scopeOf = (session: string, origin: string, forkScope: RedeemedForkScope) => ({
    ...{ runId, round: roundSessionBrokerHandle(session), forkScope, origin },
  })
  return {
    kind: 'bound',
    register: (session, origin, digests, forkScope) =>
      broker.registerRedeemedTokenDigests(scopeOf(session, origin, forkScope), digests),
    bindBearer: (session, origin, token, forkScope, scheme) =>
      broker.bindRedeemedBearer(scopeOf(session, origin, forkScope), token, scheme),
  }
}

/** Close one round lease at the broker: round end retires its in-flight hops as uncertain; a throttle yield never. */
function closeRoundLease(
  broker: V9ProveRoundBroker['broker'],
  runId: string,
  leaseToken: string,
  end: QuiesceLeaseEnd,
) {
  switch (end) {
    case 'round_end':
      return broker.releaseQuiesceLease(runId, leaseToken)
    case 'throttle_yield':
      return broker.yieldQuiesceLease(runId, leaseToken)
    default:
      return assertNever(end, 'QuiesceLeaseEnd')
  }
}
