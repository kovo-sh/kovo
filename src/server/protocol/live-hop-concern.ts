/**
 * What makes a hop unfit for a forkable live target, and what its script is told (`layer: protocol`, pure): the ONE
 * reading every live-target guard applies. The broker's run judge (`boundary/transport/live-egress-judge.ts`) asks it of
 * every broker hop; the prove host's pre-wire seal (`verify/coding-prove/prove-live-principal-seal.ts`) asks it of the
 * page, cross-site and tunnel hops before they are dialed. Neither keeps its own rules or refusal copy.
 *
 * A state-changing request whose path names a shared persona's wire-attested own principal, a WebSocket message nothing
 * proves read-only (it need not name its subject: the socket's session is one), and an upgrade or tunnel whose client
 * bytes no host reads are each unfit. Whether the target can fork, and which writes a round may revert, the caller reads.
 */
import type { EgressHop, EgressPlane, EgressRefusalCode } from '../core/ports/egress-judge.ts'
import { isReplaySafeReadMethod } from '../core/http/method-semantics.ts'
import { assertNever } from '../../shared/run-status.ts'
import { isProvenReadOnlyClientMessage } from './ws-client-message-proof.ts'

/** What a hop does that a forkable live target may not take. */
export type LiveHopConcern = Exclude<
  EgressRefusalCode,
  'forkability_unsettled' | 'read_only_write_refused' | 'fork_escape'
>

type DistributiveOmit<T, K extends PropertyKey> = T extends unknown ? Omit<T, K> : never

/** A hop as the concern reads it: where it is dialed is the caller's to settle first. */
export type LiveHop = DistributiveOmit<EgressHop, 'dial'>

const FORK_ADVICE =
  'It was not sent. Wrap the whole script (setup, probe, revert) in kovo.fork, or aim it at an account this round created.'
/** A cross-site page rides its round's own dial: on the live target of a forkable lab, no fork carries its pages. */
const CROSS_SITE_ADVICE =
  "It was not sent. Aim the page at a record or account this round created: no fork carries this target's pages."

const REFUSED: Readonly<Record<LiveHopConcern, string>> = {
  live_principal_write:
    'this write addresses the account of a persona every other round shares, on the live target, and this target can fork.',
  cross_site_principal_write:
    'this cross-site request changes the account of a persona every other round shares, on the live target.',
  ws_frame_shared_principal:
    'this WebSocket message goes to the live target, this target can fork, and the host cannot prove the message ' +
    'read-only: it may change an account every other round shares, even when it names none.',
  opaque_live_tunnel:
    'this tunnel goes to the live target, this target can fork, and the host cannot read what the tunnel writes.',
  untapped_page_ws:
    'this WebSocket goes to the live target, this target can fork, and the host cannot read its client messages.',
}

/** A cross-site page's plane: `kovo.fork` moves it nowhere its round does not already run. */
const isCrossSitePlane = (plane: EgressPlane): boolean =>
  plane === 'cross_site_http' || plane === 'cross_site_ws' || plane === 'cross_site_tunnel'

/** What makes `hop` unfit for a forkable live target (`null`: nothing does). */
export function liveHopConcern(
  hop: LiveHop,
  addressesShared: (path: string) => boolean,
): LiveHopConcern | null {
  switch (hop.kind) {
    case 'http_request':
      if (isReplaySafeReadMethod(hop.method) || !addressesShared(hop.url.pathname)) return null
      return isCrossSitePlane(hop.plane) ? 'cross_site_principal_write' : 'live_principal_write'
    case 'ws_upgrade':
      return hop.frameInterception === 'untapped_opaque' ? 'untapped_page_ws' : null
    case 'ws_c2s_frame':
      return isProvenReadOnlyClientMessage(hop) ? null : 'ws_frame_shared_principal'
    case 'opaque_tunnel':
      return hop.wsPermit === null ? 'opaque_live_tunnel' : null
    default:
      return assertNever(hop, 'LiveHop')
  }
}

/** The refusal a hop on `plane` raising `concern` is told. */
export const liveHopRefusalMessage = (concern: LiveHopConcern, plane: EgressPlane): string =>
  `${REFUSED[concern]} ${liveHopAdvice(plane)}`

/** What a hop on `plane` refused on the live target may do instead. */
export const liveHopAdvice = (plane: EgressPlane): string =>
  isCrossSitePlane(plane) ? CROSS_SITE_ADVICE : FORK_ADVICE
