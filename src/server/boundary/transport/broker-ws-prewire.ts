/**
 * Pre-dial admission of one brokered WebSocket conversation (`layer: boundary`): the persona custody vetoes every HTTP
 * hop passes (`PersonaAuthCustody.preWireDenial`), then the run's live egress judge over the upgrade and EVERY planned
 * client message. All of it runs before the origin quiesce barrier, so a refused conversation dials nothing. Each frame is
 * judged once more as the live session sends it ({@link admitWsFrame}): a message the plan never named passes too.
 *
 * A conversation whose planned messages are all proven read-only (an upgrade that sends none included) is a `GET` to the
 * custody vetoes; any other one is a write to the path it opened on.
 */
import { egressUniverseOf } from '../../core/ids/exchange-universe.ts'
import { requireCanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import type {
  AdmittedHop,
  EgressDialTarget,
  EgressForwardJudge,
} from '../../core/ports/egress-judge.ts'
import type { RuntimeForkDial } from '../../core/ports/kovo-scan-runtime-http.ts'
import {
  assuredSubprotocolOf,
  isProvenReadOnlyClientMessage,
  type WsClientMessage,
  type WsSocketProtocol,
} from '../../protocol/ws-client-message-proof.ts'
import { BrokerDenied, routeCircuitKey, routeScopeForHop } from './broker-types.ts'
import { type EgressRefusal, egressRefusalReasonCode } from './live-egress-judge.ts'
import type { PersonaAuthCustody } from './persona-auth-custody.ts'
import type { PersonaLane } from './persona-round-lease.ts'

/**
 * Whose conversation the broker sends, stamped by the host send seam and never by a script. `grant`: a send outside any
 * agent run and round, whose run, if any, is the one its grant's scope policy names (a retest names its run and round).
 */
export type BrokerWsCustody =
  | {
      readonly kind: 'run'
      readonly runId: string
      /** The assignment the round's HTTP hops present, which keys the session jar they share (`null`: none). */
      readonly assignmentId: string | null
      /** The proof round the conversation belongs to (`null`: none). */
      readonly roundId: string | null
      readonly lane: PersonaLane | null
      readonly allowSessionDestructive: boolean
      /** The lab fork the upgrade dials (`null`: the canonical target). */
      readonly forkDial: RuntimeForkDial | null
    }
  | { readonly kind: 'grant' }

type RunWsCustody = Omit<
  Extract<BrokerWsCustody, { readonly kind: 'run' }>,
  'kind' | 'runId' | 'assignmentId'
>

const GRANT_CUSTODY: RunWsCustody = Object.freeze({
  roundId: null,
  lane: null,
  allowSessionDestructive: false,
  forkDial: null,
})

/** The round-level stamps of a conversation; a `grant` one has none. */
export const wsRoundCustodyOf = (custody: BrokerWsCustody): RunWsCustody =>
  custody.kind === 'run' ? custody : GRANT_CUSTODY

interface BrokerWsHop {
  readonly runKey: string
  readonly personaHandle: string | null
  /** The upgrade rides a login of its own round, never the shared persona session. */
  readonly isolated: boolean
  readonly custody: RunWsCustody
  readonly url: URL
  readonly dial: EgressDialTarget
  /** The `Sec-WebSocket-Protocol` values the upgrade offers. */
  readonly offeredSubprotocols: readonly string[]
  /** Every client message the conversation plans to send. */
  readonly planned: readonly WsClientMessage[]
  /** A host hook may send further messages no plan names, so the conversation is never read-only. */
  readonly interactive: boolean
  readonly now: number
}

/** The conversation's dial ticket (its upgrade's), or a pre-dial refusal: the message and the broker's `reasonCode`. */
type WsHopAdmission =
  | { readonly kind: 'admitted'; readonly ticket: AdmittedHop }
  | ({ readonly kind: 'refused' } & WsHopRefusal)

interface WsHopRefusal {
  readonly message: string
  readonly code: string
}

const refusalOf = (refusal: EgressRefusal): WsHopAdmission => ({
  kind: 'refused',
  message: refusal.message,
  code: egressRefusalReasonCode(refusal),
})

/** Whether the conversation may be dialed. */
export async function admitBrokerWsHop(
  custody: Pick<PersonaAuthCustody, 'preWireDenial'>,
  judge: EgressForwardJudge,
  hop: BrokerWsHop,
  signal: AbortSignal,
): Promise<WsHopAdmission> {
  const { url, dial } = hop
  // Nothing is negotiated yet: the plan is read by its own offer, each frame again by the answer.
  const negotiatedSubprotocol = assuredSubprotocolOf(hop.offeredSubprotocols)
  const socket = { upgradeUrl: url, negotiatedSubprotocol }
  const readOnly =
    !hop.interactive && hop.planned.every(m => isProvenReadOnlyClientMessage({ ...m, ...socket }))
  const method = readOnly ? 'GET' : 'WS'
  const denied = custody.preWireDenial(
    {
      runKey: hop.runKey,
      handle: hop.personaHandle,
      universe: egressUniverseOf(dial.kind === 'fork' ? dial : null),
      lane: hop.custody.lane,
      isolated: hop.isolated,
      method,
      origin: url.origin,
      template: routeCircuitKey(
        requireCanonicalOrigin(url.origin),
        routeScopeForHop(method, url.pathname, {}),
      ),
      pathname: url.pathname,
    },
    { allowSessionDestructive: hop.custody.allowSessionDestructive },
    hop.now,
  )
  if (denied !== null) return { kind: 'refused', ...denied }
  const upgrade = await judge.judge(
    { kind: 'ws_upgrade', plane: 'script_ws', url, dial, frameInterception: 'broker_probe' },
    signal,
  )
  if (upgrade.kind !== 'admit') return refusalOf(upgrade)
  for (const { opcode, payload } of hop.planned) {
    const verdict = await judge.judge(
      { kind: 'ws_c2s_frame', plane: 'script_ws', ...socket, dial, opcode, payload },
      signal,
    )
    if (verdict.kind !== 'admit') return refusalOf(verdict)
  }
  return { kind: 'admitted', ticket: upgrade.ticket }
}

/** Rejects, with the frame unsent, when the live session may not send it. */
export async function admitWsFrame(
  judge: EgressForwardJudge,
  hop: Pick<BrokerWsHop, 'url' | 'dial'> & Pick<WsSocketProtocol, 'negotiatedSubprotocol'>,
  { opcode, payload }: WsClientMessage,
  signal: AbortSignal,
): Promise<void> {
  const verdict = await judge.judge(
    {
      kind: 'ws_c2s_frame',
      plane: 'broker_ws_session',
      upgradeUrl: hop.url,
      negotiatedSubprotocol: hop.negotiatedSubprotocol,
      dial: hop.dial,
      opcode,
      payload,
    },
    signal,
  )
  if (verdict.kind !== 'admit')
    throw new BrokerDenied(verdict.message, egressRefusalReasonCode(verdict))
}
