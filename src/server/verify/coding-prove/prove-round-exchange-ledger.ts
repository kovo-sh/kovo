/**
 * The round exchange ledger (`layer: verify`): the one commit every channel that records into a round goes through
 * ({@link RoundExchangeCommit}), and its jar-rotation listeners. Nothing here sends.
 */
import { assertNever } from '../../run-status.ts'
import { personaInfoOf, type ProveHostCore } from './prove-host-core.ts'
import {
  HostHop,
  withHostHop,
  type HostHopSpan,
  type KeptRequestText,
  type WriteAcceptance,
} from './prove-host-hop.ts'
import { recordHostOrder } from './prove-host-order.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from './prove-rejection-diagnostics.ts'
import type { KeptPageRequest } from './prove-mint-scrub.ts'
import { hostMintedExchangeId, type RoundState } from './prove-round-state.ts'
import {
  attributeCanaryMints,
  type OwnerSendSettlement,
} from './support/prove-exchange-custody-leaves.ts'

/** BH83 host order: handed to the transport / response landed (ticks of the round's one host order ledger). */
interface HostStamped {
  readonly sentOrder: number
  readonly doneOrder: number
}

/** Every commit through {@link commitRoundExchange}, whatever its channel. */
const HOST_HOP_COMMITTED = 'coding_prove.host_hop.committed'

/** A hop a script persona sent: the canary handles it carried are owner-attributed once the target accepted it. */
interface PersonaSent {
  readonly persona: string
  readonly usedHandles: ReadonlySet<string>
  readonly roleTag: string | null
}

/**
 * One hop as {@link commitRoundExchange} commits it, by recording channel:
 *  - `http` / `page`: a `kovo.http` hop / a round-bound live page hop, under the run recorder's exchange id (host fact
 *    log), else one minted from the round's `seq`. Only these rotate the round jar;
 *  - `ws`: a `kovo.ws` conversation, under the id minted before its send, with how it settled ({@link WriteAcceptance}), or
 *    one client frame of a page's own socket, which never settles;
 *  - `handshake`: a host sign-in hop, stamped but never canary-attributed;
 *  - `unanswered`: a host read whose send failed, so the target answered nothing it could be credited with;
 *  - `cdp_observed`: Chromium's own hop, which the host never dispatched: no host order stamp, no attribution.
 */
export type RoundExchangeCommit = {
  readonly build: (stamp: {
    readonly exchangeId: string
    readonly seq: number
  }) => RecordedRoundExchange
} & (
  | (HostStamped &
      PersonaSent & {
        readonly recorderExchangeId: string | null
        readonly status: number
      } & (
        | { readonly channel: 'http' }
        | (Pick<KeptPageRequest, 'keptText'> & { readonly channel: 'page' })
      ))
  | (HostStamped &
      PersonaSent & {
        readonly channel: 'ws'
        readonly exchangeId: string
        readonly acceptance: Exclude<WriteAcceptance, { readonly kind: 'http' }>
      })
  | (HostStamped & { readonly channel: 'handshake' | 'unanswered' })
  | (Pick<KeptPageRequest, 'keptText'> & { readonly channel: 'cdp_observed' })
)

/** Subscribe to every committed round exchange whose response rotated a jar (`Set-Cookie`); returns unsubscribe. */
export function onRoundJarRotated(
  state: RoundState,
  listener: (origin: string) => void,
): () => void {
  state.jarRotationListeners.add(listener)
  return () => void state.jarRotationListeners.delete(listener)
}

/** The exchange id of one commit: the one its channel already holds, else minted from the round's `seq`. */
function commitIdOf(
  core: ProveHostCore,
  state: RoundState,
  c: RoundExchangeCommit,
  seq: number,
): string {
  switch (c.channel) {
    case 'http':
    case 'page':
      return c.recorderExchangeId ?? hostMintedExchangeId(core.runId, state, `x${seq}`)
    case 'ws':
      return c.exchangeId
    case 'handshake':
      return hostMintedExchangeId(core.runId, state, `hs${seq}`)
    case 'unanswered':
    case 'cdp_observed':
      return hostMintedExchangeId(core.runId, state, `x${seq}`)
    default:
      return assertNever(c, 'RoundExchangeCommit')
  }
}

/** Owner-attribute the canaries a persona hop carried, unless its conversation was refused or never settled. */
function attributeSentCanaries(
  core: ProveHostCore,
  state: RoundState,
  c: PersonaSent,
  acceptance: WriteAcceptance,
  exchangeId: string,
  seq: number,
): void {
  const attribute = (settled: OwnerSendSettlement): void =>
    attributeCanaryMints(state.canaries, c.usedHandles, {
      ...personaInfoOf(core, c.persona),
      persona: c.persona,
      exchangeId,
      seq,
      settled,
      ...(c.roleTag !== null ? { roleTag: c.roleTag } : {}),
    })
  switch (acceptance.kind) {
    case 'http':
    case 'ws_conversation':
      return attribute(acceptance)
    case 'ws_refused':
    case 'ws_unsettled':
      if (c.usedHandles.size > 0)
        core.onCounter?.(`coding_prove.ws.canary_unattributed.${acceptance.kind}`)
      return
    default:
      return assertNever(acceptance, 'WriteAcceptance')
  }
}

/** The host order ticks of one commit: Chromium's own hop has none, and is never given one. */
const hopSpanOf = (c: RoundExchangeCommit): HostHopSpan =>
  c.channel === 'cdp_observed'
    ? { kind: 'unstamped', reason: 'cdp_observed' }
    : { kind: 'stamped', sentOrder: c.sentOrder, doneOrder: c.doneOrder }

/** How a commit kept its request text: a page's recorder says it, a sign-in's is always masked. */
function keptTextOf(c: RoundExchangeCommit): KeptRequestText {
  switch (c.channel) {
    case 'http':
    case 'ws':
    case 'unanswered':
      return 'can_be_sent'
    case 'page':
    case 'cdp_observed':
      return c.keptText
    case 'handshake':
      return 'credentials_masked'
    default:
      return assertNever(c, 'RoundExchangeCommit')
  }
}

/**
 * THE round exchange ledger commit of every channel that records into a round: one `seq`, one exchange id, canary
 * attribution, the hop's host plane (`HostHop`) and its host order, the ledger append, then jar-rotation listeners (a round-bound page re-mirrors the round jar
 * the hop rotated).
 */
export function commitRoundExchange(
  core: ProveHostCore,
  state: RoundState,
  c: RoundExchangeCommit,
): RecordedRoundExchange {
  const seq = ++state.seq
  const exchangeId = commitIdOf(core, state, c, seq)
  const hop = new HostHop(hopSpanOf(c), keptTextOf(c))
  if (c.channel === 'http' || c.channel === 'page' || c.channel === 'ws') {
    const acceptance: WriteAcceptance =
      c.channel === 'ws' ? c.acceptance : { kind: 'http', status: c.status }
    hop.stampAcceptance(acceptance)
    attributeSentCanaries(core, state, c, acceptance, exchangeId, seq)
  }
  const { span } = hop
  const recorded = withHostHop(c.build({ exchangeId, seq }), hop)
  if (span.kind === 'stamped') recordHostOrder(state, exchangeId, span.sentOrder, span.doneOrder)
  state.choreography.transcript.append(state, recorded)
  core.onCounter?.(HOST_HOP_COMMITTED)
  if (c.channel !== 'http' && c.channel !== 'page') return recorded
  const rotated = Object.keys(recorded.responseHeaders).some(k => k.toLowerCase() === 'set-cookie')
  if (rotated) for (const listener of [...state.jarRotationListeners]) listener(recorded.origin)
  return recorded
}
