/**
 * Stream negative controls (`layer: verify`): the anonymous control of a `kovo.ws` probe and of the async ticket
 * readbacks its conversation handed off.
 *
 * - **Operation-keyed dedup.** A script's earlier anonymous conversation stands in for the host replay only when it is
 *   the SAME conversation: same URL and the same ordered sequence of decoded client-to-server operations
 *   (`connection_init` + `subscribe`, join + push, ...), decided by the kernel's own observed-operation identity
 *   (`sameEntryOperation`), so an earlier anonymous `ping` on `/graphql` never suppresses the replay of
 *   `connection_init` + `subscribe` on `/graphql`, and an opaque (codec sentinel) conversation never binds. Neither does
 *   one whose upgrade nobody answered.
 * - **Ticket handoff readbacks.** A same-persona replay-safe read issued after the probe whose exact `pathAndQuery` the
 *   probe's server-to-client frames carried (and its client-to-server frames did not) is the conversation's async
 *   handoff readback: it gets its own anonymous negative control, so a ticket URL any caller can redeem reads as public.
 * - Credential bytes: the anonymous replay is sent as the anonymous principal; the egress's one recording primitive
 *   blanks every attested persona credential byte from anonymous frames (`sendRecordedWsConversation`).
 */
import { assertNever } from '../../run-status.ts'
import { sameEntryOperation } from '../../kernel/support/observed-operation.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { ANONYMOUS_PERSONA } from './persona-aliases.ts'
import { anonControlPlacedFor, type AnonControlPlan } from './choreography/control-arm-builders.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import type { RoundState } from './prove-round-state.ts'
import { WS_EXCHANGE_METHOD } from '../../core/http/request-method.ts'
import { sendWsAnonReplay } from './prove-ws-dispatch.ts'

/** The host's anonymous control of one recorded `kovo.http` hop (`ensureAnonControl` under the probe's plan). */
export type ReadbackAnonControl = (readback: RecordedProveExchange) => Promise<void>

/** The target answered `e`. An upgrade nobody answered is recorded with status 0: it shows nothing, so it is no control. */
export const isAnsweredExchange = (e: RecordedProveExchange): boolean => e.status !== 0

/**
 * The anonymous controls of a `kovo.ws` probe: its own conversation replayed anonymously unless an anonymous
 * conversation of the same ordered operations already sits on the plan's side of it, then one anonymous control per
 * ticket handoff readback of the conversation (post-probe plans only: a pre-probe gap is judged by the kernel).
 */
export async function ensureStreamAnonControls(
  core: ProveHostCore,
  state: RoundState,
  probe: RecordedProveExchange,
  plan: AnonControlPlan,
  readbackAnonControl: ReadbackAnonControl,
): Promise<void> {
  await ensureConversationAnonControl(core, state, probe, plan)
  if (plan.placement === 'before_probe') return
  for (const readback of ticketHandoffReadbacks(state.exchanges, probe)) {
    core.onCounter?.('coding_prove.anon_control.ws_ticket_readback')
    await readbackAnonControl(readback)
  }
}

async function ensureConversationAnonControl(
  core: ProveHostCore,
  state: RoundState,
  probe: RecordedProveExchange,
  plan: AnonControlPlan,
): Promise<void> {
  const anonConversations = state.exchanges.filter(
    e =>
      e.actorPersona === ANONYMOUS_PERSONA &&
      e.method === WS_EXCHANGE_METHOD &&
      isAnsweredExchange(e) &&
      anonControlPlacedFor(plan.placement, e.seq, probe.seq) &&
      e.pathAndQuery === probe.pathAndQuery,
  )
  const { transcript } = state.choreography
  const sameConversation = anonConversations.filter(e =>
    sameEntryOperation({ origin: e.origin, step: e }, { origin: probe.origin, step: probe }),
  )
  if (sameConversation.length > 0) {
    // A sibling candidate's control answers for this one under its own tag.
    transcript.adoptSent(state, sameConversation)
    return
  }
  if (plan.placement === 'before_probe') {
    core.onCounter?.('coding_prove.anon_control.pre_probe_missing')
    return
  }
  // The host's own replay IS the probe's conversation by construction (even when its operations are opaque and so
  // never bind by decode): one recorded replay per probe per round, never a second upgrade on a repeated settlement
  // call. Marked before the send so an overlapping call never doubles it; a failed send is unmarked and retried.
  const replayed = hostReplayedProbesOf(state)
  if (replayed.has(probe.exchangeId)) {
    transcript.adoptSent(state, anonConversations)
    return
  }
  replayed.add(probe.exchangeId)
  core.onCounter?.('coding_prove.anon_control.ws_same_op_replay')
  const outcome = await sendWsAnonReplay(core, state, probe, plan)
  switch (outcome.kind) {
    case 'recorded':
    case 'unplanned':
      return
    case 'failed':
      replayed.delete(probe.exchangeId)
      core.onCounter?.(`coding_prove.anon_control_failed.${outcome.cause}`)
      if (outcome.code !== null)
        core.onCounter?.(`coding_prove.anon_control_failed.code.${outcome.code}`)
      return
    default:
      return assertNever(outcome, 'WsAnonReplayOutcome')
  }
}

/** Each round's `kovo.ws` probes whose anonymous replay is in flight or settled (dropped with the round). */
const hostReplayedProbes = new WeakMap<RoundState, Set<string>>()

function hostReplayedProbesOf(state: RoundState): Set<string> {
  const held = hostReplayedProbes.get(state)
  if (held) return held
  const fresh = new Set<string>()
  hostReplayedProbes.set(state, fresh)
  return fresh
}

/**
 * The probe's async ticket handoff readbacks: same-origin, same-persona replay-safe `kovo.http` reads after the probe
 * whose exact `pathAndQuery` occurs in the probe's server-to-client frames but not in its client-to-server frames or
 * its own URL (the server authored the locator). A pure byte match over recorded frames: no URL or key-name grammar.
 */
function ticketHandoffReadbacks(
  exchanges: readonly RecordedProveExchange[],
  probe: RecordedProveExchange,
): RecordedProveExchange[] {
  const received = typeof probe.responseBody === 'string' ? probe.responseBody : ''
  const sent = `${probe.pathAndQuery}\n${typeof probe.requestBody === 'string' ? probe.requestBody : ''}`
  return exchanges.filter(
    e =>
      e.seq > probe.seq &&
      e.method !== WS_EXCHANGE_METHOD &&
      isReplaySafeReadMethod(e.method.toUpperCase()) &&
      e.actorPersona === probe.actorPersona &&
      e.actorPersona !== ANONYMOUS_PERSONA &&
      e.origin === probe.origin &&
      received.includes(e.pathAndQuery) &&
      !sent.includes(e.pathAndQuery),
  )
}
