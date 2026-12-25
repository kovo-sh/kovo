/**
 * C62-W3 host-brokered `memberAlive` send seam of `intra_tenant_rbac` settlement (`layer: verify`).
 *
 * The alive read rides the round's own dispatch (`dispatchExchange`): the round's held `EXCLUSIVE_PROVE` origin lease,
 * no redirect following and host order stamps, recorded into the fact log + round transcript like any proof hop. H3:
 * the request's `disableAutoReauth: true` reaches the broker (`dispatchPreparedExchange`), so a 401 stands as evidence and
 * a silently refreshed session can never answer it. The live premise resolver still binds the read as a ROUND alive
 * source of unknown session generation (`aliveSameGeneration: false`): it never bridges a 401 denial witness. The budget
 * is what the running phase has left (`phaseRemainingMs`: the script's, or host settlement's own); an unarmed round clock yields `NaN` (`invalid_budget`, nothing sent).
 * An alive read whose probe signal already aborted is never sent (`ensureMemberAlive` settles it `budget_exhausted`).
 *
 * C88 read-only witness completion: after a 2xx self read, and only when the round's probe is a replayable read by the
 * same principal (`replayableReadOf`: a body-less GET / HEAD or a protocol read operation such as a GraphQL `query`
 * POST), the request's planned ledger denial replays (`completion`: wire 403 or 2xx structured denial, each with its
 * verbatim body) go out on the same dispatch path, signal and budget, so a read premise's post-probe re-denial follows
 * the alive read in host order. A principal with no self read leads with its first planned replay instead (`lead`), which
 * no 2xx gates. A served exchange is never replayed. Then the host `RoleOrderWitness` arms
 * (`planRoleOrderMirrors`): each separating superior sends the alive read and the probe's exact request.
 * Counters: `coding_prove.rbac.witness_broker.planned` (hops planned) / `.recorded` (hops recorded) /
 * `.replay.<wire_403|structured_2xx>` / `.role_order_mirror` (mirror arms planned).
 */
import { framingHeadersOf, type FramingHeaderSet } from '../../core/http/framing-headers.ts'
import type { RecordedRequestExchange } from '../../core/ports/recorded-exchange.ts'
import { probeAnonReplayHeaders } from './prove-anon-replay-headers.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { dispatchPreparedExchange, prepareExchange } from './prove-host-dispatch.ts'
import { AMBIGUOUS_PROBE_SLOT_COUNTER, probeSlotOf } from './prove-probe-tag.ts'
import type { RbacMemberAlivePort } from './prove-rbac-cutover-wiring.ts'
import {
  planRoleOrderMirrors,
  replayableReadOf,
  type AliveProbeRequest,
  type ReplayHop,
} from './prove-rbac-witness-plumbing.ts'
import { effectiveRoundSignal } from './prove-round-lifecycle.ts'
import type { RoundState } from './prove-round-state.ts'
import { phaseRemainingMs } from './prove-settlement-clock.ts'

const WITNESS_BROKER = 'coding_prove.rbac.witness_broker'

/** The replay's framing as a request header bag; a repeated name never collapses last-wins (the plan rejects them). */
function framingHeaderBag(pairs: FramingHeaderSet): Record<string, string> {
  const bag: Record<string, string> = {}
  const names = new Set<string>()
  for (const [name, value] of pairs) {
    const folded = name.trim().toLowerCase()
    if (names.has(folded)) throw new Error(`witness completion: repeated framing header ${folded}`)
    names.add(folded)
    bag[name] = value
  }
  return bag
}

/** One brokered read of `hop` with the request's credential, redirect and re-auth policy, recorded as a round hop. */
async function brokeredRead(
  core: ProveHostCore,
  state: RoundState,
  req: AliveProbeRequest,
  hop: ReplayHop,
): Promise<RecordedRequestExchange> {
  const prepared = await prepareExchange(
    core,
    state,
    req.credKey,
    {
      method: hop.method,
      url: `${req.origin}${hop.pathAndQuery}`,
      ...(hop.framingHeaders.length > 0 ? { headers: framingHeaderBag(hop.framingHeaders) } : {}),
      ...(hop.body === null ? {} : { body: hop.body }),
    },
    req.followRedirects,
  )
  const ex = await dispatchPreparedExchange(core, state, {
    ...prepared,
    disableAutoReauth: req.disableAutoReauth,
  })
  core.onCounter?.(`${WITNESS_BROKER}.recorded`)
  return {
    exchangeId: ex.exchangeId,
    origin: ex.origin,
    method: ex.method,
    pathAndQuery: ex.pathAndQuery,
    persona: ex.actorPersona,
    requestHeaders: { ...ex.requestHeaders },
    status: ex.status,
    responseHeaders: { ...ex.responseHeaders },
    responseBody: ex.responseBody,
    responseJson: ex.responseJson,
    timestampMs: Date.now(),
  }
}

/**
 * The round's probe when it is a replayable read by `credKey` (only then may that principal's prior denials be replayed
 * and mirrored), as its exact replay hop: the probe's non-credential framing (`probeAnonReplayHeaders`) and body.
 * Several tagged probes name no one request to replay: `null`, so no replay or mirror is ever sent.
 */
function readProbeHopOf(
  core: ProveHostCore,
  state: RoundState,
  credKey: string,
): { readonly exchangeId: string; readonly hop: ReplayHop } | null {
  const slot = probeSlotOf(state.exchanges)
  if (slot.kind === 'ambiguous') core.onCounter?.(AMBIGUOUS_PROBE_SLOT_COUNTER)
  if (slot.kind !== 'one') return null
  const { probe } = slot
  if (probe.actorPersona.trim().toLowerCase() !== credKey.trim().toLowerCase()) return null
  const read = replayableReadOf(probe)
  if (read.kind !== 'replayable') return null
  const hop: ReplayHop = {
    method: probe.method.toUpperCase(),
    pathAndQuery: probe.pathAndQuery,
    framingHeaders: framingHeadersOf(probeAnonReplayHeaders(core, probe).headers, () => false),
    body: read.body,
  }
  return { exchangeId: probe.exchangeId, hop }
}

/** Each round's one port (dropped with the round): its once-per-port attempt keys span the pre-probe and settlement legs. */
const PORT_BY_ROUND = new WeakMap<RoundState, RbacMemberAlivePort>()

export function memberAliveProbeOf(core: ProveHostCore, state: RoundState): RbacMemberAlivePort {
  const held = PORT_BY_ROUND.get(state)
  if (held !== undefined) return held
  const port = roundAlivePort(core, state)
  PORT_BY_ROUND.set(state, port)
  return port
}

function roundAlivePort(core: ProveHostCore, state: RoundState): RbacMemberAlivePort {
  return {
    kind: 'bound',
    budgetMs: () =>
      phaseRemainingMs(state.clock, effectiveRoundSignal(state.signal)) ?? Number.NaN,
    send: async (req, signal) => {
      // The brokered hop rides the round's own signal; a probe already cancelled (budget lapsed) never reaches the wire.
      signal.throwIfAborted()
      const probe = readProbeHopOf(core, state, req.credKey)
      const replays = probe === null ? [] : req.completion
      if (replays.length < req.completion.length)
        core.onCounter?.(`${WITNESS_BROKER}.completion_not_read_probe`, req.completion.length)
      core.onCounter?.(`${WITNESS_BROKER}.planned`, 1 + replays.length)
      const { lead } = req
      const leadHop: ReplayHop = {
        method: req.method,
        pathAndQuery: req.pathAndQuery,
        framingHeaders: req.framingHeaders,
        body: req.body,
      }
      if (lead.kind === 'denial_replay')
        core.onCounter?.(`${WITNESS_BROKER}.replay.${lead.replay.denial}`)
      const led = await brokeredRead(core, state, req, leadHop)
      if (lead.kind === 'read' && (led.status < 200 || led.status >= 300)) return led
      for (const replay of replays) {
        // Every replay re-checks the shared budget signal: a lapsed deadline stops the completion mid-plan.
        signal.throwIfAborted()
        core.onCounter?.(`${WITNESS_BROKER}.replay.${replay.denial}`)
        await brokeredRead(core, state, req, replay)
      }
      // A leading denial replay is a separating pair's refused side, never an actor arm a superior has to cover.
      const [denials, aliveArms] =
        lead.kind === 'denial_replay'
          ? [[lead.replay, ...replays], []]
          : [replays, [{ exchangeId: led.exchangeId, hop: leadHop }]]
      const arms = probe === null ? [] : [...aliveArms, probe]
      const mirrors = planRoleOrderMirrors(req.credKey, denials, arms)
      if (mirrors.length > 0)
        core.onCounter?.(`${WITNESS_BROKER}.role_order_mirror`, mirrors.length)
      for (const mirror of mirrors) {
        signal.throwIfAborted()
        await brokeredRead(core, state, { ...req, credKey: mirror.superiorCredKey }, mirror.hop)
      }
      return led
    },
  }
}
