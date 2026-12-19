/**
 * C62-W3 host-brokered `memberAlive` send seam of `intra_tenant_rbac` settlement (`layer: verify`).
 *
 * The alive read rides the round's own dispatch (`dispatchExchange`): the round's held `EXCLUSIVE_PROVE` origin lease,
 * no redirect following and host order stamps, recorded into the fact log + round transcript like any proof hop. H3:
 * the request's `disableAutoReauth: true` reaches the broker (`dispatchPreparedExchange`), so a 401 stands as evidence and
 * a silently refreshed session can never answer it. The live premise resolver still binds the read as a ROUND alive
 * source of unknown session generation (`aliveSameGeneration: false`): it never bridges a 401 denial witness. The budget
 * is the round's remaining operator deadline; an unarmed round clock yields `NaN` (`invalid_budget`, nothing sent).
 * An alive read whose probe signal already aborted is never sent (`ensureMemberAlive` settles it `budget_exhausted`).
 *
 * C88 read-only witness completion: after a 2xx self read, and only when the round's probe is a replay-safe read by the
 * same principal, the request's planned ledger 403 replays (`completion`) go out on the same dispatch path, signal and
 * budget, so a read premise's post-probe re-denial follows the alive read in host order. A 2xx exchange is never
 * replayed. Counters: `coding_prove.rbac.witness_broker.planned` (hops planned) / `.recorded` (hops recorded).
 */
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import type { RecordedRequestExchange } from '../../core/ports/recorded-exchange.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { dispatchPreparedExchange, prepareExchange } from './prove-host-dispatch.ts'
import type { RbacMemberAlivePort } from './prove-rbac-cutover-wiring.ts'
import type { AliveProbeRequest, DenialReplay } from './prove-rbac-witness-plumbing.ts'
import type { RoundState } from './prove-round-state.ts'

const WITNESS_BROKER = 'coding_prove.rbac.witness_broker'

type BrokeredHop = Pick<DenialReplay, 'method' | 'pathAndQuery' | 'framingHeaders'>

/** The replay's framing as a request header bag; a repeated name never collapses last-wins (the plan rejects them). */
function framingHeaderBag(pairs: DenialReplay['framingHeaders']): Record<string, string> {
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
  hop: BrokeredHop,
): Promise<RecordedRequestExchange> {
  const prepared = await prepareExchange(
    core,
    state,
    req.credKey,
    {
      method: hop.method,
      url: `${req.origin}${hop.pathAndQuery}`,
      ...(hop.framingHeaders.length > 0 ? { headers: framingHeaderBag(hop.framingHeaders) } : {}),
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

/** The round's probe is a replay-safe read by `credKey`: only then may that principal's prior denials be replayed. */
function completesReadProbe(state: RoundState, credKey: string): boolean {
  const probe = state.exchanges.find(e => e.roleTag === 'probe')
  return (
    probe !== undefined &&
    isReplaySafeReadMethod(probe.method) &&
    probe.actorPersona.trim().toLowerCase() === credKey.trim().toLowerCase()
  )
}

export function memberAliveProbeOf(core: ProveHostCore, state: RoundState): RbacMemberAlivePort {
  return {
    kind: 'bound',
    budgetMs: () => state.clock.drainTimeoutMs() ?? Number.NaN,
    send: async (req, signal) => {
      // The brokered hop rides the round's own signal; a probe already cancelled (budget lapsed) never reaches the wire.
      signal.throwIfAborted()
      const replays = completesReadProbe(state, req.credKey) ? req.completion : []
      if (replays.length < req.completion.length)
        core.onCounter?.(`${WITNESS_BROKER}.completion_not_read_probe`, req.completion.length)
      core.onCounter?.(`${WITNESS_BROKER}.planned`, 1 + replays.length)
      const alive = await brokeredRead(core, state, req, { ...req, framingHeaders: [] })
      if (alive.status < 200 || alive.status >= 300) return alive
      for (const replay of replays) {
        // Every replay re-checks the shared budget signal: a lapsed deadline stops the completion mid-plan.
        signal.throwIfAborted()
        await brokeredRead(core, state, req, replay)
      }
      return alive
    },
  }
}
