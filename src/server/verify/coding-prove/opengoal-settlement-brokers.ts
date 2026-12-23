/**
 * Live `OpenGoal` settlement brokers (`layer: verify`; host sends only, the untouched kernel re-judges every transcript
 * through the caller's `rejudge`). Each broker re-sends the round's ONE tagged probe at most once per round (shared
 * round-scoped guard, so the tactic loop's termination stays structural): probe1 stays in the round ledger untagged
 * (an earlier write the kernel still sees, e.g. as an `otherWrites` intruder of any window it lands in) and probe2 rides
 * the round's own probe-hop pipeline, so every pre-probe host arm (CONTROL_FIRST: the credential-free anonymous replay,
 * the third-tenant peer control, the post-control re-read) is sent exactly as for a script probe hop, in strict host
 * order before probe2. The settlement's own readback broker then reads after it.
 *
 *   - `freshRebracket` (`NeedFreshRebracket`, a canary-less write's `control_first_anon_missing`): a tenancy `write`
 *     round whose tagged probe is a served (2xx) state-changing write carrying ONE host delta mint, with an owner read
 *     anchor and no in-round owner canary setup. The fresh bracket is `anchor2` (the owner's latest `beforeRead`
 *     re-sent as the round's ONE `beforeRead`, so the claim's baseline reads the state probe1 left) -> the
 *     CONTROL_FIRST controls -> `post_control_reread` -> probe2 -> the settlement's `afterRead`. probe2 carries a FRESH
 *     delta mint in place of probe1's (a re-sent write of an already-written value witnesses no transition, so a
 *     mint-free write is never re-sent), and a delete is never re-sent (the entity is gone). A refused `anchor2` sends
 *     no probe2. Any send failure restores the round's prior slot tags.
 *   - `roleDominanceWitness` (`NeedRoleDominanceWitness`, an RBAC dominance-pair premise gap): a safe-read probe is
 *     re-sent only when the role-denial ledger gained a witness of the probe persona since the settlement began (the
 *     settlement's own dominance-pair / pre-probe witness brokers minted it AFTER probe1); a write probe is never
 *     re-sent (never double-mutating).
 */
import { isReplaySafeReadMethod, isStateChangingMethod } from '../../core/http/method-semantics.ts'
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import type { OpenGoal, SettlementBrokers, TacticDischarge } from './opengoal-tactic-engine.ts'
import { probeDeltaMint } from './prove-causal-authz-settlement.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { dispatchExchange } from './prove-host-dispatch.ts'
import { roundMintApi } from './prove-host-mints.ts'
import type { ProveRoleWitnessPort } from './prove-host-ports.ts'
import { ledgerWitnessesOf } from './prove-rbac-premise-query.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { isHttp2xx } from './prove-request-targets.ts'
import type { RoundState } from './prove-round-state.ts'
import type { ProveHttpRequest } from './prove-sandbox-api.ts'
import { recordedProbeIntentOf } from './prove-universal-intent.ts'
import { replayProveWireBody, retagRecordedExchange } from './prove-wire-body.ts'
import { ownerReadAnchorOf } from './support/prove-armer-helpers.ts'

/** The host seams the brokers send through (production: {@link liveSettlementBrokerPorts}). */
export interface SettlementBrokerPorts {
  /** One host hop under its host-owned slot tag (a `probe` hop rides the probe pipeline's pre-probe host arms). */
  readonly sendHop: (persona: string, req: ProveHttpRequest) => Promise<RecordedProveExchange>
  /** One fresh host delta mint (a slug `mutationCanary`): its self-substituting handle. */
  readonly mintDelta: () => string
  readonly roleWitnesses: ProveRoleWitnessPort
  readonly onCounter: (name: string) => void
}

/** The production ports of one declared round: the host's own hop dispatch, mint ledger and role-denial ledger. */
export function liveSettlementBrokerPorts(
  core: ProveHostCore,
  state: RoundState,
  usedPlaintexts: Set<string>,
  mode: ProofScriptInput['mode'],
): SettlementBrokerPorts {
  return {
    sendHop: (persona, req) => dispatchExchange(core, state, persona, req),
    mintDelta: () => {
      const handle = roundMintApi(
        core,
        state,
        usedPlaintexts,
        mode,
      )('mutationCanary', {
        format: 'slug',
      })
      if (typeof handle !== 'string') throw new TypeError('mutationCanary mint returned no handle')
      return handle
    },
    roleWitnesses: core.roleWitnesses,
    onCounter: name => core.onCounter?.(name),
  }
}

/** Rounds whose probe a broker already re-sent (round-scoped: dies with its `RoundState`). */
const RESENT = new WeakSet<RoundState>()

const COUNTER = 'coding_prove.opengoal.broker'
const unavailable = (reason: string): TacticDischarge => ({ kind: 'unavailable', reason })

/** The round's ONE `probe`-tagged exchange (none or several: `null`, the settlement names that miss itself). */
function taggedProbeOf(state: RoundState): RecordedProveExchange | null {
  const tagged = state.exchanges.filter(e => e.roleTag === 'probe')
  return tagged.length === 1 ? tagged[0]! : null
}

/** The live role-denial witnesses of the probe persona on its origin + tenant (pair keys), `null` when unledgered. */
function memberWitnessKeys(
  port: ProveRoleWitnessPort,
  probe: RecordedProveExchange,
): ReadonlySet<string> | null {
  if (probe.actorTenant === null) return null
  const ledger = ledgerWitnessesOf(port, { origin: probe.origin, tenant: probe.actorTenant })
  if (ledger === null) return null
  return new Set(
    ledger.list
      .filter(w => w.memberExchange.persona === probe.actorPersona)
      .map(w => `${w.ownerExchange.exchangeId}\0${w.memberExchange.exchangeId}`),
  )
}

/** Untag `ex` in the round ledger; returns the undo (puts the tagged original back where the copy still sits). */
function untag(state: RoundState, ex: RecordedProveExchange): () => void {
  const copy = retagRecordedExchange(ex)
  state.exchanges[state.exchanges.indexOf(ex)] = copy
  return () => {
    const at = state.exchanges.indexOf(copy)
    if (at >= 0) state.exchanges[at] = ex
  }
}

/**
 * The broker's host sends in order, each a slot-tagged hop (`steps` returns `null` to go on, else the miss reason).
 * Any thrown send or named miss undoes every retag and untags every hop this call recorded (the round's prior slot
 * assignment stands), counted and surfaced as `unavailable`, never thrown.
 */
async function rebracket(
  state: RoundState,
  ports: SettlementBrokerPorts,
  tactic: string,
  steps: (
    send: (persona: string, req: ProveHttpRequest) => Promise<RecordedProveExchange>,
    untagged: (ex: RecordedProveExchange) => void,
  ) => Promise<string | null>,
): Promise<TacticDischarge> {
  RESENT.add(state)
  const undo: (() => void)[] = []
  const recorded: RecordedProveExchange[] = []
  const send = async (persona: string, req: ProveHttpRequest) => {
    const ex = await ports.sendHop(persona, req)
    recorded.push(ex)
    return ex
  }
  const restore = (reason: string): TacticDischarge => {
    for (const ex of recorded)
      if (state.exchanges.includes(ex) && ex.roleTag !== undefined) untag(state, ex)
    for (const u of undo.reverse()) u()
    ports.onCounter(`${COUNTER}.${tactic}.restored`)
    return unavailable(reason)
  }
  try {
    const miss = await steps(send, ex => void undo.push(untag(state, ex)))
    if (miss !== null) return restore(miss)
  } catch (err) {
    ports.onCounter(`${COUNTER}.${tactic}.send_failed`)
    return restore(`host_send_failed: ${err instanceof Error ? err.message : String(err)}`)
  }
  ports.onCounter(`${COUNTER}.${tactic}.resent`)
  return { kind: 'sent' }
}

/** The script's raw request of a recorded exchange (handles unresolved: the hop pipeline re-resolves them). */
const rawRequestOf = (ex: RecordedProveExchange) => ({
  method: ex.method,
  url: ex.rawRequestUrl,
  headers: { ...ex.rawRequestHeaders },
  ...(ex.rawRequestBody === undefined ? {} : { body: ex.rawRequestBody }),
})

/** The fresh-bracket broker (module doc). */
function freshRebracketOf(state: RoundState, ports: SettlementBrokerPorts) {
  return async (_goal: OpenGoal): Promise<TacticDischarge> => {
    if (RESENT.has(state)) return unavailable('probe_already_resent')
    const probe = taggedProbeOf(state)
    const intent =
      probe === null ? state.settlementIntent : recordedProbeIntentOf(state, probe)
    const declaredOther =
      intent.kind !== 'universal' && (intent.kind !== 'tenancy' || intent.mode !== 'write')
    if (state.explore || declaredOther) return unavailable('not_tenancy_write_round')
    if (probe === null) return unavailable('probe_unbound')
    if (!isStateChangingMethod(probe.method) || !isHttp2xx(probe.status))
      return unavailable('probe_not_served_write')
    const anchor = ownerReadAnchorOf(state.exchanges, probe.actorPersona)
    if (anchor.kind === 'none') return unavailable(`owner_anchor_${anchor.reason}`)
    const ownerSetup = state.exchanges.some(
      e => e.roleTag === 'victimSetup' && e.actorPersona !== probe.actorPersona,
    )
    if (ownerSetup && state.canaries.some(c => c.kind === 'victimCanary'))
      return unavailable('victim_canary_round')
    const mint = probeDeltaMint(state.deltaMints.values(), probe)
    if (mint === null) return unavailable('mint_free_write_replay_idempotent')
    if (mint === 'delta_mint_ambiguous') return unavailable(mint)
    if (Object.keys(replayProveWireBody(probe)).length > 0)
      return unavailable('structured_body_mint_unswappable')
    const raw = rawRequestOf(probe)
    const carriers = [raw.url, raw.body ?? '', ...Object.values(raw.headers)]
    if (!carriers.some(c => c.includes(mint.mintId))) return unavailable('mint_not_in_raw_request')
    const fresh = ports.mintDelta()
    const swap = (s: string): string => s.split(mint.mintId).join(fresh)
    const probe2 = {
      method: raw.method,
      url: swap(raw.url),
      headers: Object.fromEntries(Object.entries(raw.headers).map(([k, v]) => [k, swap(v)])),
      ...(raw.body === undefined ? {} : { body: swap(raw.body) }),
      role: 'probe',
    }
    const priorReads = state.exchanges.filter(
      e => e.roleTag === 'beforeRead' && e.actorPersona === anchor.owner,
    )
    return rebracket(state, ports, 'NeedFreshRebracket', async (send, untagged) => {
      priorReads.forEach(untagged)
      const anchor2 = await send(anchor.owner, {
        ...rawRequestOf(anchor.baseline),
        role: 'beforeRead',
      })
      if (!isHttp2xx(anchor2.status)) return 'owner_reread_not_served'
      untagged(probe)
      await send(probe.actorPersona, probe2)
      return null
    })
  }
}

/** The role-dominance re-witness broker (module doc); `before` is the ledger snapshot taken as settlement began. */
function roleDominanceWitnessOf(
  state: RoundState,
  ports: SettlementBrokerPorts,
  before: ReadonlySet<string> | null,
) {
  return async (_goal: OpenGoal): Promise<TacticDischarge> => {
    if (RESENT.has(state)) return unavailable('probe_already_resent')
    const probe = taggedProbeOf(state)
    if (probe === null) return unavailable('probe_unbound')
    if (!isReplaySafeReadMethod(probe.method)) return unavailable('write_probe_never_resent')
    const now = memberWitnessKeys(ports.roleWitnesses, probe)
    if (now === null || before === null) return unavailable('role_witness_ledger_unbound')
    if (![...now].some(k => !before.has(k))) return unavailable('no_new_role_witness')
    return rebracket(state, ports, 'NeedRoleDominanceWitness', async (send, untagged) => {
      untagged(probe)
      await send(probe.actorPersona, { ...rawRequestOf(probe), role: 'probe' })
      return null
    })
  }
}

/**
 * The live brokers of one declared round, each bound when its tactic table binds it (before the round's first
 * settlement): the role-denial ledger snapshot taken at that bind is what a later witness counts as new against.
 */
export function settlementBrokersOf(
  state: RoundState,
  ports: SettlementBrokerPorts,
): SettlementBrokers {
  return {
    freshRebracket: () => freshRebracketOf(state, ports),
    roleDominanceWitness: () => {
      const probe = taggedProbeOf(state)
      const before = probe === null ? null : memberWitnessKeys(ports.roleWitnesses, probe)
      return roleDominanceWitnessOf(state, ports, before)
    },
  }
}
