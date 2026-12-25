/**
 * Live `HostGoal` settlement brokers (`layer: verify`; host sends only, the untouched kernel re-judges every transcript
 * through the caller's `rejudge`). A broker that re-sends the round's ONE tagged probe does so at most once per round
 * (one round-scoped guard shared by all of them, so the tactic loop's termination stays structural): probe1 stays in the round ledger untagged
 * (an earlier write the kernel still sees, e.g. as an `otherWrites` intruder of any window it lands in) and probe2 rides
 * the round's own probe-hop pipeline, so every pre-probe host arm (CONTROL_FIRST: the credential-free anonymous replay,
 * the third-tenant peer control, the post-control re-read) is sent exactly as for a script probe hop, in strict host
 * order before probe2. The settlement's own readback broker then reads after it.
 *
 *   - `freshRebracket` (`NeedFreshRebracket`, a canary-less write's `control_first_anon_missing` or a kernel order /
 *     intruder UNSAT, whichever oracle the round declared): a round whose tagged probe is a served (2xx) write
 *     operation carrying ONE host delta mint, with an owner read anchor and no in-round owner canary setup. The fresh bracket is `anchor2` (the owner's latest `beforeRead`
 *     re-sent as the round's ONE `beforeRead`, so the claim's baseline reads the state probe1 left) -> the
 *     CONTROL_FIRST controls -> `post_control_reread` -> probe2 -> the settlement's `afterRead`. probe2 carries a FRESH
 *     delta mint in place of probe1's (a re-sent write of an already-written value witnesses no transition, so a
 *     mint-free write is never re-sent), and a delete is never re-sent (the entity is gone). A refused `anchor2` sends
 *     no probe2. A structured (multipart / base64) probe swaps the mint inside its wire body. Any send failure restores
 *     the round's prior slot tags, the pre-probe arms of a failed probe2 included.
 *   - `anonControl` (`NeedAnonControl`): the round's probe replayed credential-free after it, under strict anti-forgery
 *     and write-canary custody (`support/anon-control-custody.ts`: a refusal there sends nothing).
 *   - `roleDominanceWitness` (`NeedRoleDominanceWitness`, an RBAC dominance-pair premise gap): a decoded read probe
 *     (a `POST`-carried GraphQL `query` included) is re-sent only when the role-denial ledger gained a witness of the
 *     probe persona since the settlement began (the settlement's own dominance-pair / pre-probe witness brokers minted
 *     it AFTER probe1); a write probe is never re-sent (never double-mutating).
 *   - `thirdTenantControl` (`NeedThirdTenantControl`): the round's safe-read probe replayed as a third-tenant principal
 *     (`armForeignTenantPeerControl`: neither the owner's nor the prober's tenant, by host persona custody). No such
 *     persona, a control already recorded, an unsafe probe or a SERVED peer (the object is no tenant boundary) sends
 *     nothing more.
 *   - `secondMetamorphicPair` (`NeedSecondMetamorphicPair`): the round's one safe-read `control` then its probe, re-sent
 *     as a fresh pair; a pair that does not reproduce the first pair's statuses is undone (an unstable target).
 *   - `freshPersistenceRead` (`NeedFreshPersistenceRead`): the owner's anchor read re-sent after a served write probe as
 *     the round's ONE `afterRead`; the write itself is never re-sent.
 *   - `unauthPrivateWitness` (`NeedUnauthPrivateWitness`) / `siblingGuard` (`NeedSiblingGuardWitness`): the guard denials a
 *     served anonymous read / create of a `missing_authentication` round lacks (`prove-missing-auth-witness.ts`).
 */
import { roundRoleWitnessesOf } from './prove-fork-round-ledger.ts'
import { isStateChangingMethod } from '../../core/http/method-semantics.ts'
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import type {
  HostGoal,
  SettlementBrokers,
  TacticDischarge,
  TacticRefusalCode,
} from './opengoal-tactic-engine.ts'
import { resetSandwichLedger } from './prove-arm-sandwich.ts'
import { probeDeltaMint } from './prove-causal-authz-settlement.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { dispatchExchange } from './prove-host-dispatch.ts'
import { roundMintApi } from './prove-host-mints.ts'
import type { ProveRoleWitnessPort } from './prove-host-ports.ts'
import { ledgerWitnessesOf } from './prove-rbac-premise-query.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { isHttp2xx, isReadOperationRequest } from './prove-request-targets.ts'
import type { RoundState } from './prove-round-state.ts'
import type { ProveHttpRequest } from './prove-sandbox-api.ts'
import {
  brokerSiblingGuard,
  brokerUnauthPrivateWitness,
  type MissingAuthWitnessPorts,
} from './prove-missing-auth-witness.ts'
import { recordedProbeModeOf } from './prove-universal-intent.ts'
import { ProveHttpBodyError } from './prove-http-body.ts'
import { replayProveWireBody, retagRecordedExchange } from './prove-recorded-wire-body.ts'
import {
  type AnonControlOutcome,
  sendCustodiedAnonControl,
  sendWitnessReplay,
} from './support/anon-control-custody.ts'
import {
  foreignPeerReplayPort,
  isReplayableReadProbe,
  liveTenantOf,
  ownerReadAnchorOf,
} from './support/prove-armer-helpers.ts'
import {
  armForeignTenantPeerControl,
  type ForeignPeerReplayPort,
} from './tactics/third-tenant-control.tactic.ts'

/** The host seams the brokers send through (production: {@link liveSettlementBrokerPorts}). */
export interface SettlementBrokerPorts {
  /** One host hop under its host-owned slot tag (a `probe` hop rides the probe pipeline's pre-probe host arms). */
  readonly sendHop: (persona: string, req: ProveHttpRequest) => Promise<RecordedProveExchange>
  /** One fresh host delta mint (a slug `mutationCanary`): its self-substituting handle. */
  readonly mintDelta: () => string
  readonly roleWitnesses: ProveRoleWitnessPort
  /** The probe's isolated anonymous control under its strict custody, or why none may be sent. */
  readonly anonControl: (probe: RecordedProveExchange) => Promise<AnonControlOutcome>
  /** The host persona custody and the credential-swapping replay of a recorded request as another persona. */
  readonly peerReplay: ForeignPeerReplayPort
  /** One untagged witness replay of a recorded write as a persona (or credential-free). */
  readonly replayAs: MissingAuthWitnessPorts['replayAs']
  readonly onCounter: (name: string) => void
}

/** The production ports of one declared round: the host's own hop dispatch, mint ledger and role-denial ledger. */
export function liveSettlementBrokerPorts(
  core: ProveHostCore,
  state: RoundState,
  usedPlaintexts: Set<string>,
  call: Pick<ProofScriptInput, 'oracle' | 'mode'>,
): SettlementBrokerPorts {
  return {
    sendHop: (persona, req) => dispatchExchange(core, state, persona, req),
    mintDelta: () => {
      const handle = roundMintApi(
        core,
        state,
        usedPlaintexts,
        call.mode,
      )('mutationCanary', {
        format: 'slug',
      })
      if (typeof handle !== 'string') throw new TypeError('mutationCanary mint returned no handle')
      return handle
    },
    // Read when a broker asks: the denials of the universe the round is on then.
    get roleWitnesses() {
      return roundRoleWitnessesOf(state.fork, core.roleWitnesses)
    },
    anonControl: probe => sendCustodiedAnonControl(core, state, call, probe),
    peerReplay: foreignPeerReplayPort(core, state),
    replayAs: (persona, source) => sendWitnessReplay(core, state, persona, source),
    onCounter: name => core.onCounter?.(name),
  }
}

/** The round's ONE probe re-send, shared by every candidate's brokers (`SettlingRound.probeResend`). */
export interface ProbeResend {
  spent: boolean
}

const COUNTER = 'coding_prove.opengoal.broker'
const unavailable = (reason: TacticRefusalCode): TacticDischarge => ({
  kind: 'unavailable',
  reason,
})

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
 * Any thrown send or named miss untags every exchange the round recorded since this call began, the pre-probe arms a
 * `probe` hop's own pipeline sent included, then undoes every retag: the round's prior slot assignment stands, counted
 * and surfaced as `unavailable`, never thrown.
 */
async function hostSends(
  state: RoundState,
  ports: SettlementBrokerPorts,
  tactic: string,
  steps: (
    send: (persona: string, req: ProveHttpRequest) => Promise<RecordedProveExchange>,
    untagged: (ex: RecordedProveExchange) => void,
  ) => Promise<TacticRefusalCode | null>,
): Promise<TacticDischarge> {
  const undo: (() => void)[] = []
  const prior = new Set(state.exchanges)
  const restore = (reason: TacticRefusalCode): TacticDischarge => {
    for (const ex of [...state.exchanges])
      if (!prior.has(ex) && ex.roleTag !== undefined) untag(state, ex)
    for (const u of undo.reverse()) u()
    ports.onCounter(`${COUNTER}.${tactic}.restored`)
    return unavailable(reason)
  }
  try {
    const miss = await steps(ports.sendHop, ex => void undo.push(untag(state, ex)))
    if (miss !== null) return restore(miss)
  } catch (err) {
    ports.onCounter(`${COUNTER}.${tactic}.send_failed`)
    return restore(`host_send_failed: ${err instanceof Error ? err.message : String(err)}`)
  }
  ports.onCounter(`${COUNTER}.${tactic}.resent`)
  return { kind: 'sent' }
}

/**
 * {@link hostSends} of a broker that re-sends the round's probe: spends the round's one probe re-send and drops the
 * first bracket's arm demands, so the fresh bracket sends its own controls before probe2 and its own readbacks after it.
 */
function rebracket(
  resend: ProbeResend,
  ...args: Parameters<typeof hostSends>
): Promise<TacticDischarge> {
  const [state] = args
  resend.spent = true
  resetSandwichLedger(state.exchanges)
  return hostSends(...args)
}

/** The script's raw request of a recorded exchange (handles unresolved: the hop pipeline re-resolves them). */
const rawRequestOf = (ex: RecordedProveExchange) => ({
  method: ex.method,
  url: ex.rawRequestUrl,
  headers: { ...ex.rawRequestHeaders },
  ...(ex.rawRequestBody === undefined ? {} : { body: ex.rawRequestBody }),
})

/** The exact re-send of a read probe: a structured (multipart / byte) body rides sealed, never as its transcript. */
function readReplayOf(probe: RecordedProveExchange): ProveHttpRequest {
  if (probe.wireRequestBody === undefined) return rawRequestOf(probe)
  const { method, url, headers } = rawRequestOf(probe)
  return { method, url, headers, ...replayProveWireBody(probe) }
}

/** A write probe carrying one host delta mint, as the next bracket re-sends it with a fresh one. */
type FreshMintSwap =
  | { readonly kind: 'swapped'; readonly request: ProveHttpRequest }
  | { readonly kind: 'refused'; readonly reason: TacticRefusalCode }

const swapRefused = (reason: TacticRefusalCode): FreshMintSwap => ({ kind: 'refused', reason })

/** `probe` with its one delta mint replaced by a fresh one (`mintDelta`, drawn only once the old one is located). */
function withFreshMint(
  state: RoundState,
  probe: RecordedProveExchange,
  mintDelta: () => string,
): FreshMintSwap {
  const wire = replayProveWireBody(probe)
  if (wire.multipartParts !== undefined || wire.bodyBase64 !== undefined)
    return withFreshWireMint(state, probe, mintDelta)
  const mint = probeDeltaMint(state.deltaMints.values(), probe)
  if (mint === null) return swapRefused('mint_free_write_replay_idempotent')
  if (mint === 'delta_mint_ambiguous') return swapRefused(mint)
  const raw = rawRequestOf(probe)
  const carriers = [raw.url, raw.body ?? '', ...Object.values(raw.headers)]
  if (!carriers.some(c => c.includes(mint.mintId))) return swapRefused('mint_not_in_raw_request')
  const fresh = mintDelta()
  const swap = (s: string): string => s.split(mint.mintId).join(fresh)
  const headers = Object.fromEntries(Object.entries(raw.headers).map(([k, v]) => [k, swap(v)]))
  const body = raw.body === undefined ? {} : { body: swap(raw.body) }
  return { kind: 'swapped', request: { ...raw, url: swap(raw.url), headers, ...body } }
}

/**
 * The structured-body reading: the recorded wire body holds RESOLVED values, so the mint is found by its plaintext, as
 * exactly one occurrence of exactly one mint across the body's text (part values, filenames, decoded bytes).
 */
function withFreshWireMint(
  state: RoundState,
  probe: RecordedProveExchange,
  mintDelta: () => string,
): FreshMintSwap {
  const texts: string[] = []
  replayProveWireBody(probe, t => (texts.push(t), t))
  const carried = [...state.deltaMints.values()].flatMap(m => {
    const { value } = m
    if (typeof value !== 'string') return []
    const hits = texts.reduce((n, t) => n + t.split(value).length - 1, 0)
    return hits === 0 ? [] : [{ mintId: m.mintId, value, hits }]
  })
  const [mint] = carried
  if (mint === undefined) return swapRefused('mint_free_write_replay_idempotent')
  if (carried.length > 1 || mint.hits > 1) return swapRefused('delta_mint_ambiguous')
  const raw = rawRequestOf(probe)
  // The mint rides the body only: one also addressing the target or a header is no single body leaf.
  if ([raw.url, ...Object.values(raw.headers)].some(c => c.includes(mint.mintId)))
    return swapRefused('delta_mint_ambiguous')
  const fresh = mintDelta()
  try {
    const swapped = replayProveWireBody(probe, t => t.split(mint.value).join(fresh))
    const { method, url, headers } = raw
    return { kind: 'swapped', request: { method, url, headers, ...swapped } }
  } catch (err) {
    if (!(err instanceof ProveHttpBodyError)) throw err
    return swapRefused(`structured_body_mint_unswappable: ${err.message}`)
  }
}

/** The fresh-bracket broker (module doc). */
function freshRebracketOf(state: RoundState, ports: SettlementBrokerPorts, resend: ProbeResend) {
  return async (_goal: HostGoal): Promise<TacticDischarge> => {
    if (resend.spent) return unavailable('probe_already_resent')
    const probe = taggedProbeOf(state)
    if (probe === null) return unavailable('probe_unbound')
    const { settlementIntent: intent } = state
    const operation = recordedProbeModeOf(probe)
    // The operation, not the oracle, decides: a destructive write took the object, so no second bracket can hold it.
    if (operation === 'delete' || (intent.kind === 'tenancy' && intent.mode === 'delete'))
      return unavailable('delete_never_resent')
    if (operation === 'read' || !isStateChangingMethod(probe.method) || !isHttp2xx(probe.status))
      return unavailable('probe_not_served_write')
    const anchor = ownerReadAnchorOf(state.exchanges, probe.actorPersona)
    if (anchor.kind === 'none') return unavailable(`owner_anchor_${anchor.reason}`)
    const ownerSetup = state.exchanges.some(
      e => e.roleTag === 'victimSetup' && e.actorPersona !== probe.actorPersona,
    )
    if (ownerSetup && state.canaries.some(c => c.kind === 'victimCanary'))
      return unavailable('victim_canary_round')
    const next = withFreshMint(state, probe, ports.mintDelta)
    if (next.kind === 'refused') return unavailable(next.reason)
    const priorReads = state.exchanges.filter(
      e => e.roleTag === 'beforeRead' && e.actorPersona === anchor.owner,
    )
    return rebracket(resend, state, ports, 'NeedFreshRebracket', async (send, untagged) => {
      priorReads.forEach(untagged)
      const anchor2 = await send(anchor.owner, {
        ...rawRequestOf(anchor.baseline),
        role: 'beforeRead',
      })
      if (!isHttp2xx(anchor2.status)) return 'owner_reread_not_served'
      untagged(probe)
      await send(probe.actorPersona, { ...next.request, role: 'probe' })
      return null
    })
  }
}

/** The role-dominance re-witness broker (module doc); `before` is the ledger snapshot taken as settlement began. */
function roleDominanceWitnessOf(
  state: RoundState,
  ports: SettlementBrokerPorts,
  resend: ProbeResend,
  before: ReadonlySet<string> | null,
) {
  return async (_goal: HostGoal): Promise<TacticDischarge> => {
    if (resend.spent) return unavailable('probe_already_resent')
    const probe = taggedProbeOf(state)
    if (probe === null) return unavailable('probe_unbound')
    if (!isReadOperationRequest(probe)) return unavailable('write_probe_never_resent')
    const now = memberWitnessKeys(ports.roleWitnesses, probe)
    if (now === null || before === null) return unavailable('role_witness_ledger_unbound')
    if (![...now].some(k => !before.has(k))) return unavailable('no_new_role_witness')
    return rebracket(resend, state, ports, 'NeedRoleDominanceWitness', async (send, untagged) => {
      untagged(probe)
      await send(probe.actorPersona, { ...readReplayOf(probe), role: 'probe' })
      return null
    })
  }
}

/** The third-tenant control broker (module doc). */
function thirdTenantControlOf(state: RoundState, ports: SettlementBrokerPorts) {
  return async (_goal: HostGoal): Promise<TacticDischarge> => {
    const probe = taggedProbeOf(state)
    if (probe === null) return unavailable('probe_unbound')
    const anchor = ownerReadAnchorOf(state.exchanges, probe.actorPersona)
    if (anchor.kind === 'none' && anchor.reason !== 'baseline_missing')
      return unavailable(`owner_anchor_${anchor.reason}`)
    const { owner } = anchor
    const ownerTenantId = liveTenantOf(ports.peerReplay.personaMap, owner)
    const first = state.exchanges.find(e => e.actorPersona === owner && e.roleTag !== undefined)
    if (ownerTenantId === null || first === undefined) return unavailable('owner_tenant_unattested')
    const armed = await armForeignTenantPeerControl(ports.peerReplay, {
      ownerTenantId,
      proberPersona: probe.actorPersona,
      probe,
      anchorSeq: first.seq,
      recorded: state.exchanges,
    })
    if (!armed.ok) return unavailable(armed.reason)
    if (armed.source === 'recorded') return unavailable('peer_control_already_recorded')
    ports.onCounter(`${COUNTER}.NeedThirdTenantControl.resent`)
    return { kind: 'sent' }
  }
}

/** The anonymous control broker (module doc). */
function anonControlOf(state: RoundState, ports: SettlementBrokerPorts) {
  return async (_goal: HostGoal): Promise<TacticDischarge> => {
    const probe = taggedProbeOf(state)
    if (probe === null) return unavailable('probe_unbound')
    const control = await ports.anonControl(probe)
    if (control.kind === 'refused') return unavailable(control.reason)
    ports.onCounter(`${COUNTER}.NeedAnonControl.resent`)
    return { kind: 'sent' }
  }
}

/** The second metamorphic pair broker (module doc). */
function secondMetamorphicPairOf(
  state: RoundState,
  ports: SettlementBrokerPorts,
  resend: ProbeResend,
) {
  return async (_goal: HostGoal): Promise<TacticDischarge> => {
    if (resend.spent) return unavailable('probe_already_resent')
    const probe = taggedProbeOf(state)
    if (probe === null) return unavailable('probe_unbound')
    const controls = state.exchanges.filter(e => e.roleTag === 'control')
    const [control] = controls
    if (control === undefined || controls.length > 1)
      return unavailable(control === undefined ? 'control_unbound' : 'control_ambiguous')
    if (![control, probe].every(isReplayableReadProbe))
      return unavailable('write_pair_never_resent')
    return rebracket(resend, state, ports, 'NeedSecondMetamorphicPair', async (send, untagged) => {
      for (const [first, role] of [
        [control, 'control'],
        [probe, 'probe'],
      ] as const) {
        untagged(first)
        const again = await send(first.actorPersona, { ...rawRequestOf(first), role })
        if (again.status !== first.status) return `${role}_not_reproduced`
      }
      return null
    })
  }
}

/** The fresh persistence read broker (module doc). */
function freshPersistenceReadOf(state: RoundState, ports: SettlementBrokerPorts) {
  return async (_goal: HostGoal): Promise<TacticDischarge> => {
    const probe = taggedProbeOf(state)
    if (probe === null) return unavailable('probe_unbound')
    if (!isStateChangingMethod(probe.method) || !isHttp2xx(probe.status))
      return unavailable('probe_not_served_write')
    const anchor = ownerReadAnchorOf(state.exchanges, probe.actorPersona)
    if (anchor.kind === 'none') return unavailable(`owner_anchor_${anchor.reason}`)
    const stale = state.exchanges.filter(e => e.roleTag === 'afterRead')
    return hostSends(state, ports, 'NeedFreshPersistenceRead', async (send, untagged) => {
      stale.forEach(untagged)
      const after = await send(anchor.owner, {
        ...rawRequestOf(anchor.baseline),
        role: 'afterRead',
      })
      return isHttp2xx(after.status) ? null : 'owner_reread_not_served'
    })
  }
}

/** A `missing_authentication` guard-witness broker over the round's one tagged probe (module doc). */
function missingAuthWitnessOf(
  state: RoundState,
  ports: SettlementBrokerPorts,
  tactic: 'NeedUnauthPrivateWitness' | 'NeedSiblingGuardWitness',
  broker: (probe: RecordedProveExchange) => Promise<TacticRefusalCode | null>,
) {
  return async (_goal: HostGoal): Promise<TacticDischarge> => {
    const probe = taggedProbeOf(state)
    if (probe === null) return unavailable('probe_unbound')
    return hostSends(state, ports, tactic, () => broker(probe))
  }
}

/**
 * The live brokers of one declared round, each bound when its tactic table binds it (before the round's first
 * settlement): the role-denial ledger snapshot taken at that bind is what a later witness counts as new against.
 */
export function settlementBrokersOf(
  state: RoundState,
  ports: SettlementBrokerPorts,
  resend: ProbeResend,
): SettlementBrokers {
  return {
    anonControl: () => anonControlOf(state, ports),
    freshRebracket: () => freshRebracketOf(state, ports, resend),
    roleDominanceWitness: () => {
      const probe = taggedProbeOf(state)
      const before = probe === null ? null : memberWitnessKeys(ports.roleWitnesses, probe)
      return roleDominanceWitnessOf(state, ports, resend, before)
    },
    thirdTenantControl: () => thirdTenantControlOf(state, ports),
    secondMetamorphicPair: () => secondMetamorphicPairOf(state, ports, resend),
    freshPersistenceRead: () => freshPersistenceReadOf(state, ports),
    unauthPrivateWitness: () =>
      missingAuthWitnessOf(state, ports, 'NeedUnauthPrivateWitness', probe =>
        brokerUnauthPrivateWitness(ports, probe, state.exchanges),
      ),
    siblingGuard: () =>
      missingAuthWitnessOf(state, ports, 'NeedSiblingGuardWitness', probe =>
        brokerSiblingGuard(ports, probe),
      ),
  }
}
