/**
 * CONTROL_FIRST tenancy write arms (`layer: verify`, Gap 2A W0a). A tenancy `write` / `delete` round's unsafe-method
 * `role: 'probe'` hop, before it reaches the wire, has the host send the negative controls the causal kernel judges
 * against the authorization state the probe is served in, then re-read the target:
 *
 * 0. `forgery_plane_render` (a safe read, only when the probe presents an attested anti-forgery placeholder): the
 *    peer's render of the prober's form page;
 *    `owner_baseline_reread` (DJ-3 S2): the owner's latest `beforeRead` replayed untagged BEFORE every control, only
 *    when the owner created nothing in-round (no `victimSetup`: an adopted / planted / seeded entity whose anchor is
 *    that read) and has no other recorded read of that exact request. Its anchor then needs a baseline AND a stability
 *    re-read, so the host order becomes `anchor < baseline < controls < stability < probe` without a hand-written GET;
 *    `owner_baseline_read` (W2): an in-round owner create with no scripted `beforeRead` has the host read the owner's
 *    baseline itself (`readMissingBaseline`: the probe's own URL, else the create's same-origin `Location`);
 * 1. `control_first_anon`: the probe's exact request, credential-free (`role: 'anon'`), on the round's isolated
 *    `control` jar (its own anti-forgery pair warmed pre-window; the `control` dispatch strips the probe's foreign
 *    carriers exactly as the post-probe isolated control does, `withoutForeignAntiForgery`), so a token refusal is
 *    never an anon denial. A `delete` round's anonymous control has ONE owner, `delete_anon_control`
 *    (`anonDeleteControlArm`): this broker rides that same arm, so the sandwich adopts the pre-probe broker's
 *    exchange (or sends it once when that broker held no custody premise), never a second destructive replay;
 * 2. `control_first_peer`: the probe's exact request as a THIRD-tenant principal (neither the owner's nor the prober's
 *    tenant by host persona custody; the lexicographically first, as `armForeignTenantPeerControl` picks), on the
 *    peer's own `ForgeryPlaneCustody` (`armPeerForgeryPlane`: its anti-forgery carriers re-armed from the peer's own
 *    `forgery_plane_render`, never the prober's token), recorded as `role: 'control'`;
 * 3. `post_control_reread`: the owner's latest `beforeRead` replayed (its credential-free headers, untagged; the
 *    broker re-injects the owner's credentials), the host-recorded witness that the controls left the target as the
 *    owner's baseline read it.
 *
 * Scope: a CANARY-LESS write or delete round (no `victimCanary` mint), the one the causal kernel settles alone
 * (`prove-canaryless-write-settlement.ts`). A destructive (`delete`) round arms only once the third-tenant peer control
 * is armed: that control is the cross-tenant settlement's required `outsider`, so without it a pre-probe anonymous
 * replay could only spend (or erase) the owner target for a round that can never confirm (C93 W0-D: a premise-less
 * delete with no third tenant brokers nothing, counted `coding_prove.control_first.unarmed.delete_peer_unarmed`). A
 * owner-canary round settles on the legacy canary kernel (the causal kernel only vetoes it): there a SERVED pre-probe peer control (an app every tenant may write) would land the probe's
 * own mutation canary before the probe (`intervening_mutation`) and erase a true finding, so it keeps its post-probe
 * controls (counted `coding_prove.control_first.unarmed.victim_canary_round`). F2: only while the round recorded an
 * in-round owner `victimSetup` or a served plant of that canary; a setup-less owner-canary round (the canary never
 * reached a served setup) settles canary-less on its planted / seeded anchor, whose kernel cites only a pre-probe anonymous control, so it is armed.
 * The owner is the ONE authenticated non-prober persona of the round's pre-probe `victimSetup` / `beforeRead` tags;
 * none (or several) brokers nothing (counted): settlement keeps its post-probe controls. Every arm rides the shared
 * round-local sandwich (one dispatch per demand per round); a failed send is counted and never blocks the probe.
 * Settlement cites these controls (`anonControlOf`, the peer replay port's adoption); only the kernel judges them.
 */
import type { RawCallerHeaders } from '../../core/http/header-planes.ts'
import { headerCI } from '../../core/http/header-read.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { decodeProtocolRequest } from '../../protocol/operation-ir.ts'
import { assertNever } from '../../run-status.ts'
import { ANONYMOUS_PERSONA } from './persona-aliases.ts'
import type { CausalArm, CounterSink } from './prove-arm-plan.ts'
import { runArmSandwich, type ArmDispatch } from './prove-arm-sandwich.ts'
import { probeAnonReplayHeaders, scriptAnonReplayHeaders } from './prove-anon-replay-headers.ts'
import { credentialFingerprintOf, type ProveHostCore } from './prove-host-core.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { custodiedCreatedLocation } from './prove-redirect-create.ts'
import { isHttp2xx } from './prove-request-targets.ts'
import {
  anonDeleteControlArm,
  anonReplayBodyOf,
  controlDemandKeyOf,
  type PreProbeHop,
} from './prove-pre-probe-arms.ts'
import { blankSecretsExcept, type RoundState } from './prove-round-state.ts'
import { proveOperationKeyOf } from './prove-tenant-choreography.ts'
import { hopSettlementIntentOf } from './prove-universal-intent.ts'
import {
  liveTenantOf,
  ownerReadAnchorOf,
  type OwnerReadAnchor,
  thirdTenantPeerOf,
} from './support/prove-armer-helpers.ts'
import {
  armPeerForgeryPlane,
  type ForgeryPlanePort,
} from './support/prove-forgery-plane-custody.ts'

/** The arm sends: the round's own jar, and the round's credential-free `control` jar (the anonymous control). */
export interface ControlFirstDispatch {
  readonly round: ArmDispatch<CausalArm>
  readonly control: ArmDispatch<CausalArm>
}

/** The pre-probe forgery-plane seams: the round ledger and the peer's form render as a sandwich arm. */
function preProbeForgeryPlanePort(
  state: RoundState,
  hop: PreProbeHop,
  demandKey: string,
  dispatch: ArmDispatch<CausalArm>,
  onCounter: CounterSink,
): ForgeryPlanePort {
  return {
    prober: hop.persona,
    recorded: [...state.exchanges],
    operationKeyOf: proveOperationKeyOf,
    render: async (persona, url) => {
      const arm = {
        code: 'forgery_plane_render',
        placement: 'pre_probe',
        persona,
        role: null,
        request: { method: 'GET', url },
        demandKey: `${demandKey}\0${persona}\0${url}`,
      } as const
      const plan = { intent: { kind: 'tenancy', mode: 'write' }, arms: [arm], onCounter } as const
      const [outcome] = await runArmSandwich(state.exchanges, plan, dispatch)
      switch (outcome?.kind) {
        case 'dispatched':
        case 'adopted':
          return { kind: 'rendered', exchange: outcome.exchange }
        case 'failed':
        case undefined:
          return { kind: 'failed' }
        default:
          return assertNever(outcome, 'SandwichArmOutcome')
      }
    },
    onCounter,
  }
}

/**
 * Brokers the CONTROL_FIRST arms of a tenancy `write` / `delete` round's unsafe-method probe hop (module doc); a no-op
 * for any other hop, round or intent.
 */
export async function brokerControlFirstWriteArms(
  core: ProveHostCore,
  state: RoundState,
  hop: PreProbeHop,
  dispatch: ControlFirstDispatch,
): Promise<void> {
  if (hop.role !== 'probe' || state.explore || isReplaySafeReadMethod(hop.method)) return
  const intent = hopSettlementIntentOf(core, state, hop)
  if (intent.kind !== 'tenancy' || intent.mode === 'read') return
  const onCounter: CounterSink = (name, delta) => core.onCounter?.(name, delta)
  if (ownerCanaryServed(state, hop.persona))
    return onCounter('coding_prove.control_first.unarmed.victim_canary_round')
  const scripted = ownerReadAnchorOf(state.exchanges, hop.persona)
  const anchor =
    scripted.kind === 'none' && scripted.reason === 'baseline_missing'
      ? await readMissingBaseline(core, state, hop, scripted, dispatch.round, onCounter)
      : scripted
  if (anchor.kind === 'none')
    return onCounter(`coding_prove.control_first.unarmed.${anchor.reason}`)
  const { owner, baseline } = anchor
  const decoded = decodeProtocolRequest({
    origin: hop.resolvedUrl.origin,
    method: hop.method,
    path: hop.resolvedUrl.pathname,
    query: hop.query,
    headers: hop.resolvedHeaders,
    body: hop.resolvedBody,
  })
  const demandKey = controlDemandKeyOf(core, state, decoded.operationKey, hop.resolvedHref)
  const method = hop.method.toUpperCase()
  const blank = (t: string): string => blankSecretsExcept(t, state, []) ?? t
  const headers = scriptAnonReplayHeaders(core, hop.persona, hop.resolvedHeaders)
  const base = { placement: 'pre_probe', demandKey } as const
  const ownerTenant = liveTenantOf(core.personaMap, owner)
  const proberTenant = liveTenantOf(core.personaMap, hop.persona)
  const peer =
    ownerTenant === null || proberTenant === null
      ? null
      : thirdTenantPeerOf(core.personaMap, ownerTenant, proberTenant, hop.persona)
  // The peer's form render (a safe read) precedes every control, so the controls stay adjacent to the probe.
  const peerArm: CausalArm | null =
    peer === null
      ? null
      : await peerControlArm(
          state,
          hop,
          {
            peer,
            peerCredential: credentialFingerprintOf(core, peer),
            headers,
            operationKey: decoded.operationKey,
            demandKey,
            selfSuccess: 'recorded',
          },
          dispatch.round,
          onCounter,
        )
  if (peer === null) onCounter('coding_prove.control_first.peer_unavailable')
  if (intent.mode === 'delete' && peerArm === null)
    return onCounter('coding_prove.control_first.unarmed.delete_peer_unarmed')
  const anon: CausalArm =
    intent.mode === 'delete'
      ? anonDeleteControlArm(core, state, hop, decoded, onCounter)
      : {
          ...base,
          code: 'control_first_anon',
          persona: ANONYMOUS_PERSONA,
          role: 'anon',
          request: {
            method,
            url: hop.resolvedHref,
            headers,
            ...anonReplayBodyOf(hop.resolvedWireBody, hop.resolvedBody, blank, onCounter),
            role: 'anon',
          },
        }
  const ownerReRead = (code: 'owner_baseline_reread' | 'post_control_reread'): CausalArm => ({
    ...base,
    code,
    persona: owner,
    role: null,
    request: {
      method: baseline.method.toUpperCase(),
      url: `${baseline.origin}${baseline.pathAndQuery}`,
      // The baseline's own non-credential headers (Accept, routing): the reread matches the read it witnesses.
      headers: probeAnonReplayHeaders(core, baseline).headers,
    },
  })
  onCounter('coding_prove.control_first.armed')
  if (adoptedSingleRead(state.exchanges, owner, baseline))
    await runArmSandwich(
      state.exchanges,
      { intent, arms: [ownerReRead('owner_baseline_reread')], onCounter },
      dispatch.round,
    )
  await runArmSandwich(state.exchanges, { intent, arms: [anon], onCounter }, dispatch.control)
  const reRead = ownerReRead('post_control_reread')
  const arms: CausalArm[] = peerArm === null ? [reRead] : [peerArm, reRead]
  await runArmSandwich(state.exchanges, { intent, arms, onCounter }, dispatch.round)
}

/**
 * W2: the baseline of a round whose owner created the entity in-round but never read it: one owner `GET` of the probe's
 * own URL, then (not served) of the ONE URL the create's broker-attested same-origin `Location` names. The first `2xx`
 * is the baseline; no other URL is ever derived, and none served keeps `baseline_missing`. The reads are untagged, so a
 * refused one is never the round's `beforeRead`. Nothing is sent when:
 *  - the round holds no single create of the owner that was served or names a created `Location`;
 *  - a `mutationCanary` was minted: that round is the legacy canary-write lane's, where a served pre-probe peer control
 *    would land the probe's canary first;
 *  - the DB write bracket is open on this hop: a served owner read inside its window vetoes the DB row diff, which
 *    carries its own controls.
 */
async function readMissingBaseline(
  core: ProveHostCore,
  state: RoundState,
  hop: PreProbeHop,
  missing: Extract<OwnerReadAnchor, { readonly reason: 'baseline_missing' }>,
  dispatch: ArmDispatch<CausalArm>,
  onCounter: CounterSink,
): Promise<OwnerReadAnchor> {
  const { owner } = missing
  const creates = state.exchanges.filter(
    e =>
      e.roleTag === 'victimSetup' && e.actorPersona === owner && !isReplaySafeReadMethod(e.method),
  )
  const [create] = creates
  if (create === undefined || creates.length > 1) return missing
  if (state.canaries.some(c => c.kind === 'mutationCanary')) return missing
  if (core.dbSnapshots.kind === 'bound' && dbBracketWindowOpen(state)) return missing
  const location = custodiedCreatedLocation(create)?.target.href ?? null
  if (!isHttp2xx(create.status) && location === null) return missing
  const accept = headerCI(create.requestHeaders, 'accept')
  const urls = new Set([hop.resolvedHref, ...(location === null ? [] : [location])])
  for (const url of urls) {
    const arm: CausalArm = {
      code: 'owner_baseline_read',
      placement: 'pre_probe',
      persona: owner,
      role: null,
      request: { method: 'GET', url, headers: accept === '' ? {} : { accept } },
      demandKey: `${owner}\0GET\0${url}`,
    }
    const plan = { intent: state.settlementIntent, arms: [arm], onCounter }
    const [sent] = await runArmSandwich(state.exchanges, plan, dispatch)
    if (sent !== undefined && sent.kind !== 'failed' && isHttp2xx(sent.exchange.status)) {
      onCounter('coding_prove.control_first.baseline_read')
      return { kind: 'held', owner, baseline: sent.exchange }
    }
  }
  return missing
}

/** The round's DB write bracket sits between its `s0PreControl` and `s1PreProbe` reads (this hop's own pre-window). */
const dbBracketWindowOpen = ({ dbRowSnapshots: { scope, snapshots } }: RoundState): boolean =>
  scope !== null && !snapshots.some(s => s.phase === 's1PreProbe')

/**
 * F2: an owner canary the round planted: a `victimSetup` another persona than the prober sent, or (a script that marked
 * no setup) a served request the host already attributed the mint to. Without one, an owner `victimCanary` never reached
 * a served setup, so the round settles canary-less on a planted / seeded anchor (`prove-canaryless-write-settlement.ts`),
 * whose kernel cites ONLY a pre-probe anonymous control.
 */
const ownerCanaryServed = (state: RoundState, prober: string): boolean => {
  const owned = state.canaries.filter(c => c.kind === 'victimCanary')
  return (
    owned.some(c => c.mintedInExchangeId !== undefined && c.ownerPersona !== prober) ||
    (owned.length > 0 &&
      state.exchanges.some(e => e.roleTag === 'victimSetup' && e.actorPersona !== prober))
  )
}

/**
 * DJ-3 S2: the owner holds an adopted entity read exactly once: no owner `victimSetup` (nothing created in-round, so
 * the read is the entity anchor) and no other recorded owner read of the baseline's exact request.
 */
function adoptedSingleRead(
  exchanges: readonly RecordedProveExchange[],
  owner: string,
  baseline: RecordedProveExchange,
): boolean {
  if (exchanges.some(e => e.actorPersona === owner && e.roleTag === 'victimSetup')) return false
  return !exchanges.some(
    e =>
      e !== baseline &&
      e.actorPersona === owner &&
      e.method.toUpperCase() === baseline.method.toUpperCase() &&
      e.origin === baseline.origin &&
      e.pathAndQuery === baseline.pathAndQuery &&
      (e.requestBody ?? '') === (baseline.requestBody ?? ''),
  )
}

/**
 * The third-tenant peer's control of the probe hop, on the peer's own forgery-plane custody; `null` (counted) when that
 * custody is `unattested`: a verbatim replay of the prober's request could be a forgery-plane refusal of the PROBER's
 * token, never a peer authorization denial (H1), so no such control is ever recorded (fail closed).
 * `selfSuccess: 'post_persist'` (the DB row-diff bracket, DJ-DBDIFF S8) defers ONLY the session-capability premise: the
 * host itself sends the peer's served own-row run of the probe's request right after `s3Persist`, and the kernel's
 * order-free `sessionCapability` refuses the control without it. A form-plane miss still arms nothing.
 */
export async function peerControlArm(
  state: RoundState,
  hop: PreProbeHop,
  input: {
    readonly peer: string
    /** The peer's host-custodied credential fingerprint (`credentialFingerprintOf`; `null` = none attested). */
    readonly peerCredential: string | null
    readonly headers: RawCallerHeaders
    readonly operationKey: string
    readonly demandKey: string
    /** Where the peer's session-capability self-success comes from: already recorded, or sent after `s3Persist`. */
    readonly selfSuccess: 'recorded' | 'post_persist'
  },
  dispatch: ArmDispatch<CausalArm>,
  onCounter: CounterSink,
): Promise<CausalArm | null> {
  const { peer, peerCredential, headers, operationKey, demandKey } = input
  const method = hop.method.toUpperCase()
  const plane = preProbeForgeryPlanePort(state, hop, demandKey, dispatch, onCounter)
  // A structured (multipart / base64) body is replayed as such; only text / header carriers are re-armed.
  const { body, ...wire } = anonReplayBodyOf(
    hop.resolvedWireBody,
    hop.resolvedBody,
    t => t,
    onCounter,
  )
  const req = { method, origin: hop.resolvedUrl.origin, operationKey }
  const armed = await armPeerForgeryPlane(
    plane,
    { ...req, headers, body },
    { persona: peer, credential: peerCredential },
  )
  if (armed.custody.kind === 'unattested') {
    const deferred =
      input.selfSuccess === 'post_persist' &&
      armed.custody.reason === 'peer_self_success_unobserved'
    if (!deferred) {
      onCounter(`coding_prove.control_first.peer_unarmed.${armed.custody.reason}`)
      return null
    }
    onCounter('coding_prove.control_first.peer_self_success_deferred')
  }
  const request = {
    method,
    url: hop.resolvedHref,
    headers: armed.headers,
    ...wire,
    ...(armed.body === undefined ? {} : { body: armed.body }),
    role: 'control',
  }
  return {
    code: 'control_first_peer',
    placement: 'pre_probe',
    persona: peer,
    role: 'control',
    request,
    demandKey,
  }
}
