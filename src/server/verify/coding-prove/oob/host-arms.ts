/**
 * Host-sent arms of one settling OOB round (`layer: verify`), sent only on the kernel's own rejection codes
 * (`attestOobRoundWithHostArms`):
 *   - `oob_control_missing`: mint an inert twin and replay the probe with ONLY the live carrier swapped for it. The
 *     kernel is control-first, so the probe flow then re-runs on a fresh live mint. A trigger carrying a value the
 *     create returned is never replayed (it would re-address the original object).
 *   - stored-sink `retrigger_as`: the same re-sequencing with each trigger hop sent as `principal_b`.
 *   - `oob_external_blind_webhook_only`: walk the `planOobEscalation` ladder; the first confirmed rung wins. Each
 *     rung awaits only its OWN carrier: an earlier carrier that never called back cannot hold up a rung whose
 *     callback already landed. A rung whose own carrier stays silent still spends the shared window.
 *
 * Every re-attest shares the round's ONE drain window; no arm opens a fresh one.
 */
import { isErr, mapResult, type Result } from '../../../core/fx/result.ts'
import { decodeURIComponentSafe } from '../../../core/url/decode-uri-component.ts'
import {
  attestOobAddressClass,
  type OobAddressClass,
} from '../../../kernel/support/oob-custody-trigger.ts'
import { STORED_SINK_COUNTER } from '../projector/stored-sink-adopt.ts'
import {
  asksForPrincipalBTrigger,
  hasCallerAuthHeaders,
  planStoredSinkArm,
  type StoredSinkPersona,
} from '../choreography/stored-sink.ts'
import { plantingWriteCommitOf } from '../prove-browser-planting-write.ts'
import type {
  InternalSentinelPort,
  NoCallbackAddress,
  ProveOobCarrier,
  ProveOobMint,
} from '../prove-host-ports.ts'
import type { BodyNotBuilt } from '../prove-http-body.ts'
import { swapRecordedWireBody } from '../prove-recorded-wire-body.ts'
import type { RecordedProveExchange } from '../prove-rejection-diagnostics.ts'
import type { ProveHttpRequest } from '../prove-sandbox-api.ts'
import {
  NonAuthzLeafDepthExceededError,
  scalarLeaves,
  tryParseJson,
} from '../support/json-leaves.ts'
import { isRefusalTwinStep, noCallbackAddressError, planOobEscalation } from './carrier-mint.ts'
import {
  OOB_EXTERNAL_BLIND_WEBHOOK_ONLY,
  type OobCarrierRung,
  oobRoundDrainReject,
  type ProveOobRoundAttestation,
} from './round-attestation.ts'

/**
 * The host-arm I/O of one settling OOB round. `attest` settles the round's current exchanges + mints through the kernel
 * `oob_custody` oracle; `mint` records a broker canary on the round, or says why it has no such address; `dispatch`
 * sends + records one host arm into the round.
 */
export interface OobHostArmPort {
  /** The broker's socket-verified internal sentinel (Tier-B and `internal_https` rungs need it `bound`). */
  readonly internalSentinel: () => InternalSentinelPort
  readonly addressClass: () => OobAddressClass
  readonly exchanges: () => readonly RecordedProveExchange[]
  readonly mints: () => readonly ProveOobMint[]
  /** The sandbox handle a script substituted to `mint.value` (the raw request carries the handle), else null. */
  readonly handleOf: (mint: ProveOobMint) => string | null
  readonly mint: (carrier: ProveOobCarrier) => Result<ProveOobMint, NoCallbackAddress>
  readonly dispatch: (persona: string, req: ProveHttpRequest) => Promise<RecordedProveExchange>
  /** Kernel attestation of the round as it stands, awaiting `rung` inside the round's ONE drain window. */
  readonly attest: (rung: OobCarrierRung) => Promise<ProveOobRoundAttestation>
  /** The round's personas relative to `actor`'s principal (the stored-sink planner's `principal_b` candidates). */
  readonly sinkPersonasOf: (actor: RecordedProveExchange) => readonly StoredSinkPersona[]
  readonly onCounter: (name: string) => void
}

/** Role tag of host-sent arms (never `probe` / `control`: the OOB assembly selects arms by broker custody). */
const HOST_ARM_ROLE_TAG = 'setup'

/** The resolved (handle-substituted, as sent) request planes of a recorded round exchange, lowercased. */
const planesOf = (e: RecordedProveExchange): string[] =>
  [e.pathAndQuery, ...Object.values(e.requestHeaders), e.requestBody ?? ''].map(v =>
    v.toLowerCase(),
  )
const carries = (e: RecordedProveExchange, token: string): boolean =>
  planesOf(e).some(v => v.includes(token))

/**
 * The round's probe carriage: the newest non-readback exchange carrying exactly one live mint, plus the `afterRead`
 * hops recorded after it (`stored_flow`: the create -> trigger flow's trigger / readback hops; none: `single_hop`).
 */
type ProbeCarriage =
  | {
      readonly kind: 'single_hop' | 'stored_flow'
      readonly exchange: RecordedProveExchange
      readonly mint: ProveOobMint
      readonly followUps: readonly RecordedProveExchange[]
    }
  | { readonly kind: 'none' | 'ambiguous' | 'create_bound_trigger' }
type CarriedProbe = Extract<ProbeCarriage, { readonly exchange: RecordedProveExchange }>
const isCarried = (c: ProbeCarriage): c is CarriedProbe =>
  c.kind === 'single_hop' || c.kind === 'stored_flow'
/** Role tag of a replayed stored-flow trigger hop (the OOB trigger lineage binds `afterRead` hops). */
const TRIGGER_ROLE_TAG = 'afterRead'

function probeCarriage(port: OobHostArmPort): ProbeCarriage {
  const live = port.mints().filter(m => m.carrier !== 'inert')
  const xs = port.exchanges()
  const at = xs.findLastIndex(e => e.roleTag !== 'afterRead' && live.some(m => carries(e, m.token)))
  const exchange = xs[at]
  if (!exchange) return { kind: 'none' }
  const carried = live.filter(m => carries(exchange, m.token))
  if (carried.length !== 1) return { kind: 'ambiguous' }
  const followUps = xs.slice(at + 1).filter(e => e.roleTag === TRIGGER_ROLE_TAG)
  if (followUps.length === 0) return { kind: 'single_hop', exchange, mint: carried[0]!, followUps }
  // A verbatim trigger replay re-addresses the ORIGINAL created object when the trigger carries a value the create
  // (or an earlier trigger) returned: the host never re-resolves ids, so such a flow stays a script-side control.
  if (
    followUps.some((t, i) => triggerCarriesResponseValue(t, [exchange, ...followUps.slice(0, i)]))
  )
    return { kind: 'create_bound_trigger' }
  return { kind: 'stored_flow', exchange, mint: carried[0]!, followUps }
}

/** String / number scalar leaves of a JSON document; `null` = unreadable past the verify leaf-depth ceiling. */
function valueLeaves(json: unknown): string[] | null {
  if (json === undefined || json === null) return []
  try {
    return scalarLeaves(json).flatMap(([, v]) => (typeof v === 'boolean' ? [] : [String(v)]))
  } catch (err) {
    if (!(err instanceof NonAuthzLeafDepthExceededError)) throw err
    return null
  }
}
/**
 * Whether trigger `t` carries, as an exact decoded path segment, query value, header value or JSON body leaf, a scalar
 * leaf one of `sources` returned in its response. An unreadable plane counts as carrying one (fail closed: no replay).
 */
function triggerCarriesResponseValue(
  t: RecordedProveExchange,
  sources: readonly RecordedProveExchange[],
): boolean {
  const returned = new Set<string>()
  for (const src of sources) {
    const leaves = valueLeaves(src.responseJson ?? tryParseJson(src.responseBody))
    if (leaves === null) return true
    for (const v of leaves) returned.add(v)
  }
  const [path = '', query = ''] = t.pathAndQuery.split('?', 2)
  const body = valueLeaves(tryParseJson(t.requestBody))
  if (body === null) return true
  const sent = [
    ...path.split('/').filter(Boolean).map(decodeURIComponentSafe),
    ...new URLSearchParams(query).values(),
    ...Object.values(t.requestHeaders),
    ...body,
  ]
  return sent.some(v => returned.has(v))
}

/**
 * The probe's raw script request replayed with ONLY the live carrier swapped for `to`: its sandbox handle and its
 * verbatim / URL-encoded value (every other handle re-resolves exactly as on the original send).
 */
function swappedReplay(
  e: RecordedProveExchange,
  from: { readonly value: string; readonly handle: string | null },
  to: string,
  role: string,
): Result<ProveHttpRequest, BodyNotBuilt> {
  const pairs: [string, string][] = [
    [from.value, to],
    [encodeURIComponent(from.value), encodeURIComponent(to)],
    ...(from.handle ? [[from.handle, to] as [string, string]] : []),
  ]
  const swap = (t: string): string => pairs.reduce((acc, [a, b]) => acc.split(a).join(b), t)
  return mapResult(swapRecordedWireBody(e, swap), wire => ({
    method: e.method,
    url: swap(e.rawRequestUrl),
    headers: Object.fromEntries(Object.entries(e.rawRequestHeaders).map(([k, v]) => [k, swap(v)])),
    body: e.rawRequestBody === undefined ? undefined : swap(e.rawRequestBody),
    ...wire,
    role,
  }))
}

/** Who sends a replayed stored-flow trigger hop: its recorded actor, or the stored-sink armer's `principal_b`. */
type TriggerPersona =
  | { readonly kind: 'recorded' }
  | { readonly kind: 'override'; readonly persona: string }
const RECORDED_TRIGGER: TriggerPersona = Object.freeze({ kind: 'recorded' })

/** What replaying a carriage with another mint did; `body_not_built`: a hop of it cannot carry the mint, none was sent. */
type CarriageReplay = 'carried' | 'not_carried' | 'body_not_built'

/**
 * Replay the carriage with `next` swapped in, then (stored flow) each recorded trigger hop in order, swapped alike and
 * sent as `trigger` names; `carried` iff the recorded create carries `next` and no longer the probe token. An override
 * persona never replays a flow whose script set its own credential header (nothing is sent): the replay would carry
 * the recorded caller's credential under `principal_b`'s name.
 */
async function replayWith(
  port: OobHostArmPort,
  c: CarriedProbe,
  next: ProveOobMint,
  trigger: TriggerPersona,
): Promise<CarriageReplay> {
  if (trigger.kind === 'override' && [c.exchange, ...c.followUps].some(hasCallerAuthHeaders)) {
    port.onCounter(`${STORED_SINK_COUNTER}.rejected.write_carries_caller_auth_headers`)
    return 'not_carried'
  }
  const from = { value: c.mint.value, handle: port.handleOf(c.mint) }
  const create = swappedReplay(c.exchange, from, next.value, HOST_ARM_ROLE_TAG)
  if (isErr(create)) return 'body_not_built'
  const triggers: { readonly persona: string; readonly req: ProveHttpRequest }[] = []
  for (const t of c.followUps) {
    const req = swappedReplay(t, from, next.value, TRIGGER_ROLE_TAG)
    if (isErr(req)) return 'body_not_built'
    const persona = trigger.kind === 'override' ? trigger.persona : t.actorPersona
    triggers.push({ persona, req: req.value })
  }
  const sent = await port.dispatch(c.exchange.actorPersona, create.value)
  if (!carries(sent, next.token) || carries(sent, c.mint.token)) return 'not_carried'
  for (const { persona, req } of triggers) await port.dispatch(persona, req)
  return 'carried'
}

/** Mint `carrier` on the run broker; a missing address is counted. */
function mintArm(
  port: OobHostArmPort,
  carrier: ProveOobCarrier,
  counter: string,
): Result<ProveOobMint, NoCallbackAddress> {
  const minted = port.mint(carrier)
  if (isErr(minted)) port.onCounter(`${counter}.unminted`)
  return minted
}

/** The probe's fresh live carrier after its brokered inert control, or the step that left the round unarmed. */
type BrokeredControl =
  | { readonly kind: 'brokered'; readonly mint: ProveOobMint }
  | {
      readonly kind: 'unarmed'
      readonly reason: 'probe_not_replayable' | 'unminted' | Exclude<CarriageReplay, 'carried'>
    }

const unarmedControl = (
  reason: Extract<BrokeredControl, { kind: 'unarmed' }>['reason'],
): BrokeredControl => ({ kind: 'unarmed', reason })

/** Broker the missing inert control, then re-run the probe on a fresh live carrier. */
async function brokerInertControl(
  port: OobHostArmPort,
  trigger: TriggerPersona,
): Promise<BrokeredControl> {
  const c = probeCarriage(port)
  if (!isCarried(c)) {
    port.onCounter(`coding_prove.oob.inert_autobroker.${c.kind}_skipped`)
    return unarmedControl('probe_not_replayable')
  }
  const inert = mintArm(port, 'inert', 'coding_prove.oob.inert_autobroker')
  if (isErr(inert)) return unarmedControl('unminted')
  const control = await replayWith(port, c, inert.value, trigger)
  if (control !== 'carried') {
    port.onCounter(`coding_prove.oob.inert_autobroker.${control}`)
    return unarmedControl(control)
  }
  // Kernel control-first (K4 and the causal `TWIN_FIRST` order alike, P2-2B-Pre-5k5): the control's single hop, or its
  // create + trigger, must end before the probe's first arm starts, so the probe (flow) re-runs after the control on a
  // fresh live mint of its own carrier (the newest live carrier is the probe).
  const live = mintArm(port, c.mint.carrier, 'coding_prove.oob.inert_autobroker')
  if (isErr(live)) return unarmedControl('unminted')
  const rerun = await replayWith(port, c, live.value, trigger)
  if (rerun !== 'carried') {
    port.onCounter(`coding_prove.oob.inert_autobroker.probe_rerun_${rerun}`)
    return unarmedControl(rerun)
  }
  port.onCounter(`coding_prove.oob.inert_autobroker.${c.kind}_probe_rerun`)
  port.onCounter('coding_prove.oob.inert_control_brokered')
  return { kind: 'brokered', mint: live.value }
}

/** Escalate a blind-webhook rejection through the OOB auto-armer ladder (single-hop and stored-flow probes). */
async function escalateBlindWebhook(
  port: OobHostArmPort,
  rejected: Extract<ProveOobRoundAttestation, { kind: 'rejected' }>,
): Promise<ProveOobRoundAttestation> {
  const c = probeCarriage(port)
  if (!isCarried(c)) {
    port.onCounter(`coding_prove.auto_armer.oob_escalation.${c.kind}_skipped`)
    return rejected
  }
  const escalation = {
    internalSentinel: port.internalSentinel,
    addressClass: port.addressClass,
    mint: (carrier: ProveOobCarrier) =>
      mintArm(port, carrier, `coding_prove.auto_armer.oob_escalation.${carrier}`),
    replay: (mint: ProveOobMint) => replayWith(port, c, mint, RECORDED_TRIGGER),
    attest: (mint: ProveOobMint) => port.attest({ kind: 'minted', mint }),
    onCounter: port.onCounter,
  }
  return escalateOobArms(escalation, c.mint.carrier, rejected)
}

/**
 * Stored-sink `retrigger_as` (`choreography/stored-sink.ts`): a committed stored flow whose trigger rode the
 * creating actor (`trigger_is_actor`) or whose control ran no trigger (`oob_control_trigger_missing`) is re-sequenced
 * control-first (`inert -> live`), each create sent as its recorded actor (`principal_a`) and every trigger hop as
 * `principal_b`, then re-attested inside the round's ONE drain window. A re-attested rejection moves on to the next
 * planned principal; the last one stands when none confirms. Only those two rejections reach this arm.
 */
async function retriggerAsPrincipalB(
  port: OobHostArmPort,
  rejected: Extract<ProveOobRoundAttestation, { kind: 'rejected' }>,
): Promise<ProveOobRoundAttestation> {
  const c = probeCarriage(port)
  // The trigger addresses the original created object by its id, and a replayed create would return another one.
  if (c.kind === 'create_bound_trigger') {
    port.onCounter(`${STORED_SINK_COUNTER}.declined.${c.kind}`)
    return rejected
  }
  // A committed create: `2xx`, or the kernel's same-origin `302` / `303` Post-Redirect-Get (as a browser planting write).
  const committed = c.kind === 'stored_flow' && plantingWriteCommitOf(c.exchange) !== null
  const write = committed ? c.exchange : null
  const plan = planStoredSinkArm({
    rejectCode: rejected.reasonCode,
    write,
    personas: write === null ? [] : port.sinkPersonasOf(write),
    surface: { kind: 'oob', triggers: committed ? c.followUps : [] },
  })
  if (plan.kind === 'declined') {
    port.onCounter(`${STORED_SINK_COUNTER}.declined.${plan.reason}`)
    return rejected
  }
  let standing = rejected
  for (const step of plan.steps) {
    // Browser render / replant steps never plan on an OOB surface.
    if (step.kind !== 'retrigger_as') continue
    const control = await brokerInertControl(port, { kind: 'override', persona: step.persona })
    if (control.kind === 'unarmed') {
      port.onCounter(`${STORED_SINK_COUNTER}.rejected.${control.reason}`)
      continue
    }
    const next = await port.attest({ kind: 'minted', mint: control.mint })
    if (next.kind === 'drain_rejected') {
      port.onCounter(`${STORED_SINK_COUNTER}.rejected.${oobRoundDrainReject(next.witness)[0]}`)
      continue
    }
    port.onCounter(
      `${STORED_SINK_COUNTER}.${next.kind === 'rejected' ? `rejected.${next.reasonCode}` : 'confirmed'}`,
    )
    if (next.kind !== 'rejected') return next
    // The causal kernel's verdict over the re-sequenced round (a clean twin's `oob_no_connection_hit` included).
    standing = next
    // This principal's trigger did call back, only externally: the escalation ladder replays exactly this flow.
    if (next.reasonCode === OOB_EXTERNAL_BLIND_WEBHOOK_ONLY) break
  }
  return standing
}

/** The host-arm I/O of one escalating round (the probe carriage, single-hop or stored flow, is resolved by the caller). */
export interface OobEscalationPort {
  readonly internalSentinel: () => InternalSentinelPort
  readonly addressClass: () => OobAddressClass
  /** Mint `carrier` on the run broker (the caller counts a missing address). */
  readonly mint: (carrier: ProveOobCarrier) => Result<ProveOobMint, NoCallbackAddress>
  /** Replay the probe with `mint` swapped in; `carried` iff the recorded arm carries it and no longer the probe token. */
  readonly replay: (mint: ProveOobMint) => Promise<CarriageReplay>
  /** Re-settle the round on the rung's own `mint`, inside its ONE drain window (a rung never reopens it). */
  readonly attest: (mint: ProveOobMint) => Promise<ProveOobRoundAttestation>
  readonly onCounter: (name: string) => void
}

/**
 * Escalate a blind-webhook rejection of a probe flow that carried `probeCarrier`: walk the planned rungs, each a
 * fresh broker mint replayed in the probe's place then re-settled by the kernel; the first non-rejected verdict wins. A
 * co-hosted `internal` rung is only sent: it is the refusal twin the `redirect` rung is settled with.
 */
export async function escalateOobArms(
  port: OobEscalationPort,
  probeCarrier: ProveOobCarrier,
  rejected: Extract<ProveOobRoundAttestation, { kind: 'rejected' }>,
): Promise<ProveOobRoundAttestation> {
  const att = attestOobAddressClass(port.addressClass())
  const plan = planOobEscalation(probeCarrier, port.internalSentinel(), att)
  if (plan.kind === 'declined') {
    port.onCounter(`coding_prove.auto_armer.oob_escalation_declined.${plan.reason}`)
    return rejected
  }
  const refusals: string[] = []
  for (const step of plan.steps) {
    const counter = `coding_prove.auto_armer.oob_escalation.${step}`
    const minted = port.mint(step)
    if (isErr(minted)) {
      refusals.push(`${step}: ${noCallbackAddressError(minted.error).message}`)
      continue
    }
    const mint = minted.value
    const replayed = await port.replay(mint)
    if (replayed !== 'carried') {
      port.onCounter(`${counter}.${replayed}`)
      continue
    }
    port.onCounter('coding_prove.auto_armer.oob_escalation_sent')
    // A refusal twin is judged beside the redirect that follows it. A refused one never calls back, so awaiting it here
    // would spend the round's one drain window.
    if (isRefusalTwinStep(step, att)) {
      port.onCounter(`${counter}.refusal_twin_sent`)
      continue
    }
    const next = await port.attest(mint)
    // A rung whose own carrier base cannot route (`drain_rejected`) moves on to the next rung, like a rejection.
    if (next.kind === 'drain_rejected') {
      port.onCounter(`${counter}.${oobRoundDrainReject(next.witness)[0]}`)
      continue
    }
    if (next.kind !== 'rejected') return next
    port.onCounter(`${counter}.${next.reasonCode}`)
  }
  // Every rung rejected: the round settles on the kernel's own verdict over the script's probe. A rung the broker
  // refused to mint was never tried, so the hint names it.
  return refusals.length === 0
    ? rejected
    : { ...rejected, hint: `${rejected.hint} Host escalation not minted: ${refusals.join(' ')}` }
}

/**
 * Settle an OOB round with host arms: the plain kernel attestation, then (only on the rejection codes above) an
 * auto-brokered inert control, the stored-sink `principal_b` re-trigger, and the auto-armer escalation ladder. Any
 * other verdict is relayed verbatim.
 */
export async function attestOobRoundWithHostArms(
  port: OobHostArmPort,
): Promise<ProveOobRoundAttestation> {
  let out = await port.attest({ kind: 'script' })
  if (out.kind === 'rejected' && out.reasonCode === 'oob_control_missing') {
    const control = await brokerInertControl(port, RECORDED_TRIGGER)
    if (control.kind === 'brokered') out = await port.attest({ kind: 'minted', mint: control.mint })
  }
  if (out.kind === 'rejected' && asksForPrincipalBTrigger(out.reasonCode))
    out = await retriggerAsPrincipalB(port, out)
  if (out.kind === 'rejected' && out.reasonCode === OOB_EXTERNAL_BLIND_WEBHOOK_ONLY)
    return escalateBlindWebhook(port, out)
  return out
}
