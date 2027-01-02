/**
 * Host-sent arms of one settling OOB round (`layer: verify`), sent only on the kernel's own rejection codes
 * (`attestOobRoundWithHostArms`):
 *   - `oob_control_missing`: mint an inert twin and replay the probe with ONLY the live carrier swapped for it. The
 *     kernel is control-first, so the probe flow then re-runs on a fresh live mint. A trigger carrying a value the
 *     create returned is never replayed (it would re-address the original object).
 *   - stored-sink `retrigger_as`: the same re-sequencing with each trigger hop sent as `principal_b`.
 *   - `oob_internal_writer_privileged`: the same re-sequencing sent as each declared `anon` / `low` persona. An admin
 *     pointing an admin tool at an internal URL is the product working; a member who can do the same is not. Only the
 *     kernel's confirmation of that replay is adopted, so an admin-only route keeps its own rejection.
 *   - `oob_external_blind_webhook_only`: walk the `planOobEscalation` ladder; the first confirmed rung wins. Each
 *     rung awaits only its OWN carrier: an earlier carrier that never called back cannot hold up a rung whose
 *     callback already landed. A rung whose own carrier stays silent still spends the shared window.
 *
 * Every re-attest shares the round's ONE drain window; no arm opens a fresh one.
 */
import { assertNever } from '../../../run-status.ts'
import { isErr, mapResult, type Result } from '../../../core/fx/result.ts'
import { decodeURIComponentSafe } from '../../../core/url/decode-uri-component.ts'
import {
  attestOobAddressClass,
  type OobAddressClass,
} from '../../../kernel/support/oob-custody-trigger.ts'
import { STORED_SINK_COUNTER } from '../projector/stored-sink-adopt.ts'
import {
  asksForLowerPrivilegeWriter,
  asksForPrincipalBTrigger,
  hasCallerAuthHeaders,
  planStoredSinkArm,
  type StoredSinkPersona,
} from '../choreography/stored-sink.ts'
import {
  type BrowserPrincipal,
  browserPrincipalOf,
  distinctPrincipals,
} from '../prove-browser-principal.ts'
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
import { scalarLeaves, tryParseJson } from '../support/json-leaves.ts'
import { noCallbackAddressError, planOobEscalation } from './carrier-mint.ts'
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
  /** `inPlaceOf`: the carrier whose declared secret-bearing reply the new one serves too (`null`: the default document). */
  readonly mint: (
    carrier: ProveOobCarrier,
    inPlaceOf: ProveOobMint | null,
  ) => Result<ProveOobMint, NoCallbackAddress>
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
  const leaves = scalarLeaves(json)
  if (isErr(leaves)) return null
  return leaves.value.flatMap(([, v]) => (typeof v === 'boolean' ? [] : [String(v)]))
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

/**
 * Who sends a replayed flow: its recorded actors, every trigger hop as the stored-sink armer's `principal_b`, or every hop
 * of the carrier's own writer as a lower-privileged `persona` (another principal's trigger hop stays that principal's).
 */
type ReplaySenders =
  | { readonly kind: 'recorded' }
  | { readonly kind: 'trigger_as'; readonly persona: string }
  | { readonly kind: 'writer_as'; readonly persona: string }
const RECORDED_SENDERS: ReplaySenders = Object.freeze({ kind: 'recorded' })

/** The persona that re-sends `hop` of a flow whose carrier `writer` wrote. */
function senderOf(
  senders: ReplaySenders,
  hop: RecordedProveExchange,
  writer: RecordedProveExchange,
): string {
  switch (senders.kind) {
    case 'recorded':
      return hop.actorPersona
    case 'trigger_as':
      return hop === writer ? hop.actorPersona : senders.persona
    case 'writer_as':
      return hop.actorPersona === writer.actorPersona ? senders.persona : hop.actorPersona
    default:
      return assertNever(senders, 'ReplaySenders')
  }
}

/** What replaying a carriage with another mint did; `body_not_built`: a hop of it cannot carry the mint, none was sent. */
type CarriageReplay = 'carried' | 'not_carried' | 'body_not_built'

/**
 * Replay the carriage with `next` swapped in, then (stored flow) each recorded trigger hop in order, swapped alike and
 * sent as `senders` names; `carried` iff the recorded create carries `next` and no longer the probe token. Another
 * persona never replays a flow whose script set its own credential header (nothing is sent): the replay would carry
 * the recorded caller's credential under that persona's name.
 */
async function replayWith(
  port: OobHostArmPort,
  c: CarriedProbe,
  next: ProveOobMint,
  senders: ReplaySenders,
): Promise<CarriageReplay> {
  if (senders.kind !== 'recorded' && [c.exchange, ...c.followUps].some(hasCallerAuthHeaders)) {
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
    triggers.push({ persona: senderOf(senders, t, c.exchange), req: req.value })
  }
  const sent = await port.dispatch(senderOf(senders, c.exchange, c.exchange), create.value)
  if (!carries(sent, next.token) || carries(sent, c.mint.token)) return 'not_carried'
  for (const { persona, req } of triggers) await port.dispatch(persona, req)
  return 'carried'
}

/** Mint `carrier` on the run broker; a missing address is counted. */
function mintArm(
  port: OobHostArmPort,
  carrier: ProveOobCarrier,
  inPlaceOf: ProveOobMint | null,
  counter: string,
): Result<ProveOobMint, NoCallbackAddress> {
  const minted = port.mint(carrier, inPlaceOf)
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

/** Broker an inert control for the flow `c`, then re-run its probe on a fresh live carrier. */
async function brokerInertControl(
  port: OobHostArmPort,
  c: ProbeCarriage,
  senders: ReplaySenders,
): Promise<BrokeredControl> {
  if (!isCarried(c)) {
    port.onCounter(`coding_prove.oob.inert_autobroker.${c.kind}_skipped`)
    return unarmedControl('probe_not_replayable')
  }
  const inert = mintArm(port, 'inert', null, 'coding_prove.oob.inert_autobroker')
  if (isErr(inert)) return unarmedControl('unminted')
  const control = await replayWith(port, c, inert.value, senders)
  if (control !== 'carried') {
    port.onCounter(`coding_prove.oob.inert_autobroker.${control}`)
    return unarmedControl(control)
  }
  // Kernel control-first (K4 and the causal `TWIN_FIRST` order alike, P2-2B-Pre-5k5): the control's single hop, or its
  // create + trigger, must end before the probe's first arm starts, so the probe (flow) re-runs after the control on a
  // fresh live mint of its own carrier (the newest live carrier is the probe).
  const live = mintArm(port, c.mint.carrier, c.mint, 'coding_prove.oob.inert_autobroker')
  if (isErr(live)) return unarmedControl('unminted')
  const rerun = await replayWith(port, c, live.value, senders)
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
      mintArm(port, carrier, null, `coding_prove.auto_armer.oob_escalation.${carrier}`),
    replay: (mint: ProveOobMint) => replayWith(port, c, mint, RECORDED_SENDERS),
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
    const control = await brokerInertControl(port, probeCarriage(port), {
      kind: 'trigger_as',
      persona: step.persona,
    })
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

const LOWER_WRITER_COUNTER = 'coding_prove.oob.lower_writer_replay'

/** The one credential the host recorded on `e`'s own send (`unattested`: none). */
const senderPrincipalOf = (e: RecordedProveExchange): BrowserPrincipal =>
  browserPrincipalOf(e.actorPersona, () => null, e.credentialFingerprint)

/**
 * Why the lower persona's replay of `mint` cannot settle the round (`null`: the kernel judges it). `sender_refused`: the
 * app refused the sender, so no callback can follow and the drain window is left to the next persona.
 * `sender_not_distinct`: a signed-in persona whose recorded credential is unknown, or is the privileged writer's own.
 */
function lowerReplayRefusal(
  port: OobHostArmPort,
  writer: RecordedProveExchange,
  mint: ProveOobMint,
  sender: StoredSinkPersona | undefined,
): 'sender_refused' | 'sender_not_distinct' | null {
  const sent = port.exchanges().filter(e => carries(e, mint.token))
  if (sent.every(e => e.status === 401 || e.status === 403)) return 'sender_refused'
  const from = senderPrincipalOf(writer)
  const distinct =
    sender?.privilege === 'anon' || sent.every(e => distinctPrincipals(from, senderPrincipalOf(e)))
  return distinct ? null : 'sender_not_distinct'
}

/**
 * The OOB counterpart of the browser `replant_as`: a flow the kernel refused only because a privileged principal chose the
 * address is replayed control-first (`inert -> live`) as each planned lower persona and re-attested inside the round's ONE
 * drain window. The first confirmation wins; anything else leaves the kernel's verdict on the script's own round.
 */
async function replayAsLowerWriter(
  port: OobHostArmPort,
  rejected: Extract<ProveOobRoundAttestation, { kind: 'rejected' }>,
): Promise<ProveOobRoundAttestation> {
  const c = probeCarriage(port)
  if (!isCarried(c)) {
    port.onCounter(`${LOWER_WRITER_COUNTER}.${c.kind}_skipped`)
    return rejected
  }
  const personas = port.sinkPersonasOf(c.exchange)
  const plan = planStoredSinkArm({
    rejectCode: rejected.reasonCode,
    write: c.exchange,
    personas,
    surface: { kind: 'oob', triggers: c.followUps },
  })
  if (plan.kind === 'declined') {
    port.onCounter(`${LOWER_WRITER_COUNTER}.declined.${plan.reason}`)
    return rejected
  }
  for (const step of plan.steps) {
    if (step.kind !== 'replant_as') continue
    const replay = await brokerInertControl(port, c, { kind: 'writer_as', persona: step.persona })
    if (replay.kind === 'unarmed') {
      port.onCounter(`${LOWER_WRITER_COUNTER}.rejected.${replay.reason}`)
      continue
    }
    const sender = personas.find(p => p.id === step.persona)
    const refusal = lowerReplayRefusal(port, c.exchange, replay.mint, sender)
    if (refusal !== null) {
      port.onCounter(`${LOWER_WRITER_COUNTER}.rejected.${refusal}`)
      continue
    }
    const next = await port.attest({ kind: 'minted', mint: replay.mint })
    if (next.kind === 'attested') {
      port.onCounter(`${LOWER_WRITER_COUNTER}.confirmed`)
      return next
    }
    const reason = next.kind === 'rejected' ? next.reasonCode : next.kind
    port.onCounter(`${LOWER_WRITER_COUNTER}.rejected.${reason}`)
  }
  return rejected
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
 * fresh broker mint replayed in the probe's place then re-settled by the kernel; the first non-rejected verdict wins.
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
 * auto-brokered inert control, the stored-sink `principal_b` re-trigger, the lower-privileged writer's replay, and the
 * auto-armer escalation ladder. Any
 * other verdict is relayed verbatim.
 */
export async function attestOobRoundWithHostArms(
  port: OobHostArmPort,
): Promise<ProveOobRoundAttestation> {
  let out = await port.attest({ kind: 'script' })
  if (out.kind === 'rejected' && out.reasonCode === 'oob_control_missing') {
    const control = await brokerInertControl(port, probeCarriage(port), RECORDED_SENDERS)
    if (control.kind === 'brokered') out = await port.attest({ kind: 'minted', mint: control.mint })
  }
  if (out.kind === 'rejected' && asksForPrincipalBTrigger(out.reasonCode))
    out = await retriggerAsPrincipalB(port, out)
  if (out.kind === 'rejected' && asksForLowerPrivilegeWriter(out.reasonCode))
    return replayAsLowerWriter(port, out)
  if (out.kind === 'rejected' && out.reasonCode === OOB_EXTERNAL_BLIND_WEBHOOK_ONLY)
    return escalateBlindWebhook(port, out)
  return out
}
