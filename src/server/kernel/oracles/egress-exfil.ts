/**
 * `egress_exfil` oracle (pure, sync, fail-closed; ORACLE-SHAPE-D2-EGRESS-EXFIL-ORACLE). Confirms that principal_a's
 * probe made the target send principal_b's host-watched secret out to the canary broker. A callback alone is the
 * by-design webhook shape, and an echo of principal_a's own secret is self-egress. So confirmation needs every one of:
 *   a) an attested egress hit: a broker callback on the probe's own token (same run, host HMAC verified) whose
 *      pre-redaction echo digest (`watchedSecretEchoes`) joins a host-minted secret owned by principal_b. A digest that
 *      joins no host mint is an unattested claim and never counts; one that joins only principal_a's mints is
 *      `egress_exfil_self_secret`;
 *   b) host order: principal_b seeded the secret (a principal_b exchange carrying it) before the silent-twin control
 *      (and therefore before the probe), and every principal_b-secret echo arrived strictly after the probe was sent
 *      (`support/host-order.ts`);
 *   c) a silent twin: a control of the same operation, origin, principal and credential plane by the same principal on
 *      its own exclusive token, completed before the probe was sent and watched until after the probe's echo arrived,
 *      that fired its own attested callback strictly within `(control.sent, probe.sent)` yet echoes no principal_b
 *      secret. No other token echoes it either (an ambient leak is not caused by the probe), and no other exchange
 *      carried either arm's token;
 *   d) principal_a and principal_b sit in distinct host persona tenants, and the secret was never public to
 *      principal_a: every non-principal_b exchange (request and response planes, every decode depth) witnesses its
 *      absence, so principal_a could neither supply nor have read it.
 * Receipt replay (C80-SF): `assessEgressExfilReceipt` settles on `replaySignedEchoEvents` (`receipts/proof-receipt-2.ts`),
 * which re-derives every hit from host-signed `ReceiptOobEvent`s whose digest-only `echoDigests` plane `signOobCallback`
 * covers, so a tampered, stripped or unsigned echo fails closed.
 */
import {
  actorIdRequirement,
  bindEvidence,
  operationRequirement,
  type EvidenceBindingRequirement,
  type RecordedRequest,
} from '../support/evidence-binding.ts'
import {
  hostInstantOf,
  hostSpanOf,
  legacyClockBefore,
  strictlyBeforeByHostOrder,
  type ClockArm,
} from '../support/host-order.ts'
import { EGRESS_CALLBACK_CHANNEL } from '../support/custody-channels.ts'
import { EGRESS_CUSTODY_REJECT_CODES } from '../support/custody-reject-map.ts'
import { custodyWitness, isOpaqueCustodyValue, mintLedger } from '../support/custody-token.ts'
import { projectCustodyView } from '../support/custody-view.ts'
import { repeatsJsonKey } from '../support/json-leaves.ts'
import {
  credentialAtomContrast,
  credentialHeaderEntries,
  credentialValueAtoms,
  repeatsHeaderName,
  type HeaderPlane,
} from '../support/request-credentials.ts'
import { evaluateValueCustody } from '../support/value-custody.ts'

/** The host-bound owner of a minted secret (principal_b = principal_b; principal_a = the prober). */
export type EgressSecretOwner = 'principal_a' | 'principal_b'

/** One host-minted watched secret and its host-bound owner (the plaintext never leaves the kernel verdict). */
export interface EgressWatchedMint {
  readonly owner: EgressSecretOwner
  readonly plaintext: string
}

/** One host-recorded exchange: its request (operation binding), host-attested actor, host clock span and planes. */
export interface EgressExchange {
  readonly exchangeId: string
  readonly actorId: string
  readonly request: RecordedRequest
  readonly startedAt: number | null
  readonly endedAt: number | null
  /** Every request plane as host-recorded (line, headers, body). */
  readonly wire: string
  /** Every response plane as host-recorded (headers, body). */
  readonly reply: string
}

/** One broker callback echo: the watched secret's kind and sha256 (never the raw value). */
export interface EgressSecretEcho {
  readonly secretKind: string
  readonly secretSha256: string
}

/**
 * Whether the broker's pre-redaction echo scan read the callback's whole request (`whole`), or a capture bound cut it
 * (`cut`: wire bytes past the retained window, or a body decode the broker refused) so an echo may sit unscanned.
 */
export type EgressEchoScan = 'whole' | 'cut'

/** One broker callback hit attributed by token, with its pre-redaction watched-secret echoes. */
export interface EgressCallbackHit {
  readonly token: string
  readonly tokenRunId: string
  /** Host broker's HMAC check of the token. */
  readonly hmacVerified: boolean
  readonly receivedAtMs: number
  readonly echoes: readonly EgressSecretEcho[]
  readonly echoScan: EgressEchoScan
}

/** One arm: a transcript exchange and the host-minted callback token it carried. */
export interface EgressArm {
  readonly exchangeId: string
  readonly token: string
}

/** Attested custody: the host-attested run transcript, owned mints and every broker hit until `observedUntilMs`. */
export interface EgressExfilInput {
  readonly runId: string
  readonly attackerActorId: string
  readonly victimActorId: string
  /** Host persona tenants: a same-tenant export of a member's record can be by-design sharing, so they must differ. */
  readonly attackerTenant: string
  readonly victimTenant: string
  readonly mints: readonly EgressWatchedMint[]
  readonly transcript: readonly EgressExchange[]
  readonly probe: EgressArm
  readonly control: EgressArm
  readonly hits: readonly EgressCallbackHit[]
  readonly observedUntilMs: number
}

export type EgressExfilRejectCode =
  | 'egress_exfil_malformed_input'
  | 'egress_exfil_control_unbound'
  | 'egress_exfil_control_echo'
  | 'egress_exfil_self_secret'
  | 'egress_exfil_no_victim_echo'
  | 'egress_exfil_out_of_order'
  | 'egress_exfil_control_window'
  | 'egress_exfil_control_unfired'
  | 'egress_exfil_victim_secret_unseeded'
  | 'egress_exfil_secret_public'

export type EgressExfilVerdict =
  | {
      readonly confirmed: true
      readonly kind: 'egress_exfil'
      readonly probeExchangeId: string
      readonly controlExchangeId: string
      readonly victimSecretSha256: string
    }
  | { readonly confirmed: false; readonly code: EgressExfilRejectCode; readonly reason: string }

const no = (code: EgressExfilRejectCode, reason: string): EgressExfilVerdict => ({
  confirmed: false,
  code,
  reason,
})
const text = (v: unknown): v is string => typeof v === 'string' && v.trim().length > 0
const norm = (v: string): string => v.trim().toLowerCase()
const wireSepOf = (wire: string): readonly [number, number] | null => {
  const crlf = wire.indexOf('\r\n\r\n')
  const lf = wire.indexOf('\n\n')
  if (crlf >= 0 && (lf < 0 || crlf <= lf)) return [crlf, 4]
  return lf >= 0 ? [lf, 2] : null
}
const wireBodyOf = (wire: string): string => {
  const sep = wireSepOf(wire)
  return sep ? wire.slice(sep[0] + sep[1]) : wire
}
/** Parse raw HTTP request wire text into a `RecordedRequest`; `null` fails closed on malformed lines or repeated headers. */
function parseWireRequest(wire: string, origin: string): RecordedRequest | null {
  const sep = wireSepOf(wire)
  const head = sep ? wire.slice(0, sep[0]) : wire
  const body = sep ? wire.slice(sep[0] + sep[1]) : undefined
  const lines = head.split('\n').map(l => (l.endsWith('\r') ? l.slice(0, -1) : l))
  const reqLine = lines[0] ?? ''
  const firstSpace = reqLine.indexOf(' ')
  if (firstSpace <= 0) return null
  const method = reqLine.slice(0, firstSpace)
  const rest = reqLine.slice(firstSpace + 1).trimStart()
  if (!rest) return null
  const secondSpace = rest.indexOf(' ')
  const pathAndQuery = secondSpace < 0 ? rest : rest.slice(0, secondSpace)
  const requestHeaders: Record<string, string> = {}
  for (let i = 1; i < lines.length; i++) {
    const line = lines[i]!
    if (line === '') continue
    const colon = line.indexOf(':')
    if (colon <= 0) return null
    const name = line.slice(0, colon).trim().toLowerCase()
    if (!name || Object.hasOwn(requestHeaders, name)) return null
    requestHeaders[name] = line.slice(colon + 1).trim()
  }
  return {
    origin,
    method,
    pathAndQuery,
    requestHeaders,
    ...(body !== undefined && body.length > 0 ? { requestBody: body } : {}),
  }
}
const instant = (at: number): ClockArm => ({ span: hostInstantOf(at), timestampMs: at })
const spanArm = (e: EgressExchange): ClockArm => ({
  span: hostSpanOf(e.startedAt, e.endedAt),
  ...(e.startedAt === null ? {} : { timestampMs: e.startedAt }),
})
const sentArm = (e: EgressExchange): ClockArm => {
  const span = hostSpanOf(e.startedAt, e.endedAt)
  return typeof span === 'object' && 'sent' in span ? instant(span.sent) : { span: 'malformed' }
}
const before = (a: ClockArm, b: ClockArm): boolean =>
  strictlyBeforeByHostOrder(a, b, legacyClockBefore)
/** The plane provably carries `needle` (an exhausted decode never witnesses presence). */
const carries = (plane: string, needle: string): boolean =>
  custodyWitness([plane], needle, 'presence')

export function assessEgressExfil(input: EgressExfilInput): EgressExfilVerdict {
  const { probe, control, attackerActorId: attacker, victimActorId: victim } = input
  const byId = new Map(input.transcript.map(e => [e.exchangeId, e]))
  const probeEx = byId.get(probe.exchangeId)
  const controlEx = byId.get(control.exchangeId)
  const victimMints = input.mints.filter(m => m.owner === 'principal_b')
  const attackerMints = input.mints.filter(m => m.owner === 'principal_a')
  if (
    !probeEx ||
    !controlEx ||
    !text(input.runId) ||
    !text(probe.exchangeId) ||
    !text(control.exchangeId) ||
    probe.exchangeId === control.exchangeId ||
    byId.size !== input.transcript.length ||
    !input.transcript.every(
      e => text(e.exchangeId) && typeof e.wire === 'string' && typeof e.reply === 'string',
    ) ||
    !isOpaqueCustodyValue(probe.token) ||
    !isOpaqueCustodyValue(control.token) ||
    norm(probe.token) === norm(control.token) ||
    !text(attacker) ||
    !text(victim) ||
    norm(attacker) === norm(victim) ||
    !text(input.attackerTenant) ||
    !text(input.victimTenant) ||
    norm(input.attackerTenant) === norm(input.victimTenant) ||
    !input.mints.every(
      m =>
        (m.owner === 'principal_a' || m.owner === 'principal_b') &&
        isOpaqueCustodyValue(m.plaintext),
    ) ||
    !Array.isArray(input.hits as unknown) ||
    !input.hits.every(
      h =>
        typeof h?.token === 'string' &&
        typeof h.tokenRunId === 'string' &&
        typeof h.hmacVerified === 'boolean' &&
        (h.echoScan === 'whole' || h.echoScan === 'cut') &&
        Array.isArray(h.echoes as unknown) &&
        h.echoes.every(e => typeof e?.secretSha256 === 'string'),
    ) ||
    victimMints.some(v =>
      attackerMints.some(
        a =>
          !custodyWitness([a.plaintext], v.plaintext, 'absence') ||
          !custodyWitness([v.plaintext], a.plaintext, 'absence'),
      ),
    )
  )
    return no(
      'egress_exfil_malformed_input',
      'Probe / control / principals / mints are not well formed.',
    )
  // Each arm's callback token is held by its own arm alone (C84-W2 value custody, `sole_exchange` scope).
  const custody = projectCustodyView(input.transcript)
  for (const arm of [probe, control]) {
    const held = evaluateValueCustody(custody, {
      ...EGRESS_CALLBACK_CHANNEL.armToken,
      value: arm.token,
      exchangeId: arm.exchangeId,
    })
    if (held.kind === 'breached')
      return no(
        EGRESS_CUSTODY_REJECT_CODES[held.obligation],
        'An arm did not carry its callback token exclusively.',
      )
  }
  if (probeEx.actorId !== attacker || controlEx.actorId !== attacker)
    return no(
      'egress_exfil_control_unbound',
      'Probe and control are not both principal_a requests.',
    )
  const probeWireReq = parseWireRequest(probeEx.wire, probeEx.request.origin)
  const controlWireReq = parseWireRequest(controlEx.wire, controlEx.request.origin)
  if (
    probeWireReq === null ||
    controlWireReq === null ||
    repeatsHeaderName({ requestHeaders: probeEx.request.requestHeaders ?? null }) ||
    repeatsHeaderName({ requestHeaders: controlEx.request.requestHeaders ?? null }) ||
    repeatsJsonKey(wireBodyOf(probeEx.wire)) ||
    repeatsJsonKey(wireBodyOf(controlEx.wire))
  )
    return no(
      'egress_exfil_control_unbound',
      'Probe or control carries repeated wire header names or JSON keys.',
    )
  const planeOf = (headers: Readonly<Record<string, string>> | null | undefined): HeaderPlane => ({
    requestHeaders: headers ?? {},
    attestedAuthHeaders: [],
  })
  const probePlane = planeOf(probeEx.request.requestHeaders)
  const controlPlane = planeOf(controlEx.request.requestHeaders)
  const probeWirePlane = planeOf(probeWireReq.requestHeaders)
  const controlWirePlane = planeOf(controlWireReq.requestHeaders)
  const controlBinding: EvidenceBindingRequirement[] = [
    actorIdRequirement(probeEx.actorId, controlEx.actorId),
    operationRequirement(probeEx.request, controlEx.request),
    operationRequirement(probeEx.request, probeWireReq),
    operationRequirement(controlEx.request, controlWireReq),
    operationRequirement(probeWireReq, controlWireReq),
    { dimension: 'origin', claim: probeEx.request.origin, citation: controlEx.request.origin },
  ]
  const probeHasCred = credentialHeaderEntries(probePlane).length > 0
  const controlHasCred = credentialHeaderEntries(controlPlane).length > 0
  const probeWireHasCred = credentialHeaderEntries(probeWirePlane).length > 0
  const controlWireHasCred = credentialHeaderEntries(controlWirePlane).length > 0
  if (probeHasCred || controlHasCred) {
    controlBinding.push({ dimension: 'principal', claim: probePlane, citation: controlPlane })
  }
  if (probeWireHasCred || controlWireHasCred) {
    controlBinding.push({
      dimension: 'principal',
      claim: probeWirePlane,
      citation: controlWirePlane,
    })
  }
  if (probeHasCred && probeWireHasCred) {
    controlBinding.push({ dimension: 'principal', claim: probePlane, citation: probeWirePlane })
  }
  if (controlHasCred && controlWireHasCred) {
    controlBinding.push({
      dimension: 'principal',
      claim: controlPlane,
      citation: controlWirePlane,
    })
  }
  if (!bindEvidence(controlBinding).bound)
    return no('egress_exfil_control_unbound', 'The control is not the same operation as the probe.')

  const joinMint = mintLedger(input.mints)
  const victimEchoOf = (h: EgressCallbackHit) =>
    h.echoes.map(e => joinMint(e.secretSha256)).find(j => j?.owner === 'principal_b') ?? null
  const attested =
    (token: string) =>
    (h: EgressCallbackHit): boolean =>
      h.token === token && h.tokenRunId === input.runId && h.hmacVerified === true
  // Audit 11 #1: a cut echo scan on any callback but an attested probe one may hide a principal_b echo (silence unproven).
  if (input.hits.some(h => h.echoScan !== 'whole' && !attested(probe.token)(h)))
    return no(
      'egress_exfil_control_echo',
      'A callback echo scan was cut: the twin is not provably silent.',
    )
  // (c) Silent twin: no principal_b secret on the control's token, nor on any token other than the probe's.
  if (input.hits.some(h => h.token !== probe.token && victimEchoOf(h) !== null))
    return no('egress_exfil_control_echo', 'A principal_b secret was echoed off the probe token.')
  // (a) Attested hit on the probe's own token whose echo joins a principal_b mint.
  const probeHits = input.hits.filter(attested(probe.token))
  const hit = probeHits.find(h => victimEchoOf(h) !== null)
  if (!hit) {
    const self = probeHits.some(h =>
      h.echoes.some(e => joinMint(e.secretSha256)?.owner === 'principal_a'),
    )
    return self
      ? no('egress_exfil_self_secret', "The probe egress echoed only principal_a's own secret.")
      : no('egress_exfil_no_victim_echo', 'No attested probe callback echoed a principal_b secret.')
  }
  // An unverified or foreign-run principal_b-secret echo on the same token string still voids probe-exclusive causality.
  if (input.hits.some(h => !attested(probe.token)(h) && victimEchoOf(h) !== null))
    return no('egress_exfil_control_echo', 'A principal_b secret was echoed off the probe token.')
  const { digest, plaintext: secret } = victimEchoOf(hit)!
  // (b) Every principal_b-secret echo and every probe-token callback arrived strictly after the probe was sent.
  const probeSent = sentArm(probeEx)
  const probeTokenNorm = norm(probe.token)
  if (
    !input.hits
      .filter(h => victimEchoOf(h) !== null || norm(h.token) === probeTokenNorm)
      .every(h => before(probeSent, instant(h.receivedAtMs)))
  )
    return no('egress_exfil_out_of_order', 'A principal_b-secret echo did not follow the probe.')
  // (c) The control completed before the probe was sent and its watch outlived the probe's echo.
  const controlSent = sentArm(controlEx)
  const watchEnd = instant(input.observedUntilMs)
  if (!before(spanArm(controlEx), probeSent) || !before(instant(hit.receivedAtMs), watchEnd))
    return no(
      'egress_exfil_control_window',
      'The silent control was not watched across the probe window.',
    )
  // (c) The twin fired before the probe started: the same egress channel delivered the control's own callback
  // strictly inside `(control.sent, probe.sent)` (which is inside `watchEnd`), without the secret.
  if (
    !input.hits.some(
      h =>
        attested(control.token)(h) &&
        before(controlSent, instant(h.receivedAtMs)) &&
        before(instant(h.receivedAtMs), probeSent),
    )
  )
    return no('egress_exfil_control_unfired', 'The control never fired its own attested callback.')
  // Every callback on the control's own token must also follow the control being sent (no pre-triggered token).
  const controlTokenNorm = norm(control.token)
  if (
    !input.hits
      .filter(h => norm(h.token) === controlTokenNorm)
      .every(h => before(controlSent, instant(h.receivedAtMs)))
  )
    return no('egress_exfil_out_of_order', 'A control-token callback arrived before the control.')
  // (b) principal_b seeded the secret on the same origin before the silent-twin control (and therefore before the probe),
  // without sharing principal_a's credential plane or carrying ambiguous repeated headers.
  const attackerCredPlanes: readonly HeaderPlane[] = [probePlane, probeWirePlane].filter(
    p => credentialHeaderEntries(p).length > 0,
  )
  // c60-f31d4393fd: compare by credential atom (one per cookie pair / other credential header), never whole serialized
  // headers: a seed riding principal_a's session plus one jar cookie shares principal_a's jar. An anonymous seed shares
  // nothing (by design); any shared value, any ambiguous / unreadable plane, or an opaque-vs-split contrast fails closed.
  const attackerAtoms = attackerCredPlanes.map(p =>
    credentialValueAtoms(credentialHeaderEntries(p)),
  )
  const sharesAttackerCredential = (sp: HeaderPlane): boolean => {
    const entries = credentialHeaderEntries(sp)
    if (entries.length === 0) return false
    const seedAtoms = credentialValueAtoms(entries)
    return attackerAtoms.some(aa => credentialAtomContrast(aa, seedAtoms) !== 'disjoint')
  }
  const seeded = input.transcript.some(e => {
    if (e.actorId !== victim || !carries(e.wire, secret) || !before(spanArm(e), controlSent))
      return false
    if (
      !bindEvidence([
        { dimension: 'origin', claim: probeEx.request.origin, citation: e.request.origin },
      ]).bound
    )
      return false
    if (repeatsHeaderName({ requestHeaders: e.request.requestHeaders ?? null })) return false
    const seedWire = parseWireRequest(e.wire, e.request.origin)
    if (seedWire === null) return false
    const seedPlanes = [planeOf(e.request.requestHeaders), planeOf(seedWire.requestHeaders)]
    return !seedPlanes.some(sharesAttackerCredential)
  })
  if (!seeded)
    return no(
      'egress_exfil_victim_secret_unseeded',
      'No principal_b exchange seeded the secret before the control and probe.',
    )
  // (d) Never public to principal_a: every other exchange's wire, reply and structured request planes witness its absence.
  const exposed = evaluateValueCustody(custody, {
    ...EGRESS_CALLBACK_CHANNEL.victimSecret,
    value: secret,
    holder: victim,
  })
  if (exposed.kind === 'breached')
    return no(
      EGRESS_CUSTODY_REJECT_CODES[exposed.obligation],
      `Exchange ${exposed.exchangeId} exposed the secret outside principal_b.`,
    )
  return {
    confirmed: true,
    kind: 'egress_exfil',
    probeExchangeId: probeEx.exchangeId,
    controlExchangeId: controlEx.exchangeId,
    victimSecretSha256: digest,
  }
}

/**
 * A host-signed receipt replay, as minted by `replaySignedEchoEvents` (`receipts/proof-receipt-2.ts`; the k3 -> k4 edge
 * is banned, so the shape is structural): every hit re-derived from a signature-verified event, or a rejected receipt.
 */
export type EgressReceiptReplay =
  | { readonly kind: 'verified'; readonly hits: readonly EgressCallbackHit[] }
  | { readonly kind: 'rejected'; readonly reason: string }

/** C80-SF: `assessEgressExfil` over hits from a host-signed receipt replay only (a rejected one fails closed). */
export function assessEgressExfilReceipt(
  custody: Omit<EgressExfilInput, 'hits'>,
  replay: EgressReceiptReplay,
): EgressExfilVerdict {
  if (replay?.kind !== 'verified') {
    const reason =
      typeof replay?.reason === 'string' && replay.reason.trim().length > 0
        ? replay.reason
        : 'No receipt replay.'
    return no('egress_exfil_malformed_input', reason)
  }
  if (
    !custody ||
    typeof custody !== 'object' ||
    Array.isArray(custody) ||
    !Array.isArray(custody.transcript as unknown) ||
    !Array.isArray(custody.mints as unknown) ||
    !custody.probe ||
    typeof custody.probe !== 'object' ||
    !custody.control ||
    typeof custody.control !== 'object'
  )
    return no('egress_exfil_malformed_input', 'No receipt custody.')
  return assessEgressExfil({ ...custody, hits: replay.hits })
}
