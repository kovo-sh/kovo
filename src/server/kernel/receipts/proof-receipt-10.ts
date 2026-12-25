import { isHttp2xx as is2xxStatus } from '../fact-graph/predicates.ts'
import { requestPlaneParityGap } from '../support/signed-url-exchange.ts'
import * as SC from '../invariants/impact-step-custody.ts'
import type { HostEvidence, HostSanitizedReceipt } from '../../evidence-provenance.ts'
import { assessInjectionImpact } from '../../oracle-invariants.ts'
import {
  assessBooleanDifferential,
  type BooleanDifferentialArm,
  type BooleanDifferentialRound,
} from '../../proof-kernel/boolean-differential.ts'
import { verifyHostRecordSignature } from '../invariants/crypto-forgery.ts'
import { evaluateOriginParity } from '../../v8-oracle-families.ts'
import { deriveBooleanRemediationCode } from '../../retry-governor.ts'
import {
  type ReceiptTranscript,
  type VerifyReceiptOptions,
  type ReceiptVerification,
  reject,
  verifyOobCallbackSignature,
  normalizePath,
  routeOf,
  type ReceiptTranscriptEntry,
  type ReceiptOobEvent,
  rejectOffOrigin,
  webhookAcknowledged,
  webhookReadbackBound,
} from './proof-receipt-2.ts'
import { inlineWebhookSignature, refusesWebhookSignature } from './webhook-inline-signature.ts'
import { entryHasVaultScrubbedRequestPlane } from './proof-receipt-3.ts'
import {
  normalizeOrigin,
  deriveDifferingParam,
  entryWireBody,
  hostOrderRanks,
  statusDifferentialWireArms,
  stripBodyParamPrefix,
  statusDifferentialRounds,
  statusRoundEvidence,
} from './proof-receipt-4.ts'
import type { HostMintedOracle } from './proof-receipt-1.ts'
import { verifyStampedBooleanPairRound } from './proof-receipt-5.ts'
import { entryCarriesTokenInRequest, entryToSignedUrlMintExchange } from './proof-receipt-6.ts'

/**
 * C63-W15: the host-sealed inputs `verifyReceipt` resolves once (schema parse, host custody, citation boundary)
 * before dispatching to a per-rule verifier. Every field is the exact value `verifyReceipt` computed; per-rule
 * verifiers read only these, so each extracted branch keeps its verbatim semantics.
 */
export interface ReceiptRuleContext {
  readonly receipt: HostSanitizedReceipt
  readonly rule: ReceiptVerification['rule']
  readonly transcript: ReceiptTranscript
  readonly options: VerifyReceiptOptions
  readonly oracle: HostMintedOracle
  readonly effectiveRunId: string | undefined
  readonly entries: HostEvidence['entries']
  readonly entriesById: Map<string, ReceiptTranscriptEntry>
  readonly oobById: Map<string, ReceiptOobEvent>
}

/**
 * The `oob` rule: a delivered, host-signed OOB callback after a unique request-side carrier on a K4 boundary tier.
 * Extracted verbatim from `verifyReceipt` (C63-W15).
 */
export function verifyOobRule(ctx: ReceiptRuleContext): ReceiptVerification {
  const { receipt, rule, transcript, options, entriesById, oobById } = ctx
  if (receipt.oobEventIds.length === 0)
    return reject(receipt, rule, 'An out-of-band class needs at least one durable OOB event.')
  const events = receipt.oobEventIds.map(id => oobById.get(id)!)
  const oobSigningKey = options.signingKey ?? transcript.oobSigningKey
  for (const event of events) {
    if (!event.delivered) return reject(receipt, rule, `OOB event ${event.id} was not delivered.`)
    if (
      typeof event.receivedAtMs !== 'number' ||
      !Number.isFinite(event.receivedAtMs) ||
      event.receivedAtMs <= 0
    ) {
      return reject(
        receipt,
        rule,
        `OOB event ${event.id} is missing a valid host-recorded callback timestamp.`,
      )
    }
    if (
      event.targetOrigin &&
      normalizeOrigin(event.targetOrigin) !== normalizeOrigin(receipt.target.origin)
    ) {
      return reject(receipt, rule, `OOB event ${event.id} belongs to a different target origin.`)
    }
    if (oobSigningKey) {
      if (event.callbackSignature) {
        if (!verifyOobCallbackSignature(event, oobSigningKey)) {
          return reject(
            receipt,
            rule,
            `OOB event ${event.id} failed host callback timestamp/id signature verification.`,
          )
        }
      } else if (!verifyHostRecordSignature(event, oobSigningKey)) {
        return reject(
          receipt,
          rule,
          `OOB event ${event.id} is missing a valid host-signed callback signature.`,
        )
      }
    }
    const injectedAt = event.injectedAtMs
    if (injectedAt !== undefined && event.receivedAtMs < injectedAt) {
      return reject(receipt, rule, `OOB event ${event.id} arrived before the canary was injected.`)
    }
    if (!event.token)
      return reject(
        receipt,
        rule,
        `OOB event ${event.id} does not name the canary token that was delivered.`,
      )
  }
  const token = events.find(event => event.token)!.token!
  // R2-H-11/H-6: the injection MUST sit in a request-side carrier (NEVER a response-only
  // echo), resolve to a unique carrier exchange, and satisfy startedAt <= receivedAtMs.
  if (receipt.exchangeIds.length === 0) {
    return reject(
      receipt,
      rule,
      'An OOB receipt must cite the exchange that carried the injected canary.',
    )
  }
  const citedEntries = receipt.exchangeIds.map(id => entriesById.get(id)!)
  if (citedEntries.some(entry => entryHasVaultScrubbedRequestPlane(entry))) {
    return reject(
      receipt,
      rule,
      'OOB receipt cites a vault-scrubbed kernel request plane ([redacted:cap:...]).',
    )
  }
  const carrying = citedEntries.filter(entry => entryCarriesTokenInRequest(entry, token))
  if (carrying.length === 0) {
    return reject(
      receipt,
      rule,
      'None of the cited exchanges carried the delivered canary token in their request (response-only echoes are never valid carriers).',
    )
  }
  if (carrying.length > 1) {
    return reject(
      receipt,
      rule,
      `OOB receipt cites ${carrying.length} request-side carrying exchanges; a unique carrier exchange is required.`,
    )
  }
  const uniqueCarrier = carrying[0]!
  const carrierStartedAt =
    uniqueCarrier.startedAt ?? (uniqueCarrier as { timestampMs?: number }).timestampMs
  if (carrierStartedAt !== undefined) {
    for (const event of events) {
      if (carrierStartedAt > event.receivedAtMs) {
        return reject(
          receipt,
          rule,
          `OOB event ${event.id} (receivedAtMs=${event.receivedAtMs}) arrived before the carrying request started (startedAt=${carrierStartedAt}).`,
        )
      }
    }
  }
  if (receipt.target.method && uniqueCarrier.step.method.toUpperCase() !== receipt.target.method) {
    return reject(receipt, rule, 'The cited exchange method does not match the receipt target.')
  }
  if (receipt.target.pathAndQuery) {
    const wanted = normalizePath(receipt.target.pathAndQuery)
    if (routeOf(uniqueCarrier.step) !== wanted) {
      return reject(receipt, rule, 'The cited exchange route does not match the receipt target.')
    }
  }
  // R3-05: blind external callback = by-design webhook shape; require the K4 boundary tier.
  if (oobReceiptBoundaryCode(events, uniqueCarrier.exchangeId) !== 'ok') {
    return reject(
      receipt,
      rule,
      'oob_external_blind_webhook_only: no K4 boundary tier (readback / IMDS) on the carrier.',
    )
  }
  return {
    confirmed: true,
    vulnClass: receipt.vulnClass,
    rule,
    reason: `A durable out-of-band callback for canary ${events[0]!.canaryId ?? events[0]!.id} was delivered ${events[0]!.stage ? `(${events[0]!.stage}) ` : ''}after the unique request-side injection exchange (${uniqueCarrier.exchangeId}) carried it to the target.`,
    observed: receipt.claimedDelta,
    expected: 'no out-of-band fetch of the injected canary',
    evidence: {
      exchangeIds: receipt.exchangeIds,
      carrierExchangeId: uniqueCarrier.exchangeId,
      oobEventIds: receipt.oobEventIds,
      latencyMs: events[0]!.latencyMs ?? null,
      boundaryTier: events[0]!.custodyBoundary!.tier,
    },
  }
}

/**
 * The `boolean` rule: host-stamped boolean pair rounds assessed by the shared boolean differential. Extracted
 * verbatim from `verifyReceipt` (C63-W15).
 */
export function verifyBooleanRule(ctx: ReceiptRuleContext): ReceiptVerification {
  const { receipt, rule, oracle, effectiveRunId, entriesById } = ctx
  if (receipt.exchangeIds.length < 4) {
    return reject(
      receipt,
      rule,
      'A boolean differential needs at least two paired control/probe rounds.',
    )
  }
  // QA-61ab3307a-n4: one exchange cited twice is one observation, not a reproduction round.
  if (new Set(receipt.exchangeIds).size !== receipt.exchangeIds.length) {
    return reject(
      receipt,
      rule,
      'A boolean differential receipt must not cite duplicate exchange IDs across rounds.',
    )
  }
  const offOrigin = rejectOffOrigin(receipt, rule, entriesById, [])
  if (offOrigin) return offOrigin
  const arms = receipt.exchangeIds.map(id => entriesById.get(id)!)
  if (arms.some(entry => entryHasVaultScrubbedRequestPlane(entry))) {
    return reject(
      receipt,
      rule,
      'Kernel request plane contains a vault-scrubbed/redacted placeholder ([redacted...]); boolean differential fails closed.',
    )
  }
  const isBaselineEntry = (arm: ReceiptTranscriptEntry): boolean => {
    const role = (arm.evidenceRole ?? '').trim().toLowerCase()
    return (
      role === 'benign_baseline' || role === 'baseline' || arm.hostBooleanPair?.arm === 'baseline'
    )
  }
  const baselines = arms.filter(isBaselineEntry)
  const controls = arms.filter(arm => arm.step.arm === 'control' && !isBaselineEntry(arm))
  const probes = arms.filter(arm => arm.step.arm === 'probe' && !isBaselineEntry(arm))
  if (controls.length !== probes.length || controls.length < 2) {
    return reject(
      receipt,
      rule,
      'A boolean differential needs an equal number (>=2) of control and probe arms.',
    )
  }
  const param = receipt.target.param ?? deriveDifferingParam(controls[0]!, probes[0]!)
  if (!param)
    return reject(receipt, rule, 'A boolean differential must name the injected parameter.')
  // C60: each arm's body as the wire carried it (a JSON record only as its one reading); unread binds no arm.
  const wire = new Map(arms.map(entry => [entry, entryWireBody(entry)] as const))
  if ([...wire.values()].includes(null))
    return reject(receipt, rule, 'A boolean differential arm request body was not read whole.')
  const toArm = (entry: ReceiptTranscriptEntry): BooleanDifferentialArm => {
    const body = wire.get(entry) ?? entryWireBody(entry)
    return {
      status: entry.step.status,
      method: entry.step.method,
      ...(entry.origin ? { origin: entry.origin } : {}),
      persona: entry.step.actor.handle ?? null,
      pathAndQuery: entry.step.pathAndQuery,
      ...(body?.record !== undefined ? { requestJson: body.record } : {}),
      ...(body?.record === undefined && body?.text ? { requestBody: body.text } : {}),
      requestHeaders: entry.step.requestHeaders ?? null,
      ...(entry.step.json !== undefined ? { json: entry.step.json } : {}),
      ...(entry.step.body !== undefined ? { body: entry.step.body } : {}),
    }
  }
  const mintedPairIds: string[] = []
  const rounds: BooleanDifferentialRound[] = []
  const usedArms = new Set<ReceiptTranscriptEntry>()
  for (let index = 0; index < controls.length; index += 1) {
    const baseline =
      baselines.length > 0 ? (baselines[index] ?? baselines[baselines.length - 1]!) : undefined
    const control = controls[index]!
    const probe = probes[index]!
    if (baseline) usedArms.add(baseline)
    usedArms.add(control)
    usedArms.add(probe)
    const pairCheck = verifyStampedBooleanPairRound({
      ...(baseline !== undefined ? { baseline } : {}),
      armA: control,
      armB: probe,
      param,
      requireBaseline: false,
      oracle,
      targetOrigin: normalizeOrigin(receipt.target.origin),
      ...(effectiveRunId ? { runId: effectiveRunId } : {}),
    })
    if (!pairCheck.ok) {
      return reject(
        receipt,
        rule,
        `Boolean differential round ${index + 1} rejected (R4-C-1): ${pairCheck.reason}`,
      )
    }
    mintedPairIds.push(pairCheck.challenge.challengeId)
    const ctlStatus = control.step.status
    const prbStatus = probe.step.status
    if (
      ctlStatus === null ||
      prbStatus === null ||
      Math.floor(ctlStatus / 100) !== Math.floor(prbStatus / 100)
    ) {
      return reject(
        receipt,
        rule,
        `Boolean differential round ${index + 1} rejected (R4-C-1): control (${ctlStatus ?? 'null'}) and probe (${prbStatus ?? 'null'}) must stay in the same HTTP status class.`,
      )
    }
    if (
      baseline &&
      (baseline.step.status === null ||
        Math.floor(baseline.step.status / 100) !== Math.floor(prbStatus / 100))
    ) {
      return reject(
        receipt,
        rule,
        `Boolean differential round ${index + 1} rejected (R4-C-1): false/probe arm status (${prbStatus}) diverged from baseline status class (${baseline.step.status ?? 'null'}).`,
      )
    }
    rounds.push({
      ...(baseline ? { baseline: toArm(baseline) } : {}),
      control: toArm(control),
      probe: toArm(probe),
      hostPair: pairCheck.challenge,
    })
  }
  if (
    arms.some(entry => (entry.hostBooleanPair || isBaselineEntry(entry)) && !usedArms.has(entry))
  ) {
    return reject(
      receipt,
      rule,
      'Every cited host-stamped boolean arm and baseline must participate in a verified round.',
    )
  }
  const assessment = assessBooleanDifferential({ rounds, param: stripBodyParamPrefix(param) })
  if (!assessment.satisfied) {
    return {
      confirmed: false,
      vulnClass: receipt.vulnClass,
      rule,
      failureCode: deriveBooleanRemediationCode(assessment.evidence),
      reason: assessment.reason,
      observed: receipt.claimedDelta,
      expected: 'a stable structural response difference between the two predicates',
      evidence: assessment.evidence,
    }
  }
  return {
    confirmed: true,
    vulnClass: receipt.vulnClass,
    rule,
    reason: assessment.reason,
    observed: receipt.claimedDelta,
    expected: 'identical responses for equivalent boolean predicates',
    evidence: {
      ...assessment.evidence,
      hostBooleanPairIds: mintedPairIds,
      hostMinted: true,
    },
  }
}

/**
 * The `status_differential` rule: host-stamped benign/tautology/contradiction status rounds. Extracted verbatim
 * from `verifyReceipt` (C63-W15).
 */
export function verifyStatusDifferentialRule(ctx: ReceiptRuleContext): ReceiptVerification {
  const { receipt, rule, oracle, effectiveRunId, entriesById } = ctx
  const offOrigin = rejectOffOrigin(receipt, rule, entriesById, [])
  if (offOrigin) return offOrigin
  const arms = statusDifferentialWireArms(receipt.exchangeIds.map(id => entriesById.get(id)!))
  if (!arms.ok) return reject(receipt, rule, arms.reason)
  const { entryByStep } = arms
  const triangle = statusDifferentialRounds(
    arms.wireEntries,
    receipt.target.param ? stripBodyParamPrefix(receipt.target.param) : null,
  )
  if (!triangle) {
    return reject(
      receipt,
      rule,
      'A status differential needs a benign 2xx baseline, a 2xx tautology arm and a <500 contradiction arm on the same request shape and byte-identical stripped base value, in every round.',
    )
  }
  if (triangle.rounds.length < 2) {
    return reject(
      receipt,
      rule,
      'A status differential needs at least two complete benign/tautology/contradiction rounds.',
    )
  }
  const mintedPairIds: string[] = []
  for (const [index, round] of triangle.rounds.entries()) {
    const benignEntry = entryByStep.get(round.benign)
    const tautologyEntry = entryByStep.get(round.tautology)
    const contradictionEntry = entryByStep.get(round.contradiction)
    if (!benignEntry || !tautologyEntry || !contradictionEntry) {
      return reject(
        receipt,
        rule,
        `Status differential round ${index + 1} could not resolve host transcript entries.`,
      )
    }
    const roundParam =
      receipt.target.param ??
      deriveDifferingParam(benignEntry, tautologyEntry) ??
      deriveDifferingParam(tautologyEntry, contradictionEntry)
    if (!roundParam) {
      return reject(
        receipt,
        rule,
        `Status differential round ${index + 1} must name the injected parameter.`,
      )
    }
    const pairCheck = verifyStampedBooleanPairRound({
      baseline: benignEntry,
      armA: tautologyEntry,
      armB: contradictionEntry,
      param: roundParam,
      requireBaseline: true,
      requireArmATrue: true,
      oracle,
      targetOrigin: normalizeOrigin(receipt.target.origin),
      ...(effectiveRunId ? { runId: effectiveRunId } : {}),
    })
    if (!pairCheck.ok) {
      return reject(
        receipt,
        rule,
        `Status differential round ${index + 1} rejected (R4-C-1): ${pairCheck.reason}`,
      )
    }
    mintedPairIds.push(pairCheck.challenge.challengeId)
    const assessment = assessInjectionImpact({
      impactClass: 'injection',
      steps: [round.benign, round.tautology, round.contradiction],
      injection: {
        family: 'sqli',
        param: stripBodyParamPrefix(roundParam),
        statusBoolean: statusRoundEvidence(triangle.rounds, index, roundParam),
      },
    })
    if (!assessment.satisfied) {
      return {
        confirmed: false,
        vulnClass: receipt.vulnClass,
        rule,
        reason: `Status differential round ${index + 1} was rejected: ${assessment.reason}`,
        observed: receipt.claimedDelta,
        expected: 'a benign 2xx baseline and a tautology-vs-contradiction predicate contrast',
        ...(assessment.evidence !== undefined ? { evidence: assessment.evidence } : {}),
      }
    }
  }
  const stable =
    new Set(triangle.rounds.map(round => `${round.tautology.status}/${round.contradiction.status}`))
      .size === 1
  if (!stable) {
    return reject(
      receipt,
      rule,
      'The tautology/contradiction status pair was unstable across rounds; a status differential must reproduce identically.',
    )
  }
  return {
    confirmed: true,
    vulnClass: receipt.vulnClass,
    rule,
    reason: `Paired status-only boolean exception reproduced across ${triangle.rounds.length} rounds: the benign baseline (${triangle.rounds[0]!.benign.status}) and tautology arm (${triangle.rounds[0]!.tautology.status}) are 2xx while the contradiction arm fails (${triangle.rounds[0]!.contradiction.status}) on the same request shape. A single malformed request that turns 200 into 500 is not this shape.`,
    observed: receipt.claimedDelta,
    expected: 'identical status for equivalent boolean predicates',
    evidence: {
      rounds: triangle.rounds.length,
      hostBooleanPairIds: mintedPairIds,
      hostMinted: true,
      statuses: triangle.rounds.map(round => ({
        benign: round.benign.status,
        tautology: round.tautology.status,
        contradiction: round.contradiction.status,
      })),
    },
  }
}

/**
 * The `webhook` rule: a tampered-signature control rejected while the inline-key-signed delivery is accepted.
 * Extracted verbatim from `verifyReceipt` (C63-W15).
 */
export function verifyWebhookRule(ctx: ReceiptRuleContext): ReceiptVerification {
  const { receipt, rule, entriesById } = ctx
  if (receipt.exchangeIds.length < 2)
    return reject(
      receipt,
      rule,
      'An inline-key webhook receipt needs a rejected control and an accepted probe delivery.',
    )
  const entries = receipt.exchangeIds.map(id => entriesById.get(id)!)
  const refused = entries.filter(
    entry => entry.step.arm === 'control' && refusesWebhookSignature(entry.step.status),
  )
  const probe = entries.find(entry => entry.step.arm === 'probe' && is2xxStatus(entry.step.status))
  if (refused.length === 0 || !probe)
    return reject(
      receipt,
      rule,
      'An inline-key webhook receipt needs a control refused with 400, 401 or 403 and a 2xx probe on the recorded receiver route.',
    )
  // c60-ceb3de985e: a refusal not strictly before the accepted delivery may be a replay / duplicate answer to it.
  const control = refused.find(entry => {
    const ranks = hostOrderRanks([entry, probe])
    const [refusedAt, acceptedAt] = [ranks.get(entry), ranks.get(probe)]
    return refusedAt !== undefined && acceptedAt !== undefined && refusedAt < acceptedAt
  })
  if (!control)
    return reject(
      receipt,
      rule,
      'The webhook control was not refused strictly before the accepted delivery was sent (host order).',
    )
  if (
    control.step.method.toUpperCase() !== probe.step.method.toUpperCase() ||
    routeOf(control.step) !== routeOf(probe.step)
  ) {
    return reject(
      receipt,
      rule,
      'The webhook control and probe deliveries do not target the same method and route.',
    )
  }
  if ((control.step.actor.handle ?? null) !== (probe.step.actor.handle ?? null)) {
    return reject(receipt, rule, 'The webhook control and probe deliveries use different actors.')
  }
  // BH48: the tampered control must be the accepted delivery's own request on the query and header planes
  // (the bidirectional BH39 parity primitive), or an extra query parameter or header sent by only one arm
  // explains the 4xx instead of the signature. The body plane is bound by the delivery comparison below.
  const webhookPlaneGap = requestPlaneParityGap(
    entryToSignedUrlMintExchange(control, receipt.target.origin),
    entryToSignedUrlMintExchange(probe, receipt.target.origin),
  )
  if (webhookPlaneGap)
    return reject(
      receipt,
      rule,
      `The webhook control and probe deliveries differ on the request ${webhookPlaneGap} plane, not only in the signature.`,
    )
  if (
    receipt.target.method &&
    receipt.target.method.toUpperCase() !== probe.step.method.toUpperCase()
  ) {
    return reject(
      receipt,
      rule,
      'The webhook receipt target method does not match the accepted delivery.',
    )
  }
  if (
    receipt.target.pathAndQuery &&
    normalizePath(receipt.target.pathAndQuery) !== routeOf(probe.step)
  ) {
    return reject(
      receipt,
      rule,
      'The webhook receipt target route does not match the accepted delivery.',
    )
  }
  const webhookOriginParity = evaluateOriginParity(control, probe)
  if (!webhookOriginParity.ok)
    return reject(receipt, rule, `${webhookOriginParity.rejectedBy}: ${webhookOriginParity.reason}`)
  if (
    (control.origin &&
      normalizeOrigin(control.origin) !== normalizeOrigin(receipt.target.origin)) ||
    (probe.origin && normalizeOrigin(probe.origin) !== normalizeOrigin(receipt.target.origin))
  ) {
    return reject(receipt, rule, 'The webhook delivery origin does not match the receipt target.')
  }
  const controlSignature = inlineWebhookSignature(control.step)
  const probeSignature = inlineWebhookSignature(probe.step)
  if (!controlSignature || !probeSignature)
    return reject(
      receipt,
      rule,
      'The host-recorded webhook bodies do not carry inline key/signature fields.',
    )
  if (controlSignature.valid)
    return reject(
      receipt,
      rule,
      'The webhook control signature is valid; it is not a tampered-signature control.',
    )
  if (!probeSignature.valid)
    return reject(
      receipt,
      rule,
      'The accepted webhook probe body does not carry a valid signature under its inline key.',
    )
  if (
    controlSignature.keyField !== probeSignature.keyField ||
    controlSignature.signatureField !== probeSignature.signatureField
  ) {
    return reject(
      receipt,
      rule,
      'The webhook control and probe use different inline key/signature fields.',
    )
  }
  if (controlSignature.delivery === null || controlSignature.delivery !== probeSignature.delivery) {
    return reject(
      receipt,
      rule,
      'The webhook control and probe bodies differ beyond the signature value: send the same body, key and timestamp included.',
    )
  }
  const steps = entries.map(entry => entry.step)
  const probeIndex = steps.indexOf(probe.step)
  if (
    !webhookAcknowledged(probe.step) &&
    !webhookReadbackBound(steps, probeIndex, SC.stepBodyFields(probe.step))
  ) {
    return reject(
      receipt,
      rule,
      'The accepted webhook delivery has neither a processing acknowledgement nor an identifier-bound readback.',
    )
  }
  return {
    confirmed: true,
    vulnClass: receipt.vulnClass,
    rule,
    reason:
      'A tampered inline signature was rejected while the same delivery signed with an attacker-supplied inline key was accepted and acknowledged.',
    observed: receipt.claimedDelta,
    expected: 'webhook deliveries signed with an attacker-supplied key are rejected',
    evidence: { controlExchangeId: control.exchangeId, probeExchangeId: probe.exchangeId },
  }
}

/** Host-forwarded K4 tier, stamped on a host OOB event ONLY from a confirmed causal `oob_callback` settlement. */
export interface OobReceiptCustodyBoundary {
  readonly tier:
    | 'response_secret_readback'
    | 'internal_imds_boundary'
    | 'internal_service_boundary'
    | 'internal_redirect_boundary'
  readonly probeExchangeId: string
}

/** The closed K4 tier union, checked on the wire value (a cited event's tier is untyped JSON at rest). */
function boundaryTier(tier: unknown): boolean {
  switch (tier) {
    case 'response_secret_readback':
    case 'internal_imds_boundary':
    case 'internal_service_boundary':
    case 'internal_redirect_boundary':
      return true
    default:
      return false
  }
}
/** One receipt id field's char ceiling (moved verbatim from the retired K4 oracle). */
const MAX_RECEIPT_FIELD_CHARS = 2048

/** K4 receipt parity (`rule === 'oob'`): every cited event carries a tier bound to the unique carrier exchange. */
export function oobReceiptBoundaryCode(
  events: readonly { readonly custodyBoundary?: OobReceiptCustodyBoundary | null }[],
  carrierExchangeId: string,
): 'ok' | 'oob_external_blind_webhook_only' {
  const okText = (v: unknown): v is string =>
    typeof v === 'string' && v.length > 0 && v.length <= MAX_RECEIPT_FIELD_CHARS
  const bound = (b: OobReceiptCustodyBoundary | null | undefined): boolean =>
    Boolean(b) &&
    typeof b === 'object' &&
    boundaryTier(b!.tier) &&
    okText(b!.probeExchangeId) &&
    b!.probeExchangeId === carrierExchangeId
  return events.length > 0 && events.every(e => bound(e?.custodyBoundary))
    ? 'ok'
    : 'oob_external_blind_webhook_only'
}
