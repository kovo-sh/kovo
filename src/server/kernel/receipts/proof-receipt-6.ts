import { z } from 'zod'
import { isHttp2xx as is2xxStatus } from '../fact-graph/predicates.ts'
import type { HostSanitizedReceipt } from '../../evidence-provenance.ts'
import {
  HostFactLog,
  type HostCredentialPlacement,
  type WireCredentialProvenance,
} from '../../host-fact-log.ts'
import type { ImpactStep } from '../../oracle-invariants.ts'
import {
  carrierEchoesSignedUrlNeedles,
  extractSignedUrlNeedlesFromResponse,
  hasTraversalOrSeparatorDifferential,
  normalizeRequestCarrier,
} from '../../proof-kernel/reflection.ts'
import { evaluateMustBeNonPublicStage } from '../../proof-kernel/publicness.ts'
import { evaluateOriginParity, normalizeExchangeOrigin } from '../../v8-oracle-families.ts'
import { citedOriginGap } from '../support/proof-receipt-origin-binding.ts'
import {
  assessSignedUrlMintDifferential,
  type SignedUrlMintExchange,
} from '../support/signed-url-mint.ts'
import { DEFAULT_ORACLE_SPEC_REGISTRY, isConservedBalanceLabel } from '../../oracle-spec.ts'
import {
  HostMintedOracle,
  type HostMintedExpressionChallenge,
  proofReceiptSchema,
  type ProofReceipt,
  type HostMintedTimingChallenge,
  type HostStampedBooleanPair,
} from './proof-receipt-1.ts'
import {
  type ReceiptTranscriptEntry,
  type ReceiptTranscript,
  type ReceiptVerification,
  routeOf,
  entryHostOrder,
  normalizedAuthHandle,
  reject,
  normalizePath,
} from './proof-receipt-2.ts'
import {
  entryHasVaultScrubbedRequestPlane,
  verifyHostExpressionProbe,
  exactPathnameOf,
  derivedExpressionVulnClassForFamily,
  requestBodyOfEntry,
} from './proof-receipt-3.ts'
import { normalizeOrigin, diffRequestParams, entryWireBody } from './proof-receipt-4.ts'
import { timingArmIdentityOf } from './proof-receipt-5.ts'

/**
 * QA-7D9F4030B (R3-05 n9/n10): the one receipt-target binding for single-hop arm rules (redirect, evaluated
 * expression, signed-URL mint, timing). A cited arm binds only when the receipt target declares a parseable
 * origin, a method, and a route, and the arm sits on all three: its host-stamped origin (or absolute-URL request
 * target) is the target origin, its method is the target method, and its route is the target route. Missing
 * target fields or any mismatch fail closed. Returns the gap reason, or null when the arm is bound.
 */
export function receiptTargetGap(
  receipt: HostSanitizedReceipt,
  entry: ReceiptTranscriptEntry,
): string | null {
  const { origin, method, pathAndQuery } = receipt.target
  if (!normalizeOrigin(origin) || !method || !pathAndQuery)
    return 'The receipt target must declare a parseable origin, a method, and a route.'
  const offOrigin = citedOriginGap(normalizeExchangeOrigin, origin, [entry], [])
  if (offOrigin) return offOrigin
  const armMethod = entry.step.method.toUpperCase()
  if (armMethod !== method.toUpperCase())
    return `Cited exchange ${entry.exchangeId} method (${armMethod}) does not match the receipt target (${method}).`
  const armRoute = routeOf(entry.step)
  const targetRoute = normalizePath(pathAndQuery)
  return armRoute === targetRoute
    ? null
    : `Cited exchange ${entry.exchangeId} route (${armRoute}) does not match the receipt target (${targetRoute}).`
}

/** R2-C-6/R4-C-2 evaluated-expression oracle. */
export function verifyEvaluatedExpression(
  receipt: HostSanitizedReceipt,
  entriesById: ReadonlyMap<string, ReceiptTranscriptEntry>,
  transcript: ReceiptTranscript,
  oracle: HostMintedOracle,
  runId?: string,
): ReceiptVerification | null {
  const cited = receipt.exchangeIds.map(id => entriesById.get(id)!)
  const order = new Map((transcript.entries ?? []).map((e, i) => [e.exchangeId, i]))
  const controls = cited.filter(
    entry => entry.step.arm === 'control' && is2xxStatus(entry.step.status),
  )
  const probes = cited.filter(entry => entry.step.arm === 'probe' && is2xxStatus(entry.step.status))
  if (controls.length === 0 || probes.length === 0) return null
  if (cited.some(entry => entryHasVaultScrubbedRequestPlane(entry))) return null

  const bodyOf = (step: ImpactStep): string =>
    typeof step.body === 'string'
      ? step.body
      : step.json !== undefined
        ? JSON.stringify(step.json)
        : ''
  const controlBodies = controls.map(c => bodyOf(c.step))
  const targetOrigin = normalizeOrigin(receipt.target.origin)

  const verifiedProbes: Array<{
    probe: ReceiptTranscriptEntry
    control: ReceiptTranscriptEntry
    challenge: HostMintedExpressionChallenge
    param: string
  }> = []

  for (const probe of probes) {
    if (receiptTargetGap(receipt, probe)) continue // QA-7D9F4030B n10: origin + method + route
    const probeOrigin = probe.origin ? normalizeOrigin(probe.origin) : targetOrigin
    // R4-C-2: mandatory stamp.
    if (!probe.hostExpressionChallenge) continue
    const probeMethod = probe.step.method.toUpperCase()
    const probeRoute = routeOf(probe.step)
    const probePersona = (probe.step.actor.handle ?? '').trim().toLowerCase()

    const matchingControl = controls.find(control => {
      if (receiptTargetGap(receipt, control)) return false
      const ctlOrigin = control.origin ? normalizeOrigin(control.origin) : targetOrigin
      if (ctlOrigin !== probeOrigin) return false
      if (control.step.method.toUpperCase() !== probeMethod) return false
      if (routeOf(control.step) !== probeRoute) return false
      if ((control.step.actor.handle ?? '').trim().toLowerCase() !== probePersona) return false
      if (entryHostOrder(control, order) >= entryHostOrder(probe, order)) return false
      const diff = diffRequestParams(control, probe)
      if (diff.differingKeys.length !== 1) return false
      const param = diff.differingKeys[0]!
      const ctlId = timingArmIdentityOf(control, param)
      const prbId = timingArmIdentityOf(probe, param)
      return ctlId.queryShape === prbId.queryShape && ctlId.bodyShape === prbId.bodyShape
    })
    if (!matchingControl) continue
    const differingParam = diffRequestParams(matchingControl, probe).differingKeys[0]!

    if (!runId) return null
    const wire = entryWireBody(probe) // C60: an unread probe body carries no expression
    if (!wire) continue
    const check = verifyHostExpressionProbe({
      probeRequest: {
        pathAndQuery: probe.step.pathAndQuery,
        requestBody: wire.text,
        requestJson: wire.record,
        requestHeaders: probe.step.requestHeaders,
      },
      probeBody: bodyOf(probe.step),
      probeStatus: probe.step.status,
      controlBodies,
      stampedChallenge: probe.hostExpressionChallenge,
      vulnClass: receipt.vulnClass,
      oracle,
      binding: {
        runId,
        origin: probeOrigin,
        method: probeMethod,
        route: exactPathnameOf(probe.step.pathAndQuery ?? probe.step.route ?? '/'),
        param: differingParam,
        armRole: 'probe',
        exchangeId: probe.exchangeId,
      },
    })
    if (!check.ok || !check.challenge) continue
    verifiedProbes.push({
      probe,
      control: matchingControl,
      challenge: check.challenge,
      param: differingParam,
    })
  }

  // BH2-01: compute_expr parity (prior control above): >=2 challenges, distinct ids and outputs.
  const n = verifiedProbes.length,
    outs = new Set(verifiedProbes.map(v => v.challenge.expectedOutput))
  if (
    n < 2 ||
    outs.size !== n ||
    new Set(verifiedProbes.map(v => v.challenge.challengeId)).size !== n
  )
    return null

  const first = verifiedProbes[0]!
  const derivedClass = derivedExpressionVulnClassForFamily(first.challenge.family)
  return {
    confirmed: true,
    vulnClass: receipt.vulnClass === 'injection' ? derivedClass : receipt.vulnClass,
    rule: 'impact',
    reason: `Host-minted server-side expression evaluation confirmed (${first.challenge.family}): computed output "${first.challenge.expectedOutput}" for host operands ${first.challenge.operandA}${first.challenge.operator}${first.challenge.operandB} appeared in probe response while absent from control responses and probe request.`,
    observed: receipt.claimedDelta,
    expected: 'user input is rendered literally without server-side expression evaluation',
    evidence: {
      evaluatedMarker: first.challenge.expectedOutput,
      challengeIds: verifiedProbes.map(v => v.challenge.challengeId),
      distinctOutputs: [...outs],
      route: routeOf(first.probe.step),
      param: first.param,
      family: first.challenge.family,
      antiReflectionPassed: true,
      hostMinted: true,
    },
  }
}

/** R2-H-11: Strictly request-side carrier check (NEVER matches response body `step.body`). */
function stepCarries(step: ImpactStep, token: string): boolean {
  if ((step.pathAndQuery ?? '').includes(token)) return true
  return Object.values(step.requestHeaders ?? {}).some(value => value.includes(token))
}

/** R2-H-11: request-side-only OOB carrier match (never `op: 'oob'` or response echoes). */
export function entryCarriesTokenInRequest(entry: ReceiptTranscriptEntry, token: string): boolean {
  if (entry.op === 'oob') return false
  // C60: the body as the wire carried it (raw text, a lossless record, else the host carrier); unread carries none.
  return stepCarries(entry.step, token) || requestBodyOfEntry(entry)?.includes(token) === true
}

/** Typed builder used by the floor/verifier so receipts are always schema-checked before use. */
export function entryToSignedUrlMintExchange(
  entry: ReceiptTranscriptEntry,
  fallbackOrigin: string,
): SignedUrlMintExchange {
  const step = entry.step,
    wire = entryWireBody(entry) // C60: wire text + its one JSON reading
  return {
    exchangeId: entry.exchangeId,
    origin: entry.origin || fallbackOrigin,
    method: step.method.toUpperCase(),
    pathAndQuery: step.pathAndQuery ?? step.route ?? '/',
    status: step.status,
    actorHandle: step.actor.handle ?? null,
    requestHeaders: step.requestHeaders ?? null,
    requestBody: wire ? wire.text : [requestBodyOfEntry(entry), entry.carrierText].join('\n'), // unread: every byte, never one body
    requestJson: wire?.record,
    responseHeaders: step.responseHeaders ?? null,
    responseBody: step.body ?? null,
    responseJson: step.json,
    wireCredentialProvenance: entry.wireCredentialProvenance ?? null,
  }
}

/**
 * R4-C-6: kernel `signed_url_mint` differential primitive, shared by
 * `verifySignedUrlMintReceipt()` and `evaluateClaim('composite_receipt')`
 * (`verify-claims.ts`); both enforce:
 *  - fail-closed carrier normalization on BOTH arms (malformed % / JSON unicode escapes reject),
 *  - fail-closed BOTH-arm echo check on decoded carriers,
 *  - A (`key_traversal`): same persona both arms, non-host/bucket-only escape, traversal construct in probe input,
 *  - B (`unauth_write_mint`): strictly 401/403 denied control (never 400/422).
 */
export function verifySignedUrlMintPair(input: {
  control: SignedUrlMintExchange
  probe: SignedUrlMintExchange
  controlSessionId?: string | null
  probeSessionId?: string | null
}): {
  confirmed: boolean
  reason: string
  rejectedBy: string | null
  missingEvidence: string[]
  evidence: Record<string, unknown>
} {
  const { control, probe } = input
  const ctlCarrier = normalizeRequestCarrier(control)
  const prbCarrier = normalizeRequestCarrier(probe)
  if (ctlCarrier.malformedEscape || prbCarrier.malformedEscape) {
    const reason = ctlCarrier.malformedEscape
      ? `Signed-URL control request contained a malformed escape (${ctlCarrier.malformedReason}); anti-reflection fails closed.`
      : `Signed-URL probe request contained a malformed escape (${prbCarrier.malformedReason}); anti-reflection fails closed.`
    return {
      confirmed: false,
      reason,
      rejectedBy: 'signed_url_malformed_request_carrier',
      missingEvidence: ['clean_request_carrier'],
      evidence: { controlStatus: control.status, probeStatus: probe.status },
    }
  }
  const probeNeedles = extractSignedUrlNeedlesFromResponse(probe)
  if (carrierEchoesSignedUrlNeedles(prbCarrier, probeNeedles)) {
    return {
      confirmed: false,
      reason:
        'Signed-URL probe signature or URL was echoed from the normalized probe request carrier (including URL/JSON-unicode escapes).',
      rejectedBy: 'signed_url_echoed',
      missingEvidence: ['server_generated_signature'],
      evidence: { controlStatus: control.status, probeStatus: probe.status },
    }
  }
  const ctlNeedles = extractSignedUrlNeedlesFromResponse(control)
  if (carrierEchoesSignedUrlNeedles(ctlCarrier, ctlNeedles)) {
    return {
      confirmed: false,
      reason:
        'Signed-URL control signature or URL was echoed from the normalized control request carrier.',
      rejectedBy: 'signed_url_control_echoed',
      missingEvidence: ['server_generated_control_signature'],
      evidence: { controlStatus: control.status, probeStatus: probe.status },
    }
  }

  const assessment = assessSignedUrlMintDifferential({ control, probe })
  if (!assessment.confirmed) {
    return {
      confirmed: false,
      reason: assessment.reason,
      rejectedBy: assessment.rejectedBy ?? 'signed_url_mint',
      missingEvidence: assessment.missingEvidence,
      evidence: assessment.evidence,
    }
  }

  if (assessment.variant === 'key_traversal') {
    const ctlPersona = normalizedAuthHandle(
      control.actorHandle ?? control.wireCredentialProvenance?.personaHandle,
    )
    const prbPersona = normalizedAuthHandle(
      probe.actorHandle ?? probe.wireCredentialProvenance?.personaHandle,
    )
    const ctlSess = input.controlSessionId ?? control.wireCredentialProvenance?.session ?? null
    const prbSess = input.probeSessionId ?? probe.wireCredentialProvenance?.session ?? null
    const ctlAuthed = Boolean(
      ctlPersona || ctlSess || control.wireCredentialProvenance?.authenticated,
    )
    const prbAuthed = Boolean(
      prbPersona || prbSess || probe.wireCredentialProvenance?.authenticated,
    )
    if (ctlPersona !== prbPersona || ctlSess !== prbSess || ctlAuthed !== prbAuthed) {
      return {
        confirmed: false,
        reason: `Signed-URL key_traversal rejected (R4-C-6): control (${ctlPersona ?? 'anon'}) and probe (${prbPersona ?? 'anon'}) must execute under the exact same persona/session.`,
        rejectedBy: 'signed_url_persona_mismatch',
        missingEvidence: ['same_persona_control_and_probe'],
        evidence: assessment.evidence,
      }
    }
    const escapeKind = String(assessment.evidence.escapeKind ?? '')
    if (escapeKind === 'host_escape' || escapeKind === 'bucket_escape') {
      return {
        confirmed: false,
        reason: `Signed-URL key_traversal rejected (R4-C-6): host/bucket differences (${escapeKind}) alone are non-evidence without a bound prefix traversal.`,
        rejectedBy: 'signed_url_host_or_bucket_non_evidence',
        missingEvidence: ['bound_prefix_traversal'],
        evidence: assessment.evidence,
      }
    }
    if (!hasTraversalOrSeparatorDifferential(ctlCarrier, prbCarrier, 'any_component')) {
      return {
        confirmed: false,
        reason:
          'Signed-URL key_traversal rejected (R4-C-6): probe input contains no differing traversal or path-separator construct (benign multi-folder presign is not CWE-22).',
        rejectedBy: 'signed_url_no_traversal_input',
        missingEvidence: ['traversal_or_separator_input'],
        evidence: assessment.evidence,
      }
    }
  }

  if (assessment.variant === 'unauth_write_mint') {
    if (control.status !== 401 && control.status !== 403) {
      return {
        confirmed: false,
        reason: `Signed-URL unauth_write_mint rejected (R4-C-6): negative control must be an authentication/authorization denial (401/403), not ${control.status ?? 'null'} (validation errors on public presign endpoints are not CWE-306).`,
        rejectedBy: 'signed_url_control_not_auth_denied',
        missingEvidence: ['auth_denied_401_or_403_control'],
        evidence: assessment.evidence,
      }
    }
  }

  return {
    confirmed: true,
    reason: assessment.reason,
    rejectedBy: null,
    missingEvidence: [],
    evidence: assessment.evidence,
  }
}

export function verifySignedUrlMintReceipt(
  receipt: HostSanitizedReceipt,
  entriesById: ReadonlyMap<string, ReceiptTranscriptEntry>,
  rule: ReceiptVerification['rule'],
): ReceiptVerification {
  if (receipt.exchangeIds.length < 2) {
    return reject(
      receipt,
      rule,
      'A signed_url_mint receipt requires both a control and a probe exchange.',
    )
  }
  const cited = receipt.exchangeIds.map(id => entriesById.get(id)!)
  if (cited.some(entry => entryHasVaultScrubbedRequestPlane(entry))) {
    return reject(
      receipt,
      rule,
      'Signed-URL receipt cites a vault-scrubbed kernel request plane ([redacted:cap:...]).',
    )
  }
  const control = cited.find(entry => entry.step.arm === 'control') ?? cited[0]
  const probe =
    [...cited].reverse().find(entry => entry.step.arm === 'probe') ?? cited[cited.length - 1]
  if (!control || !probe || control.exchangeId === probe.exchangeId) {
    return reject(
      receipt,
      rule,
      'A signed_url_mint receipt requires distinct control and probe exchanges.',
    )
  }
  const probeGap = receiptTargetGap(receipt, probe) // QA-7D9F4030B: shared target binding
  if (probeGap) return reject(receipt, rule, `Signed-URL probe: ${probeGap}`)
  const signedUrlOriginParity = evaluateOriginParity(control, probe)
  if (!signedUrlOriginParity.ok) {
    return reject(
      receipt,
      rule,
      `${signedUrlOriginParity.rejectedBy}: ${signedUrlOriginParity.reason}`,
    )
  }
  const assessment = verifySignedUrlMintPair({
    control: entryToSignedUrlMintExchange(control, receipt.target.origin),
    probe: entryToSignedUrlMintExchange(probe, receipt.target.origin),
    controlSessionId: control.sessionId ?? null,
    probeSessionId: probe.sessionId ?? null,
  })
  if (!assessment.confirmed) {
    return {
      confirmed: false,
      vulnClass: receipt.vulnClass,
      rule,
      reason: assessment.reason,
      observed: receipt.claimedDelta,
      expected:
        'a host-verified cloud-storage signed-URL key traversal or unauthenticated write-URL minting differential',
      evidence: {
        oracle: 'signed_url_mint',
        rejectedBy: assessment.rejectedBy,
        missingEvidence: assessment.missingEvidence,
        ...assessment.evidence,
      },
    }
  }
  const signedUrlPub = evaluateMustBeNonPublicStage({
    spec: DEFAULT_ORACLE_SPEC_REGISTRY.get('impact:signed_url_mint')!,
    steps: [...entriesById.values()].map(e => e.step),
    probe: probe.step,
  })
  if (!signedUrlPub.passed) {
    return {
      confirmed: false,
      vulnClass: receipt.vulnClass,
      rule,
      reason: signedUrlPub.reason,
      observed: receipt.claimedDelta,
      expected: 'a non-public protected signed-URL minting surface',
      evidence: {
        oracle: 'signed_url_mint',
        rejectedBy: 'publicness',
        ...(signedUrlPub.referenceId ? { publicnessReferenceId: signedUrlPub.referenceId } : {}),
        ...assessment.evidence,
      },
    }
  }
  return {
    confirmed: true,
    vulnClass: receipt.vulnClass,
    rule,
    reason: assessment.reason,
    observed: receipt.claimedDelta,
    expected:
      'signed cloud-storage URLs remain confined to the expected key prefix and authenticated write scope',
    evidence: {
      oracle: 'signed_url_mint',
      controlExchangeId: control.exchangeId,
      probeExchangeId: probe.exchangeId,
      ...assessment.evidence,
    },
  }
}

export function buildProofReceipt(input: z.input<typeof proofReceiptSchema>): ProofReceipt {
  return proofReceiptSchema.parse(input)
}

// Agent-script receipts (v7 M5): host transcript + race claim -> floor `ProofReceipt`, re-checked by `verifyReceipt()`.

/** One host-recorded Layer-3 exchange, reduced to what a receipt needs. */
export interface ScriptProofExchange {
  exchangeId: string
  op?: string
  /** Host-recorded monotonic transcript sequence index (never worker-ordered). */
  seq?: number
  /** Host-recorded request start timestamp (epoch ms). */
  startedAt?: number
  /** Host-recorded request end timestamp (epoch ms). */
  endedAt?: number
  method: string
  pathAndQuery: string
  origin: string
  status: number | null
  durationMs?: number
  personaHandle?: string | null
  /** Session-group role the script declared (`control`, `probe`, `setup`, `cleanup`). */
  sessionRole?: string | null
  /** Host-resolved persona role label (e.g. "owner (acme)"); never script-supplied. */
  actorRoleLabel?: string | null
  /** Host-resolved ambient credential placement (`cookie`, `bearer`, `header`, `unknown`). */
  ambientAuth?: ImpactStep['actor']['auth']
  /** Host-observed SameSite attribute on the session cookie (`Strict`, `Lax`, `None`, or null). */
  sessionSameSite?: string | null
  /** Host-recorded primary sealed capability consumed by this exchange (if any). */
  consumedCapabilityId?: string | null
  /** Host-recorded sealed capabilities consumed by this exchange (if any). */
  consumedCapabilities?: readonly string[]
  /** Host-recorded session jar identifier (if any). */
  sessionId?: string | null
  /** C-5: Host-generated concurrent burst batch identifier. */
  raceBatchId?: string | null
  /** H-13: Host-only wire credential placement provenance. */
  credentialPlacement?: HostCredentialPlacement
  /** H-14: Broker-observed wire credential provenance (header/cookie names & auth sources). */
  wireCredentialProvenance?: Readonly<WireCredentialProvenance>
  /** R2-C-6: Host-minted evaluated-expression challenge bound to this exchange. */
  hostExpressionChallenge?: HostMintedExpressionChallenge
  /** H-15: Host-minted timing delay challenge bound to this exchange. */
  hostTimingChallenge?: HostMintedTimingChallenge
  /** R4-C-1: Host-minted boolean predicate pair arm bound to this exchange. */
  hostBooleanPair?: HostStampedBooleanPair
  /** R2-H-13: Host-minted redirect canary host bound to this exchange. */
  hostRedirectCanaryHost?: string | null
  /** Host-recorded OOB or structured artifact (for `op: 'oob'` mint/wait/check records). */
  artifact?: {
    kind?: string
    token?: string
    url?: string
    dnsHost?: string
    hit?: boolean
    subscriptionId?: string
    canaryId?: string
    callbackId?: string
    receivedAtMs?: number
    hostSignature?: string
    callbackSignature?: string
  } | null
  body?: string
  requestBody?: string | null
  requestHeaders?: Record<string, string> | null
  responseHeaders?: Record<string, string> | null
}

const claimString = (claim: Readonly<Record<string, unknown>>, key: string): string =>
  typeof claim[key] === 'string' ? (claim[key] as string).trim() : ''

/**
 * Race conservation receipt from a typed `race` claim (BL-RACE-ONLY-AGENT-SCRIPT-RECEIPT). The claim only
 * names exchange IDs; bodies, ordering, and roles come from the immutable host `HostFactLog`. Null when a
 * role is missing, aliased, or absent from the log (fail closed). `verifyReceipt()` re-checks the result.
 */
export function buildRaceConservationReceipt(
  claim: {
    readonly exchangeIds: readonly string[]
    readonly burstExchangeIds?: readonly string[]
    readonly baselineExchangeId?: string
    readonly postExchangeId?: string
    readonly serialExchangeIds?: readonly string[]
    readonly serialPreExchangeId?: string
    readonly serialPostExchangeId?: string
    readonly vulnClass?: string
    readonly balanceField?: string
    readonly capField?: string
  },
  factLog: HostFactLog,
  origin: string,
  title: string,
): { receipt: ProofReceipt; transcript: ReceiptTranscript } | null {
  const fields: Readonly<Record<string, unknown>> = claim
  const hostId = (key: string): string | null => {
    const id = fields[key]
    return typeof id === 'string' && factLog.getExchange(id) ? id : null
  }
  const hostIds = (value: unknown): string[] => [
    ...new Set(
      (Array.isArray(value) ? value : []).filter(
        (id): id is string => typeof id === 'string' && id.length > 0 && !!factLog.getExchange(id),
      ),
    ),
  ]
  const sortByHostOrder = (ids: readonly string[]): string[] =>
    factLog.orderedExchanges(ids).map(fact => fact.exchangeId)
  const baselineId = hostId('baselineExchangeId')
  const postId = hostId('postExchangeId')
  const burstIds = hostIds(claim.burstExchangeIds ?? claim.exchangeIds)
  const serialIds = hostIds(claim.serialExchangeIds)
  const serialPreId = hostId('serialPreExchangeId')
  const serialPostId = hostId('serialPostExchangeId')
  if (!baselineId || !postId || burstIds.length < 2 || serialIds.length === 0) return null
  // C-5: Every role must refer to a disjoint host exchange ID (no role aliasing).
  const roleIdList = [
    baselineId,
    ...burstIds,
    postId,
    ...(serialPreId ? [serialPreId] : []),
    ...serialIds,
    ...(serialPostId ? [serialPostId] : []),
  ]
  if (new Set(roleIdList).size !== roleIdList.length) return null
  const sortedBurstIds = sortByHostOrder(burstIds)
  const sortedSerialIds = sortByHostOrder(serialIds)
  const firstBurst = factLog.getExchange(sortedBurstIds[0]!)
  if (!firstBurst) return null
  const armOverrides = new Map<string, ImpactStep['arm']>()
  const evidenceRoleOverrides = new Map<string, string>()
  const assign = (id: string, arm: ImpactStep['arm'], role: string) => {
    armOverrides.set(id, arm)
    evidenceRoleOverrides.set(id, role)
  }
  assign(baselineId, 'setup', 'baseline_read')
  sortedBurstIds.forEach((id, index) => assign(id, 'probe', `burst_${index + 1}`))
  assign(postId, 'control', 'post_read')
  if (serialPreId) assign(serialPreId, 'control', 'serial_pre_read')
  sortedSerialIds.forEach((id, index) => assign(id, 'control', `serial_control_${index + 1}`))
  if (serialPostId) assign(serialPostId, 'control', 'serial_post_read')
  const rawClass = claimString(fields, 'vulnClass')
  const balanceField = claimString(fields, 'balanceField')
  const capField = claimString(fields, 'capField')
  return {
    receipt: buildProofReceipt({
      vulnClass: isConservedBalanceLabel(rawClass) ? rawClass : 'race_double_spend',
      target: {
        origin: firstBurst.origin || origin,
        method: firstBurst.method.toUpperCase(),
        pathAndQuery: firstBurst.pathAndQuery,
      },
      // C-5: sort exchangeIds by host transcript order; never trust worker
      // array order, claim `requestBody`, or uncorroborated `unitDebit`.
      exchangeIds: sortByHostOrder(roleIdList),
      oobEventIds: [],
      browserTraceIds: [],
      claimedDelta:
        `${title} — conserved-balance race over ${sortedBurstIds.length} burst + ${sortedSerialIds.length} serial control exchange(s).`.slice(
          0,
          1200,
        ),
      ...(balanceField || capField
        ? {
            conservedBalance: {
              ...(balanceField ? { balanceField } : {}),
              ...(capField ? { capField } : {}),
            },
          }
        : {}),
    }),
    transcript: factLog.toReceiptTranscript({ armOverrides, evidenceRoleOverrides }),
  }
}

/** Convenience for the async promotion path: one durable event, one carrying exchange. */
export function buildOobReceipt(input: {
  vulnClass: string
  origin: string
  method?: string
  pathAndQuery?: string
  param?: string
  exchangeIds: readonly string[]
  oobEventId: string
  claimedDelta: string
  injectedAtMs?: number
}): ProofReceipt {
  return buildProofReceipt({
    vulnClass: input.vulnClass,
    target: {
      origin: input.origin,
      ...(input.method ? { method: input.method.toUpperCase() } : {}),
      ...(input.pathAndQuery ? { pathAndQuery: input.pathAndQuery } : {}),
      ...(input.param ? { param: input.param } : {}),
    },
    exchangeIds: [...new Set(input.exchangeIds)],
    oobEventIds: [input.oobEventId],
    browserTraceIds: [],
    claimedDelta: input.claimedDelta,
    ...(input.injectedAtMs !== undefined ? { injectedAtMs: input.injectedAtMs } : {}),
  })
}
