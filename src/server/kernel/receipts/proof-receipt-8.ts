import { isHttp2xx as is2xxStatus } from '../fact-graph/predicates.ts'
import {
  citedTracesAttestBrowserExecution,
  selectPrimaryReadProbe,
} from '../invariants/oracle-invariants-5.ts'
import { injectionFamilyFromTyped } from '../invariants/oracle-invariants-4.ts'
import {
  HOST_DISCLOSURE_SECRET_PATTERNS,
  constructHostEvidence,
  deriveHostObservedDeletionTenant,
  deriveHostObservedRequiredRole,
  isBoundPeerDenial as peerDenied,
  type HostSanitizedReceipt,
} from '../../evidence-provenance.ts'
import {
  assessImpactEvidence,
  assessStatusOnlyDivergence,
  hasForeignTenantOrOwnerDisclosure,
  isDeniedControlStatus,
  isObjectScopedRequest,
  isReadMethod,
  knownOracleEvent,
  stepMutatesState,
  type ImpactInput,
  type ImpactStep,
} from '../../oracle-invariants.ts'
import { uncitedBooleanPairRound } from '../../proof-kernel/boolean-differential.ts'
import { crossTenantReadBindsVictimRecord } from '../../proof-kernel/publicness.ts'
import { evaluateOriginParity } from '../../v8-oracle-families.ts'
import { isCrossTenantClass } from '../support/conversion-guards.ts'
import { deriveImpactRemediationCode } from '../../retry-governor.ts'
import { isSignedUrlMintLabel } from '../../oracle-spec.ts'
import {
  assessMissingAuthenticationDifferential,
  isMissingAuthenticationLabel,
} from '../causal/anon-create-entitlement.ts'
import {
  type ProofReceipt,
  defaultHostMintedOracle,
  proofReceiptSchema,
} from './proof-receipt-1.ts'
import {
  type ReceiptTranscript,
  type VerifyReceiptOptions,
  type ReceiptVerification,
  NOSQL_RE,
  receiptRuleFor,
  reject,
  normalizePath,
  routeOf,
  type ReceiptTranscriptEntry,
  type ReceiptBrowserTrace,
  rejectOffOrigin,
  headerValue,
} from './proof-receipt-2.ts'
import { entryHasVaultScrubbedRequestPlane, verifyAuthBypassReceipt } from './proof-receipt-3.ts'
import { hostOrderRanks, isCrossSiteSendableCsrfRequest } from './proof-receipt-4.ts'
import { verifyConservedBalanceReceipt } from './proof-receipt-5.ts'
import { verifySignedUrlMintReceipt, verifyEvaluatedExpression } from './proof-receipt-6.ts'
import { isUnverifiedTargetProbeStub } from './proof-receipt-7.ts'
import { verifyTimingRule, verifyRedirectRule } from './proof-receipt-9.ts'
import {
  type ReceiptRuleContext,
  verifyBooleanRule,
  verifyOobRule,
  verifyStatusDifferentialRule,
  verifyWebhookRule,
} from './proof-receipt-10.ts'

type HostImpactWitness =
  | { readonly kind: 'rejected'; readonly verdict: ReceiptVerification }
  | {
      readonly kind: 'witness'
      readonly oracleEvents: string[]
      readonly browserExecutionAttested: boolean
    }

/**
 * Oracle Shape #4 R3-05 hardening: a browser-attested `impact:markup` receipt still requires at
 * least one 2xx probe exchange, at least one executed negative-control exchange, and target
 * method/route binding on a cited 2xx probe (browser traces carry only an origin, never a route
 * or control/probe arm).
 */
function markupBrowserWitnessGap(
  receipt: HostSanitizedReceipt,
  steps: readonly ImpactStep[],
): string | null {
  const probes = steps.filter(step => step.arm === 'probe' && is2xxStatus(step.status))
  if (probes.length === 0) {
    return 'A browser-attested markup receipt requires at least one 2xx probe exchange.'
  }
  if (!steps.some(step => step.arm === 'control' && step.status !== null)) {
    return 'A browser-attested markup receipt requires at least one negative-control exchange.'
  }
  const targetRoute = receipt.target.pathAndQuery ? normalizePath(receipt.target.pathAndQuery) : ''
  const targetMethod = receipt.target.method ? receipt.target.method.toUpperCase() : ''
  const targetBound = probes.some(
    probe =>
      (!targetRoute || routeOf(probe) === targetRoute) &&
      (!targetMethod || probe.method.toUpperCase() === targetMethod),
  )
  if (!targetBound) {
    return 'No cited 2xx probe exchange matches the markup receipt target method and route.'
  }
  return null
}

/**
 * Oracle Shape #4: the impact rule's host oracle events. For `markup`, every cited host-sealed browser trace must sit on
 * the target origin, and `browser_xss_executed` passes `knownOracleEvent` only when one recorded an execution sink.
 */
function hostImpactWitness(
  receipt: HostSanitizedReceipt,
  rule: ReceiptVerification['rule'],
  impactClass: ImpactInput['impactClass'] | undefined,
  tracesById: ReadonlyMap<string, ReceiptBrowserTrace>,
  entriesById: ReadonlyMap<string, ReceiptTranscriptEntry>,
  steps: readonly ImpactStep[],
): HostImpactWitness {
  const traces =
    impactClass === 'markup' ? receipt.browserTraceIds.map(id => tracesById.get(id)!) : []
  const offTrace = traces.length > 0 ? rejectOffOrigin(receipt, rule, entriesById, traces) : null
  if (offTrace) return { kind: 'rejected', verdict: offTrace }
  const browserExecutionAttested = citedTracesAttestBrowserExecution(traces)
  if (impactClass === 'markup' && browserExecutionAttested) {
    const markupGap = markupBrowserWitnessGap(receipt, steps)
    if (markupGap) return { kind: 'rejected', verdict: reject(receipt, rule, markupGap) }
  }
  const oracleEvents = (receipt.oracleEvents ?? []).filter(e =>
    knownOracleEvent(e, browserExecutionAttested),
  )
  return { kind: 'witness', oracleEvents, browserExecutionAttested }
}

/** BH2-08: nosqli keeps its class (CWE-943) under the boolean rule of sqli. */
function nosqlBooleanVerification(
  raw: ProofReceipt,
  t: ReceiptTranscript,
  o: VerifyReceiptOptions,
): ReceiptVerification | null {
  if (!NOSQL_RE.test(raw.vulnClass)) return null
  const b = verifyReceipt({ ...raw, vulnClass: 'sqli' }, t, o)
  return b.confirmed && b.rule === 'boolean' ? { ...b, vulnClass: raw.vulnClass } : null
}

/**
 * Oracle Shape #6 (R3-05): `impact:injection` re-runs the host-attested single-hop arms its typed construct family
 * admits: the host-minted boolean triangle (sqli; benign baseline round) and the host-minted timing challenge whose
 * construct family equals the label's (interleaved zero-delay benign control arms). No arm reads status or error text
 * alone, so a bare 5xx / error-body divergence never confirms. OOB is deliberately not an arm: the `oob` rule confirms
 * only on K4 SSRF-boundary tiers, which under an injection label would relabel an SSRF, never prove the construct.
 */
function injectionArmVerification(
  raw: ProofReceipt,
  receipt: HostSanitizedReceipt,
  transcript: ReceiptTranscript,
  options: VerifyReceiptOptions,
): ReceiptVerification | null {
  const family = injectionFamilyFromTyped({ vulnClass: receipt.vulnClass })
  if (family !== 'sqli' && family !== 'nosqli' && family !== 'cmdi') return null
  for (const label of family === 'sqli' ? ['sqli', 'timing'] : ['timing']) {
    const arm = verifyReceipt({ ...raw, vulnClass: label }, transcript, options)
    if (!arm.confirmed || arm.rule !== receiptRuleFor(label).rule) continue
    if (arm.rule === 'timing' && arm.evidence?.constructFamily !== family) continue
    return {
      ...arm,
      vulnClass: receipt.vulnClass,
      rule: 'impact',
      evidence: { ...arm.evidence, injectionArm: arm.rule, injectionFamily: family },
    }
  }
  return null
}

export function verifyReceipt(
  rawReceipt: unknown,
  transcript: ReceiptTranscript,
  options: VerifyReceiptOptions = {},
): ReceiptVerification {
  const oracle = options.hostMintedOracle ?? defaultHostMintedOracle
  const parsed = proofReceiptSchema.safeParse(rawReceipt)
  if (!parsed.success) {
    const issue = parsed.error.issues[0]
    return {
      confirmed: false,
      vulnClass: 'invalid',
      rule: 'none',
      failureCode: 'receipt_unbuildable',
      reason:
        `Receipt failed schema validation: ${issue?.path.join('.') || 'receipt'} ${issue?.message ?? ''}`.slice(
          0,
          400,
        ),
      observed: 'invalid receipt',
      expected: 'a well-formed ProofReceipt',
    }
  }
  const effectiveRunId = options.runId ?? transcript.runId
  const hostEvidence = constructHostEvidence({
    receipt: parsed.data,
    transcript,
    ...(options.trustedOracleEvents ? { trustedOracleEvents: options.trustedOracleEvents } : {}),
    ...(effectiveRunId ? { runId: effectiveRunId } : {}),
  })
  const receipt: HostSanitizedReceipt = hostEvidence.receipt
  const { rule, impactClass } = receiptRuleFor(receipt.vulnClass, receipt)
  const nosql =
    rule === 'impact' ? nosqlBooleanVerification(parsed.data, transcript, options) : null
  if (nosql) return nosql
  if (rule === 'none')
    return reject(
      receipt,
      rule,
      `No confirmation rule for vulnerability class "${receipt.vulnClass}".`,
      'receipt_unbuildable',
    )
  const entries = hostEvidence.entries
  const entriesById = new Map(entries.map(entry => [entry.exchangeId, entry]))
  const oobById = new Map(hostEvidence.oobEvents.map(event => [event.id, event]))
  const tracesById = new Map(hostEvidence.browserTraces.map(trace => [trace.id, trace]))

  // Boundary: every id the receipt cites must exist in the host transcript.
  const missingExchange = receipt.exchangeIds.find(id => !entriesById.has(id))
  if (missingExchange)
    return reject(
      receipt,
      rule,
      `Receipt cites exchange ${missingExchange}, which is absent from the transcript.`,
    )
  const missingOob = receipt.oobEventIds.find(id => !oobById.has(id))
  if (missingOob)
    return reject(
      receipt,
      rule,
      `Receipt cites OOB event ${missingOob}, which is absent from the transcript.`,
    )
  const missingTrace = receipt.browserTraceIds.find(id => !tracesById.has(id))
  if (missingTrace)
    return reject(
      receipt,
      rule,
      `Receipt cites browser trace ${missingTrace}, which is absent from the transcript.`,
    )
  // C-7: every round of a cited host pair challenge must reproduce
  const skippedRound = uncitedBooleanPairRound(entries, receipt.exchangeIds, e => e.hostBooleanPair)
  if (skippedRound)
    return reject(
      receipt,
      rule,
      `Receipt omits host round ${skippedRound} of a cited host-minted boolean pair challenge.`,
    )

  if (isSignedUrlMintLabel(receipt.vulnClass)) {
    return verifySignedUrlMintReceipt(receipt, entriesById, rule)
  }

  const ctx: ReceiptRuleContext = {
    receipt,
    rule,
    transcript,
    options,
    oracle,
    effectiveRunId,
    entries,
    entriesById,
    oobById,
  }
  if (rule === 'oob') return verifyOobRule(ctx)
  if (rule === 'boolean') return verifyBooleanRule(ctx)
  if (rule === 'status_differential') return verifyStatusDifferentialRule(ctx)
  if (rule === 'timing') return verifyTimingRule(ctx)

  if (rule === 'browser') {
    if (receipt.browserTraceIds.length === 0)
      return reject(
        receipt,
        rule,
        'A browser receipt needs at least one host-recorded browser trace.',
      )
    const traces = receipt.browserTraceIds.map(id => tracesById.get(id)!)
    if (traces.every(trace => (trace.sinks ?? []).length === 0))
      return reject(
        receipt,
        rule,
        'No cited browser trace recorded a sink or security-relevant behaviour.',
      )
    const offTrace = rejectOffOrigin(receipt, rule, entriesById, traces) // R3-05 n32
    if (offTrace) return offTrace
    return {
      confirmed: true,
      vulnClass: receipt.vulnClass,
      rule,
      reason: `Browser trace(s) ${receipt.browserTraceIds.join(', ')} recorded the claimed sink behaviour.`,
      observed: receipt.claimedDelta,
      expected: 'no sink execution in the recorded browser trace',
      evidence: { browserTraceIds: receipt.browserTraceIds },
    }
  }

  if (rule === 'redirect') return verifyRedirectRule(ctx)
  if (rule === 'webhook') return verifyWebhookRule(ctx)

  const transcriptOrder = new Map(entries.map((entry, idx) => [entry.exchangeId, idx]))
  if (rule === 'conserved_balance') {
    return verifyConservedBalanceReceipt(receipt, entriesById, transcriptOrder)
  }
  if (rule === 'auth_bypass') {
    // CWE-306 (no denied control) has its own kernel verifier
    return (
      rejectOffOrigin(receipt, rule, entriesById, []) ??
      verifyMissingAuthenticationReceipt(receipt, entries) ??
      verifyAuthBypassReceipt(receipt, entriesById, entries)
    )
  }

  // Impact rules: re-run the shared oracle model over the recorded steps.
  if (receipt.exchangeIds.length === 0)
    return reject(receipt, rule, 'An impact receipt needs at least one recorded exchange.')
  // C60: host order through one sealed view when every cited entry seals, else transcript order (never mixed).
  const ranks = hostOrderRanks(entries)
  const citedEntries = receipt.exchangeIds.map(id => entriesById.get(id)!)
  const sealedCited = citedEntries.every(e => ranks.has(e))
  const ord = (e: ReceiptTranscriptEntry) =>
    sealedCited ? ranks.get(e)! : transcriptOrder.get(e.exchangeId)!
  citedEntries.sort((a, b) => ord(a) - ord(b))
  const steps = citedEntries.map(entry => entry.step)
  // R2-C-9 / R3-C-3: reject vault-scrubbed request plane on injection/markup.
  // Prevents anti-reflection bypass.
  if (
    (impactClass === 'injection' || impactClass === 'markup') &&
    citedEntries.some(entry => entryHasVaultScrubbedRequestPlane(entry))
  ) {
    return reject(
      receipt,
      rule,
      `Kernel request plane contains a vault-scrubbed/redacted placeholder ([redacted...]); anti-reflection for ${impactClass} fails closed.`,
    )
  }
  const originGap = citedEntries // D2=B parity, then R3-05 n31 target-origin binding.
    .filter(c => c.step.arm === 'control')
    .flatMap(c =>
      citedEntries.filter(p => p.step.arm === 'probe').map(p => evaluateOriginParity(c, p)),
    )
    .find(res => !res.ok)
  if (originGap && !originGap.ok)
    return reject(receipt, rule, `${originGap.rejectedBy}: ${originGap.reason}`)
  const offOrigin = rejectOffOrigin(receipt, rule, entriesById, [])
  if (offOrigin) return offOrigin
  const statusOnly = assessStatusOnlyDivergence(steps)
  if (statusOnly.statusOnly)
    return reject(
      receipt,
      rule,
      `Bare status-only divergence (${statusOnly.controlStatus ?? 'no control'} -> ${statusOnly.probeStatus}): ${statusOnly.reason}`,
      deriveImpactRemediationCode(impactClass!, steps),
    )
  if (
    (impactClass === 'authorization' ||
      impactClass === 'bfla' ||
      impactClass === 'disclosure' ||
      impactClass === 'business_logic' ||
      impactClass === 'mass_assignment' ||
      impactClass === 'csrf') &&
    isUnverifiedTargetProbeStub(receipt, citedEntries)
  ) {
    return reject(
      receipt,
      rule,
      'terminal_impact_unproven: probe response is only an intermediate job/handle/ack stub without substantive post-probe terminal impact.',
    )
  }
  // Target = mutating probe, not GET readback (no route substitution). S1-RK6: the bound probe is the 2xx mutating
  // probe on the target route + method (never a cited setup write); with none, the first one fails the checks below.
  const mutatingProbes = citedEntries.filter(
    entry =>
      entry.step.arm === 'probe' &&
      stepMutatesState(entry.step) &&
      entry.step.status !== null &&
      entry.step.status >= 200 &&
      entry.step.status < 300,
  )
  const tgtRoute = receipt.target.pathAndQuery ? normalizePath(receipt.target.pathAndQuery) : '',
    tgtMethod = receipt.target.method?.toUpperCase() ?? ''
  const mutatingProbeEntry =
    mutatingProbes.find(
      e =>
        (!tgtRoute || routeOf(e.step) === tgtRoute) &&
        (!tgtMethod || e.step.method.toUpperCase() === tgtMethod),
    ) ?? mutatingProbes[0]
  const mutatingProbe = mutatingProbeEntry?.step
  if (mutatingProbe && receipt.target.pathAndQuery) {
    const targetRoute = normalizePath(receipt.target.pathAndQuery)
    const probeRoute = routeOf(mutatingProbe)
    if (targetRoute && probeRoute && probeRoute !== targetRoute)
      return reject(
        receipt,
        rule,
        `The receipt target (${targetRoute}) is not the mutating probe exchange (${probeRoute}); a readback/GET used as evidence must not become the finding route.`,
      )
    if (
      receipt.target.method &&
      receipt.target.method.toUpperCase() !== mutatingProbe.method.toUpperCase()
    ) {
      return reject(
        receipt,
        rule,
        `The receipt target method (${receipt.target.method}) is not the mutating probe method (${mutatingProbe.method}); a read used as evidence must not become the write's finding method.`,
      )
    }
  }
  // H-13: CSRF cross-site sendability. Unknown SameSite -> Lax.
  let hostDerivedCsrfSendable = false
  if (impactClass === 'csrf' && mutatingProbe) {
    const sendable = isCrossSiteSendableCsrfRequest(
      mutatingProbe,
      receipt.target.origin,
      mutatingProbeEntry,
    )
    if (!sendable.sendable) {
      return reject(
        receipt,
        rule,
        `CSRF claim dismissed: ${sendable.reason ?? 'request is not cross-site sendable from a browser'}.`,
      )
    }
    hostDerivedCsrfSendable = true
  }
  const witness = hostImpactWitness(receipt, rule, impactClass, tracesById, entriesById, steps)
  if (witness.kind === 'rejected') return witness.verdict
  const hostCredentialPatterns =
    impactClass === 'disclosure' ? HOST_DISCLOSURE_SECRET_PATTERNS : null
  const winStep = (e: ReceiptTranscriptEntry): ImpactStep =>
    ({
      ...e.step,
      ...(e.op === 'browser' ? { method: 'BROWSER' } : {}),
      seq: ranks.get(e), // C60: the sealed host-order rank (order-equivalent to seq); unsealed: unplaced
      ...(e.startedAt !== undefined && e.step.startedAt === undefined
        ? { startedAt: e.startedAt }
        : {}),
      ...(e.endedAt !== undefined && e.step.endedAt === undefined ? { endedAt: e.endedAt } : {}),
    }) as ImpactStep
  const allTranscriptSteps = entries
    .filter(
      e => !e.op || e.op === 'http' || e.op === 'http2' || e.op === 'race' || e.op === 'browser',
    )
    .map(winStep)
  const input: ImpactInput = {
    impactClass: impactClass!,
    steps: citedEntries.map(winStep),
    allTranscriptSteps,
    requiredRole: deriveHostObservedRequiredRole(steps, impactClass, mutatingProbe, routeOf),
    // BH48: a deletion's victim tenant comes only from foreign-tenant reads of the deleted object itself
    // (`exactResourceKey`): a pre-delete 2xx and a post-delete 404/410. A 404 on the id after reading an
    // unrelated record is tenant isolation, and it must never set crossTenant for the caller's own delete.
    resourceTenant: deriveHostObservedDeletionTenant(steps, mutatingProbe),
    oracleEvents: [
      ...witness.oracleEvents,
      ...(hostDerivedCsrfSendable ? ['csrf_state_change'] : []),
    ],
    browserExecutionAttested: witness.browserExecutionAttested,
    targetOrigin: receipt.target.origin,
    credentialPatterns: hostCredentialPatterns,
  }
  const assessment = assessImpactEvidence(input)
  if (!assessment.required) {
    return reject(
      receipt,
      rule,
      `The ${impactClass} oracle has no requirement this receipt can satisfy.`,
    )
  }
  if (!assessment.satisfied) {
    if (impactClass === 'injection') {
      const evaluated =
        verifyEvaluatedExpression(receipt, entriesById, transcript, oracle, effectiveRunId) ??
        injectionArmVerification(parsed.data, receipt, transcript, options)
      if (evaluated) return evaluated
    }
    return {
      confirmed: false,
      vulnClass: receipt.vulnClass,
      rule,
      failureCode: deriveImpactRemediationCode(
        impactClass!,
        steps,
        assessment.evidence as Record<string, unknown> | undefined,
      ),
      reason: assessment.reason,
      observed: receipt.claimedDelta,
      expected: 'persisted/observable impact that the recorded exchanges substantiate',
      ...(assessment.evidence !== undefined ? { evidence: assessment.evidence } : {}),
    }
  }
  const authSteps = input.steps
  const okProbes = authSteps.filter(s => s.arm === 'probe' && is2xxStatus(s.status))
  const primaryProbe =
    okProbes.find(s => stepMutatesState(s)) ??
    selectPrimaryReadProbe(
      okProbes.filter(s => isReadMethod(s.method)),
      authSteps.filter(s => s.arm === 'control'),
    ) ??
    okProbes[0]
  // BOLA/IDOR bare collection GET needs foreign
  // data (no own-collection role denial); R3-05:
  // crossTenant ALSO needs write provenance.
  if (!mutatingProbe && isCrossTenantClass(receipt.vulnClass)) {
    const readProbe = primaryProbe
    if (readProbe && !isObjectScopedRequest(readProbe)) {
      const hasForeign =
        (Object(assessment.evidence).crossTenant === true &&
          crossTenantReadBindsVictimRecord(readProbe, { steps: authSteps, objectScoped: false })
            .bound) ||
        hasForeignTenantOrOwnerDisclosure(authSteps, readProbe, null)
      if (!hasForeign) {
        return reject(
          receipt,
          rule,
          `Bare collection GET (${readProbe.route ?? readProbe.pathAndQuery ?? '/'}) without an object identifier cannot confirm ${receipt.vulnClass} without explicit cross-tenant or foreign-owner data disclosure.`,
        )
      }
    }
  }
  // Anon-control authz guard: anon/isolation
  // denials need foreign disclosure (no login-only
  // enforcement). authz/bfla/disclosure only;
  // denied controls need identity/credential headers.
  if (impactClass === 'authorization' || impactClass === 'bfla' || impactClass === 'disclosure') {
    const stepHasAuth = (s: ImpactStep): boolean =>
      Boolean(s.actor.handle) ||
      Boolean(s.actor.tenant) ||
      ['cookie', 'bearer', 'header'].includes(s.actor.auth) ||
      Boolean(
        headerValue(s.requestHeaders, 'authorization') || headerValue(s.requestHeaders, 'cookie'),
      )
    const deniedCtrls = authSteps.filter(
      s => s.arm === 'control' && isDeniedControlStatus(s.status),
    )
    const authPrimaryProbe = primaryProbe && stepHasAuth(primaryProbe) ? primaryProbe : undefined
    // An authenticated DENIED peer control must bind the ok probe on every axis, through the one shared predicate
    // (`isBoundPeerDenial`): never a 401 login wall vs an authenticated 200, a cross-tenant 403, the probe
    // principal's own denial, or an unrelated route denial.
    // - Tenant (B3): the ONE shared denied-control predicate (401/403/404). A cross-tenant denial or an unknown
    //   derived principal is tenant isolation, never a peer denial, on every confirmation path.
    // - Principal (BH48): another principal, by persona handle or principal-credential headers known on both
    //   sides. An anonymous 401 proves only that authentication is required. The probe principal's own 404 on a
    //   bogus child id, or its own 403 on another verb, proves nothing about the object it read or wrote.
    // - Operation and object (BH48): the probe's own method and decoded protocol operation (with its arguments on
    //   structured transports) on the probe's exact object (`exactResourceKey`). A route-family or template
    //   neighbour, a parent/child route, or a sibling id never binds.
    // Without such a peer denial, the claim below needs a verified boundary differential or foreign disclosure.
    const hasPeerDenial = Boolean(
      authPrimaryProbe && deniedCtrls.some(c => peerDenied(c, authPrimaryProbe, authSteps)),
    )
    const authEvidence = assessment.evidence as
      | { crossTenant?: boolean; roleDifferential?: boolean }
      | undefined
    // C53-K2: URL wording never stands in for a verified boundary differential (credential shapes included).
    const hasVerifiedBoundaryDiff =
      authEvidence?.crossTenant === true || authEvidence?.roleDifferential === true
    if (deniedCtrls.length > 0 && !hasPeerDenial && !hasVerifiedBoundaryDiff && authPrimaryProbe) {
      // QA 4c9322568 n13 + R3-05: only the value-grounded canonical predicate (topology tenants and handles, request
      // echoes stripped) on the assessed primary probe proves foreign disclosure. A key-name visitor or an unrelated
      // secondary probe piggybacked onto the receipt never vouches for an own-tenant read.
      const hasForeign =
        !stepMutatesState(authPrimaryProbe) &&
        hasForeignTenantOrOwnerDisclosure(authSteps, authPrimaryProbe, null)
      if (!hasForeign) {
        return reject(
          receipt,
          rule,
          'Anon-control authorization claim rejected: an unauthenticated 401/403 control only proves login enforcement, not that an authenticated actor crossed an authorization boundary without foreign-tenant or foreign-owner disclosure.',
        )
      }
    }
  }
  return {
    confirmed: true,
    vulnClass: receipt.vulnClass,
    rule,
    reason: assessment.reason,
    observed: receipt.claimedDelta,
    expected: 'an authorized actor or control shows the boundary the probe crossed',
    ...(assessment.evidence !== undefined ? { evidence: assessment.evidence } : {}),
  }
}

/**
 * Receipt-layer verifier for `missing_authentication` receipts, dispatched from `verifyReceipt`'s `auth_bypass` rule.
 * Returns null for any other label so `verifyAuthBypassReceipt` keeps its denied-control contract unchanged.
 */
function verifyMissingAuthenticationReceipt(
  receipt: {
    readonly vulnClass: string
    readonly claimedDelta: string
    readonly exchangeIds: readonly string[]
    readonly target: { readonly method?: string; readonly pathAndQuery?: string }
  },
  entries: readonly ReceiptTranscriptEntry[],
): ReceiptVerification | null {
  if (!isMissingAuthenticationLabel(receipt.vulnClass)) return null
  const cited = receipt.exchangeIds.flatMap(id => entries.filter(e => e.exchangeId === id))
  const citedArm = (arm: ImpactStep['arm']): string =>
    cited.find(e => e.step.arm === arm)?.exchangeId ?? ''
  const res = assessMissingAuthenticationDifferential({
    entries,
    controlId: citedArm('control'),
    probeId: citedArm('probe'),
    target: receipt.target,
    // A receipt transcript carries no host canary ledger: only seed / reserved-domain mints are credited.
    hostMints: [],
  })
  return {
    confirmed: res.confirmed,
    vulnClass: receipt.vulnClass,
    rule: 'auth_bypass',
    ...(res.confirmed ? {} : { failureCode: 'oracle_disagreement' as const }),
    reason: res.reason,
    observed: receipt.claimedDelta,
    expected:
      'an anonymous caller is denied (401/403) on the protected state-creating operation an authenticated actor may execute',
    evidence: res.evidence,
  }
}
