import { isHostEvidence, type HostEvidence } from '../../evidence-provenance.ts'
import { verifyReceipt } from './proof-receipt-8.ts'
import { evaluateOriginParity } from '../../v8-oracle-families.ts'
import {
  type VerifyReceiptOptions,
  type ReceiptVerification,
  reject,
  routeOf,
  entryHostOrder,
  locationOf,
  hostOf,
} from './proof-receipt-2.ts'
import {
  entryHasVaultScrubbedRequestPlane,
  exactPathnameOf,
  extractRequestParamMap,
  derivedTimingVulnClassForFamily,
  timingClassCompatibleWithFamily,
} from './proof-receipt-3.ts'
import { normalizeOrigin, diffRequestParams } from './proof-receipt-4.ts'
import { timingArmIdentityOf } from './proof-receipt-5.ts'
import { receiptTargetGap } from './proof-receipt-6.ts'
import type { ReceiptRuleContext } from './proof-receipt-10.ts'

/**
 * Validate one receipt against the transcript: a missing exchange / OOB
 * event, mismatched target, or unsubstantiated impact claim rejects —
 * no "trust me" branch.
 */
/** R3-16: Verify a sealed `HostEvidence` view built only by host custody (`constructHostEvidence`). */
export function verifyHostEvidence(
  evidence: HostEvidence,
  options: VerifyReceiptOptions = {},
): ReceiptVerification {
  if (!isHostEvidence(evidence)) {
    throw new Error(
      'verifyHostEvidence requires a sealed HostEvidence instance from constructHostEvidence.',
    )
  }
  const runId = options.runId ?? evidence.runId
  const trustedOracleEvents = options.trustedOracleEvents ?? evidence.receipt.oracleEvents
  return verifyReceipt(
    evidence.receipt,
    {
      entries: evidence.entries,
      oobEvents: evidence.oobEvents,
      browserTraces: evidence.browserTraces,
      ...(evidence.oobSigningKey ? { oobSigningKey: evidence.oobSigningKey } : {}),
      ...(runId ? { runId } : {}),
    },
    {
      ...options,
      ...(runId ? { runId } : {}),
      ...(trustedOracleEvents ? { trustedOracleEvents } : {}),
    },
  )
}

export type ProofReceiptMode = 'off' | 'shadow' | 'strict'

/**
 * Confirmation gate mode for legacy declarative replay specs:
 *  - `strict` (default): `verifyReceipt()` is the final confirmation gate and vetoes any
 *    unsubstantiated DSL confirmation (never widens a non-confirming verdict).
 *  - `shadow` / `advisory`: records the receipt without changing the DSL verdict (explicit env
 *    override, allowed ONLY when `NODE_ENV === 'test'`).
 *  - `off` / `0` / `false` / `no`: disables receipt evaluation on legacy DSL replays (allowed
 *    ONLY when `NODE_ENV === 'test'`).
 */
export function proofReceiptMode(
  env: Readonly<Record<string, string | undefined>> = {},
): ProofReceiptMode {
  const raw = (env.KOVO_PROOF_RECEIPT ?? '').trim().toLowerCase()
  const requested: ProofReceiptMode =
    raw === '0' || raw === 'off' || raw === 'false' || raw === 'no'
      ? 'off'
      : raw === 'shadow' || raw === 'advisory'
        ? 'shadow'
        : 'strict'
  if (requested !== 'strict') {
    const nodeEnv = (env.NODE_ENV ?? '').trim().toLowerCase()
    if (nodeEnv !== 'test') {
      throw new Error(
        `KOVO_PROOF_RECEIPT=${raw} (${requested}) is rejected outside NODE_ENV=test; strict receipt confirmation is mandatory.`,
      )
    }
  }
  return requested
}

export function validateReplayAgentScriptEnvelope(input: {
  specKind?: unknown
  origin: string
  verdict: string
  envelopeTrust?: 'host_persisted' | 'untrusted'
  tier: number
  canRead: (origin: string) => boolean
  hasStoredMatch?: () => boolean
}): { ok: true } | { ok: false; reason: string } {
  if (input.envelopeTrust === 'untrusted') {
    return {
      ok: false,
      reason: 'Untrusted model-supplied agentScript envelope rejected by verification kernel.',
    }
  }
  if (input.specKind === 'static_ast_proof') {
    return {
      ok: false,
      reason: 'static_ast_proof cannot carry or execute a live agentScript envelope.',
    }
  }
  if (input.tier === 0) {
    return { ok: false, reason: 'Live agentScript retest is disabled in Tier 0.' }
  }
  if (!input.origin || !input.canRead(input.origin)) {
    return {
      ok: false,
      reason: `agentScript envelope origin ${input.origin || '(missing)'} is not in approved scope.`,
    }
  }
  if (input.verdict !== 'confirmed') {
    return {
      ok: false,
      reason: `agentScript envelope verdict must be "confirmed" to retest (got "${input.verdict}").`,
    }
  }
  if (input.hasStoredMatch && input.envelopeTrust !== 'host_persisted' && !input.hasStoredMatch()) {
    return {
      ok: false,
      reason: 'agentScript envelope has no matching host-confirmed proof record in run storage.',
    }
  }
  return { ok: true }
}

/**
 * The `timing` rule: interleaved host-minted timing challenge arms with strict arm identity. Extracted verbatim
 * from `verifyReceipt` (C63-W15).
 */
export function verifyTimingRule(ctx: ReceiptRuleContext): ReceiptVerification {
  const { receipt, rule, oracle, effectiveRunId, entries, entriesById } = ctx
  const uniqueIds = new Set(receipt.exchangeIds)
  if (uniqueIds.size !== receipt.exchangeIds.length) {
    return reject(
      receipt,
      rule,
      'A timing receipt must not cite duplicate exchange IDs across control and probe arms.',
    )
  }
  const transcriptOrder = new Map(entries.map((entry, idx) => [entry.exchangeId, idx]))
  const timed = receipt.exchangeIds
    .map(id => entriesById.get(id)!)
    .sort((a, b) => {
      const orderDiff = entryHostOrder(a, transcriptOrder) - entryHostOrder(b, transcriptOrder)
      if (orderDiff !== 0) return orderDiff
      return (a.startedAt ?? 0) - (b.startedAt ?? 0)
    })
  const controls = timed.filter(entry => entry.step.arm === 'control')
  const probes = timed.filter(entry => entry.step.arm === 'probe')
  // H-15: Require >= 5 control arms and >= 5 probe arms executed inside the kernel.
  if (controls.length < 5 || probes.length < 5) {
    return reject(
      receipt,
      rule,
      `A timing receipt requires >= 5 control arms and >= 5 probe arms (got ${controls.length} control, ${probes.length} probe).`,
    )
  }
  // H-15: interleaving in host chronological order (reject contiguous control/probe blocks).
  const orderedArms = timed
    .filter(entry => entry.step.arm === 'control' || entry.step.arm === 'probe')
    .map(entry => entry.step.arm)
  let armSwitches = 0
  for (let i = 1; i < orderedArms.length; i += 1) {
    if (orderedArms[i] !== orderedArms[i - 1]) armSwitches += 1
  }
  const minSwitches = Math.min(controls.length, probes.length)
  if (armSwitches < minSwitches) {
    return reject(
      receipt,
      rule,
      `Timing arms must be interleaved in host transcript order (observed ${armSwitches} arm transitions; need >= ${minSwitches}).`,
    )
  }

  // H-15: Require exactly 1 differing parameter across query/body between control and probe.
  const paramDiff = diffRequestParams(controls[0]!, probes[0]!)
  if (paramDiff.differingKeys.length !== 1) {
    return reject(
      receipt,
      rule,
      paramDiff.differingKeys.length === 0
        ? 'Timing control and probe requests are identical; exactly 1 differing parameter is required.'
        : `Timing control and probe differ in ${paramDiff.differingKeys.length} parameters (${paramDiff.differingKeys.join(', ')}); exactly 1 differing parameter is required.`,
    )
  }
  const differingParam = paramDiff.differingKeys[0]!
  if (receipt.target.param && receipt.target.param !== differingParam) {
    return reject(
      receipt,
      rule,
      `Timing receipt target param (${receipt.target.param}) does not match the sole differing parameter (${differingParam}).`,
    )
  }

  // H-15: Strict `timingArmIdentity` tuple across every control and probe arm
  // (method, origin, exact case-sensitive path, remaining query, remaining body shape,
  // persona + session, capability set, and HTTP status parity).
  const targetOrigin = normalizeOrigin(receipt.target.origin)
  const targetPathExact = receipt.target.pathAndQuery
    ? exactPathnameOf(receipt.target.pathAndQuery)
    : null
  const baseIdentity = timingArmIdentityOf(controls[0]!, differingParam)
  if (baseIdentity.status === null) {
    return reject(receipt, rule, 'Timing arms must record a non-null HTTP status code.')
  }
  if (receipt.target.method && baseIdentity.method !== receipt.target.method) {
    return reject(
      receipt,
      rule,
      `Timing exchange method (${baseIdentity.method}) does not match receipt target (${receipt.target.method}).`,
    )
  }
  if (targetPathExact && baseIdentity.path !== targetPathExact) {
    return reject(
      receipt,
      rule,
      `Timing exchange path (${baseIdentity.path}) does not match receipt target (${targetPathExact}).`,
    )
  }
  if (baseIdentity.origin && baseIdentity.origin !== targetOrigin) {
    return reject(
      receipt,
      rule,
      `Timing exchange origin (${baseIdentity.origin}) does not match receipt target (${targetOrigin}).`,
    )
  }

  // QA-7D9F4030B: every timing arm also passes the shared receipt-target binding (fails closed on a missing target).
  const armGap = [...controls, ...probes].map(e => receiptTargetGap(receipt, e)).find(Boolean)
  if (armGap) return reject(receipt, rule, `Timing arm: ${armGap}`)
  const baseControlVal = paramDiff.controlValues[differingParam] ?? ''
  const baseProbeVal = paramDiff.probeValues[differingParam] ?? ''
  for (const entry of [...controls, ...probes]) {
    if (entryHasVaultScrubbedRequestPlane(entry)) {
      return reject(
        receipt,
        rule,
        'Timing receipt cites a vault-scrubbed kernel request plane ([redacted:cap:...]).',
      )
    }
    const id = timingArmIdentityOf(entry, differingParam)
    if (id.method !== baseIdentity.method) {
      return reject(
        receipt,
        rule,
        `Timing arms must use the exact same HTTP method (${baseIdentity.method} vs ${id.method}).`,
      )
    }
    if (id.origin !== baseIdentity.origin) {
      return reject(
        receipt,
        rule,
        `Timing arms must target the exact same origin (${baseIdentity.origin || '(missing)'} vs ${id.origin || '(missing)'}).`,
      )
    }
    if (id.origin && id.origin !== targetOrigin) {
      return reject(
        receipt,
        rule,
        `Timing exchange origin (${id.origin}) does not match receipt target (${targetOrigin}).`,
      )
    }
    if (id.path !== baseIdentity.path) {
      return reject(
        receipt,
        rule,
        `Timing arms must target the exact same case-sensitive path (${baseIdentity.path} vs ${id.path}).`,
      )
    }
    if (id.queryShape !== baseIdentity.queryShape) {
      return reject(
        receipt,
        rule,
        'Timing arms differ in query parameters outside the sole injected parameter.',
      )
    }
    if (id.bodyShape !== baseIdentity.bodyShape) {
      return reject(
        receipt,
        rule,
        'Timing arms differ in request body shape/fields outside the sole injected parameter.',
      )
    }
    if (id.persona !== baseIdentity.persona) {
      return reject(
        receipt,
        rule,
        `Timing arms must execute under the exact same persona/session (${baseIdentity.persona} vs ${id.persona}).`,
      )
    }
    if (id.capabilitySet !== baseIdentity.capabilitySet) {
      return reject(
        receipt,
        rule,
        `Timing arms must carry the exact same capability set (${baseIdentity.capabilitySet} vs ${id.capabilitySet}).`,
      )
    }
    if (id.status !== baseIdentity.status) {
      return reject(
        receipt,
        rule,
        `Timing arms lack HTTP status parity (${baseIdentity.status} vs ${id.status}).`,
      )
    }
    const params = extractRequestParamMap(entry)
    const val = params[differingParam] ?? ''
    if (entry.step.arm === 'control' && val !== baseControlVal) {
      return reject(
        receipt,
        rule,
        'Control timing arms carried inconsistent values for the tested parameter.',
      )
    }
    if (entry.step.arm === 'probe' && val !== baseProbeVal) {
      return reject(
        receipt,
        rule,
        'Probe timing arms carried inconsistent values for the tested parameter.',
      )
    }
  }

  // R3-16 / H-15: per-exchange host-minted timing challenge on every control and probe arm
  // (no transcript-level / any-arm fallback), verified against the per-run HMAC NonceLedger.
  const allTimingEntries = [...controls, ...probes]
  const firstChallenge = probes[0]?.hostTimingChallenge
  if (
    !firstChallenge ||
    allTimingEntries.some(
      e =>
        !e.hostTimingChallenge || e.hostTimingChallenge.challengeId !== firstChallenge.challengeId,
    )
  ) {
    return reject(
      receipt,
      rule,
      'Timing receipt requires a matching per-exchange hostTimingChallenge stamp on every control and probe arm (transcript-level and any-arm fallbacks are forbidden).',
    )
  }
  if (!effectiveRunId)
    return reject(
      receipt,
      rule,
      'Timing receipt requires a host runId for per-run HMAC nonce verification.',
    )
  const timingObserved = {
    runId: effectiveRunId,
    origin: baseIdentity.origin || targetOrigin,
    method: baseIdentity.method,
    route: baseIdentity.path,
    param: differingParam,
  }
  const verifiedTiming = allTimingEntries.map(e =>
    oracle.verifyTimingChallenge(e.hostTimingChallenge, {
      ...timingObserved,
      armRole: e.step.arm,
      exchangeId: e.exchangeId,
    }),
  )
  const verifiedChallenge = verifiedTiming.every(Boolean) ? verifiedTiming[0]! : null
  if (!verifiedChallenge) {
    return reject(
      receipt,
      rule,
      'Timing receipt requires a verified host-minted timing challenge bound to this run/target/exchange in HostMintedOracle.',
    )
  }
  if (!baseProbeVal.includes(verifiedChallenge.delayToken)) {
    return reject(
      receipt,
      rule,
      `Timing probe arm parameter "${differingParam}" does not carry the host-minted delay construct.`,
    )
  }
  if (
    !baseControlVal.includes(verifiedChallenge.controlToken) ||
    baseControlVal.includes(verifiedChallenge.delayToken)
  ) {
    return reject(
      receipt,
      rule,
      `Timing control arm parameter "${differingParam}" does not carry the zero-delay control construct.`,
    )
  }
  const derivedVulnClass = derivedTimingVulnClassForFamily(verifiedChallenge.family)
  if (!timingClassCompatibleWithFamily(receipt.vulnClass, verifiedChallenge.family)) {
    return reject(
      receipt,
      rule,
      `Timing receipt class "${receipt.vulnClass}" does not match host-controlled construct family "${verifiedChallenge.family}" (derived class "${derivedVulnClass}").`,
    )
  }

  const controlDurations = controls.map(entry => entry.durationMs ?? entry.step.durationMs ?? 0)
  const probeDurations = probes.map(entry => entry.durationMs ?? entry.step.durationMs ?? 0)
  if (controlDurations.some(d => d <= 0) || probeDurations.some(d => d <= 0)) {
    return reject(receipt, rule, 'Timing receipt exchanges must record their wall-clock duration.')
  }
  const sortedProbes = [...probeDurations].sort((a, b) => a - b)
  const mid = Math.floor(sortedProbes.length / 2)
  const probeMs =
    sortedProbes.length % 2 === 1
      ? sortedProbes[mid]!
      : (sortedProbes[mid - 1]! + sortedProbes[mid]!) / 2
  const controlMs = Math.max(...controlDurations)
  if (controlMs >= 1_000)
    return reject(
      receipt,
      rule,
      `The control took ${controlMs} ms, so a delay is not distinguishable from normal latency.`,
    )
  const minProbeMs = Math.max(1_000, controlMs * 3, Math.floor(verifiedChallenge.delayMs * 0.7))
  if (probeMs < minProbeMs) {
    return reject(
      receipt,
      rule,
      `Probe ${probeMs} ms is not a stable separation from the ${controlMs} ms zero-delay control (need >= ${minProbeMs} ms).`,
      'remediation_timing_no_separation',
    )
  }
  return {
    confirmed: true,
    vulnClass: derivedVulnClass,
    rule,
    reason: `Host-minted timing differential (${verifiedChallenge.family}) confirmed across ${controls.length}/${probes.length} interleaved arms: probe median ${probeMs} ms vs ${controlMs} ms zero-delay control on ${baseIdentity.method} ${baseIdentity.path} (param "${differingParam}", status ${baseIdentity.status}).`,
    observed: receipt.claimedDelta,
    expected: 'comparable latency between zero-delay control and host-minted delay probe',
    evidence: {
      controlMs,
      probeMs,
      method: baseIdentity.method,
      route: baseIdentity.path,
      param: differingParam,
      status: baseIdentity.status,
      persona: controls[0]!.step.actor.handle ?? null,
      interleavedTransitions: armSwitches,
      constructFamily: verifiedChallenge.family,
      derivedVulnClass,
      challengeId: verifiedChallenge.challengeId,
    },
  }
}

/**
 * The `redirect` rule: a 3xx to a host-minted canary host carried by a controlled parameter. Extracted verbatim
 * from `verifyReceipt` (C63-W15).
 */
export function verifyRedirectRule(ctx: ReceiptRuleContext): ReceiptVerification {
  const { receipt, rule, oracle, effectiveRunId, entriesById } = ctx
  // R2-H-13: Require same method/route/actor control arm, 3xx status, host-minted canary
  // destination host carried in the controlled parameter, and host-level comparison rather
  // than raw full Location string inequality (rejecting SSO/IdP state/nonce redirects).
  if (receipt.exchangeIds.length < 2) {
    return reject(
      receipt,
      rule,
      'A redirect receipt requires both a same-route control arm and a probe arm.',
    )
  }
  const cited = receipt.exchangeIds.map(id => entriesById.get(id)!)
  const probes = cited.filter(entry => entry.step.arm === 'probe')
  const controls = cited.filter(entry => entry.step.arm === 'control')
  if (probes.length === 0 || controls.length === 0) {
    return reject(
      receipt,
      rule,
      'A redirect receipt requires at least one control arm and one probe arm.',
    )
  }
  const probe = probes[probes.length - 1]!
  if (entryHasVaultScrubbedRequestPlane(probe)) {
    return reject(
      receipt,
      rule,
      'Redirect receipt cites a vault-scrubbed kernel request plane ([redacted:cap:...]).',
    )
  }
  const probeStatus = probe.step.status
  if (probeStatus === null || probeStatus < 300 || probeStatus >= 400) {
    return reject(
      receipt,
      rule,
      `Redirect probe returned status ${probeStatus ?? 'null'}; a 3xx redirect status is required.`,
    )
  }
  const probeMethod = probe.step.method.toUpperCase()
  const probeRoute = routeOf(probe.step)
  const probeActor = (probe.step.actor.handle ?? '').trim().toLowerCase()
  const probeOrigin = probe.origin
    ? normalizeOrigin(probe.origin)
    : normalizeOrigin(receipt.target.origin)
  // QA-7D9F4030B n9: the probe (and every matching control) sits on the receipt target origin/method/route.
  const probeGap = receiptTargetGap(receipt, probe)
  if (probeGap) return reject(receipt, rule, `Redirect probe: ${probeGap}`)
  const matchingControls = controls.filter(ctrl => {
    if (receiptTargetGap(receipt, ctrl)) return false
    if (ctrl.step.method.toUpperCase() !== probeMethod) return false
    if (routeOf(ctrl.step) !== probeRoute) return false
    if ((ctrl.step.actor.handle ?? '').trim().toLowerCase() !== probeActor) return false
    if (!evaluateOriginParity(ctrl, probe).ok) return false
    if (ctrl.origin && normalizeOrigin(ctrl.origin) !== probeOrigin) return false
    return true
  })
  if (matchingControls.length === 0) {
    return reject(
      receipt,
      rule,
      `Redirect receipt lacks a matching control arm with the exact same method (${probeMethod}), route (${probeRoute}), and actor (${probeActor || 'anonymous'}).`,
    )
  }
  const location = locationOf(probe.step)
  if (!location)
    return reject(
      receipt,
      rule,
      'The cited probe exchange carries no Location header; a 3xx status alone is not an open redirect.',
    )
  const targetHost = hostOf(receipt.target.origin)
  const locationHost = hostOf(location, receipt.target.origin)
  if (!locationHost || locationHost === targetHost) {
    return reject(
      receipt,
      rule,
      'The redirect stays on the target origin (or has no host); a local 3xx is not an open redirect.',
    )
  }
  // Host comparison (not raw Location inequality: SSO/IdP `?state=` redirects never confirm).
  const controlHosts = matchingControls
    .map(ctrl => hostOf(locationOf(ctrl.step), receipt.target.origin))
    .filter((value): value is string => Boolean(value))
  if (controlHosts.includes(locationHost)) {
    return reject(
      receipt,
      rule,
      `The matching control arm already redirects to host "${locationHost}"; destination host is not attacker-controlled.`,
    )
  }
  // R3-16: Require per-exchange hostRedirectCanaryHost bound to this probe (transcript-level and
  // any-minted-host fallbacks deleted) verified against per-run HMAC NonceLedger.
  if (!effectiveRunId)
    return reject(
      receipt,
      rule,
      'Redirect receipt requires a host runId for per-run HMAC nonce verification.',
    )
  const mintedHost = (probe.hostRedirectCanaryHost ?? '').trim().toLowerCase()
  const inferredRedirParam =
    receipt.target.param ??
    matchingControls
      .map(c => diffRequestParams(c, probe).differingKeys)
      .find(k => k.length === 1)?.[0]
  const redirExpected = {
    runId: effectiveRunId,
    origin: probeOrigin,
    method: probeMethod,
    route: exactPathnameOf(probe.step.pathAndQuery ?? probe.step.route ?? '/'),
    ...(inferredRedirParam ? { param: inferredRedirParam } : {}),
    armRole: 'probe',
    exchangeId: probe.exchangeId,
  }
  const isHostMintedCanary = Boolean(
    mintedHost &&
    mintedHost === locationHost &&
    (oracle.isMintedRedirectHost(mintedHost, redirExpected) ||
      Boolean(
        probe.hostRedirectCanary &&
        probe.hostRedirectCanary.host.toLowerCase() === mintedHost &&
        oracle.verifyRedirectCanary(probe.hostRedirectCanary, redirExpected),
      )),
  )
  if (!isHostMintedCanary) {
    return reject(
      receipt,
      rule,
      `Redirect destination host "${locationHost}" is not bound to this probe exchange's host-minted redirect canary.`,
    )
  }
  const matchedControl = matchingControls.find(ctrl => {
    const diff = diffRequestParams(ctrl, probe)
    if (diff.differingKeys.length === 0) return false
    const paramName = receipt.target.param
    const candidateKeys = paramName
      ? diff.differingKeys.includes(paramName)
        ? [paramName]
        : []
      : diff.differingKeys
    return candidateKeys.some(key => {
      const probeVal = (diff.probeValues[key] ?? '').toLowerCase()
      const ctlVal = (diff.controlValues[key] ?? '').toLowerCase()
      return probeVal.includes(locationHost) && !ctlVal.includes(locationHost)
    })
  })
  if (!matchedControl) {
    return reject(
      receipt,
      rule,
      `The host-minted canary host "${locationHost}" was not carried by a controlled parameter differing between control and probe.`,
    )
  }
  const controlledDiff = diffRequestParams(matchedControl, probe)
  const controlledParam =
    receipt.target.param ??
    controlledDiff.differingKeys.find(k =>
      (controlledDiff.probeValues[k] ?? '').toLowerCase().includes(locationHost),
    ) ??
    null
  return {
    confirmed: true,
    vulnClass: receipt.vulnClass,
    rule,
    reason: `Probe returned ${probeStatus} redirecting to host-minted canary host (${locationHost}) supplied via parameter "${controlledParam ?? 'controlled'}" while the matching same-route/actor control did not redirect to that host.`,
    observed: receipt.claimedDelta,
    expected: 'the host-minted canary destination host is rejected or kept local',
    evidence: {
      status: probeStatus,
      locationHost,
      controlledParam,
      controlExchangeId: matchedControl.exchangeId,
      probeExchangeId: probe.exchangeId,
    },
  }
}
