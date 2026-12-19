import { isHttp2xx } from '../fact-graph/predicates.ts'
import {
  assessBooleanDifferential,
  assessStatusBooleanContrast,
} from '../../proof-kernel/boolean-differential.ts'
import type { ImpactAssessment, ImpactStep } from '../ir/oracle-invariants-types.ts'
import { isSuccess, stepMutatesState } from './oracle-invariants-1.ts'
import { citedHostOrder } from './impact-step-binding.ts'
import { impactHostOrder } from './readback-record-binding.ts'
import { hasOracle } from './oracle-invariants-2.ts'
import {
  type StatusOnlyDivergence,
  type ImpactInput,
  type MarkupAssessment,
  PROBE_NONCE_RE,
  headerValue,
  HTML_CONTENT_TYPE_RE,
  stepRequestCarriesNonce,
  responseText,
  hasNonceInExecutableMarkupContext,
} from './oracle-invariants-4.ts'
import { routeFamily } from './oracle-invariants-5.ts'

export { statusContrastNeedsSecondRound } from '../../proof-kernel/boolean-differential.ts'

/** A failing response alone cannot establish impact. */
export function assessStatusOnlyDivergence(
  steps: readonly Pick<
    ImpactStep,
    'id' | 'arm' | 'status' | 'route' | 'pathAndQuery' | 'body' | 'json'
  >[],
): StatusOnlyDivergence {
  const allProbes = steps.filter(step => step.arm === 'probe')
  const probes = allProbes.filter(step => step.status !== null && step.status >= 400)
  if (probes.length === 0) {
    return {
      statusOnly: false,
      reason: 'No failing probe arm is part of this evidence set.',
      controlId: null,
      probeId: null,
      controlStatus: null,
      probeStatus: null,
    }
  }
  // A successful probe that returns data or a state delta is independent positive evidence; the
  // failing sibling is then supporting context (e.g. a race burst's mixed outcomes), not the whole
  // proof. Only an evidence set whose probe arms *all* failed falls under the status-only ban.
  const substantive = (step: Pick<ImpactStep, 'body' | 'json'>): boolean => {
    if (Array.isArray(step.json)) return step.json.length > 0
    if (step.json !== undefined && step.json !== null && typeof step.json === 'object') {
      return Object.keys(step.json as Record<string, unknown>).length > 0
    }
    const body = (step.body ?? '').trim()
    return (
      body.length >= 16 && body !== '{}' && body !== '[]' && !/^"(?:ok|success|done)"$/i.test(body)
    )
  }
  const hasPositiveProbe = allProbes.some(step => isHttp2xx(step.status) && substantive(step))
  if (hasPositiveProbe) {
    return {
      statusOnly: false,
      reason:
        'A successful probe arm carries data/state evidence; the failing arm is supporting context.',
      controlId: null,
      probeId: probes[0]?.id ?? null,
      controlStatus: null,
      probeStatus: probes[0]?.status ?? null,
    }
  }
  const probe = probes[0]!
  const route = routeFamily(probe.route ?? probe.pathAndQuery ?? '')
  const control = steps.findLast(
    step =>
      (step.arm === 'control' || step.arm === 'setup') &&
      isHttp2xx(step.status) &&
      (!route || routeFamily(step.route ?? step.pathAndQuery ?? '') === route),
  )
  return {
    statusOnly: true,
    reason: 'Status-only divergence requires independent evidence of impact.',
    controlId: control?.id ?? null,
    probeId: probe.id,
    controlStatus: control?.status ?? null,
    probeStatus: probe.status,
  }
}

function sameInjectionRoute(a: ImpactStep, b: ImpactStep): boolean {
  const left = routeFamily(a.route ?? a.pathAndQuery ?? ''),
    right = routeFamily(b.route ?? b.pathAndQuery ?? '')
  return left !== '' && left === right
}

export function assessInjectionImpact(input: ImpactInput): ImpactAssessment {
  const steps = input.steps
  const probes = steps.filter(step => step.arm === 'probe')
  const claimedFamily = input.injection?.family
  const evidence: Record<string, unknown> = {
    family: claimedFamily ?? 'injection',
    booleanRounds: input.injection?.rounds?.length ?? 0,
    timing: input.injection?.timing ?? null,
    oobDelivered: input.injection?.oobDelivered === true,
    statusBoolean: false,
  }
  if (probes.length === 0) {
    return {
      required: true,
      satisfied: false,
      reason: 'Injection claim has no probe arm to assess.',
      evidence,
    }
  }
  const booleanFamilyAllowed =
    !claimedFamily ||
    claimedFamily === 'injection' ||
    claimedFamily === 'sqli' ||
    claimedFamily === 'nosqli'
  if (booleanFamilyAllowed && input.injection?.rounds && input.injection.rounds.length >= 2) {
    const assessment = assessBooleanDifferential({
      rounds: input.injection.rounds,
      param: input.injection.param ?? null,
      hostPair: input.injection.hostPair ?? null,
    })
    if (assessment.satisfied) {
      evidence.booleanRounds = input.injection.rounds.length
      return {
        required: true,
        satisfied: true,
        reason: `Injection boolean differential: ${assessment.reason}`,
        evidence: { ...evidence, boolean: assessment.evidence },
      }
    }
  }
  const timing = input.injection?.timing
  if (timing && timing.controlMs > 0 && timing.probeMs > 0) {
    if (timing.controlMs < 1_000 && timing.probeMs >= Math.max(1_000, timing.controlMs * 3)) {
      return {
        required: true,
        satisfied: true,
        reason: `The probe arm took ${timing.probeMs} ms against a ${timing.controlMs} ms control (>3x separation); a jitter-tolerant timing oracle.`,
        evidence,
      }
    }
  }
  if (input.injection?.oobDelivered) {
    return {
      required: true,
      satisfied: true,
      reason:
        'A verified out-of-band callback was delivered after the injected marker reached the target.',
      evidence,
    }
  }
  const statusBoolean = input.injection?.statusBoolean
  if (booleanFamilyAllowed && statusBoolean) {
    const { benign, tautology, contradiction, swappedRound: sw } = statusBoolean
    // Every arm of both rounds stays on the one injection route family.
    const routesAgree =
      sameInjectionRoute(benign, tautology) &&
      sameInjectionRoute(benign, contradiction) &&
      (!sw ||
        (sameInjectionRoute(benign, sw.benign) &&
          sameInjectionRoute(sw.benign, sw.tautology) &&
          sameInjectionRoute(sw.benign, sw.contradiction)))
    const verdict = assessStatusBooleanContrast(
      statusBoolean,
      input.injection?.param ?? null,
      input.injection?.hostPair ?? null,
      routesAgree,
    )
    if (verdict.ok) {
      evidence.statusBoolean = true
      evidence.statusContrast = verdict.contrast
      return { required: true, satisfied: true, reason: verdict.reason, evidence }
    }
  }
  const divergence = assessStatusOnlyDivergence(steps)
  return {
    required: true,
    satisfied: false,
    reason: `Injection claim has no positive semantic oracle: ${divergence.reason} Add a paired boolean differential triangle with a stable structural delta, a >3x timing arm, a verified OOB callback, or the paired status-boolean contrast (benign 2xx baseline + 2xx tautology + 403/404 contradiction; a 500 contradiction or 302/303 redirect tautology needs a second re-instantiated predicate round).`,
    evidence: { ...evidence, statusOnly: divergence.statusOnly, statusReason: divergence.reason },
  }
}

/** Markup impact oracle (`R2-C-5`): confirms ONLY on host-attested browser execution or unescaped executable-context probe nonce absent from controls. */
export function assessMarkupImpact(input: ImpactInput): MarkupAssessment {
  const probes = input.steps.filter(step => step.arm === 'probe' && isSuccess(step.status))
  const controls = input.steps.filter(step => step.arm === 'control')
  const browserAttested =
    input.browserExecutionAttested === true ||
    hasOracle(input.oracleEvents, ['browser_xss_executed', 'dom_xss_executed'])

  if (browserAttested) {
    return {
      required: true,
      satisfied: true,
      reason: 'Host-attested browser execution confirmed client-side script execution.',
      evidence: {
        activeMarkup: false,
        oracleDeclared: false,
        bodies: probes.length,
        plantedMarker: false,
        browserAttested: true,
        nonceBound: false,
        htmlContentType: false,
        controlVerified: false,
      },
    }
  }

  const validNonces = (input.probeNonces ?? [])
    .map(n => (typeof n === 'string' ? n.trim() : ''))
    .filter(n => PROBE_NONCE_RE.test(n))

  if (validNonces.length === 0) {
    return {
      required: true,
      satisfied: false,
      reason:
        'Markup/XSS claim dismissed: requires host-attested browser execution or a host-minted probe nonce verified in an HTML executable context (static script tags and generic planted-marker harvesting cannot confirm).',
      evidence: {
        activeMarkup: false,
        oracleDeclared: false,
        bodies: probes.length,
        plantedMarker: false,
        browserAttested: false,
        nonceBound: false,
        htmlContentType: false,
        controlVerified: false,
      },
    }
  }

  const chainOrder = citedHostOrder(input.steps, impactHostOrder(input))
  let sawHtmlContentType = false
  let sawSameRouteControl = false
  let sawNonceInRequest = false
  let sawNonceAbsentFromControls = false

  for (const probe of probes) {
    const body = typeof probe.body === 'string' ? probe.body : ''
    if (!body) continue
    const contentType = headerValue(probe.responseHeaders, 'content-type') ?? ''
    if (!HTML_CONTENT_TYPE_RE.test(contentType)) continue
    sawHtmlContentType = true

    const probeFamily = routeFamily(probe.route ?? probe.pathAndQuery ?? '')
    const sameRouteControls = controls.filter(control => {
      if (control.status === null) return false
      const ctrlFamily = routeFamily(control.route ?? control.pathAndQuery ?? '')
      return probeFamily !== '' && ctrlFamily === probeFamily
    })
    if (sameRouteControls.length === 0) continue
    sawSameRouteControl = true

    // C78-W3F: a stored sender is cited before the probe AND host-ordered before it (completed before the probe was
    // sent); a host-concurrent write could not have planted the nonce the probe response renders.
    const requestSenders = [
      probe,
      ...input.steps.filter(
        step =>
          chainOrder(step, probe) === 'before' &&
          step.arm !== 'control' &&
          stepMutatesState(step) &&
          isSuccess(step.status),
      ),
    ]

    for (const nonce of validNonces) {
      if (!requestSenders.some(sender => stepRequestCarriesNonce(sender, nonce))) continue
      sawNonceInRequest = true

      const inAnyControl = controls.some(control =>
        responseText(control).toLowerCase().includes(nonce.toLowerCase()),
      )
      if (inAnyControl) continue
      sawNonceAbsentFromControls = true

      if (hasNonceInExecutableMarkupContext(body, nonce)) {
        return {
          required: true,
          satisfied: true,
          reason:
            'Host-minted probe nonce carried in the request was rendered inside an executable HTML markup context and was absent from the same-route control response.',
          evidence: {
            activeMarkup: true,
            oracleDeclared: false,
            bodies: probes.length,
            plantedMarker: false,
            browserAttested: false,
            nonceBound: true,
            htmlContentType: true,
            controlVerified: true,
          },
        }
      }
    }
  }

  const failureDetail = !sawHtmlContentType
    ? 'probe response does not carry an HTML media type'
    : !sawSameRouteControl
      ? 'no same-route control response exists to establish baseline absence'
      : !sawNonceInRequest
        ? 'no host-minted probe nonce was carried in the probe request'
        : !sawNonceAbsentFromControls
          ? 'the probe nonce also appeared in a control response'
          : 'the host-minted probe nonce did not land inside an executable markup context'

  return {
    required: true,
    satisfied: false,
    reason: `Markup/XSS claim dismissed: ${failureDetail}.`,
    evidence: {
      activeMarkup: false,
      oracleDeclared: false,
      bodies: probes.length,
      plantedMarker: false,
      browserAttested: false,
      nonceBound: sawNonceInRequest,
      htmlContentType: sawHtmlContentType,
      controlVerified: sawSameRouteControl && sawNonceAbsentFromControls,
    },
  }
}

export const MFA_CHALLENGE_RE =
  /\b(?:two[- ]?factor|2fa|mfa|otp|totp|one[- ]?time[- ]?(?:pass(?:word|code)?|code)|verification code|authenticator|challenge[- ]?required|mfa_required|step[- ]?up)\b/i
/** Share-style routes: link holders may read them, so cross-tenant reads are by design. */
export const PUBLIC_ROUTE_RE = /\/(?:public|share|shared|embed|preview|open|link)(?:\/|$)/i
