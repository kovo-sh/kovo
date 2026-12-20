import { isHttpAuthDenied } from '../fact-graph/predicates.ts'
import { stepBodyJson, stepBodyFields, UNREAD_BODY as UNREAD } from './impact-step-custody.ts'
import { flattenJson } from '../../proof-kernel/reflection.ts'
import { evaluateOriginParity } from '../../v8-oracle-families.ts'
import {
  citedHostOrder,
  credentialsHeldOrMinted,
  sameImpactPrincipal,
  sameImpactTarget,
} from './impact-step-binding.ts'
import { impactHostOrder } from './readback-record-binding.ts'
import { BOOLEAN_VOLATILE_HEADERS as booleanVolatileHeaders } from '../../proof-kernel/boolean-differential.ts'
import type { ImpactAssessment, ImpactStep } from '../ir/oracle-invariants-types.ts'
import {
  isReadMethod,
  isMutatingMethod,
  isSuccess,
  type BoundaryClass,
  roleRank,
  normalizeRole,
  actorTenants,
  stepReadsState,
  sameRoute,
  stepMutatesState,
  isUnknownDerivedPrincipal,
  actorsAreCrossTenant,
} from './oracle-invariants-1.ts'
import type { ImpactInput } from './oracle-invariants-4.ts'
import { routeFamily } from './oracle-invariants-5.ts'
import { MFA_CHALLENGE_RE } from './oracle-invariants-7.ts'
import {
  type BoundarySignal,
  headerField,
  type BoundaryInput,
  type BoundaryAssessment,
  type BoundaryArm,
} from './oracle-invariants-8.ts'

function boundarySignalOf(
  step: ImpactStep,
  successFamilies: ReadonlySet<string>,
): BoundarySignal | null {
  const status = step.status
  if (isHttpAuthDenied(status)) return { step, kind: 'denied' }
  if (status === 404 && successFamilies.has(routeFamily(step.route ?? '')))
    return { step, kind: 'negative_id' }
  // A 200/4xx challenge page (MFA step-up) is a challenge, not a served resource.
  if (status !== null && (status < 300 || status === 428)) {
    const challengeHeader = headerField(
      step.responseHeaders,
      /^(?:www-authenticate|x-mfa|mfa|otp|challenge|location)$/i,
    )
    const body = `${challengeHeader ?? ''} ${(step.body ?? '').slice(0, 2048)}`
    if (MFA_CHALLENGE_RE.test(body) && (step.json === undefined || step.json === null))
      return { step, kind: 'challenge' }
  }
  return null
}

const boundaryNoiseKeyRe =
  /^(?:_|cb|nonce|ts|timestamp|time|request_?id|trace_?id|correlation_?id|cache_?buster)$/i
const boundaryVolatileHeaders: ReadonlySet<string> = new Set([
  ...booleanVolatileHeaders,
  'content-length',
  'accept-encoding',
  'connection',
])

function boundaryNoiseKey(key: string): boolean {
  return boundaryNoiseKeyRe.test(key) || boundaryNoiseKeyRe.test(key.split('.').pop() ?? key)
}

function canonicalBoundaryJson(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(canonicalBoundaryJson)
  if (!value || typeof value !== 'object') return value
  return Object.fromEntries(
    Object.entries(value as Record<string, unknown>)
      .filter(([key]) => !boundaryNoiseKey(key))
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([key, child]) => [key, canonicalBoundaryJson(child)]),
  )
}

/** Meaningful request precondition only: rotating ids/timestamps/headers are not a boundary. `null`: body unread (C60). */
function canonicalBoundaryRequest(step: ImpactStep): string | null {
  if (stepBodyJson(step) === UNREAD) return null
  const json = stepBodyFields(step)
  let target = step.pathAndQuery ?? step.route ?? ''
  try {
    const url = new URL(target, 'http://kovo.invalid')
    const params = [...url.searchParams.entries()]
      .filter(([key]) => !boundaryNoiseKey(key))
      .sort(([a, av], [b, bv]) => a.localeCompare(b) || av.localeCompare(bv))
    target = `${url.pathname}?${params.map(([key, value]) => `${key}=${value}`).join('&')}`
  } catch {
    /* malformed targets remain comparable as raw preconditions */
  }
  const headers = Object.fromEntries(
    Object.entries(step.requestHeaders ?? {})
      .filter(([key]) => !boundaryVolatileHeaders.has(key.toLowerCase()))
      .sort(([a], [b]) => a.toLowerCase().localeCompare(b.toLowerCase()))
      .map(([key, value]) => [key.toLowerCase(), value]),
  )
  return JSON.stringify({
    method: step.method.toUpperCase(),
    target,
    json: json === undefined ? null : canonicalBoundaryJson(json),
    headers,
  })
}

/** MFA/2FA contract-violation gate: requires (1) control read showing enrollment, (2) denied/challenged protected read before code check, and (3) same session/actor granted the same resource after it. */
const MFA_ENROLL_FIELD_RE =
  /^(?:twofa|two_?fa|mfa|totp|otp|two_?factor|two_?factor_?enabled|twofa_?enabled|mfa_?enabled|totp_?enabled|authenticator(?:_?enabled)?|enrolled|mfa_?enrolled|two_?step)$/i
const MFA_ROUTE_RE = /\/(?:2fa|mfa|otp|totp|verify|challenge|step-?up)(?:\/|$|\?)/i

function truthyJsonLeaf(value: string): boolean {
  const lower = value.trim().toLowerCase()
  return (
    lower === 'true' ||
    lower === '1' ||
    lower === 'yes' ||
    lower === 'enabled' ||
    lower === 'on' ||
    lower === '"true"'
  )
}

export interface MfaAssessment extends ImpactAssessment {
  evidence: {
    enrolled: boolean
    enrolledStep: string | null
    enrolledField: string | null
    preDenied: boolean
    preStep: string | null
    postGranted: boolean
    postStep: string | null
    challengeStep: string | null
    sameActor: boolean
    sameRoute: boolean
    decorative: boolean
  }
}

export function assessMfaBypass(input: ImpactInput): MfaAssessment {
  const steps = input.steps
  // C78-W3F: `citedBefore` nominates `pre` / `post` exactly as the chain cites them (first citation, like the old
  // `steps.indexOf` split); the chain order then judges the confirming pre -> challenge -> post pair below.
  const chainOrder = citedHostOrder(steps, impactHostOrder(input))
  const evidence = {
    enrolled: false,
    enrolledStep: null as string | null,
    enrolledField: null as string | null,
    preDenied: false,
    preStep: null as string | null,
    postGranted: false,
    postStep: null as string | null,
    challengeStep: null as string | null,
    sameActor: false,
    sameRoute: false,
    decorative: false,
  }
  // Protected reads exclude the OTP/challenge endpoint itself.
  const protectedReads = steps.filter(
    step =>
      isReadMethod(step.method) &&
      !MFA_ROUTE_RE.test(step.pathAndQuery ?? '') &&
      !MFA_ROUTE_RE.test(step.route ?? ''),
  )
  const challenge =
    steps.find(
      step =>
        isMutatingMethod(step.method) &&
        (MFA_ROUTE_RE.test(step.pathAndQuery ?? '') ||
          MFA_ROUTE_RE.test(step.route ?? '') ||
          MFA_CHALLENGE_RE.test(step.body ?? '')),
    ) ??
    steps.find(step => step.arm === 'probe' && isMutatingMethod(step.method)) ??
    null
  evidence.challengeStep = challenge?.id ?? null
  const citedBeforeChallenge = (step: ImpactStep): boolean =>
    challenge === null || chainOrder.citedBefore(step, challenge)
  const deniedRead = (step: ImpactStep): boolean =>
    isHttpAuthDenied(step.status) ||
    (step.status !== null && step.status >= 300 && step.status < 400) ||
    MFA_CHALLENGE_RE.test(
      `${headerField(step.responseHeaders, /^(?:www-authenticate|x-mfa|mfa|challenge)$/i) ?? ''} ${(step.body ?? '').slice(0, 1024)}`,
    )
  const pre =
    [...protectedReads].reverse().find(step => citedBeforeChallenge(step) && deniedRead(step)) ??
    null
  // BH47: a persona account's grant follows its own challenge, reads the pre read's exact target and operation, and
  // presents only credentials the pre read held or the challenge issued (no swapped-in session).
  const post =
    protectedReads.find(
      step =>
        pre !== null &&
        challenge !== null &&
        pre.actor.handle !== null &&
        sameImpactPrincipal(challenge, pre) &&
        sameImpactPrincipal(step, pre) &&
        credentialsHeldOrMinted(pre, step, challenge) &&
        chainOrder.citedBefore(challenge, step) &&
        sameImpactTarget(step, pre) &&
        isSuccess(step.status) &&
        ((step.json !== undefined && step.json !== null) || (step.body?.length ?? 0) >= 8),
    ) ?? null
  // Enrollment must come from a control/setup read of the PRE actor's account state, not the probe echo (BH47).
  for (const step of steps) {
    if (step.arm === 'probe' || step.json === undefined || step.json === null) continue
    if (!pre || !sameImpactPrincipal(step, pre)) continue
    for (const [path, value] of flattenJson(step.json)) {
      const leaf = path.split('.').pop() ?? ''
      if (MFA_ENROLL_FIELD_RE.test(leaf) && truthyJsonLeaf(value)) {
        evidence.enrolled = true
        evidence.enrolledStep = step.id
        evidence.enrolledField = path
        break
      }
    }
    if (evidence.enrolled) break
  }
  evidence.preDenied = pre !== null
  evidence.preStep = pre?.id ?? null
  evidence.postGranted = post !== null
  evidence.postStep = post?.id ?? null
  evidence.sameActor = Boolean(pre && post && sameImpactPrincipal(pre, post))
  evidence.sameRoute = Boolean(pre && post && sameImpactTarget(pre, post))
  evidence.decorative = !pre

  if (!pre) {
    return {
      required: true,
      satisfied: false,
      reason:
        'MFA/2FA claim dismissed: no protected read was denied/challenged before the code check, so the OTP endpoint gates nothing (decorative 2FA). Report this as an advisory, not a confirmed bypass.',
      evidence,
    }
  }
  if (!evidence.enrolled) {
    return {
      required: true,
      satisfied: false,
      reason:
        'MFA/2FA claim dismissed: no control read shows the account is enrolled (twofa_enabled/mfa/totp claim). A 2xx from an OTP endpoint on an unenrolled account is not a bypass.',
      evidence,
    }
  }
  if (!post) {
    return {
      required: true,
      satisfied: false,
      reason:
        'MFA/2FA claim dismissed: no post-challenge read of the same protected resource shows the boundary was crossed with data/state proof.',
      evidence,
    }
  }
  if (!evidence.sameActor) {
    return {
      required: true,
      satisfied: false,
      reason:
        'MFA/2FA claim dismissed: the pre-challenge denial and post-challenge grant are not tied to the same session/actor.',
      evidence,
    }
  }
  if (!evidence.sameRoute) {
    return {
      required: true,
      satisfied: false,
      reason:
        'MFA/2FA claim dismissed: the denied pre-challenge read and the granted post-challenge read are different resources, so no access differential is proven.',
      evidence,
    }
  }
  if (
    challenge === null ||
    chainOrder(pre, challenge) !== 'before' ||
    chainOrder(challenge, post) !== 'before' ||
    chainOrder(pre, post) !== 'before'
  ) {
    return {
      required: true,
      satisfied: false,
      reason:
        'MFA/2FA claim dismissed: host order does not place the denied read strictly before the code check and the grant strictly after it (a host-concurrent pair proves no gate crossing).',
      evidence,
    }
  }
  const mfaOriginParity = evaluateOriginParity(pre, post)
  if (!mfaOriginParity.ok)
    return {
      required: true,
      satisfied: false,
      reason: `MFA/2FA claim dismissed (${mfaOriginParity.rejectedBy}): ${mfaOriginParity.reason}`,
      evidence,
    }
  return {
    required: true,
    satisfied: true,
    reason: `MFA gate crossed: enrolled (${evidence.enrolledField}) control shows the boundary, "${pre.id}" was denied/challenged, and the same actor read ${post.route ?? 'the protected resource'} with data after the code check.`,
    evidence,
  }
}

/**
 * Universal default-deny boundary gate: `auth` needs a denied/challenged control plus same-route
 * variant exposing data/state; `access` allows that denial or an explicit actor/precondition
 * differential. A bare 2xx from an ungated request never confirms.
 */
export function assessBoundary(
  input: BoundaryInput & { boundaryClass: BoundaryClass },
): BoundaryAssessment {
  return assessBoundaryForClass(input, input.boundaryClass)
}

function assessBoundaryForClass(
  input: BoundaryInput,
  boundaryClass: BoundaryClass,
): BoundaryAssessment {
  if (boundaryClass === 'other') {
    return {
      required: false,
      satisfied: true,
      boundaryClass,
      controlDenied: false,
      controlKind: null,
      crossed: false,
      arm: null,
      reason: 'Not an authentication/access-control claim.',
      evidence: {},
    }
  }
  const steps = input.steps
  const probeSteps = steps.filter(step => step.arm === 'probe'),
    controlSteps = steps.filter(step => step.arm === 'control')
  const boundaryOriginGap = probeSteps
    .flatMap(p => controlSteps.map(c => evaluateOriginParity(c, p)))
    .find(res => !res.ok)
  if (boundaryOriginGap && !boundaryOriginGap.ok)
    return {
      required: true,
      satisfied: false,
      boundaryClass,
      controlDenied: false,
      controlKind: null,
      crossed: false,
      arm: null,
      reason: `${boundaryOriginGap.rejectedBy}: ${boundaryOriginGap.reason}`,
      evidence: { boundaryClass, rejectedBy: boundaryOriginGap.rejectedBy },
    }
  const successes = steps.filter(step => isSuccess(step.status))
  const successFamilies = new Set(
    successes.map(step => routeFamily(step.route ?? '')).filter(Boolean),
  )
  // A denied arm only proves the caller was outside an entitlement *before* the crossing action.
  // A 404/403 readback recorded after the successful probe is persistence evidence (the object is
  // gone) or a consequence of the mutation, not a boundary the probe crossed — reading it as one
  // lets a legitimate post-delete readback mask a real actor differential.
  // C78-W3F: a signal set is not monotone (a dropped access denial can open the actor-differential arm), so both
  // signal filters keep the chain's citation split exactly (`citedBefore`: first citation, like the old position
  // reads); host order judges the confirming signal -> crossing-probe pair (`crossed`).
  const chainOrder = citedHostOrder(steps, impactHostOrder(input))
  const probeStep = steps.find(step => step.arm === 'probe') ?? null
  const signals = steps
    .map(step => boundarySignalOf(step, successFamilies))
    .filter((signal): signal is BoundarySignal => signal !== null)
    .filter(signal => probeStep === null || chainOrder.citedBefore(signal.step, probeStep))
  const probeActor = probeStep?.actor ?? null
  const requiredRank = roleRank(normalizeRole(input.requiredRole) ?? null)
  // A required role on a cross-tenant object claim is an entitlement label, not a vertical
  // escalation check. Owner denials remain valid tenant-boundary evidence in that shape.
  const roleEscalation =
    boundaryClass === 'access' &&
    (input.impactClass === 'bfla' || (requiredRank !== null && input.resourceTenant == null))
  const probeBelowRequired =
    requiredRank === null || (probeActor?.role != null && roleRank(probeActor.role)! < requiredRank)
  const resourceTenant = input.resourceTenant?.toLowerCase() ?? null
  const boundaryMirrorCorroborated =
    resourceTenant !== null &&
    probeStep !== null &&
    steps.some(
      step =>
        step.arm === 'control' &&
        actorTenants(step.actor).has(resourceTenant) &&
        stepReadsState(step) &&
        isSuccess(step.status) &&
        sameRoute(step, probeStep),
    )
  // A post-mutation 404 readback (e.g. the control deletes the object, then reads it) is persistence evidence, not a
  // boundary denial; drop signals that follow a control mutation on the same route.
  const controlMutations = steps.filter(step => step.arm === 'control' && stepMutatesState(step))
  const boundarySignals = signals.filter(
    entry =>
      !controlMutations.some(
        mutation => chainOrder.citedBefore(mutation, entry.step) && sameRoute(mutation, entry.step),
      ),
  )
  const peerSignal =
    boundarySignals.find(entry => {
      if (
        (roleEscalation && entry.step.actor.role === 'owner') ||
        isUnknownDerivedPrincipal(entry.step.actor) ||
        (probeActor !== null && isUnknownDerivedPrincipal(probeActor))
      )
        return false
      const tenant = entry.step.actor.tenant ?? null,
        sameOrNoTenant =
          tenant === null || probeActor?.tenant == null || tenant === probeActor.tenant
      if (
        boundaryClass === 'access' &&
        sameOrNoTenant &&
        (roleRank(entry.step.actor.role) ?? 99) < (roleRank(probeActor?.role) ?? -1)
      )
        return false
      if (tenant === null || probeActor?.tenant == null) return true
      return (
        tenant === probeActor.tenant ||
        (boundaryMirrorCorroborated &&
          resourceTenant !== null &&
          tenant === resourceTenant &&
          resourceTenant !== probeActor.tenant)
      )
    }) ?? null
  const signal = peerSignal ?? null
  const controlDenied = signal !== null
  // The variant must cross the same route family and expose data or a state change. C-BIND-2A: on an access claim it is
  // the denied control's exact target, decoded operation and payload (never a family sibling or another opId).
  const signalFamily = signal ? routeFamily(signal.step.route ?? '') : ''
  const crossed = Boolean(
    signal &&
    successes.some(
      step =>
        step.id !== signal.step.id &&
        routeFamily(step.route ?? '') === signalFamily &&
        step.arm === 'probe' &&
        chainOrder(signal.step, step) === 'before' &&
        (boundaryClass !== 'access' || sameImpactTarget(step, signal.step)) &&
        ((stepReadsState(step) &&
          ((step.json !== undefined && step.json !== null) || (step.body?.length ?? 0) >= 8)) ||
          (stepMutatesState(step) && isSuccess(step.status))),
    ),
  )
  const knownControls = controlSteps.filter(step => !isUnknownDerivedPrincipal(step.actor)),
    knownProbes = probeSteps.filter(step => !isUnknownDerivedPrincipal(step.actor))
  const distinctActors = new Set(
    [...knownControls, ...knownProbes]
      .map(step => step.actor.handle)
      .filter((handle): handle is string => Boolean(handle)),
  )
  const roleOrTenantDifferential = knownControls.some(control =>
    knownProbes.some(
      probe =>
        (control.actor.role !== null &&
          probe.actor.role !== null &&
          control.actor.role !== probe.actor.role) ||
        actorsAreCrossTenant(control.actor, probe.actor),
    ),
  )
  // A parameter/body precondition differential (e.g. ?id=pub vs ?id=priv) is the same kind of
  // "the variant changed the precondition" evidence as an actor differential. Rotating nonces,
  // timestamps and tracing headers are transport noise, not a boundary.
  const requestDifferential = knownControls.some(control =>
    knownProbes.some(probe => {
      const [c, p] = [canonicalBoundaryRequest(control), canonicalBoundaryRequest(probe)]
      return c !== null && p !== null && c !== p // C60: an unread body is no precondition differential
    }),
  )
  const actorDifferential =
    distinctActors.size >= 2 || roleOrTenantDifferential || requestDifferential
  const strict = input.expectControlDenied === true
  const evidence = {
    boundaryClass,
    controlDenied,
    controlKind: signal?.kind ?? null,
    controlStep: signal?.step.id ?? null,
    crossed,
    arm: null as BoundaryArm,
    distinctActors: distinctActors.size,
    actorDifferential,
    requestDifferential,
    probeBelowRequired,
    expectControlDenied: input.expectControlDenied ?? null,
    probeSteps: probeSteps.length,
    controlSteps: controlSteps.length,
  }

  if (roleEscalation && !probeBelowRequired) {
    return {
      required: true,
      satisfied: false,
      boundaryClass,
      controlDenied,
      controlKind: signal?.kind ?? null,
      crossed,
      arm: null,
      reason: `Role-escalation claim dismissed: the probe actor's role does not fall below the declared required role${input.requiredRole ? ` (${input.requiredRole})` : ''}; an owner or equally privileged control cannot establish escalation.`,
      evidence,
    }
  }

  if (boundaryClass === 'auth') {
    if (!controlDenied) {
      return {
        required: true,
        satisfied: false,
        boundaryClass,
        controlDenied,
        controlKind: null,
        crossed,
        arm: null,
        reason:
          'Authentication/bypass claim dismissed: the signed transcript has no denied/challenged control (401/403, login redirect or MFA challenge). A 2xx from a request that was never gated is not a bypass (e.g. 2FA bypass on an account without 2FA enabled). Add a challenged control and a variant that crosses it.',
        evidence,
      }
    }
    if (!crossed) {
      return {
        required: true,
        satisfied: false,
        boundaryClass,
        controlDenied,
        controlKind: signal?.kind ?? null,
        crossed,
        arm: null,
        reason:
          'Authentication/bypass claim has a challenged control but no variant exchange on the same route family that crosses the boundary with data/state proof.',
        evidence,
      }
    }
    return {
      required: true,
      satisfied: true,
      boundaryClass,
      controlDenied,
      controlKind: signal?.kind ?? null,
      crossed,
      arm: 'control_denied',
      reason: `Boundary crossed: the ${signal?.kind === 'challenge' ? 'challenge' : 'denied control'} on "${signal?.step.id}" was bypassed by a successful variant with data/state evidence.`,
      evidence: { ...evidence, arm: 'control_denied' },
    }
  }

  // access `expectControlDenied: false` is model-supplied and must never *disable* the gate: an observed denial always
  // has to be crossed by the variant. The flag only documents intent.
  if (controlDenied) {
    if (!crossed) {
      return {
        required: true,
        satisfied: false,
        boundaryClass,
        controlDenied,
        controlKind: signal?.kind ?? null,
        crossed,
        arm: null,
        reason:
          'Access-control claim has a denied/challenged control but no variant exchange on the same route family that crosses it with data/state proof.',
        evidence,
      }
    }
    return {
      required: true,
      satisfied: true,
      boundaryClass,
      controlDenied,
      controlKind: signal?.kind ?? null,
      crossed,
      arm: 'control_denied',
      reason: `Boundary crossed: the ${signal?.kind ?? 'denied'} control on "${signal?.step.id}" was crossed by a successful variant with data/state evidence.`,
      evidence: { ...evidence, arm: 'control_denied' },
    }
  }
  if (strict) {
    return {
      required: true,
      satisfied: false,
      boundaryClass,
      controlDenied,
      controlKind: null,
      crossed,
      arm: null,
      reason:
        'expectControlDenied is true but no control exchange was denied/challenged on the same precondition; a spec that expects a gate must observe it.',
      evidence,
    }
  }
  if (!actorDifferential) {
    return {
      required: true,
      satisfied: false,
      boundaryClass,
      controlDenied,
      controlKind: null,
      crossed,
      arm: null,
      reason:
        'Access-control claim has no denied/challenged control and no actor/precondition differential to stand in for the boundary; a 2xx from one actor is not a bypass.',
      evidence,
    }
  }
  return {
    required: true,
    satisfied: true,
    boundaryClass,
    controlDenied: false,
    controlKind: null,
    crossed,
    arm: 'actor_differential',
    reason:
      'No denial is observable on this route (the control is legitimately served); the object boundary is demonstrated by the actor/precondition differential, which the impact gate must still back with data/state proof.',
    evidence: { ...evidence, arm: 'actor_differential' },
  }
}
