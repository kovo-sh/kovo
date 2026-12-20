import { isHttpAuthDenied } from '../fact-graph/predicates.ts'
import { flattenJson } from '../../proof-kernel/reflection.ts'
import { evaluateOriginParity } from '../../v8-oracle-families.ts'
import {
  citedHostOrder,
  credentialsHeldOrMinted,
  sameImpactPrincipal,
  sameImpactTarget,
} from './impact-step-binding.ts'
import { impactHostOrder } from './readback-record-binding.ts'
import type { ImpactAssessment, ImpactStep } from '../ir/oracle-invariants-types.ts'
import { isReadMethod, isMutatingMethod, isSuccess } from './oracle-invariants-1.ts'
import type { ImpactInput } from './oracle-invariants-4.ts'
import { MFA_CHALLENGE_RE } from './oracle-invariants-7.ts'
import { headerField } from './oracle-invariants-8.ts'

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
