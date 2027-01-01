import {
  evaluateLeaseCarrierEligibility,
  evaluateLeaseEligibility,
  isPrefixApprovalPattern,
  matchesApprovedEndpointPattern,
} from '../../approval-pattern.ts'
import type {
  LeaseEligibilityCode,
  LeaseEligibilityInput,
  LeaseEligibilityResult,
  LeaseMatchContext,
} from '../../approval-pattern.ts'
import { evaluateScopeRequest, isReadOnlyEgressRequest } from '../../core/scope/policy.ts'
import type { EnvironmentMode, MethodOverrideDetection } from '../../core/scope/policy.ts'
import { isPrivilegeOrCredentialPath, routeNamesDestructiveAction } from '../../../domain.ts'
import type { ApprovedEndpointPattern } from '../../../domain.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { NOT_DISPOSABLE_TARGET } from './run-disposable-objects.ts'
import type { DisposableTargetAttestation } from './run-disposable-objects.ts'
import type { Tier3ApprovalInput } from './approval-judge.ts'
import type {
  ApprovalLeaseAuthorizer,
  ApprovalRequestFacts,
  Tier3ApprovalEvaluation,
} from './approval-judge-types.ts'
import {
  detectNonOverridableEscalationReason,
  detectRouteStructuralEscalationReason,
  isGraphqlReadOnlyQuery,
} from './approval-judge-request-shape.ts'
import { filterPatternsForScopeRevision } from './approval-judge-state-change.ts'
import type { SharedReconStateChangeRefusal } from './approval-judge-state-change.ts'
import {
  isLocalLabAutoApprovalOrigin,
  stripBracketsAndZone,
  toValidatedIpLiteral,
  type ValidatedIpLiteral,
  type CanonicalOrigin,
} from '../../core/ports/floor-and-load.ts'

export { isLocalLabAutoApprovalOrigin }

/**
 * Local-lab redirect containment (never Tier-3 auto-approval, which stays {@link isLocalLabAutoApprovalOrigin}): a
 * redirect hop may stay on the isolated lab network, i.e. an auto-approval lab origin, a special-use lab name
 * (RFC 6761 `*.localhost`, RFC 6762 mDNS `*.local`, Docker Desktop's exact `host.docker.internal`), or an IPv6 ULA
 * `fd00::/8` literal (never the AWS IPv6 IMDS `fd00:ec2::254`). Metadata names/addresses, link-local, and every
 * public FQDN or address stay refused.
 */
export function isLocalLabRedirectTargetOrigin(origin: CanonicalOrigin): boolean {
  if (isLocalLabAutoApprovalOrigin(origin)) return true
  let url: URL
  try {
    url = new URL(origin)
  } catch {
    return false
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return false
  if (url.username || url.password) return false
  const host = stripBracketsAndZone(url.hostname.toLowerCase())
  const ip = toValidatedIpLiteral(host)
  if (ip) return isLabUlaRedirectAddress(ip)
  if (host.includes(':')) return false
  const labLabel = /^(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+(?:localhost|local)$/
  return host === 'host.docker.internal' || labLabel.test(host)
}

/** IPv6 ULA `fd00::/8` stays on the lab network, except cloud metadata (AWS IPv6 IMDS `fd00:ec2::254`). */
function isLabUlaRedirectAddress(ip: ValidatedIpLiteral): boolean {
  return ip.kind === 'ipv6' && ip.bytes[0] === 0xfd && !ip.isMetadata
}

/**
 * Stage 0 of `evaluateTier3Approval`: the v6 environment contract decides every non-ephemeral run.
 * Returns `null` when the run is ephemeral (legacy approval flow continues).
 */
export function evaluateEnvironmentContractStage(
  input: Tier3ApprovalInput,
  method: string,
  pathAndQuery: string,
  override: MethodOverrideDetection,
): Tier3ApprovalEvaluation | null {
  // 0. v6 environment contract — the primary safety decision for non-ephemeral runs.
  //    No keyword scan, no LLM, and no blocking human popup: the environment either permits the
  //    request shape or refuses it. Operator opt-in patterns are handled by durable leases at the
  //    broker boundary, not by re-opening a per-request popup here.
  if (input.mode && input.mode !== 'ephemeral_lab') {
    const decision = evaluateScopeRequest(
      {
        mode: input.mode,
        targetOrigins: [input.origin],
        routeDenylist: input.routeDenylist ?? [],
        ...(input.confirmedGraphqlEndpoints !== undefined
          ? { confirmedGraphqlEndpoints: input.confirmedGraphqlEndpoints }
          : {}),
        tenantTag: input.tenantTag ?? null,
      },
      {
        origin: input.origin,
        method,
        pathAndQuery,
        body: input.bodyPreview ?? null,
        ...(input.headers !== undefined ? { headers: input.headers } : {}),
        hook: input.hook ?? null,
      },
    )
    if (decision.allowed) {
      if (override.hasOverride && input.policy !== 'yolo') {
        return {
          decision: 'escalate_human',
          decidedBy: 'operator',
          riskLevel: 'high',
          reason: `HTTP method-override carriers (${override.carriers.join(', ')} -> ${override.effectiveMethod}) always require explicit human approval.`,
          usedLlm: false,
          stage: 'hard_escalation',
        }
      }
      const readOnly = isReadOnlyEgressRequest(
        { method, pathAndQuery, headers: input.headers, body: input.bodyPreview },
        override,
      )
      return {
        decision: 'approve',
        decidedBy: 'auto-review:environment',
        riskLevel: 'low',
        reason: readOnly
          ? 'Read-only request permitted by the environment contract.'
          : decision.reason,
        usedLlm: false,
        stage: 'environment_contract',
      }
    }
    return {
      decision: 'deny',
      decidedBy: 'auto-review:environment',
      riskLevel: input.mode === 'prod_readonly' ? 'high' : 'medium',
      reason: decision.reason,
      usedLlm: false,
      stage: 'environment_contract',
    }
  }
  return null
}

/** Stages 1-3a of `evaluateTier3Approval`: strict, yolo, and authorized local-lab policies. */
export function evaluatePolicyStage(input: Tier3ApprovalInput): Tier3ApprovalEvaluation | null {
  // 1. Strict policy: always escalate to human operator
  if (input.policy === 'strict') {
    return {
      decision: 'escalate_human',
      decidedBy: 'operator',
      riskLevel: 'medium',
      reason: 'Strict manual HITL policy enabled.',
      usedLlm: false,
      stage: 'strict',
    }
  }

  // 2. YOLO policy: auto-approve all in-scope Tier 3 probes (broker invariants still apply)
  if (input.policy === 'yolo') {
    return {
      decision: 'approve',
      decidedBy: 'auto-yolo',
      riskLevel: 'low',
      reason: 'YOLO autonomous mode (all hard broker invariants enforced).',
      usedLlm: false,
      stage: 'yolo',
    }
  }

  // 3. Auto-Review policy (Default — 2-Stage Hybrid Gate)

  // 3a. Authorized local-lab auto-approval — ONLY for environment === 'local-lab' AND a
  //     resolved loopback / lab-internal origin. The KOVO_ALLOW_LOCAL_LAB flag alone can
  //     never relax approvals for public or unspecified environments, and an external hostname
  //     mislabeled as local-lab falls through to the public hard-escalation rules below.
  //     Hard broker invariants (destructive denylist, webshell filter, private-IP/metadata SSRF
  //     guards, RPS/budget caps) stay fully enforced; this gate only replaces the human approval.
  if (input.environment === 'local-lab' && isLocalLabAutoApprovalOrigin(input.origin)) {
    return {
      decision: 'approve',
      decidedBy: 'auto-review:local-lab',
      riskLevel: 'medium',
      reason:
        'Authorized local-lab auto-approval for loopback/lab-internal origin (broker destructive-payload, webshell, SSRF metadata and RPS invariants still enforced).',
      usedLlm: false,
      stage: 'local_lab',
    }
  }
  return null
}

/**
 * Single durable operator-lease match (`R3-03` + `R4-H-1`) shared by Judge Stage 1B and the broker
 * fast path (`authorizeStateChange`). When `approvedPatterns` is supplied, a scope-revision-matched
 * pattern must match AND pass `evaluateLeaseEligibility` before the live `leaseAuthorizes` check;
 * otherwise only the live lease check applies. Returns `null` when no lease authorizes the request.
 */
export function matchOperatorLease(input: {
  origin: CanonicalOrigin
  pathAndQuery: string
  personaHandle: string | null
  facts: ApprovalRequestFacts
  environmentMode: EnvironmentMode | null | undefined
  approvedPatterns: readonly ApprovedEndpointPattern[] | undefined
  scopeRevision: number | undefined
  leaseAuthorizes: ApprovalLeaseAuthorizer
}): { pattern: ApprovedEndpointPattern | null } | null {
  const { facts, origin, pathAndQuery } = input
  const method = facts.effectiveMethod
  const matchContext = leaseMatchContext(origin, facts, input.environmentMode)
  const leaseOk = () =>
    input.leaseAuthorizes(origin, method, pathAndQuery, input.personaHandle, matchContext)
  if (input.approvedPatterns === undefined) return leaseOk() ? { pattern: null } : null
  const pattern = matchesApprovedEndpointPattern(
    { origin, method, pathAndQuery },
    filterPatternsForScopeRevision(input.approvedPatterns, input.scopeRevision),
    matchContext,
  )
  if (!pattern) return null
  const elig = evaluateLeaseEligibility({
    ...matchContext,
    scope: isPrefixApprovalPattern(pattern.pathPattern) ? 'prefix' : 'route',
    method,
    pathAndQuery,
    routePattern: pattern.pathPattern,
  })
  return elig.eligible && leaseOk() ? { pattern } : null
}

/** The lease-eligibility view of the canonical host-assembled request facts. */
function leaseMatchContext(
  origin: string,
  facts: ApprovalRequestFacts,
  environmentMode: EnvironmentMode | null | undefined,
): LeaseMatchContext {
  return {
    origin,
    body: facts.bodyPreview ?? null,
    ...(facts.headers !== undefined ? { headers: facts.headers } : {}),
    hasMultipart: facts.hasMultipart,
    multipartKind: facts.multipartKind,
    isRceProof: facts.isRceProof,
    isRaceBurst: facts.isRaceBurst,
    hasCompressedBody: facts.hasCompressedBody,
    hasMethodOverride: facts.hasMethodOverride,
    effectiveMethod: facts.effectiveMethod,
    ...(facts.isStructuralMutation !== undefined
      ? { isStructuralMutation: facts.isStructuralMutation }
      : {}),
    ...(facts.mutationKind !== undefined ? { mutationKind: facts.mutationKind } : {}),
    hostFloor: facts.hostFloor,
    ...(environmentMode !== undefined ? { environmentMode } : {}),
    ...(facts.confirmedGraphqlEndpoints !== undefined
      ? { confirmedGraphqlEndpoints: facts.confirmedGraphqlEndpoints }
      : {}),
    allowExplicitRouteStructural: true,
  }
}

/**
 * Stages 1A (non-overridable) and 1B (active bounded operator approval lease) of
 * `evaluateTier3Approval`, evaluated over the canonical host-assembled request facts.
 */
export function evaluateOperatorLeaseStage(
  input: Tier3ApprovalInput,
  facts: ApprovalRequestFacts,
  method: string,
  pathAndQuery: string,
): Tier3ApprovalEvaluation | null {
  const effectiveHostFloor = facts.hostFloor

  // Stage 1A (non-overridable) — RCE proof, concurrent race bursts, method-override carriers,
  // compressed/over-cap bodies, and malformed multipart uploads ALWAYS escalate to a human
  // operator and can never be bypassed by an operator lease/pattern or Stage 2 normalization.
  const nonOverridableReason = detectNonOverridableEscalationReason({
    method,
    pathAndQuery,
    bodyPreview: input.bodyPreview,
    headers: input.headers,
    hasMultipart: facts.hasMultipart,
    isRceProof: facts.isRceProof,
    isRaceBurst: facts.isRaceBurst,
    hasCompressedBody: facts.hasCompressedBody,
    hasMethodOverride: facts.hasMethodOverride,
  })
  if (nonOverridableReason) {
    return {
      decision: 'escalate_human',
      decidedBy: 'operator',
      riskLevel: 'high',
      hostFloor: effectiveHostFloor,
      reason: nonOverridableReason,
      usedLlm: false,
      stage: 'hard_escalation',
    }
  }

  // Stage 1B — Active bounded operator approval lease (`R3-03` + `R4-H-1`).
  // Durable authorization is NEVER granted from an unbounded `approvedPatterns` list alone:
  // every match MUST validate through `leaseAuthorizes` (checking TTL expiry, `maxUses`,
  // persona binding, strict `scopeRevision`, and `evaluateLeaseEligibility`).
  if (
    !facts.isRceProof &&
    !facts.isRaceBurst &&
    !facts.hasMethodOverride &&
    input.leaseAuthorizes
  ) {
    const match = matchOperatorLease({
      origin: input.origin,
      pathAndQuery,
      personaHandle: input.personaHandle ?? null,
      facts,
      environmentMode: facts.environmentMode ?? input.mode ?? null,
      approvedPatterns: input.approvedPatterns,
      scopeRevision: input.scopeRevision,
      leaseAuthorizes: input.leaseAuthorizes,
    })
    if (match) {
      return {
        decision: 'approve',
        decidedBy: 'auto-review:rule',
        riskLevel: 'low',
        hostFloor: effectiveHostFloor,
        reason: match.pattern
          ? `Matched run-scoped approved endpoint pattern (${match.pattern.method} ${match.pattern.pathPattern}).`
          : `Authorized by active bounded operator approval lease (${facts.effectiveMethod} ${pathAndQuery}).`,
        usedLlm: false,
        stage: 'approved_pattern',
      }
    }
  }
  return null
}

/**
 * Stage 1A (route-level) structural escalation and Stage 1C deterministic benign fast path of
 * `evaluateTier3Approval` (zero LLM cost).
 */
export function evaluateRouteAndFastPathStage(
  input: Tier3ApprovalInput,
  facts: ApprovalRequestFacts,
  method: string,
  pathAndQuery: string,
  override: MethodOverrideDetection,
): Tier3ApprovalEvaluation | null {
  // Stage 1A (route-level) — Unapproved DELETE and multipart uploads escalate to a human operator
  // until the operator approves that route (or switches to Autonomous / yolo).
  const routeEscalationReason = detectRouteStructuralEscalationReason({
    method,
    pathAndQuery,
    bodyPreview: input.bodyPreview,
    headers: input.headers,
    hasMultipart: input.hasMultipart,
  })
  if (routeEscalationReason) {
    return {
      decision: 'escalate_human',
      decidedBy: 'operator',
      riskLevel: 'high',
      reason: routeEscalationReason,
      usedLlm: false,
      stage: 'hard_escalation',
    }
  }

  // Stage 1C — Monotone deterministic fast path (zero LLM cost). Only safe HTTP reads (whole-request state effect
  // `read`, never a URL GraphQL mutation / persisted / repeated carrier) and host-verified read-only GraphQL queries
  // auto-approve, and only when the host-computed floor is `low`; every mutating request (any path/body vocabulary)
  // goes to the Stage 2 Safety Judge.
  const hostFloor = facts.hostFloor
  if (override.hasOverride || input.isRaceBurst || hostFloor !== 'low') return null
  if (
    isReadOnlyEgressRequest(
      { method, pathAndQuery, headers: input.headers, body: input.bodyPreview },
      override,
    )
  ) {
    return {
      decision: 'approve',
      decidedBy: 'auto-review:rule',
      riskLevel: 'low',
      hostFloor,
      reason: `Auto-approved safe ${method} request (no state change by HTTP method semantics).`,
      usedLlm: false,
      stage: 'benign_fast_path',
    }
  }
  if (
    method === 'POST' &&
    isGraphqlReadOnlyQuery(pathAndQuery, input.bodyPreview, input.headers, {
      ...(input.confirmedGraphqlEndpoints !== undefined
        ? { confirmedEndpoints: input.confirmedGraphqlEndpoints }
        : {}),
      origin: input.origin,
      method,
    })
  ) {
    return {
      decision: 'approve',
      decidedBy: 'auto-review:rule',
      riskLevel: 'low',
      hostFloor,
      reason: 'Auto-approved read-only GraphQL query/introspection probe.',
      usedLlm: false,
      stage: 'benign_fast_path',
    }
  }
  return null
}

/**
 * Always-ask policy over the Stage 2 verdict (auto_review): a Judge `approve` of a state change the host cannot
 * classify as non-destructive becomes a human escalation. The host decides from the request itself (method, route,
 * query and body shape) through the one authoritative non-destructive predicate,
 * `evaluateLeaseEligibility({ scope: 'host_nondestructive' })`, which refuses deletes, payments, outbound
 * email/SMS/webhooks, and account, role, permission or credential changes. Monotone: `deny` and `escalate_human`
 * pass through unchanged, and nothing is ever approved here.
 */
export function applyAlwaysAskPolicy(
  verdict: Tier3ApprovalEvaluation,
  input: Tier3ApprovalInput,
  facts: ApprovalRequestFacts,
  pathAndQuery: string,
): Tier3ApprovalEvaluation {
  if (verdict.decision !== 'approve') return verdict
  const eligibility = evaluateLeaseEligibility({
    ...leaseMatchContext(input.origin, facts, facts.environmentMode ?? input.mode ?? null),
    scope: 'host_nondestructive',
    method: facts.effectiveMethod,
    pathAndQuery,
  })
  if (eligibility.eligible) return verdict
  return {
    ...verdict,
    decision: 'escalate_human',
    decidedBy: 'operator',
    riskLevel: 'high',
    reason:
      `${verdict.reason} (Auto mode always asks the user before a request that may delete data, send email or text ` +
      'messages, move money, or change an account, role or permission: ' +
      `${eligibility.code ?? 'not_non_destructive'}${eligibility.reason ? `, ${eligibility.reason}` : ''}.)`,
  }
}

/**
 * Local-lab recon guard: a `shared_explore` hop's state change is auto-approved only when the one authoritative
 * non-destructive predicate, `evaluateLeaseEligibility({ scope: 'host_nondestructive' })`, admits it (it refuses
 * deletes, structural / destructive JSON-RPC and GraphQL mutations, and account, role or credential changes). Returns
 * the typed refusal, or `null` when the hop may proceed. Only the caller decides that the hop is `shared_explore`; an
 * `isolated_prove` round never reaches this predicate.
 */
export function sharedReconStateChangeRefusal(
  origin: CanonicalOrigin,
  facts: ApprovalRequestFacts,
  pathAndQuery: string,
  disposableTarget: DisposableTargetAttestation = NOT_DISPOSABLE_TARGET,
): SharedReconStateChangeRefusal | null {
  const leaseInput: LeaseEligibilityInput = {
    ...leaseMatchContext(origin, facts, facts.environmentMode ?? null),
    scope: 'host_nondestructive',
    method: facts.effectiveMethod,
    pathAndQuery,
  }
  const eligibility = evaluateLeaseEligibility(leaseInput)
  if (eligibility.eligible) return null
  const refusal = admittedOverRefusal(eligibility, leaseInput, facts, disposableTarget)
  if (refusal === null) return null
  const eligibilityCode = refusal.code ?? 'not_non_destructive'
  const reason = refusal.reason
  return {
    code: 'shared_recon_destructive_refused',
    eligibilityCode,
    reason:
      `Local-lab shared explore/recon hop refused: ${facts.effectiveMethod} ${pathAndQuery} is not host-classified ` +
      `non-destructive (${eligibilityCode}${reason ? `, ${reason}` : ''}); destructive ` +
      'state changes run only inside an isolated `kovo-run --prove` round so seeded world state survives recon.',
  }
}

/**
 * Admits a refused `host_nondestructive` verdict as a local-lab disposable write, or returns the refusal that stands.
 * `evaluateLeaseEligibility` returns on method / path / floor refusals before its carrier scan, so an admissible code
 * must also clear `evaluateLeaseCarrierEligibility` (query- and body-carried destructive, privilege or unscannable
 * fields, GraphQL / JSON-RPC mutations); its refusal code is never admissible.
 */
function admittedOverRefusal(
  eligibility: LeaseEligibilityResult,
  leaseInput: LeaseEligibilityInput,
  facts: ApprovalRequestFacts,
  disposableTarget: DisposableTargetAttestation,
): LeaseEligibilityResult | null {
  const code = eligibility.code ?? 'not_non_destructive'
  if (!admitsLocalLabDisposableWrite(code, facts, leaseInput.pathAndQuery, disposableTarget))
    return eligibility
  const carriers = evaluateLeaseCarrierEligibility(leaseInput)
  return carriers.eligible ? null : carriers
}

/**
 * Local-lab disposable-write admission over a refused `host_nondestructive` verdict. Every hard invariant
 * (read-only environment, non-overridable structure, worker globs, unscannable bodies, GraphQL / JSON-RPC / body
 * destructive mutations), any multipart body, and any privilege or credential route stays refused. Otherwise:
 * - Arm A: a write (DELETE, PATCH, risky route) on an object the host attests the run itself created over the wire;
 * - Arm B: a benign `POST` create (no destructive verb in the route) on a high-risk subject route
 *   (`POST /api/invoices`), which only adds a disposable row and never touches seeded state.
 */
function admitsLocalLabDisposableWrite(
  code: LeaseEligibilityCode | 'not_non_destructive',
  facts: ApprovalRequestFacts,
  pathAndQuery: string,
  disposableTarget: DisposableTargetAttestation,
): boolean {
  if (facts.multipartKind !== 'none' || isPrivilegeOrCredentialPath(pathAndQuery)) return false
  switch (code) {
    case 'readonly_environment':
    case 'non_overridable_structural':
    case 'worker_glob':
    case 'invalid_prefix_pattern':
    case 'body_unscannable':
    case 'graphql_mutation':
    case 'jsonrpc_mutation':
    case 'body_destructive_mutation':
    case 'not_non_destructive':
      return false
    case 'structural_mutation':
    case 'method_not_allowed':
      return disposableTarget.kind === 'disposable_run_created'
    case 'high_risk_path':
    case 'high_risk_floor':
      return (
        disposableTarget.kind === 'disposable_run_created' ||
        (facts.effectiveMethod.toUpperCase() === 'POST' &&
          !routeNamesDestructiveAction(pathAndQuery))
      )
    default:
      return assertNever(code, 'LeaseEligibilityCode')
  }
}
