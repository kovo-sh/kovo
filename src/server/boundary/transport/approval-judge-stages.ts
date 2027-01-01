import {
  evaluateLeaseCarrierEligibility,
  evaluateLeaseEligibility,
} from '../../approval-pattern.ts'
import type {
  LeaseEligibilityCode,
  LeaseEligibilityInput,
  LeaseEligibilityResult,
  LeaseMatchContext,
} from '../../approval-pattern.ts'
import type { EnvironmentMode } from '../../core/scope/policy.ts'
import { isPrivilegeOrCredentialPath, routeNamesDestructiveAction } from '../../../domain.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { NOT_DISPOSABLE_TARGET } from './run-disposable-objects.ts'
import type { DisposableTargetAttestation } from './run-disposable-objects.ts'
import type { ApprovalRequestFacts } from './approval-judge-types.ts'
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
