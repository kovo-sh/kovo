/**
 * C-BIND-1 evidence-binding primitive (pure kernel support).
 *
 * One typed entry point, {@link bindEvidence}, decides whether a citation (control, readback, baseline, peer exchange)
 * is bound to the claim it supports along each required dimension:
 *   - `object`       the same concrete entity id, never a route family or template (`impact_step`: the same method,
 *                    exact target, decoded operation and canonical arguments, REST body included);
 *   - `principal`    the same credential fingerprint (or host-attested actor id); an anonymous exchange binds none;
 *   - `operation`    the same decoded operation (opId on single-endpoint GraphQL / JSON-RPC / tRPC / Socket.IO / Next);
 *   - `requestPlane` header parity apart from credentials and volatile transport headers;
 *   - `delta`        a bound readback bracketing a pre-probe baseline delta; an absent baseline is never a delta;
 *   - `origin`       the same normalized http(s) origin (for citations that carry no decodable request, e.g. browser
 *                    navigations or host-projected flow facts); an unparseable origin is unobserved.
 *
 * The binding vocabulary (dimensions, reasons, reject suffixes) and the shared reason fold live in the import-free
 * `evidence-binding-types.ts`, which `kernel/evidence-view/` also uses: the view never imports this module.
 * It owns no matching logic: every dimension delegates to the existing kernel binding helper. A `null` fact means the
 * host did not observe it (including a codec sentinel opId) and always fails closed as unbound. Pure and synchronous.
 */
import type { HostTranscriptEntry } from '../../composite-receipt.ts'
import {
  matchesBoundTerminalControl,
  type ControlTargetBindingContext,
} from '../../composite-terminal.ts'
import type { DecodedRequest } from '../../protocol/operation-ir.ts'
import type { HydratableEntry } from '../../v8-oracle-hydrate.ts'
import {
  hasBracketingBaselineDelta,
  isReadbackBoundToTarget,
} from '../invariants/crypto-forgery.ts'
import { sameImpactTarget, type BindingStep } from '../invariants/impact-step-binding.ts'
import { normalizeHttpOrigin } from '../oracles/sca-corroborated-cve.ts'
import type { TenancyCanaryExchange } from '../oracles/tenancy-canary.ts'
import { targetsExactObject } from '../oracles/tenancy-secondary-fk.ts'
import {
  entryOperation,
  isObservedOperation,
  operationsAgree,
  requestOperation,
  type RecordedRequest,
  type RecordedStepEntry,
} from './observed-operation.ts'
import {
  credentialHeaderEntries,
  isVolatileTransportHeader,
  nonCredHeadersMatch,
  type HeaderPlane,
} from './request-credentials.ts'
import {
  evidenceBindingRejectSuffix,
  foldEvidenceBinding,
  type EvidenceBinding,
  type EvidenceBindingDimension,
  type EvidenceUnboundReason,
} from './evidence-binding-types.ts'

export {
  evidenceBindingRejectSuffix,
  type EvidenceBinding,
  type EvidenceBindingDimension,
  type EvidenceBindingRejectSuffix,
  type EvidenceContradictionReason,
  type EvidenceGapReason,
  type EvidenceUnboundReason,
  type UnboundEvidence,
} from './evidence-binding-types.ts'

/** One dimension a citation must bind to its claim; `null` = the host did not observe that fact (fails closed). */
export type EvidenceBindingRequirement =
  | {
      readonly dimension: 'object'
      readonly via: 'exact_id'
      readonly claimObjectId: string | null
      readonly citation: TenancyCanaryExchange | null
    }
  | {
      readonly dimension: 'object'
      readonly via: 'terminal_control'
      readonly claim: HostTranscriptEntry | null
      readonly citation: HostTranscriptEntry | null
      readonly context: ControlTargetBindingContext
    }
  | {
      readonly dimension: 'object'
      readonly via: 'impact_step'
      readonly claim: BindingStep | null
      readonly citation: BindingStep | null
    }
  | {
      readonly dimension: 'principal' | 'requestPlane'
      readonly claim: HeaderPlane | null
      readonly citation: HeaderPlane | null
    }
  | {
      /** C-BIND-2B: host-attested actor ids (records that carry no credential headers); blank = unobserved. */
      readonly dimension: 'principal'
      readonly via: 'actor_id'
      readonly claimActorId: string | null
      readonly citationActorId: string | null
    }
  | {
      readonly dimension: 'operation'
      readonly claim: DecodedRequest | null
      readonly citation: DecodedRequest | null
    }
  | {
      readonly dimension: 'delta'
      readonly claim: HydratableEntry | null
      readonly citation: HydratableEntry | null
      readonly entriesById: ReadonlyMap<string, HydratableEntry>
    }
  | {
      readonly dimension: 'origin'
      readonly claim: string | null
      readonly citation: string | null
    }

/** {@link evidenceBindingRejectSuffix} of an operation-only binding (`null` when bound); any other suffix is missing. */
export function operationBindingSuffix(
  b: EvidenceBinding,
): 'operation_unbound' | 'operation_unobserved' | null {
  if (b.bound) return null
  return evidenceBindingRejectSuffix(b) === 'operation_unbound'
    ? 'operation_unbound'
    : 'operation_unobserved'
}

export type { RecordedRequest, RecordedStepEntry }

/** `operation` requirement over two host-recorded requests: the citation is the claim's decoded operation. */
export const operationRequirement = (
  claim: RecordedRequest,
  citation: RecordedRequest,
): EvidenceBindingRequirement => ({
  dimension: 'operation',
  claim: requestOperation(claim),
  citation: requestOperation(citation),
})

/** BH85: `operation` requirement over two transcript entries (one GraphQL / RPC path never stands in for another op). */
export const entryOperationRequirement = (
  claim: RecordedStepEntry,
  citation: RecordedStepEntry,
): EvidenceBindingRequirement => ({
  dimension: 'operation',
  claim: entryOperation(claim),
  citation: entryOperation(citation),
})

/** A host transcript record as the structured-claims evaluator keeps it: request headers, no request body. */
export interface HeaderedTranscriptRecord {
  readonly exchangeId: string
  readonly seq: number
  readonly request?: Omit<RecordedRequest, 'requestHeaders' | 'requestBody'> & {
    readonly headers?: Readonly<Record<string, string>>
    readonly personaHandle?: string | null
    readonly bodySha256?: string
  }
}

/**
 * A present/absent body differential: the absent arm is an EARLIER, distinct record of the present arm's exact request
 * (same decoded operation, `pathAndQuery`, request-body digest and non-credential header plane) by the same
 * host-attested actor. The header plane drops volatile transport headers, so those must also repeat verbatim (a
 * reflected correlation id is otherwise the whole differential); only the broker-stamped trace id may differ. An
 * anonymous or missing request is unobserved and never binds.
 */
export function recordsBindDifferential(
  present: HeaderedTranscriptRecord | undefined,
  absent: HeaderedTranscriptRecord | undefined,
): boolean {
  const [a, b] = [present?.request, absent?.request]
  if (!a || !b || !(absent!.seq < present!.seq) || a.pathAndQuery !== b.pathAndQuery) return false
  if (!a.bodySha256 || a.bodySha256 !== b.bodySha256) return false
  const volatile = (r: typeof a): string =>
    JSON.stringify(
      Object.entries(r.headers ?? {})
        .map(([k, v]) => [k.trim().toLowerCase(), v.trim()])
        .filter(([k]) => isVolatileTransportHeader(k!) && k !== 'x-kovo-trace-id')
        .sort(([x], [y]) => (x! < y! ? -1 : x! > y! ? 1 : 0)),
    )
  if (volatile(a) !== volatile(b)) return false
  const req = (r: typeof a): RecordedRequest => ({ ...r, requestHeaders: r.headers ?? null })
  const plane = (r: typeof a): HeaderPlane => ({
    requestHeaders: r.headers ?? {},
    attestedAuthHeaders: [],
  })
  return bindEvidence([
    operationRequirement(req(a), req(b)),
    actorIdRequirement(a.personaHandle, b.personaHandle),
    { dimension: 'requestPlane', claim: plane(a), citation: plane(b) },
  ]).bound
}

/** `principal` requirement over host-attested actor ids: the citation was issued by the claim's actor. */
export const actorIdRequirement = (
  claimActorId: string | null | undefined,
  citationActorId: string | null | undefined,
): EvidenceBindingRequirement => ({
  dimension: 'principal',
  via: 'actor_id',
  claimActorId: claimActorId ?? null,
  citationActorId: citationActorId ?? null,
})

/** Route-template placeholder shapes (`:id`, `*rest`, `{id}`, `[id]`, `<id>`) name a family, never a concrete object. */
const isTemplatePlaceholder = (id: string): boolean =>
  id.startsWith(':') ||
  id.startsWith('*') ||
  ['{}', '[]', '<>'].some(([open, close]) => id.startsWith(open!) && id.endsWith(close!))

/** Credential fingerprint: sorted principal-credential header pairs; `null` for an anonymous exchange. */
const principalFingerprint = (ex: HeaderPlane): string | null => {
  const entries = credentialHeaderEntries(ex)
  return entries.length > 0 ? JSON.stringify(entries) : null
}

function assertNeverRequirement(r: never): never {
  throw new TypeError(`unknown evidence binding requirement ${JSON.stringify(r)}`)
}

/** First unbound reason of one requirement, `null` when it binds. */
function unboundReason(r: EvidenceBindingRequirement): EvidenceUnboundReason | null {
  switch (r.dimension) {
    case 'object': {
      if (r.via === 'exact_id') {
        const id = r.claimObjectId?.trim() ?? ''
        if (!id || !r.citation) return 'unobserved_fact'
        if (isTemplatePlaceholder(id)) return 'object_not_exact'
        return targetsExactObject(r.citation, id, undefined, true) ? null : 'object_not_exact'
      }
      if (!r.claim || !r.citation) return 'unobserved_fact'
      if (r.via === 'impact_step')
        return sameImpactTarget(r.citation, r.claim) ? null : 'object_not_exact'
      return matchesBoundTerminalControl(r.citation, r.claim, r.context) ? null : 'object_not_exact'
    }
    case 'principal': {
      if ('via' in r) {
        const [claimed = '', cited = ''] = [r.claimActorId, r.citationActorId].map(a =>
          (a ?? '').trim().toLowerCase(),
        )
        if (!claimed || !cited) return 'unobserved_fact'
        return claimed === cited ? null : 'principal_mismatch'
      }
      if (!r.claim || !r.citation) return 'unobserved_fact'
      const claimed = principalFingerprint(r.claim),
        cited = principalFingerprint(r.citation)
      if (claimed === null || cited === null) return 'anonymous_principal'
      return claimed === cited ? null : 'principal_mismatch'
    }
    case 'requestPlane':
      if (!r.claim || !r.citation) return 'unobserved_fact'
      return nonCredHeadersMatch(r.claim, r.citation) ? null : 'request_plane_mismatch'
    case 'operation':
      if (!isObservedOperation(r.claim) || !isObservedOperation(r.citation))
        return 'unobserved_fact'
      return operationsAgree(r.claim, r.citation) ? null : 'operation_mismatch'
    case 'delta':
      if (!r.claim || !r.citation) return 'unobserved_fact'
      if (!isReadbackBoundToTarget(r.citation, r.claim)) return 'readback_unbound'
      return hasBracketingBaselineDelta(r.citation, r.claim, r.entriesById)
        ? null
        : 'absent_baseline_delta'
    case 'origin': {
      const claimed = normalizeHttpOrigin(r.claim),
        cited = normalizeHttpOrigin(r.citation)
      if (claimed === null || cited === null) return 'unobserved_fact'
      return claimed === cited ? null : 'origin_mismatch'
    }
    default:
      return assertNeverRequirement(r)
  }
}

/**
 * Bind a citation to its claim along every required dimension: each requirement's first unbound reason, folded by the
 * shared {@link foldEvidenceBinding} (missing evidence wins over a contradiction anywhere in the list, order-free).
 */
export function bindEvidence(required: readonly EvidenceBindingRequirement[]): EvidenceBinding {
  return foldEvidenceBinding(
    required.map(r => ({ dimension: r.dimension, reason: unboundReason(r) })),
  )
}
