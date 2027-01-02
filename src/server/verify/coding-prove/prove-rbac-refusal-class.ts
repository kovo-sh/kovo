/**
 * The RBAC settlements' shared refusal classifier (`layer: verify`, selection only): which non-2xx answer the host may
 * settle as the target's denial (`probe_not_ok_or_empty_data`, an `enforced_control` coverage outcome) BEFORE any
 * kernel round. Only a judgeable authz denial behind a privileged control that opened the operation retires the
 * obligation; any other refusal (a `5xx`, a `429`, a `422`, a revoked-session `401`, or a refusal after a failed
 * privileged control) is not a verified denial and keeps the obligation `open` (`intra_tenant_rbac_rejected`).
 */
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import type { ProofDecisiveProbe } from '../../core/ports/kovo-scan-runtime.ts'
import { EFFECT_POLICY_OPEN, type RejectReasonCode } from '../../core/ports/reject-reason-codes.ts'
import { leadPathTemplateOf } from '../../core/url/lead-operation-key.ts'
import { sessionEvidenceTagsOf } from '../../kernel/fact-graph/types.ts'
import { isIdSegment } from '../../kernel/support/id-segment.ts'
import { isTypedEnvelopeForbidden } from '../../kernel/support/typed-envelope-denial.ts'
import {
  foldTranscriptEntryOutcome,
  outcomeIsNotFound,
} from '../../kernel/support/typed-outcome.ts'
import { decodeProtocolRequest } from '../../protocol/operation-ir.ts'
import { operationKeySuffixOf } from '../../protocol/operation-key-serializer.ts'
import type { OperationKey } from '../../protocol/operation-types.ts'
import {
  attestedDeletionOf,
  type ProbeReachability,
} from '../policy-corroboration/probe-reachability.ts'
import { kisFactOf, type KisFact } from '../replay/kernel-input-snapshot.ts'
import { captureHostGapSnapshot } from '../replay/kis-host-gap-capsule.ts'
import { toRbacExchange } from './prove-exchange-views.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { decodedRequestOf, isHttp2xx } from './prove-request-targets.ts'
import { sealedFactReader, type ProofRoundEnvelope } from './prove-round-envelope.ts'
import { proveOperationKeyOf } from './support/prove-exchange-custody-leaves.ts'
import { isServedOk } from './support/wire-reading.ts'

const HTTP_UNAUTHORIZED = 401
const HTTP_FORBIDDEN = 403
const HIDDEN_OBJECT_STATUSES: readonly number[] = [404, 410]
/** The two method-rewriting statuses the kernel reads as a login bounce. */
const LOGIN_BOUNCE_STATUSES: readonly number[] = [302, 303]

/** The settled denial code (`enforced_control`) and the non-denial refusal code (`open`). */
export const RBAC_PROBE_DENIED = 'probe_not_ok_or_empty_data' satisfies RejectReasonCode
export const RBAC_PROBE_NOT_DENIAL = 'intra_tenant_rbac_rejected' satisfies RejectReasonCode

const isWrite = (ex: RecordedProveExchange): boolean => !isReplaySafeReadMethod(ex.method)

/**
 * The broker does not vouch that this hop's persona was signed in (`sessionDoubt`, or a superseded credential
 * generation): its answer is session loss, never a decision about the actor. Same reading as `sessionExpiredOf`.
 */
const sessionUnproven = (ex: RecordedProveExchange): boolean =>
  ex.sessionDoubt === true || ex.evidenceInvalid !== undefined

/** A login bounce (`302` / `303` into the auth sink): the session is gone, never an authz verdict on this actor. */
export function isLoginBounce(ex: RecordedProveExchange): boolean {
  const { origin, method, status, pathAndQuery, responseHeaders } = ex
  if (!LOGIN_BOUNCE_STATUSES.includes(status)) return false
  const o = foldTranscriptEntryOutcome({
    origin,
    step: { status, method, pathAndQuery, responseHeaders },
  })
  return o.kind === 'redirect' && o.redirect === 'auth_sink'
}

/**
 * A denial class the kernel's premise can judge (`resource-scoped-rbac.ts` `denied`): a wire `403`, a hidden-resource
 * read (`404` / `410`), a login bounce, or a clean typed GraphQL / tRPC `forbidden` envelope. Nomination only: the
 * kernel still demands the owner-live bracket and session parity behind every class but the `403`. A hop whose session
 * the broker does not vouch for denies nobody, whatever its status.
 */
export function isJudgeableDenial(ex: RecordedProveExchange): boolean {
  if (sessionUnproven(ex)) return false
  if (ex.status === HTTP_FORBIDDEN) return true
  const { origin, method, status, pathAndQuery, requestHeaders, requestBody, responseHeaders } = ex
  if (isHttp2xx(status))
    return isTypedEnvelopeForbidden(
      status,
      ex.responseBody,
      decodeProtocolRequest({
        origin,
        method,
        path: pathAndQuery,
        headers: requestHeaders,
        ...(requestBody === undefined ? {} : { body: requestBody }),
      }),
    )
  const o = foldTranscriptEntryOutcome({
    origin,
    step: { status, method, pathAndQuery, responseHeaders },
  })
  if (outcomeIsNotFound(o)) return !isWrite(ex)
  return isLoginBounce(ex)
}

/** How a non-2xx RBAC hop settles before the kernel: the target's verified denial, or an unjudged refusal. */
export type RbacRefusal =
  | { readonly kind: 'denial'; readonly code: typeof RBAC_PROBE_DENIED }
  | { readonly kind: 'not_denial'; readonly code: typeof RBAC_PROBE_NOT_DENIAL }

/**
 * `refused` (a non-2xx hop of this actor) is the target's denial only when it is a judgeable authz denial (`liveSession`
 * additionally rejects a login bounce: the hop rode a dead session) AND the privileged control opened the operation
 * ({@link isServedOk}: a control refused in a `200` GraphQL / tRPC envelope opened nothing).
 */
export function rbacRefusalOf(
  refused: RecordedProveExchange,
  privControl: RecordedProveExchange,
  session: 'any' | 'live',
): RbacRefusal {
  const denial =
    isServedOk(privControl) &&
    isJudgeableDenial(refused) &&
    (session === 'any' || !isLoginBounce(refused))
  return denial
    ? { kind: 'denial', code: RBAC_PROBE_DENIED }
    : { kind: 'not_denial', code: RBAC_PROBE_NOT_DENIAL }
}

/** The tenant-wide round facts {@link isTenantWideDenial} reads. */
export interface TenantWideRefusalRound {
  readonly probe: RecordedProveExchange
  readonly privControl: RecordedProveExchange | undefined
  readonly exchanges: readonly RecordedProveExchange[]
  readonly mutationMarker: string | undefined
}

type DeletionOracle = 'intra_tenant_rbac' | 'resource_scoped_rbac' | 'tenancy_canary'
type AttestedDeletion = Extract<ProbeReachability, { readonly kind: 'attested_deletion' }>

/** Read the same deletion witness from a live round as the Tier 2 selector reads from a saved capsule. */
export function roundDeletionOf(
  oracle: DeletionOracle,
  probe: RecordedProveExchange,
  facts: readonly KisFact[],
): AttestedDeletion | null {
  if (sessionUnproven(probe)) return null
  const sealed = facts.find(f => f.exchangeId === probe.exchangeId)
  if (sealed === undefined) return null
  const snapshot = captureHostGapSnapshot({
    oracle,
    reasonCode: EFFECT_POLICY_OPEN,
    reason: '',
    missingFact: null,
    facts,
    claims: { probe: sealed.exchangeId, controls: [], anonControls: [], transcript: null },
    canaries: [],
  })
  return attestedDeletionOf(snapshot, sealed) === null ? null : { kind: 'attested_deletion' }
}

/** Project the sealed round once, on its own host clock and per-exchange universe. */
export function rbacDeletionOf(
  envelope: ProofRoundEnvelope,
  probe: RecordedProveExchange,
  oracle: Exclude<DeletionOracle, 'tenancy_canary'>,
): AttestedDeletion | null {
  if (isHttp2xx(probe.status) || sessionUnproven(probe)) return null
  const sealOf = sealedFactReader(envelope)
  const facts = envelope.exchanges.map(ex => {
    const { sentOrder, doneOrder, wireAuthCustody, armIdentity } = sealOf(ex.exchangeId)
    const stateUniverse = envelope.stateUniverses.get(ex.exchangeId)
    return {
      ...kisFactOf({ ...toRbacExchange(ex), sentOrder, doneOrder, wireAuthCustody, armIdentity }),
      ...(stateUniverse !== undefined ? { stateUniverse } : {}),
      ...sessionEvidenceTagsOf(ex),
    }
  })
  return roundDeletionOf(oracle, probe, facts)
}

/** The refused hop's own credential was served a read after it: a `401` on that hop was no dead session. */
const sessionLiveAfter = (
  refused: RecordedProveExchange,
  exchanges: readonly RecordedProveExchange[],
): boolean =>
  refused.credentialFingerprint !== null &&
  exchanges.some(
    e =>
      e.seq > refused.seq &&
      e.actorPersona === refused.actorPersona &&
      e.credentialFingerprint === refused.credentialFingerprint &&
      !isWrite(e) &&
      isHttp2xx(e.status),
  )

/**
 * A path segment that names an object: the operation key's own `:id`, or a digit-bearing token the canonical route
 * normalizer folds (`rep_<hex>`). A letters-only segment (`export`, `get_userReport`) may name a route: never an id.
 */
const isObjectSegment = (segment: string): boolean =>
  segment === ':id' || (isIdSegment(segment) && leadPathTemplateOf(`/${segment}`) === '/:id')

/** The same operation on another object: the keys differ in exactly one path segment, an object id on both sides. */
function isSiblingObjectOperation(a: OperationKey, b: OperationKey): boolean {
  if (
    a.transport !== b.transport ||
    a.method !== b.method ||
    operationKeySuffixOf(a.transport, a.opId) !== operationKeySuffixOf(b.transport, b.opId)
  )
    return false
  const left = a.pathTemplate.split('/')
  const right = b.pathTemplate.split('/')
  if (left.length !== right.length) return false
  const differing = left.flatMap((segment, i) =>
    segment === right[i] ? [] : [[segment, right[i]!] as const],
  )
  return differing.length === 1 && differing[0]!.every(isObjectSegment)
}

/**
 * Some exchange of the round, whoever sent it, was answered `2xx` on the refused hop's operation, on the same object or
 * on another one ({@link isSiblingObjectOperation}: the operation key keeps a prefixed id such as `rep_<hex>` literal).
 */
const operationServed = (
  refused: RecordedProveExchange,
  exchanges: readonly RecordedProveExchange[],
): boolean => {
  const { operationKey, key } = decodedRequestOf(refused)
  return exchanges.some(e => {
    if (!isHttp2xx(e.status) || e.origin !== refused.origin) return false
    const served = decodedRequestOf(e)
    return served.operationKey === operationKey || isSiblingObjectOperation(served.key, key)
  })
}

/**
 * Whether the decisive probe's answer shows the target deciding this actor's access, for a kernel that rejects every
 * non-ok probe under one code (tenancy). A `403`, a hidden object (`404` / `410`, writes included) on an operation the
 * round saw served, and a `401` whose credential is served a later read are decisions. A `404` / `410` on an operation
 * nobody was served is none: the object or the route may simply not exist. Neither is any other `4xx` / `5xx`, nor a
 * login bounce or a hop whose session the broker does not vouch for (the session is gone). Any other `2xx` / `3xx`
 * answer is left to the kernel's own reading of it.
 */
export function accessDecisionOf(
  probe: RecordedProveExchange,
  exchanges: readonly RecordedProveExchange[],
): ProofDecisiveProbe['accessDecision'] {
  if (sessionUnproven(probe) || isLoginBounce(probe)) return 'unobserved'
  const { status } = probe
  const observed =
    (status >= 200 && status < 400) ||
    (HIDDEN_OBJECT_STATUSES.includes(status) && operationServed(probe, exchanges)) ||
    status === HTTP_FORBIDDEN ||
    (status === HTTP_UNAUTHORIZED && sessionLiveAfter(probe, exchanges))
  return observed ? 'observed' : 'unobserved'
}

/**
 * Whether a refused tenant-wide probe (`refusalFactOf`: a wire `401` / `403` or a typed denial) is the target's own
 * denial of this actor: another same-tenant persona's privileged control opened the probe's operation, and the refusal
 * is judgeable (a `401` only when the same credential is served a later read). Never a denial: a refused write whose
 * marker a later 2xx serves, a probe that deleted a counterparty's object, or an operation the round also served this actor. The
 * caller settles an unconfirmed verdict from it.
 */
export function isTenantWideDenial(
  round: TenantWideRefusalRound,
  deletion: AttestedDeletion | null = null,
): boolean {
  const { probe, privControl, exchanges, mutationMarker } = round
  if (
    deletion !== null ||
    sessionUnproven(probe) ||
    !privControl ||
    privControl.credentialFingerprint === null ||
    privControl.actorPersona === probe.actorPersona ||
    privControl.actorTenant !== probe.actorTenant ||
    proveOperationKeyOf(privControl) !== proveOperationKeyOf(probe)
  )
    return false
  const landed =
    isWrite(probe) &&
    mutationMarker !== undefined &&
    exchanges.some(
      e => e.seq > probe.seq && isHttp2xx(e.status) && e.responseBody.includes(mutationMarker),
    )
  const served = exchanges.some(
    e =>
      e.actorPersona === probe.actorPersona &&
      isHttp2xx(e.status) &&
      !isJudgeableDenial(e) &&
      e.pathAndQuery === probe.pathAndQuery &&
      proveOperationKeyOf(e) === proveOperationKeyOf(probe),
  )
  if (landed || served) return false
  if (probe.status === HTTP_UNAUTHORIZED)
    return isServedOk(privControl) && sessionLiveAfter(probe, exchanges)
  return rbacRefusalOf(probe, privControl, 'live').kind === 'denial'
}
