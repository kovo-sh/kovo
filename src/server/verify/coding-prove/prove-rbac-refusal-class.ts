/**
 * The RBAC settlements' shared refusal classifier (`layer: verify`, selection only): which non-2xx answer the host may
 * settle as the target's denial (`probe_not_ok_or_empty_data`, an `enforced_control` coverage outcome) BEFORE any
 * kernel round. Only a judgeable authz denial behind a privileged control that opened the operation retires the
 * obligation; any other refusal (a `5xx`, a `429`, a `422`, a revoked-session `401`, or a refusal after a failed
 * privileged control) is not a verified denial and keeps the obligation `open` (`intra_tenant_rbac_rejected`).
 */
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import type { RejectReasonCode } from '../../core/ports/reject-reason-codes.ts'
import { isTypedEnvelopeForbidden } from '../../kernel/support/typed-envelope-denial.ts'
import {
  foldTranscriptEntryOutcome,
  outcomeIsNotFound,
} from '../../kernel/support/typed-outcome.ts'
import { decodeProtocolRequest } from '../../protocol/operation-ir.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { isHttp2xx } from './prove-request-targets.ts'

const HTTP_FORBIDDEN = 403
/** The two method-rewriting statuses the kernel reads as a login bounce. */
const LOGIN_BOUNCE_STATUSES: readonly number[] = [302, 303]

/** The settled denial code (`enforced_control`) and the non-denial refusal code (`open`). */
export const RBAC_PROBE_DENIED = 'probe_not_ok_or_empty_data' satisfies RejectReasonCode
export const RBAC_PROBE_NOT_DENIAL = 'intra_tenant_rbac_rejected' satisfies RejectReasonCode

const isWrite = (ex: RecordedProveExchange): boolean => !isReplaySafeReadMethod(ex.method)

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
 * kernel still demands the owner-live bracket and session parity behind every class but the `403`.
 */
export function isJudgeableDenial(ex: RecordedProveExchange): boolean {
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
 * additionally rejects a login bounce: the hop rode a dead session) AND the privileged control opened the operation.
 */
export function rbacRefusalOf(
  refused: RecordedProveExchange,
  privControl: Pick<RecordedProveExchange, 'status'>,
  session: 'any' | 'live',
): RbacRefusal {
  const denial =
    isHttp2xx(privControl.status) &&
    isJudgeableDenial(refused) &&
    (session === 'any' || !isLoginBounce(refused))
  return denial
    ? { kind: 'denial', code: RBAC_PROBE_DENIED }
    : { kind: 'not_denial', code: RBAC_PROBE_NOT_DENIAL }
}
