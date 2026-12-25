/**
 * Gen10-W2 host leg of the read-premise denial (`layer: verify`): a `2xx` GraphQL / tRPC response whose complete raw
 * body is a clean typed `forbidden` envelope (every error a structured denial code, `data` strictly `null` / absent).
 * The host mints a premise on it only through the kernel's own sealed predicate (`isTypedEnvelopeForbidden`), which the
 * kernel re-checks over the sealed fact; the host adds the custody preconditions it alone can see on a ledger record.
 * That predicate owns the status (the `protocol/wire-outcome.ts` fold) and the repeated-key refusal; neither is re-read
 * here.
 */
import type { RecordedRequestExchange } from '../../core/ports/recorded-exchange.ts'
import { isTypedEnvelopeForbidden } from '../../kernel/support/typed-envelope-denial.ts'
import type { DecodedRequest } from '../../protocol/operation-ir.ts'
import { carriesBrokerCutMark } from '../../core/http/stream-horizon.ts'

/**
 * True only for a `2xx` exchange with a raw string body (never pre-parsed `responseJson`), no broker cut mark, no
 * repeated JSON key, and a single non-batch GraphQL / tRPC operation the kernel fold reads as an envelope `forbidden`.
 */
export function isWireTypedEnvelopeDenial(
  ex: Pick<RecordedRequestExchange, 'status' | 'responseHeaders'> & {
    readonly responseBody?: string | null
  },
  decodedRequest: DecodedRequest,
): boolean {
  const body = ex.responseBody
  return (
    typeof body === 'string' &&
    !carriesBrokerCutMark(ex.responseHeaders) &&
    isTypedEnvelopeForbidden(ex.status, body, decodedRequest)
  )
}
