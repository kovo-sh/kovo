/**
 * Prove-host carrier-prefix guard for host-minted boolean pairs (`query_differential`).
 *
 * The mint-time scalar guard only sees `baseValue`; a script can still embed a plain minted handle at the tail of a
 * hardcoded query-DSL prefix inside one request arg. This resolves the decoded enclosing arg (query param, form field,
 * JSON / GraphQL-variable string) that carries the handle — via the shared protocol request decoder — substitutes the
 * pair's base value, and runs the kernel carrier validator on that full baseline carrier value.
 */
import {
  booleanCarrierRejection,
  type BooleanPairStyle,
} from '../../kernel/support/boolean-pair.ts'
import { walkJsonLeaves } from '../../kernel/wire-leaves.ts'
import { decodeProtocolRequest } from '../../protocol/operation-ir.ts'

export interface BooleanCarrierExchange {
  readonly method: string
  readonly rawRequestUrl: string
  readonly rawRequestHeaders: Readonly<Record<string, string>>
  readonly rawRequestBody: string | undefined
}

/** Decoded arg values carrying `handle` (bounded shared leaf walk); null when the walk overflows its caps. */
function carrierValues(ex: BooleanCarrierExchange, handle: string): string[] | null {
  const url = new URL(ex.rawRequestUrl, 'http://carrier.invalid')
  const args = decodeProtocolRequest({
    method: ex.method,
    path: `${url.pathname}${url.search}`,
    headers: ex.rawRequestHeaders,
    ...(ex.rawRequestBody !== undefined ? { body: ex.rawRequestBody } : {}),
  }).args
  const walk = walkJsonLeaves(args, { onOverflow: 'fail' })
  return walk.ok ? walk.leaves.map(l => l.value).filter(v => v.includes(handle)) : null
}

/**
 * `intentional_query_dsl_slot` when any decoded arg carrying `handle` on `ex`, with the handle resolved to the pair's
 * base value, is a query-DSL expression (or, for `numeric`, anything but the bare unquoted literal); `input_over_cap`
 * (fail closed) when the request args overflow the shared leaf-walk caps; else null.
 */
export function booleanPairCarrierRejection(
  ex: BooleanCarrierExchange,
  handle: string,
  baseValue: string,
  style: BooleanPairStyle,
): 'intentional_query_dsl_slot' | 'input_over_cap' | null {
  const carriers = carrierValues(ex, handle)
  if (!carriers) return 'input_over_cap'
  for (const carrier of carriers) {
    const rejected = booleanCarrierRejection(carrier.split(handle).join(baseValue), style)
    if (rejected) return rejected
  }
  return null
}
