/**
 * Prove-host carrier-prefix guard for host-minted boolean pairs (`query_differential`).
 *
 * The mint-time scalar guard only sees `baseValue`; a script can still embed a plain minted handle at the tail of a
 * hardcoded query-DSL prefix inside one request arg. This resolves the decoded enclosing arg (query param, form field,
 * JSON / GraphQL-variable string) that carries the handle — via the shared protocol request decoder — substitutes the
 * pair's base value, and runs the kernel carrier validator on that baseline carrier value. A carrier string holding a JSON
 * object / array (JSON-in-string filter values, nested to any depth) is unwrapped first, so the validator sees the
 * concrete literals the server evaluates rather than the `{}` / `[]` serialization around them.
 */
import {
  booleanCarrierRejection,
  type BooleanPairStyle,
} from '../../kernel/support/boolean-pair.ts'
import { MAX_WIRE_LEAVES, walkJsonLeaves } from '../../kernel/wire-leaves.ts'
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

/** The parsed JSON object / array a carrier string holds, else `undefined` (the string is one opaque scalar). */
function jsonContainerOf(value: string): object | undefined {
  const t = value.trim()
  if (!t.startsWith('{') && !t.startsWith('[')) return undefined
  try {
    const parsed = JSON.parse(t) as unknown
    return parsed !== null && typeof parsed === 'object' ? parsed : undefined
  } catch {
    return undefined // not JSON: the carrier is an opaque scalar leaf
  }
}

/**
 * Concrete scalar leaves of one carrier: JSON-in-string objects / arrays unwrapped recursively (each nested string is
 * strictly shorter than its parent, so the unwrap terminates). Bounded by the shared wire leaf ceiling across every
 * nesting level and by the per-parse leaf-walk caps; null over cap (fail closed).
 */
function concreteLeaves(carrier: string): string[] | null {
  const out: string[] = []
  const pending = [carrier]
  for (let visited = 0; pending.length > 0; visited++) {
    if (visited >= MAX_WIRE_LEAVES) return null
    const value = pending.pop()!
    const container = jsonContainerOf(value)
    if (container === undefined) {
      out.push(value)
      continue
    }
    const walk = walkJsonLeaves(container, { onOverflow: 'fail' })
    if (!walk.ok) return null
    pending.push(...walk.leaves.map(l => l.value))
  }
  return out
}

/**
 * `intentional_query_dsl_slot` when any decoded arg carrying `handle` on `ex`, with the handle resolved to the pair's
 * base value, has a concrete leaf that is a query-DSL expression (or, for `numeric`, anything but the bare unquoted
 * literal), or places the base value in no concrete leaf (a JSON key); `input_over_cap` (fail closed) when the request
 * args or a carrier's JSON-in-string unwrap overflow the shared leaf-walk caps; else null.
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
    const leaves = concreteLeaves(carrier.split(handle).join(baseValue))
    if (!leaves) return 'input_over_cap'
    if (!leaves.some(leaf => leaf.includes(baseValue))) return 'intentional_query_dsl_slot'
    for (const leaf of leaves) {
      const rejected = booleanCarrierRejection(leaf, style)
      if (rejected) return rejected
    }
  }
  return null
}
