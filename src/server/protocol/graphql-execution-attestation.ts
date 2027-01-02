/**
 * c60-836a8d3c6d: wire attestation that a GraphQL endpoint EXECUTED a request. The Operation IR stamp decodes the request
 * shape only, so a REST `POST /api/items` whose JSON body (or `?query=`) happens to carry a `query { ... }` string stamps
 * `transport: 'graphql'`, `isReadOperation: true` while the server ran a real write. The protocol is attested by the
 * response instead: a GraphQL response envelope (GraphQL spec §7.1: top-level keys only `data` / `errors` / `extensions`)
 * whose `data` object carries exactly the selected operation's root response keys (its `__typename`, when the document asks
 * for nothing else), per batch slot in order. Fails closed
 * (not attested): an unparseable, duplicate-keyed or truncated response, `data` missing / `null`, a missing or extra root
 * key, a persisted / truncated slot, or a batch arity mismatch.
 */
import { parseWireJsonText } from '../core/json/wire-json.ts'
import { inspectGraphqlRequestSlots, type GraphqlSlotInfo } from './operation-ir.ts'
import type { ProtocolRequestInput } from './operation-types.ts'
import { isRecord } from './wire-error.ts'

const ENVELOPE_KEYS: ReadonlySet<string> = new Set(['data', 'errors', 'extensions'])

function slotExecuted(slot: GraphqlSlotInfo, result: unknown): boolean {
  if (slot.truncated || slot.type === 'persisted') return false
  if (!isRecord(result) || !Object.keys(result).every(k => ENVELOPE_KEYS.has(k))) return false
  const data = result.data
  if (!isRecord(data)) return false
  const got = Object.keys(data)
  // The codec lists no `__typename` among the root fields: a document of it alone (`{ __typename }`) has none.
  if (slot.rootSelections.length === 0) return got.length === 1 && typeof data['__typename'] === 'string'
  const want = new Set(slot.rootSelections.map(s => s.responseKey))
  return got.length === want.size && got.every(k => want.has(k))
}

/** The operations the whole response `body` attests as executed, one per batch slot (`null`: not attested). */
export function attestedGraphqlExecution(
  request: ProtocolRequestInput,
  body: string,
): readonly GraphqlSlotInfo[] | null {
  const slots = inspectGraphqlRequestSlots(request)
  if (!slots || slots.length === 0) return null
  const wire = parseWireJsonText(body)
  if (wire.kind !== 'unique') return null
  const results: readonly unknown[] = Array.isArray(wire.value) ? wire.value : [wire.value]
  if (results.length !== slots.length) return null
  return slots.every((slot, i) => slotExecuted(slot, results[i])) ? slots : null
}
