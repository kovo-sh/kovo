/**
 * c60-836a8d3c6d: wire attestation that a recorded `POST` carrying a GraphQL query document was EXECUTED by a GraphQL
 * endpoint as that query. The Operation IR stamp decodes the request body shape only, so a REST `POST /api/items`
 * whose JSON body (or `?query=`) happens to carry a `query { ... }` string stamps `transport: 'graphql'`,
 * `isReadOperation: true` while the server ran a real write. The protocol is attested by the recorded response
 * instead: a GraphQL response envelope (GraphQL spec §7.1: top-level keys only `data` / `errors` / `extensions`) whose
 * `data` object carries exactly the selected operation's root response keys, per batch slot in order. Fails closed
 * (not attested): an unrecorded, unparseable, duplicate-keyed or truncated response, `data` missing / `null`, a
 * missing or extra root key, a persisted / truncated / non-query slot, or a batch arity mismatch.
 */
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import type { HostExchangeFact } from '../../host-fact-log.ts'
import { inspectGraphqlRequestSlots, type GraphqlSlotInfo } from '../../protocol/operation-ir.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'

const ENVELOPE_KEYS: ReadonlySet<string> = new Set(['data', 'errors', 'extensions'])

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)

function slotAttested(slot: GraphqlSlotInfo, result: unknown): boolean {
  if (slot.truncated || slot.type !== 'query' || slot.rootSelections.length === 0) return false
  if (!isRecord(result) || !Object.keys(result).every(k => ENVELOPE_KEYS.has(k))) return false
  const data = result.data
  if (!isRecord(data)) return false
  const want = new Set(slot.rootSelections.map(s => s.responseKey))
  const got = Object.keys(data)
  return got.length === want.size && got.every(k => want.has(k))
}

/** True iff the fact's recorded response attests GraphQL execution of every query slot of its request. */
export function isWireAttestedGraphqlRead(
  fact: Pick<
    HostExchangeFact,
    'origin' | 'method' | 'pathAndQuery' | 'requestHeaders' | 'rawRequestBody' | 'rawResponseBody'
  >,
): boolean {
  // systemic-7f3a7c1298: an unrecorded request header plane never attests a GraphQL read.
  if (fact.rawResponseBody === null || fact.requestHeaders === null) return false
  const slots = inspectGraphqlRequestSlots({
    origin: fact.origin,
    method: fact.method,
    path: fact.pathAndQuery,
    headers: fact.requestHeaders,
    ...(fact.rawRequestBody !== null ? { body: fact.rawRequestBody } : {}),
  })
  if (!slots || slots.length === 0) return false
  const wire = parseWireJsonText(fact.rawResponseBody)
  if (wire.kind !== 'unique') return false
  const results = Array.isArray(wire.value) ? wire.value : [wire.value]
  if (results.length !== slots.length) return false
  return slots.every((slot, i) => slotAttested(slot, results[i]))
}

/** {@link isWireAttestedGraphqlRead} over a round's own recorded exchange. */
export const isAttestedGraphqlReadExchange = (ex: RecordedProveExchange): boolean =>
  isWireAttestedGraphqlRead({
    origin: ex.origin,
    method: ex.method,
    pathAndQuery: ex.pathAndQuery,
    requestHeaders: ex.requestHeaders,
    rawRequestBody: ex.requestBody ?? null,
    rawResponseBody: ex.responseBody,
  })
