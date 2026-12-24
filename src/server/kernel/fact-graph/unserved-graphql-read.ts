/**
 * FL-GQL-NULL-READ (R3-05): the ONE kernel reading of a GraphQL `query` that served no record. Pure: zero I/O, zero
 * clock, zero randomness; it reads only sealed fact planes (the raw wire request, the sealed wire response text).
 *
 * A REST read the target refused (`404`) is a clean wire refusal that redeemed nothing; the GraphQL spelling of the
 * same answer is `200 {"data":{"workspace":null}}` (GraphQL spec §6.4.4: a nullable root field that resolved nothing),
 * which every served-record reading counts as served. This predicate names that answer exactly, CREDIT polarity: when
 * in doubt it is false, so the caller's veto stands.
 */
import { inspectGraphqlRequestSlots } from '../../protocol/operation-ir.ts'
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import { sealFactCustodyView } from '../evidence-view/custody-view.ts'
import type { FactExchange } from './types.ts'

/** Response headers that hand over a session, a credential or a navigation: never an unserved read. */
const BANNED_RESPONSE_HEADERS: ReadonlySet<string> = new Set([
  'set-cookie',
  'authorization',
  'location',
  'refresh',
])

const isPlainRecord = (v: unknown): v is Record<string, unknown> =>
  v !== null && typeof v === 'object' && !Array.isArray(v)

/**
 * A wire-attested GraphQL `query` that served no record. The raw wire request decodes as ONE inline, non-persisted,
 * untruncated `query` slot (never a mutation / subscription, a persisted or hash-carrying document, an unselected
 * multi-operation document or a batch); the answer is a whole `200` whose every sealed JSON reading is exactly
 * `{"data":{...}}` holding precisely that slot's root response keys, each `null` (no `errors` / `extensions` member to
 * carry a handle); and no response header hands over a cookie, credential or redirect. Anything else (a pre-parsed
 * request, a cut / pre-parsed-only body, a non-null or missing / extra root, a banned header) is not one.
 */
export function isUnservedGraphqlRead(f: FactExchange): boolean {
  if (f.transport !== 'graphql' || f.isReadOperation !== true || f.isBatch) return false
  if (f.status !== 200) return false
  if (Object.keys(f.responseHeaders).some(k => BANNED_RESPONSE_HEADERS.has(k.trim().toLowerCase())))
    return false
  // The whole sealed wire bodies only: a request or response kept pre-parsed (its fold alone), cut or unobservable is
  // not one (a pre-parsed request record may differ from what the wire carried).
  const view = sealFactCustodyView([f])
  const request = view?.requestPayload(f)
  const payload = view?.responsePayload(f)
  if (request?.kind !== 'wire' || payload?.kind !== 'wire') return false
  const slots = inspectGraphqlRequestSlots({
    origin: f.origin,
    method: f.method,
    path: f.pathAndQuery,
    headers: f.requestHeaders,
    body: request.text,
  })
  const slot = slots?.length === 1 ? slots[0]! : null
  if (!slot || slot.truncated || slot.type !== 'query' || slot.persistedHash !== null) return false
  const want = new Set(slot.rootSelections.map(s => s.responseKey))
  if (want.size === 0) return false
  // Parsed with no repeated key (a malformed or key-repeating body is not one); the builder's fold must read the same.
  const wire = parseWireJsonText(payload.text)
  if (wire.kind !== 'unique') return false
  return [wire.value, f.responseJson].every(r => {
    if (!isPlainRecord(r) || Object.keys(r).length !== 1 || !isPlainRecord(r.data)) return false
    const roots = Object.entries(r.data)
    return roots.length === want.size && roots.every(([k, v]) => want.has(k) && v === null)
  })
}
