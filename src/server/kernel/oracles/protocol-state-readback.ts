/** Pure protocol-decoded readback views shared by the `protocol-state` oracles (sync, zero-I/O, fail-closed). */
import { extractNextActionFlightData } from '../../core/http/next-flight.ts'
import { decodeProtocolResponse } from '../../protocol/operation-ir.ts'
import * as H from './protocol-state-helpers.ts'
import { decodeOp as decodeArm } from './protocol-state-mass-premise.ts'

/** Readback arm + wire headers / raw body for the host codec (tRPC, GraphQL, Flight). */
export interface ProtocolReadArm extends H.ProtocolExchange {
  readonly requestHeaders?: Readonly<Record<string, string>>
  readonly responseHeaders?: Readonly<Record<string, string>>
  readonly responseBody?: string
}
export type ReadArm = ProtocolReadArm | null | undefined

/** Same-operation identity + decoded data payload. */
export interface ReadView {
  readonly key: string
  readonly payload: unknown
}

/** R3-05: decodes only `%XX` escapes of RFC 3986 unreserved chars (equal in every decoder); `+` stays raw (never `%20`). */
function foldUnreserved(s: string): string {
  let out = ''
  for (let i = 0; i < s.length; i++) {
    const hex = s[i] === '%' ? s.slice(i + 1, i + 3) : ''
    const ch = hex.length === 2 ? String.fromCharCode(Number(`0x${hex}`)) : ''
    const alnum = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9')
    if (ch && (alnum || '-._~'.includes(ch))) {
      out += ch
      i += 2
    } else out += s[i]
  }
  return out
}

/** Canonical raw query of a request target: pairs stably sorted by key (duplicates and their order kept), `''` if none. */
function canonicalQuery(pathAndQuery: string): string {
  const q = pathAndQuery.indexOf('?')
  if (q < 0) return ''
  const pairs = pathAndQuery
    .slice(q + 1)
    .split('&')
    .map(foldUnreserved)
  const key = (p: string) => p.split('=', 1)[0]!
  return pairs.sort((a, b) => (key(a) < key(b) ? -1 : key(a) > key(b) ? 1 : 0)).join('&')
}

/** R3-05: codec sentinels for an undecoded body (unparsed / ambiguous GraphQL, over-bound, malformed frame): no identity. */
const isOpaqueOp = (opId: string): boolean =>
  opId === 'gql:truncated' ||
  opId === 'oversized_body' ||
  opId === 'engineio:malformed' ||
  opId === 'engineio:oversized'

/** BH51: a control ran the probe's own operation: same target and canonical query, same decoded non-batch opId. */
export function sameOperation(a: ProtocolReadArm, b: ProtocolReadArm): boolean {
  const [x, y, da, db] = [H.targetOf(a), H.targetOf(b), decodeArm(a), decodeArm(b)]
  if (!x || !y || !H.sameTarget(x, y) || da.isBatch || db.isBatch || !da.operationKey) return false
  if (isOpaqueOp(da.opId) || isOpaqueOp(db.opId)) return false
  return (
    da.operationKey === db.operationKey &&
    canonicalQuery(a.pathAndQuery) === canonicalQuery(b.pathAndQuery)
  )
}

/**
 * Read view: REST GET (keyed by path plus canonical query, so every readback reads the same object; JSON or Flight row)
 * or non-batch tRPC / GraphQL `query` `dataPayload` (keyed by operation plus canonical args).
 */
function readView(ex: ProtocolReadArm, t: H.Target): ReadView | null {
  const d = decodeArm(ex)
  if (!d.isReadOperation || d.isBatch) return null
  if (d.transport === 'rest') {
    if (!H.isGet(t)) return null
    const flight =
      ex.responseJson === undefined
        ? extractNextActionFlightData(ex.responseHeaders, ex.responseBody, t.origin)
        : undefined
    const key = `rest\u0001${t.origin}\u0001${t.path}\u0001${canonicalQuery(ex.pathAndQuery)}`
    return { key, payload: ex.responseJson ?? flight }
  }
  if (d.transport !== 'graphql' && d.transport !== 'trpc') return null
  const res = decodeProtocolResponse(d, {
    status: ex.status ?? 0,
    headers: ex.responseHeaders ?? {},
    ...(ex.responseBody !== undefined ? { body: ex.responseBody } : {}),
    ...(ex.responseJson !== undefined ? { json: ex.responseJson } : {}),
  })
  const key = `${d.transport}\u0001${t.origin}\u0001${d.operationKey}\u0001${H.canonicalJson(d.args)}`
  return { key, payload: res.outcome === 'ok' ? res.dataPayload : undefined }
}

/** Same-operation, same-origin readback group views (`null` otherwise). */
export function readGroup(
  arms: readonly ProtocolReadArm[],
  targets: readonly H.Target[],
  origin: string,
): ReadView[] | null {
  const views = arms.map((a, i) =>
    targets[i]!.origin === origin ? readView(a, targets[i]!) : null,
  )
  if (views.some(v => !v || v.key !== views[0]!.key)) return null
  return views as ReadView[]
}

/**
 * The decoded data payload one readback arm exposes to the oracles (the coordinate space every read path param is
 * resolved in: REST JSON body, GraphQL `data`, tRPC `result.data`); `undefined` when it is not a decodable read.
 */
export function readbackPayloadOf(ex: ReadArm): unknown {
  const t = H.targetOf(ex)
  return ex && t ? readView(ex, t)?.payload : undefined
}
