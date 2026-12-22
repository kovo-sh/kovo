/**
 * DJ6-S3 (R3-05 P0 cad31cdcf42c / 04b780a33b66, pure / sync / fail-closed): the owner-sent capability veto, extracted
 * verbatim out of `oracles/tenancy-derived-copy.ts` and shared with `secondary_fk_write`. An owner-SENT value (any
 * request plane of a principal_b hop, round or run-wide, never needing a response to serve it) that the prober's
 * probe or readback presents is a capability principal_b chose (clone key, invite code, share token). No keyless
 * prober control exists, so a server enforcing it by design looks like a boundary break: veto (0 FP). An unsealed
 * principal_b request may have sent any value (fail closed). Client framing headers ({@link OwnerSentValue}) are never a
 * capability plane. Exempt: the caller's bound ids / sources / host mints and every principal_b route (path) value.
 */
import { isTransportHeaderKey } from '../fact-graph/predicates.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import {
  principalPlanesOf,
  requestCarriesLiteral,
  type PrincipalRequestPlanes,
} from './principal-planes.ts'
import { isVolatileTransportHeader } from './request-credentials.ts'
import {
  decodeUrlencodedPlane,
  type DecodedPair,
  type UrlencodedPlusReading,
} from './decoded-request-plane.ts'

/** A request the seal reads whole (every plane attributed). */
type SealedPlanes = Extract<PrincipalRequestPlanes, { readonly kind: 'sealed' }>
/** Handle-shaped wire tokens (`>= 6` chars with a digit or a lower->upper step), the legacy handle-veto floor. */
const capToks = (s: string): string[] =>
  s.split(/[^A-Za-z0-9_-]+/).filter(t => t.length >= 6 && (/\d/.test(t) || /[a-z][A-Z]/.test(t)))
/**
 * R3-05 P0 04b780a33b66: one principal_b request value the owner-sent capability veto reads, attributed by plane. A decoded
 * argument and any application header (a credential, a custom `X-*` key) may carry a capability principal_b chose. An RFC
 * 9110 transport / product header (`isTransportHeaderKey`: `User-Agent`, `Accept*`, `Host`, ...), a host-added volatile
 * trace header (`isVolatileTransportHeader`) or a UA-set Client Hints / Fetch Metadata header (`Sec-CH-*`, `Sec-Fetch-*`) is the
 * client's own framing that every principal sends the same way (one operator profile `User-Agent`, one Chromium build): it
 * never carries a capability, and its arm holds no value, so it can never feed the veto. Header-name semantics, never a
 * cross-tenant sender count: `keepsAnchorContext` obliges the prober's direct-read twin to repeat every non-credential
 * anchor header, so a header-carried owner key would always look shared. QA-7D42-B: a decoded argument NAME (a JSON object
 * key, a query key, a multipart field `name`) may carry an owner-chosen key too, but a shared field name is schema: it
 * vetoes only when the prober presents it outside its own decoded argument names ({@link presentsOutsideNames}).
 */
export type OwnerSentValue =
  | { readonly kind: 'argument'; readonly value: string }
  | { readonly kind: 'argument_name'; readonly value: string }
  | { readonly kind: 'application_header'; readonly value: string }
  | { readonly kind: 'client_framing_header'; readonly name: string }
const isClientFramingHeader = (name: string): boolean => {
  const n = name.trim().toLowerCase()
  // Only the UA-set Client Hints / Fetch Metadata families: an app-defined `Sec-*` key or the page-chosen
  // `Sec-WebSocket-Protocol` (a common token carrier) stays an application header and may veto.
  return (
    isTransportHeaderKey(n) ||
    isVolatileTransportHeader(n) ||
    n.startsWith('sec-ch-') ||
    n.startsWith('sec-fetch-')
  )
}
/**
 * The attributed request values of a sealed principal_b hop (`r`, read through {@link principalPlanesOf}): decoded arg
 * values and names plus every multipart plane no decoded arg carries (R3-05 P0 6d8a517d38b4 / 3eecb7ba2b, QA-9D39-A: a
 * GraphQL upload file part stays unread even when its name collides with the `null` upload variable the codec copies into
 * the args), else its raw query and body planes whole. Codec envelopes such as a GraphQL document are schema, not values.
 * QA-CAAB-B: the raw query is read on EVERY hop, decoded or not. A decoded hop's args hold only what its codec reads: a
 * REST decode reads a bare `?<token>` segment as an argument NAME, and a transport whose decode leaves the query out holds
 * none of it, so an owner-chosen share token sent there never reached the veto and a clean-twin clone confirmed. A decoded
 * hop reads the query as its `&`-separated pairs ({@link queryPairs}): each key an argument name, each value and each
 * bare segment (it may be the capability itself) an argument value.
 */
function ownerSentValues(r: SealedPlanes): OwnerSentValue[] {
  const pairs = r.decoded ? queryPairs(r.query) : { names: [], values: [r.query] }
  const args = r.decoded
    ? [...r.decoded.values, ...r.framing, ...pairs.values]
    : [...pairs.values, r.bodyText, r.bodyJson]
  const names = [...(r.decoded?.keys ?? []), ...pairs.names]
  return [
    ...args.map((value): OwnerSentValue => ({ kind: 'argument', value })),
    ...names.map((value): OwnerSentValue => ({ kind: 'argument_name', value })),
    ...r.headers.map(([name, value]): OwnerSentValue =>
      isClientFramingHeader(name)
        ? { kind: 'client_framing_header', name }
        : { kind: 'application_header', value },
    ),
  ]
}
/**
 * The raw query (`r.query`) as its `&`-separated pairs, each read raw and through the shared urlencoded codec under both
 * `+` readings ({@link decodeUrlencodedPlane}): each key an argument name, each value an argument value. A segment with no
 * `=` may be a capability itself (`?Xk3p9q`): a value (fail closed).
 */
function queryPairs(query: string): { names: string[]; values: string[] } {
  const names: string[] = []
  const values: string[] = []
  for (const seg of query.split('&')) {
    if (seg === '') continue
    const eq = seg.indexOf('=')
    const raw: DecodedPair = eq < 0 ? [seg, ''] : [seg.slice(0, eq), seg.slice(eq + 1)]
    const decoded = PLUS_READINGS.flatMap(plus => {
      const r = decodeUrlencodedPlane(seg, plus)
      return r.kind === 'pairs' ? r.pairs : r.segmentPairs
    })
    for (const [k, v] of [raw, ...decoded]) {
      if (eq >= 0) names.push(k)
      values.push(eq < 0 ? k : v)
    }
  }
  return { names, values }
}
const PLUS_READINGS: readonly UrlencodedPlusReading[] = ['form', 'literal']
/** One owner-sent capability token and whether it was sent as a value or only as a decoded argument name. */
type OwnerToken = { readonly plane: 'value' | 'name'; readonly token: string }
function ownerCapabilityTokens(v: OwnerSentValue): OwnerToken[] {
  switch (v.kind) {
    case 'argument':
    case 'application_header':
      return capToks(v.value).map(token => ({ plane: 'value', token }))
    case 'argument_name':
      return capToks(v.value).map(token => ({ plane: 'name', token }))
    case 'client_framing_header':
      return []
    default:
      return assertNeverOwnerSent(v)
  }
}
/**
 * Whether prober request `r` carries `token` anywhere but its own decoded argument names: a decoded arg value, a multipart
 * framing value, a raw query value or bare segment (QA-CAAB-B), the route path, or any header name / value. An unsealed
 * or undecoded request is read whole (fail closed).
 */
function presentsOutsideNames(r: PrincipalRequestPlanes, token: string): boolean {
  if (!requestCarriesLiteral(r, token)) return false
  if (r.kind === 'unsealed' || !r.decoded) return true
  const outside = [...r.decoded.values, ...r.framing, ...queryPairs(r.query).values, r.path]
  return [...outside, ...r.headers.flat()].some(s => s.includes(token))
}
function assertNeverOwnerSent(v: never): never {
  throw new Error(`owner-sent capability: unhandled owner-sent value ${JSON.stringify(v)}`)
}

/** One principal_b hop the veto reads: its exchange id and its sealed fact (`undefined`: unsealed, fail closed). */
export type OwnerHop = readonly [{ readonly exchangeId: string }, FactExchange | undefined]
/** The veto's hit: an unsealed principal_b request, or the principal_b hop whose sent capability the prober presented. */
export type OwnerSentCapabilityHit =
  | { readonly kind: 'unsealed'; readonly exchangeId: string }
  | { readonly kind: 'presented'; readonly exchangeId: string }

/**
 * The first principal_b hop whose sent capability token (outside `exemptValues` and every principal_b route path) any
 * `presented` prober request carries, or an unsealed principal_b hop; `null` when no owner-sent capability reached them.
 */
export function findOwnerSentCapability(
  ownerHops: readonly OwnerHop[],
  exemptValues: readonly string[],
  presented: readonly FactExchange[],
): OwnerSentCapabilityHit | null {
  const exempt = new Set(
    exemptValues
      .concat(ownerHops.map(([, f]) => f?.pathAndQuery.split(/[?#]/, 1)[0] ?? ''))
      .flatMap(capToks),
  )
  const prober = presented.map(p => principalPlanesOf(p).request)
  for (const [x, f] of ownerHops) {
    const req = f ? principalPlanesOf(f).request : null
    if (!req || req.kind === 'unsealed') return { kind: 'unsealed', exchangeId: x.exchangeId }
    const sent = ownerSentValues(req)
      .flatMap(ownerCapabilityTokens)
      .filter(t => !exempt.has(t.token))
    const presents = (p: PrincipalRequestPlanes, t: OwnerToken): boolean =>
      t.plane === 'value' ? requestCarriesLiteral(p, t.token) : presentsOutsideNames(p, t.token)
    if (sent.some(t => prober.some(p => presents(p, t))))
      return { kind: 'presented', exchangeId: x.exchangeId }
  }
  return null
}
