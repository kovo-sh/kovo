/**
 * DJ6-S3 (R3-05 P0 cad31cdcf42c / 04b780a33b66, pure / sync / fail-closed): the owner-sent capability veto, extracted
 * verbatim out of `oracles/tenancy-derived-copy.ts` and shared with `secondary_fk_write`. An owner-SENT value (any
 * request plane of a principal_b hop, round or run-wide, never needing a response to serve it) that the prober's
 * probe or readback presents is a capability principal_b chose (clone key, invite code, share token). No keyless
 * prober control exists, so a server enforcing it by design looks like a boundary break: veto (0 FP). An unsealed
 * principal_b request may have sent any value (fail closed). Client framing headers ({@link OwnerSentValue}) are never a
 * capability plane. Exempt: the caller's bound ids / sources / host mints and every principal_b route (path) value.
 */
import { headerCI } from '../../core/http/header-read.ts'
import {
  decodeMultipartEnvelope,
  extractSelectorPlanes,
  type MultipartPart,
} from '../../protocol/operation-ir.ts'
import { isTransportHeaderKey } from '../fact-graph/predicates.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import { safeSerialize } from '../fact-graph/oracle-fact-adapter.ts'
import { isVolatileTransportHeader } from './request-credentials.ts'
import {
  requestContainsLiteral,
  sealedRequestOf,
  type SealedRequest,
} from './tenancy-visibility-helpers.ts'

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
 * R3-05 P0 6d8a517d38b4: the selector args of a decoded `multipart/*` body are its part bodies only, yet every part header
 * value (a file part's `filename` / `filename*`, a part `Content-Type` parameter), the preamble and the epilogue are planes
 * principal_b chose too. QA-7D42-B: a `Content-Disposition` field `name` is an argument name only when the decoded args
 * read it as one (an own top-level arg key, as a REST form field decodes); R3-05 P0 3eecb7ba2b: any other part name (a
 * GraphQL multipart file part, whose args are the operation variables only) is a framing value, and so is the body of
 * such an unread RFC 7578 file part (a `filename` part: uploaded content principal_b chose that no decoded arg carries).
 * A body that is not one framed envelope keeps its raw text whole (fail closed).
 */
function multipartFramingValues(f: FactExchange, req: SealedRequest): string[] {
  const ct = headerCI(f.requestHeaders, 'content-type')
  if (!(ct.split(';', 1)[0] ?? '').trim().toLowerCase().startsWith('multipart/')) return []
  const env = decodeMultipartEnvelope(ct, req.text ?? undefined)
  const unread = (p: MultipartPart): string[] =>
    p.name !== null && Object.hasOwn(f.args, p.name)
      ? []
      : [...(p.name === null ? [] : [p.name]), ...(p.filename === undefined ? [] : [p.rawBody])]
  return env === null
    ? [req.text ?? '']
    : [env.preamble, ...env.parts.flatMap(p => [...p.headerValues, ...unread(p)]), env.epilogue]
}
/**
 * The attributed request values of a sealed principal_b hop `f`: decoded arg values and names plus every multipart framing
 * plane, else its raw query and body planes whole.
 */
function ownerSentValues(f: FactExchange, req: SealedRequest): OwnerSentValue[] {
  // Codec envelopes such as a GraphQL document are schema, not values.
  const query = f.pathAndQuery.split('#', 1)[0]!.split('?').slice(1).join('?')
  const decoded = extractSelectorPlanes(f.args, f.decodeSucceeded)
  const args = decoded
    ? [...decoded.values, ...multipartFramingValues(f, req)]
    : [query, req.text ?? '', req.json === undefined ? '' : safeSerialize(req.json)]
  return [
    ...args.map((value): OwnerSentValue => ({ kind: 'argument', value })),
    ...(decoded?.keys ?? []).map((value): OwnerSentValue => ({ kind: 'argument_name', value })),
    ...Object.entries(f.requestHeaders).map(([name, value]): OwnerSentValue =>
      isClientFramingHeader(name)
        ? { kind: 'client_framing_header', name }
        : { kind: 'application_header', value },
    ),
  ]
}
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
 * Whether prober request `p` carries `token` anywhere but its own decoded argument names: a decoded arg value, a multipart
 * framing value, the route path, or any header name / value. An unsealed or undecoded request is read whole (fail closed).
 */
function presentsOutsideNames(p: FactExchange, token: string): boolean {
  if (!requestContainsLiteral(p, token)) return false
  const req = sealedRequestOf(p),
    decoded = extractSelectorPlanes(p.args, p.decodeSucceeded)
  if (!req || !decoded) return true
  return [
    ...decoded.values,
    ...multipartFramingValues(p, req),
    p.pathAndQuery.split(/[?#]/, 1)[0] ?? '',
    ...Object.entries(p.requestHeaders).flat(),
  ].some(s => s.includes(token))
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
  for (const [x, f] of ownerHops) {
    const req = f ? sealedRequestOf(f) : null
    if (!f || !req) return { kind: 'unsealed', exchangeId: x.exchangeId }
    const sent = ownerSentValues(f, req)
      .flatMap(ownerCapabilityTokens)
      .filter(t => !exempt.has(t.token))
    const presents = (p: FactExchange, t: OwnerToken): boolean =>
      t.plane === 'value' ? requestContainsLiteral(p, t.token) : presentsOutsideNames(p, t.token)
    if (sent.some(t => presented.some(p => presents(p, t))))
      return { kind: 'presented', exchangeId: x.exchangeId }
  }
  return null
}
