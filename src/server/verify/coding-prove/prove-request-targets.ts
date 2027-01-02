/**
 * The values a recorded prove exchange's request targets (`layer: verify`): path segments, query values, JSON string
 * leaves, and the shared protocol decoder's argument values (tRPC `?input={"json":{...}}`, GraphQL inline literals
 * such as `item(id: "...")` and variables, REST / Server Action args), plus the attested actor predicates. Pure reads of
 * the host-recorded exchanges; the kernel still judges every binding these targets feed.
 */
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import {
  declarableQueryOf,
  dispatchQueryOf,
  effectiveMethodOf,
} from '../../core/http/request-dispatch-identity.ts'
import {
  decodeProtocolRequest,
  decodeRequestArgsMeta,
  extractSelectorValues,
  type ProtocolRequestInput,
} from '../../protocol/operation-ir.ts'
import { splitOperationSuffix } from '../../protocol/operation-key.ts'
import { requestPayloadOf } from '../../protocol/wire-payload.ts'
import { isNamedTenant, walkJsonBfs } from '../inline/live-tenancy-baseline-helpers.ts'
import { toAuthenticatedPersona } from './persona-aliases.ts'
import { requestBodyViewOf, requestJsonOf } from './prove-csrf-request-view.ts'
import { queryPairsOfPathAndQuery, wireRequestBodyOf } from './prove-exchange-views.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { tryParseJson } from './prove-handle-subst.ts'
import type { RuntimeResponseHeaderCustody } from '../../core/ports/kovo-scan-runtime-http.ts'
import { headerCI, type HeaderBag } from '../../core/http/header-read.ts'

/** The recorded request fields the shared protocol decoder reads (no response, actor or custody fields). */
export type DecodableRequest = Pick<
  RecordedProveExchange,
  'origin' | 'method' | 'path' | 'query' | 'requestHeaders' | 'requestBody' | 'requestJson'
>

const protocolRequestOf = (ex: DecodableRequest): ProtocolRequestInput => ({
  origin: ex.origin,
  method: ex.method,
  path: ex.path,
  query: ex.query,
  headers: ex.requestHeaders,
  body: wireRequestBodyOf(ex),
})

/** The shared protocol decoder's view of a recorded exchange (`next-action` / GraphQL / tRPC / REST). */
export const decodedRequestOf = (ex: DecodableRequest) =>
  decodeProtocolRequest(protocolRequestOf(ex))

/** The shared protocol decoder's read / write class of a recorded request (REST: the replay-safe method rule). */
export const isReadOperationRequest = (ex: DecodableRequest): boolean =>
  decodedRequestOf(ex).isReadOperation

/**
 * A protocol read carried over a non-replay-safe HTTP method (a `POST /graphql` `query`): the decoder, not the method,
 * makes it a read round.
 */
export const isProtocolReadOverWriteMethod = (ex: DecodableRequest): boolean =>
  !isReplaySafeReadMethod(ex.method) && isReadOperationRequest(ex)

/** The protocol operation a recorded exchange decodes to (`gql:query:x`), `null` for a plain REST request. */
export const protocolOpOf = (ex: DecodableRequest): string | null =>
  splitOperationSuffix(decodedRequestOf(ex).operationKey).opId || null

/** The request facts the hop tap keys an operation by beyond its route (`request-dispatch-identity.ts`). */
export type DispatchRequest = Pick<
  RecordedProveExchange,
  'origin' | 'method' | 'pathAndQuery' | 'rawRequestUrl' | 'requestHeaders'
> & { readonly requestBody?: string | null | undefined }

/**
 * The effective method (the sent `POST`'s override verb) and dispatch query of a recorded exchange, exactly as the hop
 * tap keys the same sent request. A dispatch pair the host's egress substitution rewrote (script and sent queries
 * disagree) is dropped (`''`), as the hop tap drops one carrying a round mint: a handle or plaintext never leaves.
 */
export function dispatchIdentityOf(ex: DispatchRequest): { method: string; dispatch: string } {
  // Appended, not resolved: as a relative reference, a leading `//` would name another host (or throw).
  const url = new URL(`${ex.origin}${ex.pathAndQuery}`)
  const body = ex.requestBody ?? null
  const method = effectiveMethodOf({
    method: ex.method,
    url: url.href,
    headers: ex.requestHeaders,
    body,
  })
  const sent = dispatchQueryOf(method, url)
  let script: string
  try {
    script = dispatchQueryOf(method, new URL(ex.rawRequestUrl, ex.origin))
  } catch {
    script = ''
  }
  return { method, dispatch: sent === script ? sent : '' }
}

/**
 * The pairs a recorded exchange sent that name its operation once declared (`declarableQueryOf`; `''`: none), under its
 * effective `method`. Only a pair the script itself spelled is kept: one the host's egress substitution wrote never leaves.
 */
function sentDeclarableQueryOf(method: string, ex: DispatchRequest): string {
  const script = URL.parse(ex.rawRequestUrl, ex.origin)
  if (script === null) return ''
  const pairsOf = (url: URL) => declarableQueryOf(method, url).slice(1).split('&').filter(Boolean)
  const spelled = new Set(pairsOf(script))
  const kept = pairsOf(new URL(`${ex.origin}${ex.pathAndQuery}`)).filter(pair => spelled.has(pair))
  return kept.length === 0 ? '' : `?${kept.join('&')}`
}

/** {@link dispatchIdentityOf}, its `dispatch` falling back to the declarable pairs when the request has no dispatch query. */
export function variantIdentityOf(ex: DispatchRequest): { method: string; dispatch: string } {
  const { method, dispatch } = dispatchIdentityOf(ex)
  return { method, dispatch: dispatch || sentDeclarableQueryOf(method, ex) }
}

/** URI-decoded path segments (a malformed escape keeps its raw segment). */
export const pathSegmentsOf = (path: string): string[] =>
  path.split('/').flatMap(s => {
    try {
      return [decodeURIComponent(s)]
    } catch {
      return [s]
    }
  })

/** The values the host read off a request: all of them, or (`clipped`) only those `seen`, with others possibly unread. */
type RequestValuesReading =
  | { readonly kind: 'complete'; readonly targets: readonly string[] }
  | { readonly kind: 'clipped'; readonly seen: readonly string[] }

/** String leaves of the request body: JSON, else form / multipart named fields (a repeated field keeps every value). */
function bodyStringReading(ex: RecordedProveExchange): RequestValuesReading {
  const json = requestJsonOf(ex) ?? tryParseJson(ex.requestBody)
  if (typeof json === 'string') return { kind: 'complete', targets: [json] }
  if (!json || typeof json !== 'object') return { kind: 'complete', targets: [] }
  const leaves: string[] = []
  const walk = walkJsonBfs(json, node => {
    for (const value of Object.values(node)) if (typeof value === 'string') leaves.push(value)
  })
  return walk.kind === 'complete'
    ? { kind: 'complete', targets: leaves }
    : { kind: 'clipped', seen: leaves }
}

/** The request body's string leaves; a clipped walk yields none (never a partial target set). */
export function requestStringLeaves(ex: RecordedProveExchange): string[] {
  const reading = bodyStringReading(ex)
  return reading.kind === 'complete' ? [...reading.targets] : []
}

/**
 * The decoder's argument values (protocol envelopes unwrapped, GraphQL inline literals included). `null`: the decoder
 * cannot fully attribute the request (`decodeSucceeded: false`), or its args overflow the decoder's selector ceiling.
 */
function decodedArgTargets(ex: RecordedProveExchange): readonly string[] | null {
  const req = protocolRequestOf(ex)
  const meta = decodeRequestArgsMeta(req, decodeProtocolRequest(req))
  return extractSelectorValues(meta.args, meta.decodeSucceeded)
}

/**
 * The body values of a request whose arguments the decoder refused. A plain REST body holds its values as sent, so an
 * absent body, a form (each value of a repeated field is a body string leaf) and a JSON document without a repeated key
 * are still read whole. A protocol envelope, an encoded or an opaque body may hide any value.
 */
function undecodedBodyReading(ex: RecordedProveExchange): RequestValuesReading {
  const unread: RequestValuesReading = { kind: 'clipped', seen: [] }
  if (decodedRequestOf(ex).transport !== 'rest') return unread
  const view = requestBodyViewOf(ex)
  if (view.kind === 'empty') return { kind: 'complete', targets: [] }
  if (view.kind !== 'decoded' || headerCI(ex.requestHeaders, 'content-encoding') !== '')
    return unread
  if (view.body.format === 'form') return { kind: 'complete', targets: [] }
  if (requestPayloadOf(ex.requestBody ?? '').kind === 'json_duplicate_key') return unread
  const scalars: string[] = []
  const walk = walkJsonBfs(view.body.folded, node => {
    for (const v of Object.values(node))
      if (v !== null && typeof v !== 'object') scalars.push(String(v))
  })
  return walk.kind === 'complete'
    ? { kind: 'complete', targets: scalars }
    : { kind: 'clipped', seen: scalars }
}

/**
 * Every decoded query value of the resolved request, a repeated key (`?id=1&id=2`) keeping each value (the recorded
 * `query` record keeps only one value per key).
 */
export const queryValuesOf = (ex: Pick<RecordedProveExchange, 'pathAndQuery'>): string[] =>
  queryPairsOfPathAndQuery(ex.pathAndQuery).map(([, v]) => v)

/**
 * The values an exchange's request targets: path segments, every query value, body string leaves (JSON, form or
 * multipart fields), decoded args.
 */
export const requestTargetsOf = (ex: RecordedProveExchange): string[] => [
  ...pathSegmentsOf(ex.path),
  ...queryValuesOf(ex),
  ...requestStringLeaves(ex),
  ...(decodedArgTargets(ex) ?? []),
]

/**
 * {@link requestTargetsOf} for a reader that must not take a missing value as "never sent" (a veto or a uniqueness
 * test): `clipped` says the body walk hit a ceiling or the arguments were not read in full, with every value seen.
 */
export function requestTargetsReading(ex: RecordedProveExchange): RequestValuesReading {
  const args = decodedArgTargets(ex)
  const planes: readonly RequestValuesReading[] = [
    { kind: 'complete', targets: [...pathSegmentsOf(ex.path), ...queryValuesOf(ex)] },
    bodyStringReading(ex),
    args === null ? undecodedBodyReading(ex) : { kind: 'complete', targets: args },
  ]
  const values = planes.flatMap(p => (p.kind === 'complete' ? p.targets : p.seen))
  return planes.every(p => p.kind === 'complete')
    ? { kind: 'complete', targets: values }
    : { kind: 'clipped', seen: values }
}

type ActorView = Pick<
  RecordedProveExchange,
  'actorPersona' | 'actorTenant' | 'credentialFingerprint'
>

/** True for a host-credentialed (authenticated) persona, whatever its tenant. */
export function isAuthenticatedActor(ex: ActorView): boolean {
  return toAuthenticatedPersona(ex.actorPersona) !== null && ex.credentialFingerprint !== null
}

/** True for a host-credentialed persona with a named (non-public) configured tenant. */
export function isTenantAttributedActor(ex: ActorView): boolean {
  return isAuthenticatedActor(ex) && isNamedTenant(ex.actorTenant)
}

/** A `'METHOD /url'` verb-form request target: upper-cased method token + url (`null` when not verb-form). */
export function parseMethodAndUrl(
  text: string,
): { readonly method: string; readonly url: string } | null {
  // @syntactic-regex: rfc RFC 9112 §3 request-line `method SP request-target`
  const verb = /^([A-Za-z]+)\s+(\S.*)$/.exec(text.trim())
  return verb ? { method: verb[1]!.toUpperCase(), url: verb[2]! } : null
}

export const isHttp2xx = (status: number): boolean => status >= 200 && status < 300

/** `#n [role] HTTP status` of an exchange, numbered like the rejection `trace`. */
export const stepOf = (
  exchanges: readonly RecordedProveExchange[],
  ex: RecordedProveExchange,
): string => `#${exchanges.indexOf(ex) + 1} [${ex.roleTag ?? '-'}] HTTP ${ex.status}`

/*
 * DJ-7 S1: the one attested-redirect read shared by the auto-armer's credential-free walks (the CSRF warm-up's
 * same-origin redirect walk, the anonymous control's redirect closure).
 *
 * Fail closed: a redirect is followable only when the wire reader attested exactly one, unclipped `Location` line
 * (`headerCustody`); an absent custody, a duplicated or truncated `Location`, an unparseable target or a self-loop is
 * never followed. Origin policy stays with each caller (scope for the closure, strictly same-origin for the warm-up).
 */

/** The response facts an attested-redirect read needs (a host send result or a recorded round exchange). */
export interface AttestedRedirectResponse {
  readonly status: number
  readonly headers: HeaderBag
  /** Absent = no wire reader attested the raw header block: never followed. */
  readonly headerCustody?: RuntimeResponseHeaderCustody | undefined
}

/** The fragment-free target of `res`'s single attested `Location` resolved against `sourceUrl`; `null` = not followable. */
export function attestedRedirectTarget(
  res: AttestedRedirectResponse,
  sourceUrl: string,
): URL | null {
  if (res.status < 300 || res.status >= 400) return null
  const custody = res.headerCustody
  if (custody === undefined || custody.locationCount !== 1 || custody.headerTruncated) return null
  const location = headerCI(res.headers, 'location')
  if (location === '' || !URL.canParse(sourceUrl) || !URL.canParse(location, sourceUrl)) return null
  const source = new URL(sourceUrl)
  source.hash = ''
  const next = new URL(location, sourceUrl)
  next.hash = ''
  return next.href === source.href ? null : next
}
