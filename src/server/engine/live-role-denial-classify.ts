// @closed-union
/**
 * Pure classification for `LiveRoleDenialLedger` (`layer: engine`, zero I/O): canonical request-body keys, the
 * non-credential request-header parity hash, anti-forgery carriage, non-self redirect detection, witness snapshots and
 * the owner / member class of one decoded exchange. The ledger owns every run-scoped side effect (host order, identity,
 * alive windows); this module only maps one exchange to its indexable `Classified` entry.
 */
import { createHash } from 'node:crypto'
import { LIVE_ROLE_DENIAL_LEDGER_BUDGETS } from '../core/budgets/run-safety-budgets-witness.ts'
import { BROKER_OWNED_HEADERS } from '../core/http/credential-headers.ts'
import { isStrictSafeMethod } from '../core/http/crud-methods.ts'
import { framingHeadersOf } from '../core/http/framing-headers.ts'
import { sentHeaderFields } from '../core/http/header-planes.ts'
import { HOP_BY_HOP_HEADERS } from '../core/http/hop-by-hop.ts'
import type { RecordedRequestExchange } from '../core/ports/recorded-exchange.ts'
import type { DecodedRequest } from '../protocol/operation-ir.ts'
import { isPlainObj, parseJsonSafe } from '../protocol/json-path-helpers.ts'
import {
  foldOutcome,
  foldStatus,
  outcomeIsAuthDenial,
  outcomeIsDeniedOrNotFound,
  outcomeIsOk,
  outcomeIsRedirect,
} from '../protocol/wire-outcome.ts'
import { isWireAuthzDenial } from '../verify/inline/role-denial-witness.ts'
import { CSRF_HEADER_NAMES, scrubAttestedAuthHeaders } from './captured-wire-vault.ts'
import type { LiveRoleDenialExchange, VetoTranscriptExchange } from './live-role-denial-ledger.ts'

const B = LIVE_ROLE_DENIAL_LEDGER_BUDGETS

/**
 * `soft_2xx`: a 2xx that is neither a substantive success nor a typed denial (never paired).
 * `other_status`: any other unsafe-method status (never paired; anti-forgery control evidence only).
 * `not_found`: a safe-method wire `404` (DJ-VIS S1): only a `visibility_not_found` witness.
 */
export type MemberClass =
  | 'typed_denied'
  | 'forbidden'
  | 'unauth'
  | 'redirect_away'
  | 'soft_2xx'
  | 'other_status'
  | 'not_found'

/** Route facts carried onto witnesses (present keys only; `routeExclusiveVerified` is closed-world, C62). */
export type RouteFacts = Pick<
  LiveRoleDenialExchange,
  'routeModuleId' | 'routeExclusiveVerified' | 'sharedScopeIds'
>
export const routeFacts = (
  routeModuleId: string | undefined,
  routeExclusiveVerified: boolean | undefined,
  sharedScopeIds: readonly string[] | undefined,
): RouteFacts => ({
  ...(routeModuleId ? { routeModuleId } : {}),
  ...(routeExclusiveVerified !== undefined ? { routeExclusiveVerified } : {}),
  ...(sharedScopeIds?.length ? { sharedScopeIds } : {}),
})

/** The side of a differential an exchange stands on: the owner control, or a member variant of one class. */
export type ExchangeSide =
  | { readonly kind: 'owner' }
  | { readonly kind: 'member'; readonly memberClass: MemberClass }
/** {@link ExchangeSide}, or `none`: no differential side at all (never indexed). */
type ClassifiedSide = ExchangeSide | { readonly kind: 'none' }
const OWNER_SIDE: ExchangeSide = { kind: 'owner' }
const memberSide = (memberClass: MemberClass): ExchangeSide => ({ kind: 'member', memberClass })
export const isMemberOfClass = (side: ExchangeSide, memberClass: MemberClass): boolean =>
  side.kind === 'member' && side.memberClass === memberClass
/** An untyped 2xx: the owner control's success, or a member's `soft_2xx`. */
export const isServedSide = (side: ExchangeSide): boolean =>
  side.kind === 'owner' || side.memberClass === 'soft_2xx'
const sideTag = (side: ExchangeSide): string => (side.kind === 'owner' ? 'owner' : side.memberClass)

export interface Classified {
  readonly seq: number
  readonly sentAfter: number
  readonly key: string
  readonly parity: string
  readonly exchangeId: string
  readonly pathAndQuery: string
  readonly status: number
  readonly origin: string
  readonly method: string
  readonly credKey: string
  readonly tenant: string
  readonly side: ExchangeSide
  readonly snapshot: RecordedRequestExchange
  readonly attested: readonly string[]
  /** Unsafe methods: sorted anti-forgery carrier names sent with a value (`antiForgeryCarriage`); safe methods: `''`. */
  readonly carriage: string
  readonly jsonResponse: boolean
  readonly route: RouteFacts
}

/** Every field any refutation / pairing rule reads (a refresh within one identity never changes a verdict input). */
export const entryIdentity = (c: Classified): string =>
  `${c.key}|${c.credKey}|${sideTag(c.side)}|${c.parity}|${c.carriage}`
/** Lowercase header-name lookup table (`Object.hasOwn` membership; never a prototype hit). */
type HeaderNameTable = Readonly<Record<string, true>>
const headerNameTable = (...groups: readonly Iterable<string>[]): HeaderNameTable =>
  Object.fromEntries(groups.flatMap(g => [...g]).map(name => [name, true] as const))
const hasHeaderName = (table: HeaderNameTable, name: string): boolean => Object.hasOwn(table, name)

/** Anti-forgery carriers beyond the shared CSRF list: the generic token header and broker-injected `Origin`. */
type ExtraAntiForgeryHeader = 'x-antiforgery-token' | 'origin'
const EXTRA_ANTI_FORGERY: Readonly<Record<ExtraAntiForgeryHeader, true>> = {
  'x-antiforgery-token': true,
  origin: true,
}
/** Anti-forgery carriers (incl. broker-injected `Origin`, cookie-session personas on unsafe methods only). */
const ANTI_FORGERY_CARRIERS = headerNameTable(CSRF_HEADER_NAMES, Object.keys(EXTRA_ANTI_FORGERY))
/** Anti-forgery + broker-owned + hop-by-hop names: excluded from the parity on top of `framingHeadersOf`'s own. */
const PARITY_EXCLUDED = headerNameTable(
  BROKER_OWNED_HEADERS,
  Object.keys(ANTI_FORGERY_CARRIERS),
  HOP_BY_HOP_HEADERS,
)
const sha = (s: string): string => createHash('sha256').update(s).digest('hex')

/** Key-sorted JSON text; `null` past `maxCanonicalBodyDepth` (the caller then keys on the verbatim trimmed body). */
function stable(v: unknown, depth: number): string | null {
  if (depth > B.maxCanonicalBodyDepth) return null
  if (!Array.isArray(v) && !isPlainObj(v)) return JSON.stringify(v) ?? 'null'
  const arr = Array.isArray(v),
    parts: string[] = []
  for (const k of arr ? [...v.keys()] : Object.keys(v).sort()) {
    const inner = stable((v as Record<string | number, unknown>)[k], depth + 1)
    if (inner === null) return null
    parts.push(arr ? inner : `${JSON.stringify(k)}:${inner}`)
  }
  return arr ? `[${parts.join(',')}]` : `{${parts.join(',')}}`
}
function canonicalBody(body: string | null | undefined): string {
  if (typeof body !== 'string' || body.trim().length === 0) return ''
  const parsed = parseJsonSafe(body)
  return (parsed.ok ? stable(parsed.value, 0) : null) ?? body.trim()
}
/** Request-header parity hash over the request's framing (`framingHeadersOf`). */
function parityOf(
  headers: Readonly<Record<string, string>> | undefined,
  attested: ReadonlySet<string>,
): string {
  return sha(
    framingHeadersOf(headers, k => hasHeaderName(PARITY_EXCLUDED, k) || attested.has(k))
      .map(([k, v]) => `${k.trim().toLowerCase()}:${v.trim()}`)
      .sort()
      .join('\n'),
  )
}
/** Stands for a token header of any name (no header name has a space). */
const ANY_TOKEN_HEADER = 'token header'
/**
 * Anti-forgery carrier names this request sent with a non-empty value (values never kept: per-session tokens), plus
 * {@link ANY_TOKEN_HEADER} when one was a token header or `isSentEarlier` says so.
 */
function antiForgeryCarriage(
  headers: Readonly<Record<string, string>>,
  isSentEarlier: boolean,
): string {
  const names = new Set<string>()
  for (const [k, v] of Object.entries(headers ?? {})) {
    const name = k.trim().toLowerCase()
    if (hasHeaderName(ANTI_FORGERY_CARRIERS, name) && String(v).trim()) names.add(name)
  }
  if (isSentEarlier || [...names].some(name => name !== 'origin')) names.add(ANY_TOKEN_HEADER)
  return [...names].sort().join(',')
}
/** `true` when the member variant omitted an anti-forgery carrier the owner control sent. */
export function lacksCarrier(ownerCarriage: string, memberCarriage: string): boolean {
  const sent = new Set(memberCarriage.split(','))
  return ownerCarriage.split(',').some(name => name !== '' && !sent.has(name))
}
/** Redirect-carrying response headers: standard `Location` plus server-action redirect headers. */
type RedirectHeader = 'location' | 'x-nextjs-redirect' | 'x-action-redirect'
const REDIRECT_HEADERS: Readonly<Record<RedirectHeader, true>> = {
  location: true,
  'x-nextjs-redirect': true,
  'x-action-redirect': true,
}
function redirectHeaderOf(headers: Readonly<Record<string, string>> | undefined): string {
  for (const [k, v] of Object.entries(headers ?? {})) {
    if (hasHeaderName(REDIRECT_HEADERS, k.toLowerCase()) && v.trim()) return v.trim()
  }
  return ''
}
function isNonSelfRedirect(ex: VetoTranscriptExchange): boolean {
  const base = `${ex.origin}${ex.pathAndQuery}`
  const rawLoc = redirectHeaderOf(ex.responseHeaders)
  const low = rawLoc.toLowerCase()
  const loc = low.endsWith(';replace')
    ? rawLoc.slice(0, -8).trim()
    : low.endsWith(';push')
      ? rawLoc.slice(0, -5).trim()
      : rawLoc
  if (!loc || !URL.canParse(base) || !URL.canParse(loc, base)) return false
  const from = new URL(base),
    to = new URL(loc, base)
  return to.origin !== from.origin || to.pathname !== from.pathname
}
const SNAPSHOT_STRIPPED_HEADERS = headerNameTable(BROKER_OWNED_HEADERS, CSRF_HEADER_NAMES, [
  'x-antiforgery-token' satisfies ExtraAntiForgeryHeader,
])
export function toWitnessSnapshot(
  ex: VetoTranscriptExchange,
  origin: string,
  method: string,
  credKey: string,
  seq: number,
  attested: readonly string[],
): RecordedRequestExchange {
  const kept = Object.fromEntries(
    Object.entries(ex.requestHeaders).filter(
      ([k]) => !hasHeaderName(SNAPSHOT_STRIPPED_HEADERS, k.trim().toLowerCase()),
    ),
  )
  const reqHeaders = scrubAttestedAuthHeaders(kept, attested)
  const reqParsed = parseJsonSafe(ex.requestBody ?? undefined)
  const resParsed = parseJsonSafe(ex.responseBody ?? undefined)
  return {
    exchangeId: ex.exchangeId,
    origin,
    method,
    pathAndQuery: ex.pathAndQuery,
    persona: credKey,
    status: ex.status,
    requestHeaders: reqHeaders,
    ...(typeof ex.requestBody === 'string' ? { requestBody: ex.requestBody } : {}),
    ...(reqParsed.ok ? { requestJson: reqParsed.value } : {}),
    responseHeaders: { ...(ex.responseHeaders ?? {}) },
    ...(typeof ex.responseBody === 'string' ? { responseBody: ex.responseBody } : {}),
    ...(resParsed.ok ? { responseJson: resParsed.value } : {}),
    timestampMs: seq,
  }
}

/** Host-stamped facts of one recorded principal exchange (the ledger resolves them before classification). */
export interface ClassifyInput {
  readonly ex: LiveRoleDenialExchange
  readonly dReq: DecodedRequest
  readonly seq: number
  readonly sentAfter: number
  readonly origin: string
  readonly method: string
  readonly credKey: string
  readonly tenant: string
  readonly snapshot: RecordedRequestExchange
  readonly attested: readonly string[]
}

/**
 * Owner / member side of a tenant-bound exchange, or `none` (no differential side: never indexed). `wire`
 * reads the status alone; `outcome` adds the protocol envelope, where a refusal member beside a served record is no
 * denial (it folds to `error`), so the exchange stays `soft_2xx`.
 */
function sideOf(ex: VetoTranscriptExchange, method: string, dReq: DecodedRequest): ClassifiedSide {
  const body = ex.responseBody ?? ''
  const wire = foldStatus(ex.status)
  const outcome = foldOutcome({ ...ex, responseBody: body }, { decodedRequest: dReq })
  const ok = outcomeIsOk(wire)
  const safe = isStrictSafeMethod(method)
  if ((ok || outcomeIsRedirect(wire)) && isNonSelfRedirect(ex)) return memberSide('redirect_away')
  if (
    outcome.kind === 'ok' &&
    // C10V13-P1-4: a body-less 204 to a state-changing request is a real write success, never `soft_2xx`.
    ((outcome.substantive && body.trim().length > 0) ||
      (ex.status === 204 && !safe && body.trim() === ''))
  )
    return OWNER_SIDE
  if (ok && outcomeIsAuthDenial(outcome)) return memberSide('typed_denied')
  // C10V13-P1-4: the kernel read-premise denial leg (wire 403 or a structured REST 400 / 422 authz code).
  if (wire.kind === 'forbidden' || isWireAuthzDenial(ex, dReq)) return memberSide('forbidden')
  if (wire.kind === 'unauthenticated') return memberSide('unauth')
  if (ok) return memberSide('soft_2xx')
  if (!safe) return memberSide('other_status')
  return outcomeIsDeniedOrNotFound(wire) ? memberSide('not_found') : { kind: 'none' }
}

/** Pure entry of one decoded principal exchange; `null` = never indexable (no differential side or session expiry). */
export function classifyExchange(input: ClassifyInput): Classified | null {
  const { dReq, seq, sentAfter, origin, method, credKey, tenant, snapshot } = input
  const requestHeaders = sentHeaderFields(input.ex.requestHeaders)
  const ex = { ...input.ex, requestHeaders }
  const side = sideOf(ex, method, dReq)
  // Audit #1 P0-2: an expiry-classified exchange (401 teardown, login redirect / shell) is session loss, never a pair.
  if (side.kind === 'none' || ex.session.kind === 'expired') return null
  const { exchangeId, pathAndQuery, status } = ex,
    attested = input.attested,
    parsedBody = parseJsonSafe(ex.responseBody || undefined)
  return {
    seq,
    sentAfter,
    key: `${origin}|${method}|${pathAndQuery}|${sha(canonicalBody(ex.requestBody))}`,
    parity: parityOf(requestHeaders, new Set(attested)),
    exchangeId,
    pathAndQuery,
    status,
    origin,
    method,
    credKey,
    tenant,
    side,
    snapshot,
    attested,
    carriage: isStrictSafeMethod(method)
      ? ''
      : antiForgeryCarriage(requestHeaders, ex.csrfHeaderSentEarlier === true),
    jsonResponse:
      parsedBody.ok && (isPlainObj(parsedBody.value) || Array.isArray(parsedBody.value)),
    route: routeFacts(ex.routeModuleId, ex.routeExclusiveVerified, ex.sharedScopeIds),
  }
}
