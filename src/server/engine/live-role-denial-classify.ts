/**
 * Pure classification for `LiveRoleDenialLedger` (`layer: engine`, zero I/O): canonical request-body keys, the
 * non-credential request-header parity hash, anti-forgery carriage, non-self redirect detection, witness snapshots and
 * the owner / member class of one decoded exchange. The ledger owns every run-scoped side effect (host order, identity,
 * alive windows); this module only maps one exchange to its indexable `Classified` entry.
 */
import { createHash } from 'node:crypto'
import { LIVE_ROLE_DENIAL_LEDGER_BUDGETS } from '../core/budgets/run-safety-budgets-witness.ts'
import { BROKER_OWNED_HEADERS, CREDENTIAL_HEADERS } from '../core/http/credential-headers.ts'
import { isStrictSafeMethod } from '../core/http/crud-methods.ts'
import { isVolatileTransportHeader } from '../core/http/header-read.ts'
import { HOP_BY_HOP_HEADERS } from '../core/http/hop-by-hop.ts'
import type { RecordedRequestExchange } from '../core/ports/recorded-exchange.ts'
import {
  decodeProtocolResponse,
  isSemanticDenial,
  isSemanticSuccess,
  type DecodedRequest,
} from '../protocol/operation-ir.ts'
import { isPlainObj, parseJsonSafe } from '../protocol/slot-codec-framings.ts'
import {
  isWireAuthzDenial,
  recordedResponseTemplate,
} from '../verify/inline/live-dynamic-role-premises.ts'
import { CSRF_HEADER_NAMES, scrubAttestedAuthHeaders } from './captured-wire-vault.ts'
import type { MemberClass } from './live-role-denial-alive.ts'
import type { LiveRoleDenialExchange } from './live-role-denial-ledger.ts'

const B = LIVE_ROLE_DENIAL_LEDGER_BUDGETS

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
  readonly member: MemberClass | null
  readonly snapshot: RecordedRequestExchange
  readonly generation: string | null
  readonly attested: readonly string[]
  /** Unsafe methods: sorted anti-forgery carrier names sent with a value (`antiForgeryCarriage`); safe methods: `''`. */
  readonly carriage: string
  readonly jsonResponse: boolean
  /** P0-1: response template identity of an untyped 2xx (`null` = typed / non-2xx / undecodable). */
  readonly template: string | null
  readonly route: RouteFacts
}
/** P0-1 rank-free soft-200 candidate: two principals' untyped 2xx on one request whose templates differ. */
export interface SoftCandidate {
  readonly a: Classified
  readonly b: Classified
}

/** Every field any refutation / pairing rule reads (a refresh within one identity never changes a verdict input). */
export const entryIdentity = (c: Classified): string =>
  `${c.key}|${c.credKey}|${c.member ?? 'owner'}|${c.parity}|${c.carriage}|${c.template ?? ''}`
export const softShape = (s: SoftCandidate): string =>
  [s.a, s.b]
    .map(c => `${c.credKey}|${c.member ?? 'owner'}|${c.template ?? ''}`)
    .sort()
    .join('#')
export const softWindow = (s: SoftCandidate): number => Math.min(s.a.seq, s.b.seq)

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
/** Credential-carrying + anti-forgery + broker-owned + hop-by-hop framing: excluded from the request-header parity. */
const PARITY_EXCLUDED = headerNameTable(
  CREDENTIAL_HEADERS,
  BROKER_OWNED_HEADERS,
  Object.keys(ANTI_FORGERY_CARRIERS),
  HOP_BY_HOP_HEADERS,
)
const sha = (s: string): string => createHash('sha256').update(s).digest('hex')
const is2xx = (s: number): boolean => s >= 200 && s < 300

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
/** Request-header parity hash: volatile transport names (trace ids, `date`, user agent) are no request identity. */
function parityOf(
  headers: Readonly<Record<string, string>> | undefined,
  attested: ReadonlySet<string>,
): string {
  const rows = Object.entries(headers ?? {}).map(
    ([k, v]) => [k.trim().toLowerCase(), String(v).trim()] as const,
  )
  return sha(
    rows
      .filter(
        ([k]) =>
          !hasHeaderName(PARITY_EXCLUDED, k) && !isVolatileTransportHeader(k) && !attested.has(k),
      )
      .map(([k, v]) => `${k}:${v}`)
      .sort()
      .join('\n'),
  )
}
/** Anti-forgery carrier names this request sent with a non-empty value (values never kept: per-session tokens). */
function antiForgeryCarriage(headers: Readonly<Record<string, string>> | undefined): string {
  const names = new Set<string>()
  for (const [k, v] of Object.entries(headers ?? {})) {
    const name = k.trim().toLowerCase()
    if (hasHeaderName(ANTI_FORGERY_CARRIERS, name) && String(v).trim()) names.add(name)
  }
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
function isNonSelfRedirect(ex: LiveRoleDenialExchange): boolean {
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
  ex: LiveRoleDenialExchange,
  origin: string,
  method: string,
  credKey: string,
  seq: number,
  attested: readonly string[],
): RecordedRequestExchange {
  const kept: Record<string, string> = {}
  for (const [k, v] of Object.entries(ex.requestHeaders ?? {})) {
    if (!hasHeaderName(SNAPSHOT_STRIPPED_HEADERS, k.trim().toLowerCase())) kept[k] = v
  }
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
  readonly generation: string | null
  readonly attested: readonly string[]
}

/** Owner (`null`) / member class of a tenant-bound exchange; `undefined` = no differential side (never indexed). */
function memberClassOf(
  ex: LiveRoleDenialExchange,
  method: string,
  dReq: DecodedRequest,
): MemberClass | null | undefined {
  const body = ex.responseBody ?? ''
  const dRes = decodeProtocolResponse(dReq, {
    status: ex.status,
    headers: ex.responseHeaders,
    body,
  })
  const safe = isStrictSafeMethod(method)
  if (
    (ex.status >= 300 && ex.status < 400 && isNonSelfRedirect(ex)) ||
    (is2xx(ex.status) && redirectHeaderOf(ex.responseHeaders) !== '' && isNonSelfRedirect(ex))
  )
    return 'redirect_away'
  if (
    is2xx(ex.status) &&
    isSemanticSuccess(dRes) &&
    // C10V13-P1-4: a body-less 204 to a state-changing request is a real write success, never `soft_2xx`.
    ((dRes.hasSubstantiveData && body.trim().length > 0) ||
      (ex.status === 204 && !safe && body.trim() === ''))
  )
    return null
  if (is2xx(ex.status) && isSemanticDenial(dRes)) return 'typed_denied'
  // C10V13-P1-4: the kernel read-premise denial leg (wire 403 or a structured REST 400 / 422 authz code).
  if (ex.status === 403 || isWireAuthzDenial(ex, dReq)) return 'forbidden'
  if (ex.status === 401) return 'unauth'
  if (is2xx(ex.status)) return 'soft_2xx'
  return safe && ex.status === 404 ? 'not_found' : safe ? undefined : 'other_status'
}

/** Pure entry of one decoded principal exchange; `null` = never indexable (no differential side or session expiry). */
export function classifyExchange(input: ClassifyInput): Classified | null {
  const { ex, dReq, seq, sentAfter, origin, method, credKey, tenant, snapshot, generation } = input
  const member = memberClassOf(ex, method, dReq)
  // Audit #1 P0-2: an expiry-classified exchange (401 teardown, login redirect / shell) is session loss, never a pair.
  if (member === undefined || ex.sessionExpired) return null
  const { exchangeId, pathAndQuery, status } = ex,
    attested = input.attested,
    parsedBody = parseJsonSafe(ex.responseBody || undefined)
  return {
    seq,
    sentAfter,
    key: `${origin}|${method}|${pathAndQuery}|${sha(canonicalBody(ex.requestBody))}`,
    parity: parityOf(ex.requestHeaders, new Set(attested)),
    exchangeId,
    pathAndQuery,
    status,
    origin,
    method,
    credKey,
    tenant,
    member,
    snapshot,
    generation,
    attested,
    carriage: isStrictSafeMethod(method) ? '' : antiForgeryCarriage(ex.requestHeaders),
    jsonResponse:
      parsedBody.ok && (isPlainObj(parsedBody.value) || Array.isArray(parsedBody.value)),
    template:
      is2xx(status) && (member === null || member === 'soft_2xx')
        ? recordedResponseTemplate(snapshot)
        : null,
    route: routeFacts(ex.routeModuleId, ex.routeExclusiveVerified, ex.sharedScopeIds),
  }
}
