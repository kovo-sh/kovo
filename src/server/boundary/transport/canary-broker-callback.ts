/** Canary callback parsing: token/marker patterns, inbound HTTP request fields, stored-hit decoding. */
import type { IncomingHttpHeaders } from 'node:http'
import { z } from 'zod'
import type { HeaderBag } from '../../core/http/header-read.ts'
import { redact, redactHeaders } from '../../redact.ts'
import { joinedHeaderValue } from '../egress/wire-header-value.ts'
import type {
  CanaryCallbackCapture,
  CanaryCallbackClippedField,
  CanaryCallbackDecode,
  CanaryCallbackPlane,
  CanaryEvaluatedProduct,
  CanaryHit,
  CanaryPeerAttestation,
  CanaryReceiptKind,
  CanaryResponseBodyMode,
  CanaryServedSecretEcho,
  CanaryWatchedSecretEcho,
  LegacyCanaryHit,
  StoredCanaryHitRead,
  WatchedRunSecretKind,
} from './canary-broker-types.ts'

// Full-width grammar: exactly the broker's 128-bit (32 hex digit) digest, never a prefix of a longer hex run, so an
// extracted token is the whole minted value that the ledger then matches by exact membership.
// @syntactic-regex: canary `tokenPattern` — host-minted canary token wire grammar
export const tokenPattern = /kovo-canary-[a-f0-9]{32}(?![a-f0-9])/i
// @syntactic-regex: canary `secondOrderPattern` — host-minted second-order token grammar
export const secondOrderPattern = /gn2o_[a-f0-9]{32}(?![a-f0-9])/i

declare const inboundCallbackHeadersBrand: unique symbol

/**
 * The header plane of one inbound canary callback: every name lowercased, repeated values joined with `, `, and
 * credential headers redacted. Minted only by {@link normalizeIncomingHeaders}, so a direct lowercase index
 * (`headers['content-encoding']`) is a sound read and a raw `IncomingHttpHeaders` bag can never pose as one. It stays
 * writable: values are whole here, and the capture stage drops, re-redacts and then clips entries in place before the
 * plane is stored on a `CanaryHit` (a cut before redaction could leave the head of a secret in the kept prefix).
 */
export type InboundCallbackHeaders = NonNullable<HeaderBag> & {
  [name: string]: string
  readonly [inboundCallbackHeadersBrand]: true
}

export function normalizeIncomingHeaders(headers: IncomingHttpHeaders): InboundCallbackHeaders {
  const out = new Map<string, string>()
  for (const [k, v] of Object.entries(headers)) {
    if (v === undefined) continue
    out.set(k.toLowerCase(), joinedHeaderValue(v))
  }
  return redactHeaders(Object.fromEntries(out)) as InboundCallbackHeaders
}

export function extractTokenFromRequest(url: URL, hostHeader: string | undefined): string | null {
  const pathMatch = tokenPattern.exec(url.pathname) ?? secondOrderPattern.exec(url.pathname)
  if (pathMatch) return pathMatch[0].toLowerCase()
  const queryMatch = tokenPattern.exec(url.search) ?? secondOrderPattern.exec(url.search)
  if (queryMatch) return queryMatch[0].toLowerCase()
  if (hostHeader) {
    const hostMatch = tokenPattern.exec(hostHeader) ?? secondOrderPattern.exec(hostHeader)
    if (hostMatch) return hostMatch[0].toLowerCase()
  }
  return null
}

/** Causal artifact carried by a callback (`g_art` query param or `x-kovo-artifact`). */
export function extractArtifact(
  url: URL,
  headerValue: string | string[] | undefined,
): string | undefined {
  const fromQuery = url.searchParams.get('g_art') ?? url.searchParams.get('artifact')
  if (fromQuery && fromQuery.trim()) return fromQuery.trim().slice(0, 256)
  const raw = Array.isArray(headerValue) ? headerValue[0] : headerValue
  if (raw && raw.trim()) return raw.trim().slice(0, 256)
  return undefined
}

export function formatHostForUrl(host: string): string {
  if (host === '0.0.0.0' || host === '::') return '127.0.0.1'
  return host.includes(':') && !host.startsWith('[') ? `[${host}]` : host
}

/** One schema per member of `T`, optional ones included: a field added to the hit type fails `tsc` until it is read. */
type FieldSchemas<T> = { readonly [K in keyof T]-?: z.ZodType<T[K]> }

/** Every member of a string union, by name: a member added to (or dropped from) the union fails `tsc`. */
type Members<T extends string> = { readonly [K in T]: K }

const hitProtocol = z.enum({
  ...{ http: 'http', https: 'https', dns: 'dns', tcp: 'tcp' },
} satisfies Members<CanaryHit['protocol']>)
const CALLBACK_PLANES = {
  ...{ path: 'path', query: 'query', header: 'header', body: 'body', dns_qname: 'dns_qname' },
} as const satisfies Members<CanaryCallbackPlane>
const callbackPlane = z.enum(CALLBACK_PLANES)
const encodings = z.array(z.string())

const decodeArms = {
  identity: z.strictObject({ kind: z.literal('identity') }),
  decoded: z.strictObject({ kind: z.literal('decoded'), encodings, decodedBytes: z.number() }),
  ceiling_exceeded: z.strictObject({
    ...{ kind: z.literal('ceiling_exceeded'), encodings, ceilingBytes: z.number() },
  }),
  failed: z.strictObject({ kind: z.literal('failed'), encodings, code: z.string() }),
  unsupported: z.strictObject({ kind: z.literal('unsupported'), encodings }),
} satisfies {
  readonly [K in CanaryCallbackDecode['kind']]: z.ZodType<
    Extract<CanaryCallbackDecode, { kind: K }>
  >
}

const captureSchema = z.strictObject({
  wireBytes: z.number(),
  retainedWireBytes: z.number(),
  wireTruncated: z.boolean(),
  decode: z.union(Object.values(decodeArms)),
  clippedFields: z.array(
    z.enum({
      ...CALLBACK_PLANES,
      user_agent: 'user_agent',
    } satisfies Members<CanaryCallbackClippedField>),
  ),
} satisfies FieldSchemas<CanaryCallbackCapture>)

const servedEchoSchema = z.strictObject({
  ...{ token: z.string(), plane: callbackPlane, servedSecretSha256: z.string() },
} satisfies FieldSchemas<CanaryServedSecretEcho>)

const watchedEchoSchema = z.strictObject({
  secretKind: z.enum({
    fs_sentinel: 'fs_sentinel',
    oidc_code: 'oidc_code',
    principal_b_canary: 'principal_b_canary',
    ephemeral_credential: 'ephemeral_credential',
  } satisfies Members<WatchedRunSecretKind>),
  secretSha256: z.string(),
  plane: callbackPlane,
} satisfies FieldSchemas<CanaryWatchedSecretEcho>)

const productSchema = z.strictObject({
  plane: callbackPlane,
  productSha256: z.string(),
} satisfies FieldSchemas<CanaryEvaluatedProduct>)

const peerAttestationSchema = z.union([
  z.strictObject({
    kind: z.literal('attested'),
    ...{ runId: z.string(), containerId: z.string(), connId: z.string() },
  }),
  z.strictObject({
    kind: z.literal('unattested'),
    reason: z.enum({
      missing: 'missing',
      forged: 'forged',
      foreign_run: 'foreign_run',
    } satisfies Members<Extract<CanaryPeerAttestation, { kind: 'unattested' }>['reason']>),
  }),
])

/** A persisted `CanaryHit`, every field as recorded. Strict: an unknown field is a loss, never dropped in silence. */
const storedHitSchema = z.strictObject({
  protocol: hitProtocol,
  token: z.string(),
  method: z.string(),
  path: z.string(),
  query: z.string(),
  queryType: z.string().exactOptional(),
  dnsHost: z.string().exactOptional(),
  remoteIp: z.string(),
  userAgent: z.string(),
  headers: z.record(z.string(), z.string()),
  bodyPreview: z.string().exactOptional(),
  bodyBytes: z.number().exactOptional(),
  capture: captureSchema.exactOptional(),
  servedSecretEchoes: z.array(servedEchoSchema).exactOptional(),
  peerAttestation: peerAttestationSchema.exactOptional(),
  watchedSecretEchoes: z.array(watchedEchoSchema).exactOptional(),
  evaluatedProducts: z.array(productSchema).exactOptional(),
  artifact: z.string().exactOptional(),
  receiptKind: z
    .enum({
      readback_served: 'readback_served',
      internal_hit: 'internal_hit',
      imds_hit: 'imds_hit',
      redirect_served: 'redirect_served',
    } satisfies Members<CanaryReceiptKind>)
    .exactOptional(),
  responseBodyMode: z
    .enum({
      secret_readback: 'secret_readback',
      imds_json: 'imds_json',
      declared_reply: 'declared_reply',
      default: 'default',
    } satisfies Members<CanaryResponseBodyMode>)
    .exactOptional(),
  responseSecretSha256: z.string().exactOptional(),
  imdsCanaryTokenSha256: z.string().exactOptional(),
  redirectSentinelTokenSha256: z.string().exactOptional(),
  receivedAt: z.string(),
  timestamp: z.number(),
} satisfies FieldSchemas<CanaryHit>)

/** Whether a hit on `protocol` always records its capture bounds (the HTTP listeners do; DNS and raw TCP have none). */
const CAPTURES_BOUNDS: Readonly<Record<CanaryHit['protocol'], boolean>> = {
  ...{ http: true, https: true, dns: false, tcp: false },
}

/**
 * Read one persisted hit of `token` back. `exact` only when the row holds a complete hit of that token (an HTTP(S) hit
 * with its capture bounds included); anything else is `legacy_lossy` display fields, never a guessed custody claim.
 */
export function readStoredCanaryHit(token: string, stored: unknown): StoredCanaryHitRead {
  const read = storedHitSchema.safeParse(stored)
  if (read.success && read.data.token === token) {
    const hit: CanaryHit = read.data
    if (hit.capture !== undefined || !CAPTURES_BOUNDS[hit.protocol]) return { kind: 'exact', hit }
  }
  const detail = z.record(z.string(), z.unknown()).safeParse(stored)
  const display = detailToCanaryHit(token, detail.success ? detail.data : {})
  return { kind: 'legacy_lossy', hit: { ...display, capture: 'legacy_lossy' } }
}

type DisplayFallback = {
  readonly method: string
  readonly path: (token: string, dnsHost: unknown) => unknown
}
const HTTP_FALLBACK: DisplayFallback = { method: 'GET', path: token => `/c/${token}` }
/** Display method / path of a detail that states none, by transport. */
const DISPLAY_FALLBACKS: Readonly<Record<CanaryHit['protocol'], DisplayFallback>> = {
  http: HTTP_FALLBACK,
  https: HTTP_FALLBACK,
  dns: { method: 'DNS', path: (token, dnsHost) => dnsHost ?? token },
  tcp: { method: 'TCP', path: () => '' },
}

/** Display fields of a caller-supplied or legacy detail (no receipt, digest, echo, peer or capture claim is read). */
export function detailToCanaryHit(
  token: string,
  detail: Record<string, unknown>,
): Omit<LegacyCanaryHit, 'capture'> {
  const rawHeaders =
    detail.headers && typeof detail.headers === 'object' && !Array.isArray(detail.headers)
      ? Object.fromEntries(
          Object.entries(detail.headers as Record<string, unknown>).map(([k, v]) => [
            k.toLowerCase(),
            String(v ?? '').slice(0, 1024),
          ]),
        )
      : {}
  const receivedAt =
    typeof detail.receivedAt === 'string' ? detail.receivedAt : new Date().toISOString()
  const parsedTs = typeof detail.timestamp === 'number' ? detail.timestamp : Date.parse(receivedAt)
  const stated = hitProtocol.safeParse(detail.protocol)
  const protocol = stated.success
    ? stated.data
    : String(detail.method ?? '').toUpperCase() === 'DNS'
      ? 'dns'
      : 'http'
  const fallback = DISPLAY_FALLBACKS[protocol]
  return {
    protocol,
    token,
    method: String(detail.method ?? fallback.method)
      .toUpperCase()
      .slice(0, 16),
    path: redact(String(detail.path ?? fallback.path(token, detail.dnsHost))).slice(0, 512),
    query: redact(String(detail.query ?? detail.queryType ?? '')).slice(0, 512),
    ...(detail.queryType ? { queryType: String(detail.queryType).slice(0, 16) } : {}),
    ...(detail.dnsHost ? { dnsHost: redact(String(detail.dnsHost)).slice(0, 256) } : {}),
    remoteIp: String(detail.remoteIp ?? '').slice(0, 128),
    userAgent: redact(String(detail.userAgent ?? '')).slice(0, 200),
    headers: redactHeaders(rawHeaders),
    ...(typeof detail.artifact === 'string' && detail.artifact.trim()
      ? { artifact: detail.artifact.trim().slice(0, 256) }
      : {}),
    receivedAt,
    timestamp: Number.isFinite(parsedTs) ? parsedTs : Date.now(),
  }
}
