/** Canary callback parsing: token/marker patterns, inbound HTTP request fields, stored-hit decoding. */
import type { IncomingHttpHeaders } from 'node:http'
import type { HeaderBag } from '../../core/http/header-read.ts'
import { redact, redactHeaders } from '../../redact.ts'
import { joinedHeaderValue } from '../egress/wire-header-value.ts'
import type { CanaryHit } from './canary-broker-types.ts'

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

export function detailToCanaryHit(token: string, detail: Record<string, unknown>): CanaryHit {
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
  const protocol: 'http' | 'dns' =
    detail.protocol === 'dns' || String(detail.method ?? '').toUpperCase() === 'DNS'
      ? 'dns'
      : 'http'
  return {
    protocol,
    token,
    method: String(detail.method ?? (protocol === 'dns' ? 'DNS' : 'GET'))
      .toUpperCase()
      .slice(0, 16),
    path: redact(
      String(detail.path ?? (protocol === 'dns' ? (detail.dnsHost ?? token) : `/c/${token}`)),
    ).slice(0, 512),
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
