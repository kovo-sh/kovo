/**
 * Kernel exchange views of a `CodingProveHost` recorded round exchange (`layer: verify`): the pure field projections
 * each settlement oracle consumes (tenancy canary, intra-tenant RBAC, and the shared compute-expr / query-differential view).
 */
import type { IntraTenantRbacExchange, TenancyCanaryExchange } from '../../kernel/index.ts'
import type { ComputeExprExchange } from '../../kernel/oracles/compute-expr.ts'
import type { QueryDiffExchange } from '../../kernel/oracles/query-differential.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from './prove-rejection-diagnostics.ts'

/** Ordered query pairs of a URL (or its search params) with every repeated key kept: the lossless wire view. */
export function queryPairsOf(url: URL | URLSearchParams): readonly (readonly [string, string])[] {
  const params = url instanceof URL ? url.searchParams : url
  return Object.freeze([...params].map(([k, v]) => Object.freeze([k, v] as const)))
}

/** Ordered query pairs of a recorded `pathAndQuery` (fragment dropped; repeated keys kept). */
export function queryPairsOfPathAndQuery(
  pathAndQuery: string,
): readonly (readonly [string, string])[] {
  const beforeFragment = pathAndQuery.split('#', 1)[0] ?? ''
  const at = beforeFragment.indexOf('?')
  return queryPairsOf(new URLSearchParams(at < 0 ? '' : beforeFragment.slice(at + 1)))
}

/**
 * Legacy single-value projection of {@link queryPairsOf} (a repeated key keeps its LAST value) for the kernel's
 * `query` record field; `pathAndQuery` keeps the ordered pairs losslessly beside it, and {@link kernelPathOf} hands
 * them to the kernel whenever a key repeats.
 */
export function queryRecordOf(url: URL): Readonly<Record<string, string>> {
  const out: Record<string, string> = {}
  for (const [k, v] of queryPairsOf(url)) out[k] = v
  return out
}

/** The wire request body as sent (repeated JSON keys intact); host-encoded structure only when no wire bytes exist. */
export const wireRequestBodyOf = (
  ex: Pick<RecordedRoundExchange, 'requestBody' | 'requestJson'>,
): unknown => ex.requestBody ?? ex.requestJson

/**
 * H0b: the kernel `path` of a recorded exchange. A query repeating any key cannot fit the single-value `query` record,
 * so the path then carries the ordered raw wire query (`pathAndQuery`, every occurrence kept) beside it: the kernel's
 * duplicate-key veto (`hasQueryConflict`) and its raw-query readers see every value, while every pathname reader
 * already splits at `?`. Without a repeated key the path stays the bare pathname.
 */
function kernelPathOf(ex: Pick<RecordedRoundExchange, 'path' | 'pathAndQuery'>): string {
  const keys = queryPairsOfPathAndQuery(ex.pathAndQuery).map(([k]) => k)
  return new Set(keys).size === keys.length ? ex.path : ex.pathAndQuery
}

export function toTenancyExchange(ex: RecordedRoundExchange): TenancyCanaryExchange {
  return {
    exchangeId: ex.exchangeId,
    seq: ex.seq,
    origin: ex.origin,
    method: ex.method,
    path: kernelPathOf(ex),
    query: ex.query,
    requestHeaders: ex.requestHeaders,
    requestBody: wireRequestBodyOf(ex),
    status: ex.status,
    responseHeaders: ex.responseHeaders,
    responseBody: ex.responseBody,
    responseJson: ex.responseJson,
    actorPersona: ex.actorPersona,
    actorTenant: ex.actorTenant,
    actorRole: ex.actorRole,
    credentialFingerprint: ex.credentialFingerprint,
  }
}

/** `seqOffset` shifts round seqs past host witnesses injected ahead of the round (kernel seqs are >= 0, monotonic). */
export function toRbacExchange(ex: RecordedRoundExchange, seqOffset = 0): IntraTenantRbacExchange {
  return {
    exchangeId: ex.exchangeId,
    seq: ex.seq + seqOffset,
    origin: ex.origin,
    method: ex.method,
    path: kernelPathOf(ex),
    query: ex.query,
    requestHeaders: ex.requestHeaders,
    requestBody: wireRequestBodyOf(ex),
    status: ex.status,
    responseHeaders: ex.responseHeaders,
    responseBody: ex.responseBody,
    responseJson: ex.responseJson,
    actorPersona: ex.actorPersona,
    actorTenant: ex.actorTenant,
    actorRole: ex.actorRole,
    credentialFingerprint: ex.credentialFingerprint,
  }
}

/**
 * The one outcome-oracle view (`compute_expr` / `query_differential`): raw wire fields plus the recorded origin, so the
 * kernel's C-BIND-2D origin/operation binding sees each arm's real origin (a round may span several allowed origins).
 */
export function toOutcomeOracleExchange(
  ex: RecordedRoundExchange,
): ComputeExprExchange & QueryDiffExchange {
  return {
    exchangeId: ex.exchangeId,
    seq: ex.seq,
    origin: ex.origin,
    method: ex.method,
    pathAndQuery: ex.pathAndQuery,
    status: ex.status,
    requestHeaders: ex.requestHeaders,
    requestBody: ex.requestBody,
    requestJson: ex.requestJson,
    responseHeaders: ex.responseHeaders,
    responseBody: ex.responseBody,
    responseJson: ex.responseJson,
  }
}
