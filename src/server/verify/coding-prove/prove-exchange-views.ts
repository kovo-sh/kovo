/**
 * Kernel exchange views of a `CodingProveHost` recorded round exchange (`layer: verify`): the pure field projections
 * each settlement oracle consumes (tenancy canary, intra-tenant RBAC, compute-expr, query differential).
 */
import type { IntraTenantRbacExchange, TenancyCanaryExchange } from '../../kernel/index.ts'
import type { ComputeExprExchange } from '../../kernel/oracles/compute-expr.ts'
import type { QueryDiffExchange } from '../../kernel/oracles/query-differential.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from './prove-rejection-diagnostics.ts'

export function queryRecordOf(url: URL): Readonly<Record<string, string>> {
  const out: Record<string, string> = {}
  for (const [k, v] of url.searchParams.entries()) {
    out[k] = v
  }
  return out
}

export function toTenancyExchange(ex: RecordedRoundExchange): TenancyCanaryExchange {
  return {
    exchangeId: ex.exchangeId,
    seq: ex.seq,
    origin: ex.origin,
    method: ex.method,
    path: ex.path,
    query: ex.query,
    requestHeaders: ex.requestHeaders,
    requestBody: ex.requestJson ?? ex.requestBody,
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
    path: ex.path,
    query: ex.query,
    requestHeaders: ex.requestHeaders,
    requestBody: ex.requestJson ?? ex.requestBody,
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

export function toComputeExprExchange(ex: RecordedRoundExchange): ComputeExprExchange {
  return {
    exchangeId: ex.exchangeId,
    seq: ex.seq,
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

export function toQueryDiffExchange(ex: RecordedRoundExchange): QueryDiffExchange {
  return {
    exchangeId: ex.exchangeId,
    seq: ex.seq,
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
