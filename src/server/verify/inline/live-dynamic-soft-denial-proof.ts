/**
 * C62-W2-H3: soft-200 RBAC refusal-envelope proof and the recorded-response carrier of the live dynamic premise resolver
 * (`live-dynamic-role-premises.ts`; `layer: verify`, plain data). The kernel's `assessSoftDenial` owns the verdict; a
 * failed proof returns its own first unproven code so the resolver can surface it as a raw host fact.
 */
import {
  assessSoftDenial,
  type SoftDenialSample,
  type SoftDenialUnprovenCode,
} from '../../kernel/oracles/intra-tenant-rbac-soft-denial.ts'
import type { ResponseCarrier } from '../../kernel/support/response-leaves.ts'
import { decodeProtocolResponse, isSemanticSuccess } from '../../protocol/operation-ir.ts'
import { parseJsonSafe } from '../../protocol/slot-codec-framings.ts'
import type { RecordedRequestExchange } from '../../core/ports/recorded-exchange.ts'
import type {
  LiveDynamicDenialWitness,
  ResolveDynamicPremiseInput,
} from './live-dynamic-role-premises.ts'

const norm = (s: string | null | undefined): string =>
  typeof s === 'string' ? s.trim().toLowerCase() : ''
const normOrigin = (s: string): string => s.trim().toLowerCase().replace(/\/+$/, '')

/**
 * A recorded response as the kernel's leaf owner reads it (`responseLeaves`): raw body text plus decoded JSON, a
 * JSON-bodied text response decoded once here. Markup stays markup (`json: undefined`), never coerced to JSON.
 */
export function carrierOf(json: unknown, body: string | undefined): ResponseCarrier {
  if (json !== undefined && json !== null) return { body, json }
  const parsed = typeof body === 'string' && body.trim() ? parseJsonSafe(body) : null
  return { body, json: parsed?.ok ? parsed.value : undefined }
}

function softSample(
  ex: RecordedRequestExchange,
  seq: number,
  outranks: (persona: string) => boolean,
): SoftDenialSample {
  const persona = norm(ex.persona),
    principal = persona === 'anonymous' ? '' : persona,
    body = ex.responseBody ?? ''
  const dRes = decodeProtocolResponse(
    {
      origin: ex.origin,
      method: ex.method,
      path: ex.pathAndQuery,
      headers: ex.requestHeaders,
      body: ex.requestBody,
    },
    { status: ex.status, headers: ex.responseHeaders, body },
  )
  return {
    principal,
    outranks: principal !== '' && outranks(principal),
    // A redirect is what the protocol codec attests (`auth_redirect`: Next `x-action-redirect` / Flight redirect row),
    // never a header-name list; the kernel's own fact re-derivation (`assessFactSoftDenial`) stays the verdict.
    ok2xx: ex.status >= 200 && ex.status < 300 && dRes.denialReason !== 'auth_redirect',
    substantive: isSemanticSuccess(dRes) && dRes.hasSubstantiveData && body.trim().length > 0,
    // The kernel seals the recorded exchange itself: raw body text wins over the pre-parsed record.
    exchange: { ...ex, seq },
  }
}

/**
 * P0-1: prove a soft-200 candidate witness over the ledger's corroboration plus the round's own exchanges (the kernel
 * sees exactly these: ledger hops first, round hops after). Returns the ledger exchanges to inject in recorded order,
 * or the kernel's own first unproven soft-denial code (surfaced as the resolver's `unresolved=` fact).
 */
export type SoftProof =
  | { readonly ok: true; readonly exchanges: readonly RecordedRequestExchange[] }
  | { readonly ok: false; readonly code: SoftDenialUnprovenCode }
export function provenSoftDenial(
  w: LiveDynamicDenialWitness,
  input: ResolveDynamicPremiseInput,
  tenant: string,
): SoftProof {
  const outranks = (persona: string): boolean => {
    const info = input.roleOf(persona)
    return !!info?.role && info.roleRank > input.probeRank && norm(info.tenant) === tenant
  }
  const origin = normOrigin(w.origin),
    roundIds = new Set(input.allExchanges.map(e => e.exchangeId))
  const ledger = new Map<string, RecordedRequestExchange>()
  for (const e of [w.ownerExchange, w.memberExchange, ...(w.softCorroboration ?? [])])
    if (!roundIds.has(e.exchangeId)) ledger.set(e.exchangeId, e)
  const recorded = [...ledger.values()].sort((a, b) => a.timestampMs - b.timestampMs)
  const round = [...input.allExchanges]
    .filter(e => normOrigin(e.origin) === origin)
    .sort((a, b) => (a.seq ?? 0) - (b.seq ?? 0))
    .map((e): RecordedRequestExchange => ({
      exchangeId: e.exchangeId,
      origin: e.origin,
      method: e.method,
      pathAndQuery:
        e.query && Object.keys(e.query).length > 0
          ? `${e.path}?${new URLSearchParams(e.query).toString()}`
          : e.path,
      persona: e.actorPersona ?? 'anonymous',
      status: e.status,
      ...(e.requestHeaders ? { requestHeaders: { ...e.requestHeaders } } : {}),
      ...(typeof e.requestBody === 'string' ? { requestBody: e.requestBody } : {}),
      ...(e.responseHeaders ? { responseHeaders: { ...e.responseHeaders } } : {}),
      ...(typeof e.responseBody === 'string' ? { responseBody: e.responseBody } : {}),
      ...(e.responseJson !== undefined ? { responseJson: e.responseJson } : {}),
      timestampMs: e.seq ?? 0,
    }))
  const samples = [...recorded, ...round].map((e, i) => softSample(e, i, outranks))
  const v = assessSoftDenial(w.memberExchange.exchangeId, samples)
  if (!v.ok) return v
  const cited = new Set([
    ...v.corroboratingIds,
    w.ownerExchange.exchangeId,
    w.memberExchange.exchangeId,
  ])
  return { ok: true, exchanges: recorded.filter(e => cited.has(e.exchangeId)) }
}
