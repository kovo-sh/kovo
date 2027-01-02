/**
 * Test-only modern-SaaS kernel input builders for the `paths.modernSaas` parity corpus cases.
 *
 * The retired `verify_corroborated` host bridge (`corroborated-verify.ts` + `modern-saas-corroborator.ts`) used to be
 * the only driver of these cases. It is deleted, so the parity suite now drives the UNTOUCHED confirmation kernel
 * directly: broker-recorded exchanges (via the product `captureV9ExchangeCustody`) are replayed into a `HostFactLog`,
 * minted into host-verified witnesses, and evaluated by the kernel call production makes: `evaluateSignedUrlUploadPolicy`
 * over the recorded mint body. The `sca_corroborated_cve` and `xff_ratelimit_bypass` evaluators are deleted, so their
 * cases are pinned as unregistered in `path-parity.test.ts`.
 *
 * Host premises that the retired bridge derived from repo inspection are set to the ATTACKER-FAVORABLE value here
 * (handler lacks a source size bound), so every FP case must
 * be rejected by the kernel's own exchange-side checks, never by a missing host premise.
 */
import type { HostExchangeCustodyMeta } from '../../src/server/engine/exchange-custody-helpers.ts'
import {
  computeHostExchangeContentDigest,
  createHostVerifiedExchangeWitness,
  createKernel,
  type HostVerifiedExchangeWitness,
  type ModernSaasOracleVerdict,
  type SignedUrlUploadPolicyInput,
} from '../../src/server/kernel/index.ts'
import type { RecordedRequestExchange } from '../../src/server/core/ports/recorded-exchange.ts'

export interface ModernSaasParityRequest {
  readonly kind: 'signed_url_upload_policy'
  readonly handlerFile: string
  readonly handlerSymbol: string
  readonly liveExchangeId: string
}

/** Broker-recorded exchange joined with its strict host custody metadata. */
export interface CustodyExchange {
  readonly recorded: RecordedRequestExchange
  readonly meta: HostExchangeCustodyMeta
}

export interface ModernSaasKernelCase {
  readonly request: ModernSaasParityRequest
  readonly exchanges: ReadonlyMap<string, CustodyExchange>
  readonly nowMs: number
  readonly repoFiles?: Readonly<Record<string, string>>
}

const reqHeaders = (ex: CustodyExchange): Record<string, string> => ({
  ...ex.meta.brokerReqHeaders,
})

function witness(ex: CustodyExchange): HostVerifiedExchangeWitness {
  const r = ex.recorded
  return createHostVerifiedExchangeWitness(
    r.exchangeId,
    'broker_transcript',
    computeHostExchangeContentDigest({
      exchangeId: r.exchangeId,
      origin: r.origin,
      method: r.method,
      pathAndQuery: r.pathAndQuery,
      status: r.status,
      requestHeaders: reqHeaders(ex),
      responseHeaders: r.responseHeaders ?? null,
      rawRequestBody: r.requestBody ?? null,
      rawResponseBody: r.responseBody ?? null,
    }),
  )
}

const rejected = (
  oracleId: ModernSaasOracleVerdict['oracleId'],
  rejectedBy: string,
): ModernSaasOracleVerdict =>
  Object.freeze({
    confirmed: false,
    oracleId,
    reason: rejectedBy,
    rejectedBy,
    missingEvidence: Object.freeze([]),
    evidence: Object.freeze({}),
  }) as unknown as ModernSaasOracleVerdict

function responseJsonObject(ex: CustodyExchange): Record<string, unknown> | null {
  const j = ex.recorded.responseJson
  if (j && typeof j === 'object' && !Array.isArray(j)) return j as Record<string, unknown>
  try {
    const parsed: unknown = JSON.parse(ex.recorded.responseBody ?? '')
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : null
  } catch {
    return null
  }
}

/** Flat minted-URL bundle read from the corpus mint response (top-level `uploadUrl`/`url`, `method`, `headers`, `fields`, `policy`). */
function mintedBundle(json: Record<string, unknown>, ex: CustodyExchange) {
  const str = (k: string): string | null =>
    typeof json[k] === 'string' ? (json[k] as string).trim() : null
  const objOf = (k: string): Record<string, unknown> | null =>
    json[k] && typeof json[k] === 'object' && !Array.isArray(json[k])
      ? (json[k] as Record<string, unknown>)
      : null
  const headers = objOf('headers')
  const location =
    Object.entries(ex.recorded.responseHeaders ?? {})
      .find(([k]) => k.toLowerCase() === 'location')?.[1]
      ?.trim() ?? ''
  const policy = typeof json.policy === 'string' ? json.policy : objOf('policy')
  return {
    mintedUrl:
      str('uploadUrl') ??
      str('signedUrl') ??
      str('url') ??
      (location.startsWith('https://') ? location : ''),
    mintedMethod: str('method')?.toUpperCase() ?? null,
    mintedHeaders: headers
      ? (Object.fromEntries(
          Object.entries(headers).filter(([, v]) => typeof v === 'string'),
        ) as Record<string, string>)
      : null,
    fields: objOf('fields'),
    policy: policy ?? null,
  }
}

function signedUrlInput(
  c: ModernSaasKernelCase,
  req: ModernSaasParityRequest,
  live: CustodyExchange,
): SignedUrlUploadPolicyInput | null {
  const json = responseJsonObject(live)
  if (!json) return null
  const src = c.repoFiles?.[req.handlerFile] ?? ''
  const allowedBuckets = [...src.matchAll(/(?:bucket\(|Bucket:\s*)['"]([^'"]+)['"]/g)].map(
    m => m[1]!,
  )
  const r = live.recorded
  return {
    handler: {
      handlerFile: req.handlerFile,
      handlerSymbol: req.handlerSymbol,
      missingSizeBoundInSource: true,
      allowedBuckets,
    },
    exchange: {
      hostWitness: witness(live),
      signedExchangeId: r.exchangeId,
      status: r.status,
      persona: live.meta.actor,
      personaPrivilege: live.meta.personaPrivilege,
      wireCredentialProvenance: live.meta.wireCredentialProvenance ?? null,
      requestBody: r.requestBody ?? null,
      requestHeaders: reqHeaders(live),
      pathAndQuery: r.pathAndQuery,
      contentType: r.mediaType ?? null,
      responseHeaders: r.responseHeaders ?? null,
      rawResponseBody: r.responseBody ?? null,
      ...mintedBundle(json, live),
    },
    nowMs: c.nowMs,
  }
}

/** Evaluate one corpus case through the confirmation kernel. */
export function evaluateModernSaasKernelCase(c: ModernSaasKernelCase): ModernSaasOracleVerdict {
  const live = c.exchanges.get(c.request.liveExchangeId)
  if (!live)
    throw new Error(
      `modernSaas parity: cited exchange ${c.request.liveExchangeId} was not recorded`,
    )
  const input = signedUrlInput(c, c.request, live)
  if (!input) return rejected('signed_url_upload_policy', 'signed_url_missing_response_json')
  return createKernel({ env: { epochMs: c.nowMs } }).evaluateSignedUrlUploadPolicy(input)
}
