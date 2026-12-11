/**
 * Test fixture builder: a `HostFactLog` over fixture `RecordedRequestExchange[]` (persona tenant/role attribution from
 * the fixture persona map). Production logs are host-recorded by the broker; this only shapes test inputs.
 */
import type { ResolvedPersona } from '../../src/server/boundary/custody/vault.ts'
import type { RecordedRequestExchange } from '../../src/server/core/ports/recorded-exchange.ts'
import { HostFactLog, type HostExchangeFact } from '../../src/server/host-fact-log.ts'

/** Optional provenance metadata fixtures may carry alongside a `RecordedRequestExchange`. */
interface RecordedExchangeProvenanceMeta {
  readonly consumedCapabilities?: readonly string[]
  readonly consumedCapabilityId?: string | null
  readonly derivedCredentialId?: string | null
  readonly emittedCapabilities?: readonly string[]
  readonly injectedRequestDigests?: readonly string[]
}

export function buildFactLogFromRecordedExchanges(
  exchanges: readonly RecordedRequestExchange[],
  personas?: ReadonlyMap<string, ResolvedPersona>,
): HostFactLog {
  const factLog = new HostFactLog({})
  exchanges.forEach((ex, i) => {
    const meta = ex as RecordedRequestExchange & RecordedExchangeProvenanceMeta
    const pRec = ex.persona ? personas?.get(ex.persona) : undefined
    const caps = [
      ...new Set(
        [
          ...(meta.consumedCapabilities ?? []),
          ...(meta.consumedCapabilityId ? [meta.consumedCapabilityId] : []),
          ...(meta.derivedCredentialId ? [meta.derivedCredentialId] : []),
        ].filter(c => c.length > 0),
      ),
    ]
    const at = ex.timestampMs ?? (i + 1) * 10
    factLog.recordExchange({
      seq: i + 1,
      exchangeId: ex.exchangeId,
      origin: ex.origin,
      method: ex.method,
      pathAndQuery: ex.pathAndQuery,
      status: ex.status,
      requestHeaders: ex.requestHeaders ?? {},
      rawRequestBody:
        ex.requestBody ?? (ex.requestJson !== undefined ? JSON.stringify(ex.requestJson) : null),
      responseHeaders: ex.responseHeaders ?? {},
      rawResponseBody:
        ex.responseBody ?? (ex.responseJson !== undefined ? JSON.stringify(ex.responseJson) : null),
      actor: ex.persona ?? null,
      ...(pRec?.tenantRef ? { actorTenant: pRec.tenantRef } : {}),
      ...(pRec?.privilege ? { actorRole: pRec.privilege as HostExchangeFact['actorRole'] } : {}),
      ...(caps.length > 0
        ? {
            consumedCapabilities: caps,
            consumedCapabilityId: meta.consumedCapabilityId ?? meta.derivedCredentialId ?? caps[0]!,
          }
        : {}),
      ...(meta.emittedCapabilities && meta.emittedCapabilities.length > 0
        ? { emittedCapabilities: meta.emittedCapabilities }
        : {}),
      ...(meta.injectedRequestDigests && meta.injectedRequestDigests.length > 0
        ? { injectedRequestDigests: meta.injectedRequestDigests }
        : {}),
      timestampMs: at,
      startedAt: at,
    })
  })
  return factLog
}
