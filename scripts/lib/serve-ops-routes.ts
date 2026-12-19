/** Authenticated ops endpoints: kill switch, receipt export, QA anomalies (split from `scripts/serve.ts`). */
import { exportRunReceiptBundle } from '../../src/server/receipt-export.ts'
import {
  clearQaAnomalies,
  isQaAnomaliesEnabled,
  listQaAnomalies,
  QA_ANOMALIES_MAX_ENTRIES,
  qaAnomalyKinds,
  recordQaAnomaly,
} from '../../src/server/qa-anomalies.ts'
import type { QaAnomalyKind } from '../../src/server/qa-anomalies.ts'
import { TenantIsolationError } from '../../src/server/store.ts'
import {
  isBodyTooLargeError,
  parseKillSwitchTenantId,
  parseOptionalTenantId,
  readBoundedJsonBody,
  reject,
  sendJson,
  type ServeRouteContext,
} from './serve-http-guards.ts'

const validQaAnomalyKinds: ReadonlySet<string> = new Set(qaAnomalyKinds)

/** `/api/ops/kill-switch` (v7 M4 Production Ops: global < 2s kill-switch control endpoint). */
export async function handleKillSwitchRequest(ctx: ServeRouteContext): Promise<void> {
  const { req, res, path, method, origin, now, killSwitch, storeHandle } = ctx
  if (method === 'GET' || method === 'HEAD') {
    const tenantCheck = parseKillSwitchTenantId(path.searchParams.get('tenantId'))
    if (!tenantCheck.ok) return sendJson(res, 400, { error: tenantCheck.error })
    const state = killSwitch.status(tenantCheck.value)
    if (method === 'HEAD') {
      res
        .writeHead(200, {
          'content-type': 'application/json; charset=utf-8',
          'cache-control': 'no-store',
        })
        .end()
      return
    }
    return sendJson(res, 200, state)
  }
  if (method !== 'POST') return reject(res, 405, 'Method not allowed.')
  if (req.headers.origin !== origin) return reject(res, 403, 'Unexpected origin.')
  let body: Record<string, unknown>
  try {
    body = await readBoundedJsonBody(req)
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Invalid JSON body.'
    return sendJson(res, isBodyTooLargeError(err) || msg.includes('too large') ? 413 : 400, {
      error: msg,
    })
  }
  const action = typeof body.action === 'string' ? body.action.toLowerCase() : 'trip'
  if (action !== 'trip' && action !== 'reset') {
    return sendJson(res, 400, { error: 'action must be "trip" or "reset".' })
  }
  const tenantCheck = parseKillSwitchTenantId(body.tenantId)
  if (!tenantCheck.ok) return sendJson(res, 400, { error: tenantCheck.error })
  const tenantId = tenantCheck.value
  const state =
    action === 'trip'
      ? killSwitch.trip({
          reason:
            typeof body.reason === 'string' && body.reason.trim()
              ? body.reason.trim()
              : 'Operator triggered emergency kill switch via HTTP API.',
          trippedBy: 'operator:http',
          tenantId,
          now: now(),
        })
      : killSwitch.reset({
          resetBy: 'operator:http',
          ...(tenantId ? { tenantId } : {}),
          now: now(),
        })
  if (storeHandle) {
    try {
      storeHandle.appendTenantAuditLog({
        tenantId: tenantId ?? 'default',
        actor: 'operator:http',
        action: action === 'trip' ? 'ops.kill_switch.tripped' : 'ops.kill_switch.reset',
        resourceKind: 'kill_switch',
        outcome: action === 'trip' ? 'tripped' : 'allowed',
        detail: {
          reason: state.reason,
          generation: state.generation,
          scope: tenantId ? 'tenant' : 'global',
        },
        now: now(),
      })
    } catch {
      // Never block kill-switch response if audit log write fails.
    }
  }
  return sendJson(res, 200, state)
}

/** `/api/runs/:runId/receipts/export` (v7 M4 Production Ops: portable signed ProofReceipt bundle export). */
export function handleReceiptExportRequest(ctx: ServeRouteContext, runId: string): void {
  const { res, path, method, now, storeHandle } = ctx
  if (method !== 'GET') return reject(res, 405, 'Method not allowed.')
  if (!storeHandle) {
    return sendJson(res, 503, { error: 'Store is not attached to this local server.' })
  }
  const zdrParam = path.searchParams.get('zdr')
  const zdr =
    zdrParam === '1' || zdrParam === 'true'
      ? true
      : zdrParam === '0' || zdrParam === 'false'
        ? false
        : undefined
  const tenantCheck = parseOptionalTenantId(path.searchParams.get('tenantId'))
  if (!tenantCheck.ok) return sendJson(res, 400, { error: tenantCheck.error })
  const tenantId = tenantCheck.value ?? undefined
  try {
    const bundle = exportRunReceiptBundle(storeHandle, runId, {
      ...(zdr !== undefined ? { zdr } : {}),
      ...(tenantId ? { tenantId } : {}),
      actor: 'operator:http',
      now: now(),
    })
    return sendJson(res, 200, bundle, {
      'content-disposition': `attachment; filename="kovo-receipts-${runId.slice(0, 12)}.json"`,
    })
  } catch (err) {
    if (err instanceof TenantIsolationError) {
      return sendJson(res, 403, { error: err.message, code: err.code })
    }
    const message = err instanceof Error ? err.message : 'Unable to export run receipts.'
    if (/unknown run|not found/i.test(message)) {
      return sendJson(res, 404, { error: message })
    }
    if (isQaAnomaliesEnabled()) {
      recordQaAnomaly({
        kind: 'unexpected_ui_rpc_error',
        routeOrOrigin: path.pathname,
        summary: `Receipt export failed with HTTP 500: ${message}`,
        detail: {
          source: 'serve_receipt_export',
          method,
          statusCode: 500,
        },
      })
    }
    return sendJson(res, 500, { error: message })
  }
}

/** Move 4: opt-in QA Anomaly Recorder endpoint (404 unless `KOVO_QA_ANOMALIES === '1'`). */
export function handleQaAnomaliesRequest(ctx: ServeRouteContext): void {
  const { req, res, path, method, origin } = ctx
  if (!isQaAnomaliesEnabled()) {
    return sendJson(res, 404, { error: 'Not found.' })
  }
  if (method === 'GET' || method === 'HEAD') {
    const rawKind = path.searchParams.get('kind')?.trim()
    let kind: QaAnomalyKind | undefined
    if (rawKind) {
      if (!validQaAnomalyKinds.has(rawKind)) {
        return sendJson(res, 400, { error: 'Invalid kind filter.' })
      }
      kind = rawKind as QaAnomalyKind
    }
    const rawLimit = path.searchParams.get('limit')?.trim()
    let limit: number | undefined
    if (rawLimit) {
      if (!/^\d+$/.test(rawLimit)) {
        return sendJson(res, 400, { error: 'Invalid limit parameter.' })
      }
      limit = Number(rawLimit)
    }
    const rawSinceTs = path.searchParams.get('sinceTs')?.trim()
    let sinceTs: number | undefined
    if (rawSinceTs) {
      if (!/^\d+$/.test(rawSinceTs)) {
        return sendJson(res, 400, { error: 'Invalid sinceTs parameter.' })
      }
      sinceTs = Number(rawSinceTs)
    }
    if (method === 'HEAD') {
      res
        .writeHead(200, {
          'content-type': 'application/json; charset=utf-8',
          'cache-control': 'no-store',
        })
        .end()
      return
    }
    const anomalies = listQaAnomalies({
      ...(kind ? { kind } : {}),
      ...(limit !== undefined ? { limit } : {}),
      ...(sinceTs !== undefined ? { sinceTs } : {}),
    })
    return sendJson(res, 200, {
      enabled: true,
      maxEntries: QA_ANOMALIES_MAX_ENTRIES,
      count: anomalies.length,
      anomalies,
    })
  }
  if (method === 'DELETE') {
    if (req.headers.origin !== origin) return reject(res, 403, 'Unexpected origin.')
    req.resume()
    clearQaAnomalies()
    return sendJson(res, 200, { ok: true, cleared: true })
  }
  return reject(res, 405, 'Method not allowed.')
}
