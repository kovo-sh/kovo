import { NEXT_ACTION_ID_RE } from '../core/http/next-flight.ts'

/** Live Next.js App Router Server Action extracted during Phase-0 client-bundle analysis. */
export interface RuntimeServerAction {
  readonly origin: string
  readonly actionId: string
  readonly exportName?: string
  readonly pagePath?: string
  readonly pageRoute?: string
}

/** True when `raw` is a live 40- or 42-hex Next.js Server Action hash (never a JS export name). */
export function isHexActionId(raw: string | undefined): boolean {
  return typeof raw === 'string' && NEXT_ACTION_ID_RE.test(raw.trim())
}

/** Read Phase-0 `next_server_actions` note facts persisted by `NextServerActionLedger.flush` from storage. */
export function loadRuntimeServerActionsFromStorage(
  storage: {
    listFacts?: (runId: string, filter?: { includeTainted?: boolean; kind?: string; limit?: number }) => ReadonlyArray<{
      id: string; kind: string; origin?: string | null; data?: Record<string, unknown> | null; tainted?: boolean
    }>
  },
  runId: string,
): RuntimeServerAction[] {
  const out: RuntimeServerAction[] = []
  const seen = new Set<string>()
  try {
    const facts = storage.listFacts?.(runId, { includeTainted: false, kind: 'note', limit: 200 }) ?? []
    for (const fact of facts) {
      if (fact.tainted) continue
      const data = fact.data && typeof fact.data === 'object' ? fact.data : null
      if (!data || data.subkind !== 'next_server_actions' || !Array.isArray(data.actions)) continue
      const fallbackOrigin = typeof data.origin === 'string' && data.origin.trim() ? data.origin.trim() : (typeof fact.origin === 'string' ? fact.origin.trim() : '')
      for (const raw of data.actions) {
        if (!raw || typeof raw !== 'object') continue
        const rec = raw as Record<string, unknown>
        const actionId = typeof rec.actionId === 'string' ? rec.actionId.trim().toLowerCase() : ''
        if (!isHexActionId(actionId)) continue
        const origin = (typeof rec.origin === 'string' && rec.origin.trim() ? rec.origin.trim() : fallbackOrigin).toLowerCase()
        if (!origin) continue
        const key = `${origin}|${actionId}`
        if (seen.has(key)) continue
        seen.add(key)
        const exportName = typeof rec.exportName === 'string' && rec.exportName.trim() ? rec.exportName.trim() : undefined
        const pagePath = typeof rec.pagePath === 'string' && rec.pagePath.trim() ? rec.pagePath.trim()
          : (typeof rec.pageRoute === 'string' && rec.pageRoute.trim() ? rec.pageRoute.trim() : undefined)
        out.push({ origin, actionId, ...(exportName ? { exportName } : {}), ...(pagePath ? { pagePath } : {}) })
      }
    }
  } catch { /* Phase-0 facts are additive */ }
  return out
}
