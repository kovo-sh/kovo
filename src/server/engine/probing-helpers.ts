
import type { CodeAuditHypothesis, CodeGuidedHypothesis } from './engine-types.ts'

/** Live Next.js App Router Server Action extracted during Phase-0 client-bundle analysis. */
export interface RuntimeServerAction {
  readonly origin: string
  readonly actionId: string
  readonly exportName?: string
  readonly pagePath?: string
  readonly pageRoute?: string
}

const HEX_ACTION_ID_RE = /^[0-9a-f]{40,42}$/i
const REPEATED_SLASH_RE = /\/{2,}/g

/** True when `raw` is a live 40- or 42-hex Next.js Server Action hash (never a JS export name). */
export function isHexActionId(raw: string | undefined): boolean {
  return typeof raw === 'string' && HEX_ACTION_ID_RE.test(raw.trim())
}

/** Normalize an app `basePath` (e.g. `"/hub/"` -> `"/hub"`; root `"/"` or blank -> `""`). */
export function normalizeBasePath(raw: string | undefined): string {
  if (typeof raw !== 'string') return ''
  const trimmed = raw.trim()
  if (trimmed.length === 0) return ''
  const withSlash = trimmed.startsWith('/') ? trimmed : `/${trimmed}`
  const collapsed = withSlash.replace(REPEATED_SLASH_RE, '/')
  const cleaned = collapsed.length > 1 && collapsed.endsWith('/') ? collapsed.slice(0, -1) : collapsed
  return cleaned === '/' ? '' : cleaned
}

/**
 * Prefix `rawPath` with `basePath` while preserving query strings, never stripping `basePath`,
 * never double-prefixing (`/hub/hub/...`), and leaving placeholders or `action:<name>` markers intact.
 */
export function applyBasePath(basePath: string | undefined, rawPath: string): string {
  const bp = normalizeBasePath(basePath)
  if (!rawPath) return bp || '/'
  if (rawPath.startsWith('{') && !rawPath.startsWith('{/')) return rawPath
  if (rawPath.startsWith('action:') || rawPath.startsWith('/action:')) return rawPath
  if (rawPath.startsWith('http://') || rawPath.startsWith('https://')) {
    try {
      const u = new URL(rawPath)
      return `${u.origin}${applyBasePath(bp, u.pathname)}${u.search}${u.hash}`
    } catch {
      return rawPath
    }
  }
  const qIdx = rawPath.indexOf('?')
  const pathPart = qIdx >= 0 ? rawPath.slice(0, qIdx) : rawPath
  const queryPart = qIdx >= 0 ? rawPath.slice(qIdx) : ''
  const withSlash = pathPart.startsWith('/') ? pathPart : `/${pathPart}`
  const collapsed = withSlash.replace(REPEATED_SLASH_RE, '/')
  const p = collapsed.length > 1 && collapsed.endsWith('/') ? collapsed.slice(0, -1) : collapsed
  if (!bp) return `${p}${queryPart}`
  if (p === bp || p.startsWith(`${bp}/`)) return `${p}${queryPart}`
  const joined = p === '/' ? bp : `${bp}${p}`
  return `${joined}${queryPart}`
}

/** Resolve the concrete page path on which a live Next.js Server Action is invoked (`POST <pagePath>`). */
export function resolveServerActionPagePath(action: Pick<RuntimeServerAction, 'pagePath' | 'pageRoute'>): string {
  const raw = (action.pagePath ?? action.pageRoute ?? '/').trim()
  if (!raw) return '/'
  const withSlash = raw.startsWith('/') ? raw : `/${raw}`
  const collapsed = withSlash.replace(REPEATED_SLASH_RE, '/')
  return collapsed.length > 1 && collapsed.endsWith('/') ? collapsed.slice(0, -1) : collapsed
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

export type HeaderPresenceLeadView = Partial<Pick<CodeAuditHypothesis, 'origin' | 'method' | 'pathTemplate' | 'authCheck' | 'sinkKind' | 'summary' | 'detail'>>
  & Partial<Pick<CodeGuidedHypothesis, 'anomalyKind' | 'authStrength'>>

/** True when a dossier lead indicates a header-presence-only, weak-guard, or missing-gateway auth boundary. */
export function isHeaderPresenceOrGatewayHypothesis(h: HeaderPresenceLeadView): boolean {
  if (h.anomalyKind === 'missing_gateway_vs_siblings' || h.anomalyKind === 'weak_guard_vs_siblings' || h.authStrength === 'header_presence_only') return true
  const auth = typeof h.authCheck === 'string' ? h.authCheck.toLowerCase() : ''
  if (auth.includes('header_presence_only') || auth.includes('missing_gateway_vs_siblings') || auth.includes('weak_guard_vs_siblings')) return true
  const detail = typeof h.detail === 'string' ? h.detail.toLowerCase() : ''
  if (detail.includes('header_presence_only') || detail.includes('missing_gateway_vs_siblings') || detail.includes('weak_guard_vs_siblings')) return true
  const summary = typeof h.summary === 'string' ? h.summary.toLowerCase() : ''
  return summary.includes('header_presence_only') || summary.includes('missing_gateway_vs_siblings') || summary.includes('weak_guard_vs_siblings')
}
