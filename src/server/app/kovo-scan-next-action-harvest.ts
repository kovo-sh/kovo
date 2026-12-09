/**
 * Authenticated App Router page / chunk harvest for the runtime `/surface/` binding.
 *
 *   - gate: the lane runs only after the anonymous Layer 3 harvest observed a Next.js wire signal (client chunk refs,
 *     `x-powered-by: Next.js`, `__NEXT_DATA__`, an RSC flight response, or a 307/308 landing redirect while an
 *     authenticated persona exists) — a non-Next.js origin pays zero extra broker exchanges;
 *   - persona split: page documents are fetched as the first credentialed persona (same-origin redirects followed by
 *     hand, scope-jailed by origin); static build chunks are public assets and are fetched as the anonymous persona,
 *     so a chunk is never a persona-bearing (differential) exchange;
 *   - output: compiled 40-hex Server Action identities bound to their page route, as `POST <page>#next-action:<id>`.
 */
import type { RuntimeHttpResponse, RuntimeWireTemplate } from '../core/ports/kovo-scan-runtime.ts'
import { appRouterCanonicalPaths } from '../discovery/next-flight-canonical.ts'
import {
  NextPageChunkHarvester,
  extractNextPageChunkRefs,
} from '../discovery/next-page-chunk-harvest.ts'
import { NextServerActionLedger } from '../discovery/nextjs-server-actions.ts'
import { PHASE0_INNER_CONCURRENCY } from '../discovery/providers/phase0/origin-runtime.ts'
import { extractHtmlLinksAndScripts } from '../discovery/providers/phase0/surface-parsers.ts'
import { resolveNextPostHarvestPageLaneRequests } from '../run-safety-budgets.ts'
import { ANONYMOUS_PERSONA } from '../verify/coding-prove/persona-aliases.ts'
import type { RuntimeSurfaceDeps } from './kovo-scan-runtime-surface.ts'

const REDIRECT_STATUSES: ReadonlySet<number> = new Set([301, 302, 303, 307, 308])
/** Next.js App Router emits 307 (`redirect`) / 308 (`permanentRedirect`) for auth walls and middleware redirects. */
const NEXT_REDIRECT_STATUSES: ReadonlySet<number> = new Set([307, 308])

export type HarvestedNextAction = RuntimeWireTemplate & { readonly exportName?: string }

export interface NextActionHarvest {
  /** Feed every anonymous Layer 3 exchange; flips the gate on the first Next.js wire signal. */
  observe(url: string, res: RuntimeHttpResponse): void
  /** Persona-bound App Router page/chunk harvest; `[]` without a Next.js signal or a credentialed persona. */
  harvest(): Promise<readonly HarvestedNextAction[]>
}

function header(res: RuntimeHttpResponse, name: string): string {
  return Object.entries(res.headers).find(([key]) => key.toLowerCase() === name)?.[1] ?? ''
}

export function createNextActionHarvest(deps: RuntimeSurfaceDeps): NextActionHarvest {
  const persona = deps.personas.find(
    p =>
      p.name !== ANONYMOUS_PERSONA &&
      (Object.keys(p.headers ?? {}).length > 0 || Object.keys(p.cookies ?? {}).length > 0),
  )
  const landingPaths = new Set(['/', new URL(deps.targetUrl, deps.origin).pathname])
  let signal = false
  const observe = (url: string, res: RuntimeHttpResponse): void => {
    if (signal || !persona) return
    let parsed: URL
    try {
      parsed = new URL(url, deps.origin)
    } catch {
      deps.bump('surface.next_actions.invalid_observed_url')
      return
    }
    if (parsed.origin !== deps.origin) return
    signal =
      (NEXT_REDIRECT_STATUSES.has(res.status) && landingPaths.has(parsed.pathname)) ||
      /\bnext\.js\b/i.test(header(res, 'x-powered-by')) ||
      header(res, 'content-type').toLowerCase().startsWith('text/x-component') ||
      res.body.includes('__NEXT_DATA__') ||
      extractNextPageChunkRefs(res.body).length > 0
  }

  const harvest = async (): Promise<readonly HarvestedNextAction[]> => {
    if (!persona || !signal) return []
    deps.bump('surface.next_actions.lane_started')
    const ledger = new NextServerActionLedger()
    const visited = new Set<string>()
    let ceiling = resolveNextPostHarvestPageLaneRequests(0)
    let used = 0
    let truncated = false
    const onTruncate = (category: string, cap: number, observed: number) =>
      deps.bump(`surface.next_actions.${category}_truncated`, Math.max(1, observed - cap))
    const get = async (as: string, raw: string) => {
      let url = new URL(raw, deps.origin)
      while (url.origin === deps.origin) {
        if (used >= ceiling) {
          truncated = true
          return undefined
        }
        used += 1
        let res: RuntimeHttpResponse
        try {
          res = await deps.sendNoRedirect(as, { method: 'GET', url: url.href })
        } catch {
          deps.bump('surface.next_actions.fetch_failed')
          return undefined
        }
        deps.bump('surface.next_actions.harvest_exchanges')
        if (!REDIRECT_STATUSES.has(res.status)) return { url, res }
        const location = header(res, 'location')
        if (!location) return { url, res }
        let next: URL
        try {
          next = new URL(location, url)
        } catch {
          deps.bump('surface.next_actions.invalid_redirect')
          return undefined
        }
        if (next.origin !== deps.origin || visited.has(next.href)) return undefined
        visited.add(next.href)
        url = next
      }
      return undefined
    }
    const harvester = new NextPageChunkHarvester(ledger, {
      concurrency: PHASE0_INNER_CONCURRENCY,
      shouldStop: () => used >= ceiling,
      onTruncate,
      // Static build chunks are public assets: never a persona-bearing exchange.
      fetchChunk: async url => {
        const chunk = await get(ANONYMOUS_PERSONA, url)
        return chunk?.res.status === 200 ? chunk.res.body : undefined
      },
    })
    const landing = await get(persona.name, deps.targetUrl)
    if (!landing || landing.res.status !== 200) return []
    const first = extractHtmlLinksAndScripts(landing.res.body, deps.origin)
    const scripts = extractNextPageChunkRefs(landing.res.body, onTruncate)
    // A landing document without App Router client chunks has no authenticated chunks to inspect.
    if (scripts.length === 0) return []
    ceiling = resolveNextPostHarvestPageLaneRequests(
      ledger.appRouterPageSeeds(deps.repoDir ?? undefined).length,
    )
    const links = [...new Set([...first.links, ...appRouterCanonicalPaths(landing.res.body)])]
    const visit = async (url: URL, body: string) => {
      const page = extractHtmlLinksAndScripts(body, deps.origin)
      await harvester.harvestPage(url.href, body)
      for (const path of [...page.links, ...appRouterCanonicalPaths(body)]) {
        if (!links.includes(path)) links.push(path)
      }
    }
    await visit(landing.url, landing.res.body)
    await ledger.visitPageSeeds({
      origin: deps.origin,
      origins: [deps.origin],
      ...(deps.repoDir ? { reposDir: deps.repoDir } : {}),
      scripts,
      links,
      concreteUrls: [landing.url.pathname],
      shouldStop: () => used >= ceiling,
      visit: async route => {
        const page = await get(persona.name, route)
        if (page?.res.status === 200) await visit(page.url, page.res.body)
        return page ? [page.url.pathname] : []
      },
    })
    if (deps.repoDir) ledger.nameFromBuildManifest(deps.repoDir)
    if (truncated || used >= ceiling) deps.bump('surface.next_actions.harvest_truncated')
    const hints = ledger.hints().filter(h => h.pageRoute && /^[0-9a-f]{40}$/.test(h.actionId))
    deps.bump('surface.next_actions.harvested', hints.length)
    return hints.map(h => ({
      method: 'POST',
      pathTemplate: h.pageRoute!,
      opId: `POST ${h.pageRoute}#next-action:${h.actionId}`,
      ...(h.exportName ? { exportName: h.exportName } : {}),
    }))
  }
  return { observe, harvest }
}
