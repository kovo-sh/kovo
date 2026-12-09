/**
 * Authenticated App Router page / chunk harvest for the runtime `/surface/` binding.
 *
 *   - gate: the lane runs only after the anonymous Layer 3 harvest observed a Next.js wire signal (client chunk refs,
 *     `x-powered-by: Next.js`, `__NEXT_DATA__`, an RSC flight response, or a 307/308 landing redirect while an
 *     authenticated persona exists) — a non-Next.js origin pays zero extra broker exchanges;
 *   - persona split: page documents are fetched as the first credentialed persona (same-origin redirects followed by
 *     hand, scope-jailed by origin); static build chunks are public assets and are fetched as the anonymous persona,
 *     so a chunk is never a persona-bearing (differential) exchange;
 *   - `[param]` binding: authenticated landing / page bodies (HTML, RSC flight, JSON) are indexed for structural id
 *     candidates (`next-route-param-bodies.ts`), so a 200 landing that redirects client-side (no 307 to follow) still
 *     materializes `/<scope>/:id/...` page templates with this session's ids;
 *   - output: compiled 40/42-hex Server Action identities (validated by the shared `#next-action:` wire-target rule)
 *     bound to their page route, as `POST <page>#next-action:<id>`.
 */
import type { RuntimeHttpResponse, RuntimeWireTemplate } from '../core/ports/kovo-scan-runtime.ts'
import { appRouterCanonicalPaths } from '../discovery/next-flight-canonical.ts'
import {
  NextPageChunkHarvester,
  extractNextPageChunkRefs,
  liveAppRouterPageSeeds,
} from '../discovery/next-page-chunk-harvest.ts'
import {
  bindRouteParamCandidates,
  noteRouteParamBody,
  routeParamCandidatesFor,
} from '../discovery/next-route-param-bodies.ts'
import { NextServerActionLedger } from '../discovery/nextjs-server-actions.ts'
import { PHASE0_INNER_CONCURRENCY } from '../discovery/providers/phase0/origin-runtime.ts'
import { extractHtmlLinksAndScripts } from '../discovery/providers/phase0/surface-parsers.ts'
import { stripSyntheticOperationFragment } from '../protocol/wire-target.ts'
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
    // Repo page templates plus `[param]` App Router page chunk paths the landing names (black-box parity).
    const extraSeeds = liveAppRouterPageSeeds(scripts, ledger.hints())
    const templates = [
      ...new Set(
        [...ledger.appRouterPageSeeds(deps.repoDir ?? undefined), ...extraSeeds].map(s => s.route),
      ),
    ]
    ceiling = resolveNextPostHarvestPageLaneRequests(templates.length)
    const links = [...new Set([...first.links, ...appRouterCanonicalPaths(landing.res.body)])]
    // Run-scoped candidate index (WeakMap-keyed): only this persona's authenticated 200 bodies feed it.
    const paramScope = {}
    const visit = async (url: URL, body: string) => {
      const page = extractHtmlLinksAndScripts(body, deps.origin)
      noteRouteParamBody(paramScope, body)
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
      // Query strings stay: `?<name>Id=<id>` redirect targets bind `:param` templates by stem.
      concreteUrls: [`${landing.url.pathname}${landing.url.search}`],
      extraSeeds,
      ids: () =>
        bindRouteParamCandidates(routeParamCandidatesFor(paramScope).candidates, templates),
      shouldStop: () => used >= ceiling,
      visit: async route => {
        const page = await get(persona.name, route)
        if (page?.res.status === 200) await visit(page.url, page.res.body)
        return page ? [`${page.url.pathname}${page.url.search}`] : []
      },
    })
    if (deps.repoDir) ledger.nameFromBuildManifest(deps.repoDir)
    if (truncated || used >= ceiling) deps.bump('surface.next_actions.harvest_truncated')
    const clipped = routeParamCandidatesFor(paramScope).clipped
    if (clipped > 0) deps.bump('surface.next_actions.param_candidates_truncated', clipped)
    const out: HarvestedNextAction[] = []
    for (const h of ledger.hints()) {
      if (!h.pageRoute) continue
      // The shared wire-target rule (40-hex, or 42-hex on Next.js 15+) that later translates this opId to the wire.
      const wire = stripSyntheticOperationFragment(`${h.pageRoute}#next-action:${h.actionId}`)
      if (!wire.ok || wire.suffix?.protocol !== 'next-action') {
        deps.bump('surface.next_actions.malformed_action_id')
        continue
      }
      out.push({
        method: 'POST',
        pathTemplate: h.pageRoute,
        opId: `POST ${h.pageRoute}#next-action:${wire.suffix.opId}`,
        ...(h.exportName ? { exportName: h.exportName } : {}),
      })
    }
    deps.bump('surface.next_actions.harvested', out.length)
    return out
  }
  return { observe, harvest }
}
