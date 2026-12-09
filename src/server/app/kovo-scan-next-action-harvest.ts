/**
 * Authenticated App Router page / chunk harvest for the runtime `/surface/` binding.
 *
 *   - gate: the lane runs only after the anonymous Layer 3 harvest observed a Next.js wire signal (client chunk refs,
 *     `x-powered-by: Next.js`, `__NEXT_DATA__`, an RSC flight response, or a 307/308 landing redirect while an
 *     authenticated persona exists) — a non-Next.js origin pays zero extra broker exchanges;
 *   - persona split: page documents are fetched as the first credentialed persona (same-origin redirects followed by
 *     hand, scope-jailed by origin); static build chunks are public assets and are fetched as the anonymous persona,
 *     so a chunk is never a persona-bearing (differential) exchange;
 *   - `[param]` binding: authenticated pages and JSON exchanges index this persona's structural ids. A missing id
 *     can trigger a read of a discovered GET collection within the same page/chunk request budget;
 *   - output: compiled 40/42-hex Server Action identities (validated by the shared `#next-action:` wire-target rule)
 *     bound to their page route, as `POST <page>#next-action:<id>`.
 */
import { isLogoutPath } from '../boundary/transport/session-destructive-path.ts'
import type { RuntimeHttpResponse, RuntimeWireTemplate } from '../core/ports/kovo-scan-runtime.ts'
import type { CapturedWireVaultPort } from '../core/ports/run-graph.ts'
import { normalizeRouteTemplate } from '../core/url/route-template.ts'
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
  routeParamCollectionName,
  routeParamCollectionNeeds,
} from '../discovery/next-route-param-bodies.ts'
import {
  materializeAppRouterRoute,
  NextServerActionLedger,
  routeParamIdsFromUrls,
} from '../discovery/nextjs-server-actions.ts'
import { PHASE0_INNER_CONCURRENCY } from '../discovery/providers/phase0/origin-runtime.ts'
import { extractHtmlLinksAndScripts } from '../discovery/providers/phase0/surface-parsers.ts'
import { stripSyntheticOperationFragment } from '../protocol/wire-target.ts'
import { RESOURCE_STATIC_ASSET_RE } from '../resource-harvest.ts'
import { resolveNextPostHarvestPageLaneRequests } from '../run-safety-budgets.ts'
import { ANONYMOUS_PERSONA } from '../verify/coding-prove/persona-aliases.ts'
import type { RuntimeSurfaceDeps } from './kovo-scan-runtime-surface.ts'

const REDIRECT_STATUSES: ReadonlySet<number> = new Set([301, 302, 303, 307, 308])
/** Next.js App Router emits 307 (`redirect`) / 308 (`permanentRedirect`) for auth walls and middleware redirects. */
const NEXT_REDIRECT_STATUSES: ReadonlySet<number> = new Set([307, 308])

export type HarvestedNextAction = RuntimeWireTemplate & { readonly exportName?: string }

export interface NextActionHarvestDeps extends RuntimeSurfaceDeps {
  readonly nextActionDiscovery?: {
    readonly vault: Pick<CapturedWireVaultPort, 'listReplayable'>
    readonly seedTemplates: readonly RuntimeWireTemplate[]
  }
}

export interface NextActionHarvest {
  /** Feed every anonymous Layer 3 exchange; flips the gate on the first Next.js wire signal. */
  observe(url: string, res: RuntimeHttpResponse): void
  /** Persona-bound App Router page/chunk harvest; `[]` without a Next.js signal or a credentialed persona. */
  harvest(discoveredGetPaths?: readonly string[]): Promise<readonly HarvestedNextAction[]>
}

function header(res: RuntimeHttpResponse, name: string): string {
  return Object.entries(res.headers).find(([key]) => key.toLowerCase() === name)?.[1] ?? ''
}

function isJsonSuccess(status: number, contentType: string): boolean {
  const type = contentType.split(';', 1)[0]?.trim().toLowerCase()
  return (
    status >= 200 &&
    status < 300 &&
    (type === 'application/json' || type === 'text/json' || !!type?.endsWith('+json'))
  )
}

function collectionTemplate(raw: string, origin: string): string | undefined {
  if (raw.includes('#') || !URL.canParse(raw, origin)) return undefined
  const url = new URL(raw, origin)
  if (url.origin !== origin || url.username || url.password || isLogoutPath(url.pathname))
    return undefined
  if (url.pathname.startsWith('/_next/static/') || RESOURCE_STATIC_ASSET_RE.test(url.pathname))
    return undefined
  return normalizeRouteTemplate(url.pathname, {
    preserveParamNames: true,
    collapseConcreteIds: false,
  })
}

export function createNextActionHarvest(deps: NextActionHarvestDeps): NextActionHarvest {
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

  const harvest = async (
    discoveredGetPaths: readonly string[] = [],
  ): Promise<readonly HarvestedNextAction[]> => {
    if (!persona || !signal) return []
    deps.bump('surface.next_actions.lane_started')
    const ledger = new NextServerActionLedger()
    const visited = new Set<string>()
    let ceiling = resolveNextPostHarvestPageLaneRequests(0)
    let used = 0
    let truncated = false
    const onTruncate = (category: string, cap: number, observed: number) =>
      deps.bump(`surface.next_actions.${category}_truncated`, Math.max(1, observed - cap))
    const get = async (as: string, raw: string, collection = false) => {
      let url = new URL(raw, deps.origin)
      while (url.origin === deps.origin) {
        if (used >= ceiling) {
          truncated = true
          return undefined
        }
        used += 1
        let res: RuntimeHttpResponse
        try {
          res = await deps.sendNoRedirect(as, {
            method: 'GET',
            url: url.href,
            ...(collection ? { headers: { accept: 'application/json' } } : {}),
          })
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
        if (
          next.origin !== deps.origin ||
          visited.has(next.href) ||
          (collection && isLogoutPath(next.pathname))
        )
          return undefined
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
    // Run-scoped candidate index (WeakMap-keyed): only this persona and origin supply IDs.
    const paramScope = {}
    const discovery = deps.nextActionDiscovery
    const captured = discovery?.vault.listReplayable({ origin: deps.origin }) ?? []
    const concreteUrls = new Set<string>()
    const ids = () =>
      bindRouteParamCandidates(routeParamCandidatesFor(paramScope).candidates, templates)
    const visit = async (url: URL, res: RuntimeHttpResponse) => {
      concreteUrls.add(`${url.pathname}${url.search}`)
      const { body } = res
      if (isJsonSuccess(res.status, header(res, 'content-type'))) {
        noteRouteParamBody(paramScope, body, url.pathname)
        return
      }
      const page = extractHtmlLinksAndScripts(body, deps.origin)
      noteRouteParamBody(paramScope, body)
      await harvester.harvestPage(url.href, body)
      for (const path of [...page.links, ...appRouterCanonicalPaths(body)]) {
        if (!links.includes(path)) links.push(path)
      }
    }
    await visit(landing.url, landing.res)
    for (const frame of captured) {
      if (frame.persona !== persona.name || !isJsonSuccess(frame.status, frame.responseMediaType))
        continue
      const path = collectionTemplate(frame.pathAndQuery, deps.origin)
      if (path) noteRouteParamBody(paramScope, frame.rawResponseBody ?? undefined, path)
    }
    const visitSeeds = () =>
      ledger.visitPageSeeds({
        origin: deps.origin,
        origins: [deps.origin],
        ...(deps.repoDir ? { reposDir: deps.repoDir } : {}),
        scripts,
        links,
        // Query strings stay: `?<name>Id=<id>` redirect targets bind `:param` templates by stem.
        concreteUrls: [...concreteUrls],
        extraSeeds,
        ids,
        shouldStop: () => used >= ceiling,
        visit: async route => {
          const page = await get(persona.name, route)
          if (!page || page.res.status < 200 || page.res.status >= 300) return []
          await visit(page.url, page.res)
          return [`${page.url.pathname}${page.url.search}`]
        },
      })
    await visitSeeds()
    const observedGetPaths = captured
      .filter(frame => frame.method === 'GET' && frame.persona === persona.name)
      .map(frame => frame.pathAndQuery)
    const seedGetPaths = (discovery?.seedTemplates ?? deps.listTemplates())
      .filter(t => t.method.toUpperCase() === 'GET')
      .map(t => t.pathTemplate)
    const collections = new Set(
      [...observedGetPaths, ...seedGetPaths, ...discoveredGetPaths]
        .map(path => collectionTemplate(path, deps.origin))
        .filter(path => path !== undefined),
    )
    const attemptedCollections = new Set<string>()
    while (collections.size > 0 && used < ceiling) {
      const urls = [...concreteUrls, ...links]
      const needs = routeParamCollectionNeeds(templates, {
        concreteUrls: urls,
        ids: [...routeParamIdsFromUrls(urls), ...ids()],
      })
      if (needs.resources.size === 0) break
      let next: string | undefined
      for (const path of collections) {
        const resource = routeParamCollectionName(path)
        if (!resource || !needs.resources.has(resource)) continue
        const route = materializeAppRouterRoute(path, { concreteUrls: urls, ids: needs.ids })
        if (
          !route ||
          isLogoutPath(route) ||
          attemptedCollections.has(route) ||
          concreteUrls.has(route)
        )
          continue
        next = route
        break
      }
      if (!next) break
      attemptedCollections.add(next)
      const response = await get(persona.name, next, true)
      if (!response || !isJsonSuccess(response.res.status, header(response.res, 'content-type')))
        continue
      noteRouteParamBody(paramScope, response.res.body, response.url.pathname)
      await visitSeeds()
    }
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
