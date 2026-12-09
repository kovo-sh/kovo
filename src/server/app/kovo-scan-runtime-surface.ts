/**
 * Runtime `/surface/` binding for `createKovoScanRuntime`: projects the secret-free coding surface through the run's
 * own broker and serves it back to engines through the `surface` port.
 *
 *   - replay transport: one discovery-SPI `createScopedHttpClient` per persona whose send port is the runtime broker
 *     (no redirect following), so every replayed exchange lands in the fact log, the captured-wire vault, and the
 *     authoritative `LiveRoleDenialLedger` — there is no second transport stack;
 *   - replay budget: the registered workload-scaled pre-swarm hydration ceiling
 *     (`resolveStaticObligationFallbackBudget`), split evenly across persona clients;
 *   - role denials: `role-denials.json` is written from the ledger's pairs, never re-classified here;
 *   - live black-box harvest (Layer 3, every run): anonymous artifacts plus authenticated App Router page chunks,
 *     dialed through the same scope-jailed broker and fact-logged;
 *   - telemetry: `surface.route_ir.records`, `surface.sink_hypotheses`, `surface.source_modules`,
 *     `surface.blackbox.artifacts_written` (+ per-layer truncation counters and `blackbox.harvest.*`);
 *   - read-back: `read()` parses the written directory (`readCodingSurface`), fail-closed on malformed documents.
 */
import type {
  RuntimeHttpRequest,
  RuntimeHttpResponse,
  RuntimeSurfaceSnapshot,
  RuntimeWireTemplate,
} from '../core/ports/kovo-scan-runtime.ts'
import { resolveStaticObligationFallbackBudget } from '../core/budgets/run-safety-budgets-workload.ts'
import type { HarvestFetch } from '../discovery/blackbox/index.ts'
import { createScopedHttpClient } from '../discovery/surface/http.ts'
import {
  NextPageChunkHarvester,
  extractNextPageChunkRefs,
} from '../discovery/next-page-chunk-harvest.ts'
import { NextServerActionLedger } from '../discovery/nextjs-server-actions.ts'
import { appRouterCanonicalPaths } from '../discovery/next-flight-canonical.ts'
import { extractHtmlLinksAndScripts } from '../discovery/providers/phase0/surface-parsers.ts'
import { PHASE0_INNER_CONCURRENCY } from '../discovery/providers/phase0/origin-runtime.ts'
import { resolveNextPostHarvestPageLaneRequests } from '../run-safety-budgets.ts'
import type { LiveRoleDenialPair } from '../engine/live-role-denial-ledger.ts'
import {
  projectCodingSurface,
  readCodingSurface,
  type ProjectCodingSurfaceResult,
  type SurfaceMode,
  type SurfacePersonaInput,
} from './coding-surface-projector.ts'
import { classifyTargetClass } from '../target-load-policy.ts'
import { ANONYMOUS_PERSONA } from '../verify/coding-prove/persona-aliases.ts'

export interface RuntimeSurfaceSpec {
  readonly outDir: string
  readonly mode: SurfaceMode
  /** Safe phased replay of mined repo-test templates through the broker (accelerated + repo only). */
  readonly replay: boolean
  /** Release-diff base ref for `git-priority-hints.json`; omitted => the nearest tag strictly before HEAD. */
  readonly sinceRef?: string
  /** Pre-computed `ghsa-variant-leads.json`; omitted => `KOVO_VARIANT_LEADS_PATH`; neither => not projected. */
  readonly variantLeadsPath?: string
}

export interface RuntimeSurfaceDeps {
  readonly origin: string
  readonly targetUrl: string
  readonly repoDir: string | null
  readonly personas: readonly SurfacePersonaInput[]
  /** Runtime broker send with redirect following disabled (the replay never chases redirects). */
  readonly sendNoRedirect: (
    persona: string,
    req: RuntimeHttpRequest,
  ) => Promise<RuntimeHttpResponse>
  readonly listTemplates: () => readonly RuntimeWireTemplate[]
  readonly rolePairs: () => readonly LiveRoleDenialPair[]
  readonly bump: (name: string, delta?: number) => void
}

export interface RuntimeSurfaceBinding {
  project(spec: RuntimeSurfaceSpec): Promise<ProjectCodingSurfaceResult>
  read(): RuntimeSurfaceSnapshot | null
}

export function createRuntimeSurfaceBinding(deps: RuntimeSurfaceDeps): RuntimeSurfaceBinding {
  let dir: string | null = null
  const clientsFor = (plannedRequests: number) => {
    const budget = resolveStaticObligationFallbackBudget({
      discoveredOps: plannedRequests,
      anyExternalOrigin: classifyTargetClass(deps.origin, { allowLocalLab: true }) === 'external',
    })
    const perPersona = Math.floor(budget.maxRequests / Math.max(1, deps.personas.length))
    if (perPersona * deps.personas.length < plannedRequests)
      deps.bump('surface.replay.budget_truncated')
    return deps.personas.map(p => ({
      persona: p.name,
      http: createScopedHttpClient({
        scope: { allowedOrigins: [deps.origin] },
        maxRequests: perPersona,
        send: async req => {
          const url = new URL(req.path, req.origin).href
          const res = await deps.sendNoRedirect(p.name, {
            method: req.method,
            url,
            ...(req.headers ? { headers: req.headers } : {}),
            ...(typeof req.body === 'string' ? { body: req.body } : {}),
          })
          return { request: req, status: res.status, headers: res.headers, body: res.body }
        },
      }),
    }))
  }
  // Layer 3 dialer: the harvester reads bounded streams, so the broker's string body is re-wrapped as one.
  const harvestFetch: HarvestFetch = async (url, init) => {
    const headers: Record<string, string> = {}
    new Headers(init.headers).forEach((v, k) => {
      headers[k] = v
    })
    const res = await deps.sendNoRedirect(ANONYMOUS_PERSONA, {
      method: (init.method ?? 'GET').toUpperCase(),
      url,
      ...(Object.keys(headers).length > 0 ? { headers } : {}),
      ...(typeof init.body === 'string' ? { body: init.body } : {}),
    })
    deps.bump('surface.blackbox.harvest_exchanges')
    return {
      status: res.status,
      headers: new Headers(res.headers),
      body: new Response(res.body).body,
    }
  }
  const harvestNextActions = async () => {
    const persona = deps.personas.find(
      p =>
        p.name !== ANONYMOUS_PERSONA &&
        (Object.keys(p.headers ?? {}).length > 0 || Object.keys(p.cookies ?? {}).length > 0),
    )
    if (!persona) return []
    const ledger = new NextServerActionLedger()
    const visited = new Set<string>()
    let ceiling = resolveNextPostHarvestPageLaneRequests(0)
    let used = 0
    let truncated = false
    const onTruncate = (category: string, cap: number, observed: number) =>
      deps.bump(`surface.next_actions.${category}_truncated`, Math.max(1, observed - cap))
    const get = async (raw: string) => {
      let url = new URL(raw, deps.origin)
      while (url.origin === deps.origin) {
        if (used >= ceiling) {
          truncated = true
          return undefined
        }
        used += 1
        let res: RuntimeHttpResponse
        try {
          res = await deps.sendNoRedirect(persona.name, { method: 'GET', url: url.href })
        } catch {
          deps.bump('surface.next_actions.fetch_failed')
          return undefined
        }
        deps.bump('surface.next_actions.harvest_exchanges')
        if (![301, 302, 303, 307, 308].includes(res.status)) return { url, res }
        const location = Object.entries(res.headers).find(
          ([key]) => key.toLowerCase() === 'location',
        )?.[1]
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
      fetchChunk: async url => {
        const page = await get(url)
        return page?.res.status === 200 ? page.res.body : undefined
      },
    })
    const landing = await get(deps.targetUrl)
    if (!landing || landing.res.status !== 200) return []
    const first = extractHtmlLinksAndScripts(landing.res.body, deps.origin)
    const scripts = extractNextPageChunkRefs(landing.res.body, onTruncate)
    // A non-Next.js origin has no authenticated client chunks to inspect.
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
        const page = await get(route)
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
  return {
    async project(spec) {
      const result = await projectCodingSurface({
        outDir: spec.outDir,
        targetUrl: deps.targetUrl,
        allowedOrigins: [deps.origin],
        personas: deps.personas,
        repoDir: deps.repoDir,
        mode: spec.mode,
        capturedWireTemplates: deps.listTemplates(),
        ...(spec.replay ? { replayClients: clientsFor } : {}),
        ...(spec.sinceRef !== undefined ? { sinceRef: spec.sinceRef } : {}),
        ...(spec.variantLeadsPath !== undefined ? { variantLeadsPath: spec.variantLeadsPath } : {}),
        harvestFetch,
        harvestNextActions,
        onHarvestCounter: deps.bump,
        readRoleDenials: () =>
          deps.rolePairs().map(p => ({
            method: p.method,
            path: p.pathAndQuery,
            allowedPersona: p.ownerCredKey,
            deniedPersona: p.memberCredKey,
            deniedStatus: p.memberStatus,
          })),
      })
      dir = result.dir
      deps.bump('surface.projected')
      deps.bump('surface.templates_projected', result.templatesProjected)
      deps.bump('surface.role_denial_pairs', result.roleDenialPairs)
      if (result.mining) {
        deps.bump('surface.mining.test_files_scanned', result.mining.testFilesScanned)
        if (result.mining.truncated) deps.bump('surface.mining.truncated')
        deps.bump('surface.mining.depth_truncated_dirs', result.mining.depthTruncatedDirs)
        deps.bump('surface.mining.oversize_skipped', result.mining.oversizeSkipped)
        deps.bump(
          'surface.mining.unreadable',
          result.mining.unreadableDirs + result.mining.unreadableFiles,
        )
      }
      if (result.replay) {
        deps.bump('surface.replay.requests_sent', result.replay.requestsSent)
        deps.bump('surface.replay.transport_errors', result.replay.transportErrors)
        // Every skip reason surfaces as its own counter (`surface.replay.skipped.<reason>`), never only the budget.
        for (const [reason, n] of Object.entries(result.replay.skipped)) {
          deps.bump(`surface.replay.skipped.${reason}`, n)
        }
        for (const p of result.replay.phases) {
          deps.bump(`surface.replay.phase.${p.phase}.templates`, p.templates)
        }
      }
      bumpPriorityHints(deps.bump, result)
      bumpDiscoveryLayers(deps.bump, result)
      return result
    },
    read: () => (dir === null ? null : readCodingSurface(dir)),
  }
}

/**
 * Secret-free priority-hint telemetry: projection counts, every git-hint ceiling truncation, and each structured
 * skip reason (`surface.git_priority.<stage>_reason.<reason>`) so an unprojected release diff is never silent.
 */
function bumpPriorityHints(
  bump: RuntimeSurfaceDeps['bump'],
  result: ProjectCodingSurfaceResult,
): void {
  const git = result.gitPriority
  if (git) {
    if (git.written) bump('surface.git_priority.projected')
    bump('surface.git_priority.release_diff_files', git.releaseDiffFiles)
    bump('surface.git_priority.fix_commits', git.fixCommits)
    bump('surface.git_priority.variant_siblings', git.variantSiblings)
    bump('surface.git_priority.focus', git.focus)
    bump('surface.git_priority.truncated', git.truncated)
    if (git.releaseDiffReason !== null)
      bump(`surface.git_priority.release_diff_reason.${git.releaseDiffReason}`)
    if (git.fixVariantsReason !== null)
      bump(`surface.git_priority.fix_variants_reason.${git.fixVariantsReason}`)
  }
  if (result.variantLeads) {
    bump('surface.variant_leads.projected')
    bump('surface.variant_leads.leads', result.variantLeads.leads)
    bump('surface.variant_leads.unpatched', result.variantLeads.unpatchedLeads)
  }
}

/**
 * Secret-free discovery-layer telemetry: route-IR records / sink hypotheses (Layer 1), source modules per extension
 * (Layer 2), and black-box artifacts (Layer 3), each with its truncation counter so an empty denominator is explicable.
 */
function bumpDiscoveryLayers(
  bump: RuntimeSurfaceDeps['bump'],
  result: ProjectCodingSurfaceResult,
): void {
  const ir = result.routeIr
  if (ir) {
    bump('surface.route_ir.records', ir.records)
    bump('surface.route_ir.files_scanned', ir.filesScanned)
    bump('surface.route_ir.route_files', ir.routeFiles)
    bump('surface.route_ir.truncated', ir.truncations)
    bump('surface.sink_hypotheses', ir.sinkHypotheses)
    if (ir.sinkTruncated) bump('surface.sink_hypotheses.truncated')
  }
  const mods = result.sourceModules
  if (mods) {
    bump('surface.source_modules', mods.modules)
    for (const [ext, n] of Object.entries(mods.languages))
      bump(`surface.source_modules.ext${ext}`, n)
    if (mods.truncated) bump('surface.source_modules.truncated')
    bump('surface.source_modules.oversize_skipped', mods.oversizeSkipped)
  }
  const live = result.liveHarvest
  bump('surface.blackbox.artifacts_written', live.artifacts.length)
  bump('surface.blackbox.js_routes', live.jsRoutes)
  bump('surface.blackbox.openapi_operations', live.openapiOperations)
  bump('surface.blackbox.graphql_operations', live.graphqlOperations)
}
