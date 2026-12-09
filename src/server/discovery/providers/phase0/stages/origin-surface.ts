import { randomUUID } from 'node:crypto'
import type { BrowserVisitResult } from '../../../../boundary/browser/scoped-browser-types.ts'
import type { BrokerExchangeResult } from '../../../../boundary/transport/broker.ts'
import { bodyStructuralSignature } from '../param-provenance.ts'
import type { Phase0OriginCtx, Phase0RunCtx } from '../context.ts'
import { resolveSpaCrawlMaxPages } from '../origin-runtime.ts'
import { privilegeReasons } from '../../../explorer/access-verdict.ts'
import {
  runAutorizeHarvest,
  type AutorizeHarvestPersona,
  type AutorizeHarvestPorts,
} from '../../../explorer/autorize-harvester.ts'
import type { EndpointRow } from '../../../../store.ts'
import {
  extractNextChunkMapUrls,
  isNextClientChunkPath,
  type NextServerActionHint,
} from '../../../nextjs-server-actions.ts'
import { classifyPersonaPrivilege } from '../../../../persona-privilege.ts'
import { noteBrowserNextActionFrame } from './origin-browser-next-signals.ts'
import { stratifiedCrawlPersonasFor, stratifiedPrimaryOwnerFor } from './origin-setup.ts'

/** Share of the per-origin request cap reserved for the browser crawl on HTML origins with a browser. */
const BROWSER_HARVEST_SLICE_RATIO = 0.35
const browserSliceByOrigin = new WeakMap<Phase0OriginCtx, number>()

/** Requests reserved for the Phase-0 browser harvest out of `perOriginCap` (0 when too small to visit a page). */
export function browserHarvestSlice(perOriginCap: number): number {
  const slice = Math.floor(Math.max(0, perOriginCap) * BROWSER_HARVEST_SLICE_RATIO)
  return slice >= 2 ? slice : 0
}

/**
 * Debit the browser harvest slice from the origin's request ledger right after the root seed proves an HTML origin,
 * so seed pools, JS chunk fetches and blind candidate probes run against the remaining share and cannot starve the
 * browser crawl to 0 pages. `phase0OriginCrawl` credits it back immediately before crawling.
 */
export function phase0ReserveBrowserSlice(run: Phase0RunCtx, oc: Phase0OriginCtx): void {
  if (!run.params.browser || oc.originHalted || run.signal.aborted) return
  if (oc.htmlResponsesObserved === 0 || !run.grant.canRead(oc.origin)) return
  const slice = Math.min(
    browserHarvestSlice(run.perOriginCap),
    Math.max(0, run.perOriginCap - oc.originUsed),
  )
  if (slice < 2) return
  oc.originUsed += slice
  browserSliceByOrigin.set(oc, slice)
  run.storage.event(
    run.runId,
    'phase0.browser_slice_reserved',
    `Reserved browser harvest slice on ${oc.origin}.`,
    {
      origin: oc.origin,
      reserved: slice,
      perOriginCap: run.perOriginCap,
    },
  )
}

/** Credit a reserved browser slice back to the origin ledger; returns the credited request count. */
export function releaseBrowserSlice(oc: Phase0OriginCtx): number {
  const slice = browserSliceByOrigin.get(oc) ?? 0
  browserSliceByOrigin.delete(oc)
  oc.originUsed -= slice
  return slice
}

/** Concrete crawl frontier seeds: ledger-visited App Router pages, then this origin's JS router-table routes. */
export function phase0CrawlSeedPaths(
  run: Phase0RunCtx,
  oc: Phase0OriginCtx,
  max: number,
): string[] {
  const { STATIC_ASSET_RE } = run.host
  const out = new Set<string>()
  const add = (raw: string): void => {
    const path = raw.split(/[?#]/, 1)[0] ?? ''
    if (out.size >= max || !path.startsWith('/') || path.startsWith('//') || path === '/') return
    if (
      path.includes(':') ||
      path.includes('[') ||
      path.includes('*') ||
      STATIC_ASSET_RE.test(path)
    )
      return
    out.add(path)
  }
  for (const route of run.nextActionLedger.crawlSeedRoutes(oc.origin)) add(route)
  for (const route of run.runtimeSpaMap.values()) {
    if (!route.serviceOrigin || route.serviceOrigin === oc.origin) add(route.path)
  }
  return [...out]
}

/**
 * In-stream Next.js pairing for one browser exchange: a client chunk body binds its actions to the live page; an HTML
 * document queues its chunk URLs bound to that page for the post-crawl late JS drain.
 */
export function phase0IngestCrawlExchange(
  run: Phase0RunCtx,
  oc: Phase0OriginCtx,
  ex: BrokerExchangeResult,
  pageRoute: string,
): NextServerActionHint[] {
  if (!ex.body || ex.status >= 400) return []
  const page = pageRoute.split(/[?#]/, 1)[0] || '/'
  if (isNextClientChunkPath(ex.pathAndQuery)) {
    const hints = run.nextActionLedger.ingestChunkBody(
      `${ex.origin}${ex.pathAndQuery}`,
      ex.body,
      page,
    )
    recordNextActionHints(run, oc, hints)
    return hints
  }
  if (!/html/i.test(ex.mediaType)) return []
  const noteCap = (category: string, cap: number, observed: number): void =>
    run.noteTruncation(category, cap, observed, oc.origin)
  for (const chunk of extractNextChunkMapUrls(ex.body, noteCap)) {
    const clean = run.host.sanitizePathCandidate(chunk, `${oc.origin}${page}`)
    oc.queueJsChunk(chunk, page)
    for (const key of [chunk, clean])
      if (key && !oc.jsPageByScript.has(key)) oc.jsPageByScript.set(key, page)
  }
  return []
}

/** Same-origin page route (`pathname`) of the document that loaded a JS chunk; `/` when unknown or cross-origin. */
function chunkPageRoute(pageUrl: string, origin: string): string {
  try {
    const page = new URL(pageUrl, origin)
    return page.origin === origin ? page.pathname || '/' : '/'
  } catch {
    return '/'
  }
}

/** Synthetic action endpoint + `POST <pageRoute>` carrying the `Next-Action` header param (mirrors the JS pass). */
function recordNextActionHints(
  run: Phase0RunCtx,
  oc: Phase0OriginCtx,
  hints: readonly NextServerActionHint[],
): void {
  const { capNextServerActions, capNextActionId } = run.host
  for (const act of capNextServerActions(hints)) {
    oc.recordEndpoint('POST', `/_next/action/${capNextActionId(act.actionId)}`, 'spa_crawl', {
      framework: 'nextjs',
      riskScore: 85,
    })
    if (!act.pageRoute) continue
    const ep = oc.recordEndpoint('POST', act.pageRoute, 'spa_crawl', {
      framework: 'nextjs',
      riskScore: 88,
    })
    oc.recordParams(ep.id, [{ name: 'Next-Action', location: 'header' }], 'spa_crawl')
  }
}

/** Parent-route probe derivation (`oc.parentProbes`) + soft-404 calibration under the discovered API prefix. */
export async function phase0OriginSiblingSurface(
  run: Phase0RunCtx,
  oc: Phase0OriginCtx,
): Promise<void> {
  const { signal, perOriginCap } = run
  const { discoveredCandidatePaths, discoveredTemplates, safeGet } = oc
  // 2c-bis. Parent-route derivation: a documented subresource (`/api/reports/summary`) implies its
  // parent resource (`/api/reports`). Bounded to a handful of read-only confirmation probes; the
  // soft-404 calibration below filters SPA catch-all responses.
  const parentProbes: string[] = []
  oc.parentProbes = parentProbes
  for (const candidatePath of [...discoveredCandidatePaths, ...discoveredTemplates]) {
    const bare = (candidatePath.split('?')[0] || '/').replace(/\/+$/, '')
    const segments = bare.split('/').filter(Boolean)
    if (segments.length < 3) continue
    const parent = `/${segments.slice(0, -1).join('/')}`
    if (/[:{}[\]]/.test(parent)) continue
    if (parentProbes.includes(parent) || discoveredCandidatePaths.includes(parent)) continue
    parentProbes.push(parent)
    if (parentProbes.length >= 6) break
  }

  // 2d-cal. Extend soft-404 calibration under the discovered API prefix: many SPAs answer unknown
  // `/api/*` paths with the same HTML shell (HTTP 200) as unknown top-level routes, while real API
  // routes answer JSON. Two extra probes keep this a cheap confirmation.
  if (
    oc.softCalibration &&
    !oc.originHalted &&
    !signal.aborted &&
    oc.originUsed + 2 <= perOriginCap - 8
  ) {
    const prefixCounts = new Map<string, number>()
    for (const candidatePath of [...discoveredCandidatePaths, ...discoveredTemplates]) {
      const prefixMatch = /^\/((?:api|rest|graphql|internal|v\d+)(?:\/v\d+)?)\//i.exec(
        candidatePath,
      )
      if (!prefixMatch) continue
      const prefix = `/${prefixMatch[1]}`
      prefixCounts.set(prefix, (prefixCounts.get(prefix) ?? 0) + 1)
    }
    const apiPrefix = [...prefixCounts.entries()].sort((a, b) => b[1] - a[1])[0]?.[0]
    if (apiPrefix) {
      const token = randomUUID().replace(/-/g, '').slice(0, 12)
      const prefixProbes = [
        `${apiPrefix}/.kovo-cal-${token}`,
        `${apiPrefix}/.kovo-cal-${token}/missing`,
        `${apiPrefix}/.kovo-cal-${token}/detail/view`,
      ]
      for (const probePath of prefixProbes) {
        if (oc.originHalted || signal.aborted || oc.originUsed >= perOriginCap) break
        const ex = await safeGet(probePath)
        if (!ex) continue
        oc.softCalibration.statuses.push(ex.status)
        oc.softCalibration.mediaTypes.push(ex.mediaType)
        oc.softCalibration.lengths.push(ex.body.length)
        oc.softCalibration.signatures.push(bodyStructuralSignature(ex.body))
      }
    }
  }
}

export async function phase0OriginCrawl(run: Phase0RunCtx, oc: Phase0OriginCtx): Promise<void> {
  const { sanitizePathCandidate } = run.host
  const {
    storage,
    runId,
    perOriginCap,
    params,
    signal,
    grant,
    browserSemaphore,
    emitPhase0Stage,
    hostsTotal,
    mergeRuntimeSpaRoute,
    requestTimeoutMs,
  } = run
  const {
    jsCursor,
    jsQueue,
    maxJsChunks,
    drainJs,
    origin,
    originIndex,
    noteDiscoveryResponse,
    pairedRoleKeys,
    phase0Visibility,
  } = oc
  // 2d-quater. Deferred JS drain: scripts queued after 2b (nav crawl / persona shells) are fetched now, bounded by the
  // remaining chunk budget + nav overflow lane, so their Server Action ids are extracted instead of silently unfetched.
  // The reserved browser harvest slice stays debited through this drain and is credited back only for the crawl.
  const lateDrain = async (lane: 'deferred' | 'post_crawl'): Promise<void> => {
    if (jsCursor.i >= jsQueue.length || maxJsChunks <= 0 || oc.originHalted || signal.aborted)
      return
    const before = { fetched: oc.jsFetched, cursor: jsCursor.i }
    oc.jsLateLane = true
    await drainJs()
    oc.jsLateLane = false
    storage.event(runId, 'phase0.js_late_drain', `Deferred JS drain on ${origin}.`, {
      origin,
      lane,
      queued: jsQueue.length - before.cursor,
      fetched: oc.jsFetched - before.fetched,
      unattempted: jsQueue.length - jsCursor.i,
    })
  }
  await lateDrain('deferred')

  // 2e. Optional browser SPA crawl when caller supplies ScopedBrowser, origin served HTML, and
  // budget remains. Bounded across live origins by `browserSemaphore` (`resolveTargetLoadPolicy().lanes`)
  // and skipped automatically on dead/525/JSON-only/static origins with 0 HTML pages.
  // The credited slice is a floor: sanctioned overflow lanes (nav / late JS) may run past the debited cap, but the
  // worst-case origin total stays `perOriginCap + navOverflow` because those lanes stopped `reservedSlice` earlier.
  const reservedSlice = releaseBrowserSlice(oc)
  const crawlBudgetNow = (): number => Math.max(0, perOriginCap - oc.originUsed, reservedSlice)
  const remainingForCrawl = crawlBudgetNow()
  if (
    params.browser &&
    !oc.originHalted &&
    !signal.aborted &&
    remainingForCrawl >= 2 &&
    grant.canRead(origin)
  ) {
    if (oc.htmlResponsesObserved === 0) {
      run.skippedBrowserNonHtml += 1
    } else {
      try {
        await browserSemaphore.withPermit(async () => {
          if (oc.originHalted || signal.aborted || !grant.canRead(origin)) return
          const crawlBudget = crawlBudgetNow()
          if (crawlBudget < 2) return
          emitPhase0Stage(
            'crawl_state_graph',
            `Crawling SPA state graph on ${origin} (${originIndex + 1}/${hostsTotal}).`,
            { origin, hostsDone: run.hostsDone, hostsTotal },
          )
          let browserExchanges = 0
          const maxPages = resolveSpaCrawlMaxPages(crawlBudget, hostsTotal)
          const personas = stratifiedCrawlPersonasFor(oc)
          const primaryOwner = stratifiedPrimaryOwnerFor(oc)
          const harvestPersonas: AutorizeHarvestPersona[] = personas.map((handle, idx) => {
            if (primaryOwner ? handle === primaryOwner : idx === 0)
              return { persona: handle, stratum: 'primary' }
            const meta = grant.personas?.get(handle)
            const cls = classifyPersonaPrivilege({
              handle,
              tenantRef: meta?.tenantRef,
              privilege: meta?.privilege,
            })
            return { persona: handle, stratum: cls.elevated ? 'peer_tenant' : 'low_priv' }
          })
          harvestPersonas.push({ persona: undefined, stratum: 'anonymous' })
          const seedPaths = phase0CrawlSeedPaths(run, oc, maxPages)
          // Bounded wall clock for the reserved slice: one request timeout per page the slice can pay for. The
          // harvester splits it per pass (bootstrap personas keep a reserved slice); only `signal` aborts the run.
          const wallClockMs = Math.max(1, requestTimeoutMs) * Math.max(1, maxPages)
          storage.event(
            runId,
            'phase0.browser_harvest_plan',
            `Browser harvest plan on ${origin}.`,
            {
              origin,
              reservedSlice,
              crawlBudget,
              maxPages,
              personas: personas.length,
              seedPaths: seedPaths.length,
              wallClockMs,
            },
          )
          const primaryBudget = Math.max(1, Math.min(maxPages, crawlBudget))
          const bootstrapBudget = Math.max(
            1,
            Math.min(Math.ceil(primaryBudget * 0.5), primaryBudget),
          )
          const visitPages: AutorizeHarvestPorts['visitPages'] = async (requests, g, sig) => {
            const visits: BrowserVisitResult[] =
              typeof params.browser!.visitPages === 'function'
                ? await params.browser!.visitPages(requests, g, sig)
                : await (async () => {
                    const out: BrowserVisitResult[] = []
                    for (const req of requests) {
                      if (sig.aborted) break
                      out.push(await params.browser!.visitPage(req, g, sig))
                    }
                    return out
                  })()
            for (let i = 0; i < visits.length; i += 1) {
              const visit = visits[i]!
              const who = requests[i]?.persona ?? 'anonymous'
              const reqPath = requests[i]?.pathAndQuery || '/'
              const pagePath = reqPath.split(/[?#]/, 1)[0] || '/'
              for (const ex of visit.exchanges ?? []) {
                phase0IngestCrawlExchange(run, oc, ex, reqPath)
                browserExchanges += 1
                oc.originUsed += 1
                run.requestsUsed += 1
                noteDiscoveryResponse(ex)
                params.onExchange?.(ex)
              }
              const apiCalls: Array<{ method: string; path: string }> = []
              for (const xhr of visit.xhrRequests ?? []) {
                let parsed: URL | null = null
                try {
                  parsed = new URL(xhr.url, origin)
                } catch {
                  parsed = null
                }
                if (!parsed || parsed.origin !== origin) continue
                const method = (xhr.method || 'GET').toUpperCase()
                const ep = oc.recordEndpoint(method, parsed.pathname, 'spa_crawl', {
                  riskScore: 60,
                })
                const key = `${method} ${ep.pathTemplate}`
                const set = phase0Visibility.get(key) ?? new Set<string>()
                set.add(who)
                phase0Visibility.set(key, set)
                apiCalls.push({ method, path: ep.pathTemplate })
              }
              if (apiCalls.length > 0) {
                mergeRuntimeSpaRoute({
                  path: pagePath,
                  serviceOrigin: origin,
                  apiCalls,
                  stateActions: [],
                })
              }
            }
            return visits
          }
          const harvestRes = await runAutorizeHarvest(
            {
              origin,
              runId,
              assignmentId: params.assignmentId,
              grant,
              personas: harvestPersonas,
              seedPaths,
              maxDepth: 3,
              pageBudget: { primary: primaryBudget, bootstrap: bootstrapBudget },
              ...(params.assetOrigins ? { assetOrigins: params.assetOrigins } : {}),
              clean: raw => sanitizePathCandidate(raw, origin),
              signal,
              wallClockMs,
            },
            {
              visitPages,
              onCapturedFrame: (frame, ctx) => {
                // A live `Next-Action` invocation names the action id even when no chunk carried it.
                const observed = noteBrowserNextActionFrame(run, oc, frame)
                if (observed) recordNextActionHints(run, oc, [observed])
                if (!params.capturedWireVault) return
                let path = '/'
                try {
                  const u = new URL(frame.url, frame.origin)
                  path = `${u.pathname}${u.search}` || '/'
                } catch {
                  path = '/'
                }
                params.capturedWireVault.record({
                  origin: frame.origin,
                  method: frame.method,
                  path,
                  requestHeaders: frame.requestHeaders,
                  ...(frame.requestBody ? { requestBody: frame.requestBody } : {}),
                  responseStatus: frame.status,
                  responseHeaders: frame.mediaType ? { 'content-type': frame.mediaType } : {},
                  ...(frame.responseBody ? { responseBody: frame.responseBody } : {}),
                  personaLabel: frame.persona ?? ctx.persona ?? 'anon',
                })
              },
              onJsChunk: chunk => {
                const hints = run.nextActionLedger.ingestChunkBody(
                  chunk.url,
                  chunk.body,
                  chunkPageRoute(chunk.pageUrl, origin),
                )
                recordNextActionHints(run, oc, hints)
              },
            },
          )
          for (const key of harvestRes.roleRestrictedKeys) pairedRoleKeys.add(key)
          storage.event(
            runId,
            'phase0.autorize_harvest',
            `Autorize browser harvest completed on ${origin} (${harvestRes.statesExplored} states).`,
            {
              origin,
              statesExplored: harvestRes.statesExplored,
              stoppedReason: harvestRes.stoppedReason,
              counters: harvestRes.counters,
              ...(harvestRes.lastFailureReason
                ? { lastFailureReason: harvestRes.lastFailureReason }
                : {}),
            },
          )
          // Browser traffic is accounted per accepted exchange above; page visits that produced no
          // recorded exchange still consumed a broker call.
          const unaccountedPages = Math.max(0, harvestRes.statesExplored - browserExchanges)
          oc.originUsed += unaccountedPages
          run.requestsUsed += unaccountedPages
          if (harvestRes.personas.some(p => p.wallClockExpired) && !signal.aborted) {
            storage.event(
              runId,
              'phase0.browser_harvest_wall_clock',
              `Browser harvest wall clock hit on ${origin}.`,
              {
                origin,
                wallClockMs,
                pagesVisited: harvestRes.statesExplored,
              },
            )
          }
        }, signal)
      } catch (err) {
        if (signal.aborted) run.stoppedReason = 'aborted'
        else {
          // Secret-free: the error class only (never its message, target URLs, or stack).
          storage.event(
            runId,
            'phase0.browser_harvest_failed',
            `Browser harvest failed on ${origin}.`,
            {
              origin,
              errorName: err instanceof Error ? err.name : typeof err,
            },
          )
        }
      }
    }
  }
  // In-stream pairing: chunks queued from crawled documents drain on the late lane bound to their live page route.
  await lateDrain('post_crawl')
}

export function phase0OriginClose(run: Phase0RunCtx, oc: Phase0OriginCtx): void {
  const { isPrivilegedPathTemplate } = run.host
  const {
    visibleToPersonasUnion,
    privilegedSurface,
    storage,
    runId,
    scopeRevision,
    noteTruncation,
    emitPhase0Stage,
    hostsTotal,
  } = run
  const {
    readPaged,
    phase0Visibility,
    pairedRoleKeys,
    origin,
    MAX_PROTECTED_PATHS,
    MAX_JSON_DOCS,
    MAX_CANDIDATE_PATHS,
    MAX_DISCOVERED_TEMPLATES,
    MAX_JS_QUEUE,
    maxJsChunks,
    jsQueue,
    jsCursor,
  } = oc
  // 2g. Persona-union visibility: persist `visibleToPersonas` on discovered endpoints and surface
  // admin/privileged routes immediately instead of waiting for a later probe pass.
  // One paged snapshot instead of a full-store read per visibility key.
  const endpointsByRouteKey = new Map<string, EndpointRow>()
  for (const ep of readPaged('persona_visibility')) {
    const routeKey = `${ep.method.toUpperCase()} ${ep.pathTemplate}`
    if (!endpointsByRouteKey.has(routeKey)) endpointsByRouteKey.set(routeKey, ep)
  }
  for (const [key, set] of phase0Visibility) {
    const spaceAt = key.indexOf(' ')
    const method = key.slice(0, spaceAt)
    const pathTemplate = key.slice(spaceAt + 1)
    const personas = [...set].sort()
    const merged = visibleToPersonasUnion.get(key) ?? new Set<string>()
    for (const handle of personas) merged.add(handle)
    visibleToPersonasUnion.set(key, merged)
    const rolePersonas = personas.filter(handle => handle !== 'anonymous')
    const reasons = privilegeReasons({
      key,
      personas,
      privilegedPath: isPrivilegedPathTemplate(pathTemplate),
      minPersonas: 2,
      paired: pairedRoleKeys,
    })
    if (reasons.length === 0) continue
    const entryKey = `${method} ${pathTemplate}`
    if (!privilegedSurface.some(entry => `${entry.method} ${entry.pathTemplate}` === entryKey)) {
      privilegedSurface.push({ method, pathTemplate, personas, reason: reasons.join('+') })
    }
    try {
      const existing = endpointsByRouteKey.get(entryKey)
      if (existing) {
        storage.upsertEndpoint({
          runId,
          scopeRevision,
          origin,
          method,
          pathTemplate,
          source: existing.source,
          authRequirement: rolePersonas.map(handle => `persona:${handle}`).join(',') || null,
        })
      }
    } catch {
      /* visibility tagging is best-effort */
    }
  }
  noteTruncation('protected_paths', MAX_PROTECTED_PATHS, oc.protectedPathsObserved, origin)
  noteTruncation('json_doc_candidates', MAX_JSON_DOCS, oc.jsonDocsObserved, origin)
  noteTruncation(
    'discovered_candidate_paths',
    MAX_CANDIDATE_PATHS,
    oc.candidatePathsObserved,
    origin,
  )
  noteTruncation('discovered_templates', MAX_DISCOVERED_TEMPLATES, oc.templatesObserved, origin)
  noteTruncation('js_chunk_queue', MAX_JS_QUEUE, oc.jsQueueObserved, origin)
  // Cap telemetry counts only chunks the budget actually skipped (fetched + unattempted-at-cap), never 4xx/ordering gaps.
  noteTruncation(
    'js_chunk_fetches',
    maxJsChunks,
    oc.jsFetched >= maxJsChunks ? oc.jsFetched + (jsQueue.length - jsCursor.i) : oc.jsFetched,
    origin,
  )
  run.hostsDone += 1
  emitPhase0Stage(
    'auth_privileged',
    `Analyzing auth & privileged surface on ${origin} (${run.hostsDone}/${hostsTotal}).`,
    { origin, hostsDone: run.hostsDone, hostsTotal, force: run.hostsDone === hostsTotal },
  )
}
