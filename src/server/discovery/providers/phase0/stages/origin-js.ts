/**
 * Per-origin JS chunk harvesting and JSON document / template discovery stages.
 */
import { BrokerCircuitOpen } from '../../../../boundary/transport/broker.ts'
import { runSafeTemplates, surfaceProbeTimeoutMs } from '../../../../surface-engine.ts'
import { runBoundedPool } from '../../phase0-concurrency.ts'
import type { Phase0OriginCtx, Phase0RunCtx } from '../context.ts'
import { inspectJsonOrYamlInWorker, noteIncompleteInspection } from '../declared-surface.ts'
import {
  extractAssetReferences,
  extractJsModuleImports,
  hasUnexpandedJsTemplateArtifact,
} from '../js-harvest.ts'
import { extractJsonLinkTargets } from '../json-harvest.ts'
import {
  PHASE0_INNER_CONCURRENCY,
  drainJsChunkQueue,
  isHtmlLikeResponse,
  originOrRaw,
} from '../origin-runtime.ts'

/** Request budget of the tech-matched safe-template stage (2c). */
const SAFE_TEMPLATE_STAGE_REQUESTS = 20

export async function phase0OriginJsChunks(
  run: Phase0RunCtx,
  oc: Phase0OriginCtx,
): Promise<boolean | void> {
  const { perOriginCap, signal, emitPhase0Stage, hostsTotal, navOverflow } = run
  const { shortCircuitIfDeadHost, MAX_JS_CHUNKS_FETCH, jsQueue, origin, originIndex, jsCursor } = oc
  if (shortCircuitIfDeadHost()) return true

  // 2b. Fetch same-origin JS chunks in a bounded concurrent BFS pool. The queue is drained
  // breadth-first (imports, manifests, webpack/Vite chunk maps) within the registered `js_chunks_fetch`
  // ceiling and the remaining per-origin request budget; seed probes reserved jsReserve.
  const maxJsChunks = Math.min(MAX_JS_CHUNKS_FETCH, Math.max(0, perOriginCap - oc.originUsed))
  oc.maxJsChunks = maxJsChunks
  if (!oc.originHalted && !signal.aborted && jsQueue.length > 0 && maxJsChunks > 0) {
    emitPhase0Stage(
      'crawl_state_graph',
      `Harvesting client bundles & routes on ${origin} (${originIndex + 1}/${hostsTotal}).`,
      { origin, hostsDone: run.hostsDone, hostsTotal },
    )
  }
  oc.jsFetched = 0
  oc.jsLateLane = false // late lane: chunks found after 2b may use the nav overflow lane
  const jsStop = () =>
    oc.originHalted ||
    oc.originUsed >= perOriginCap + (oc.jsLateLane ? navOverflow : 0) ||
    signal.aborted ||
    oc.jsFetched >= maxJsChunks
  const processJsChunk = async (jsPath: string): Promise<void> => {
    await harvestOriginJsChunk(oc, jsStop, jsPath)
  }
  const drainJs = () =>
    drainJsChunkQueue(
      jsQueue,
      jsCursor,
      Math.min(PHASE0_INNER_CONCURRENCY, maxJsChunks),
      jsStop,
      processJsChunk,
    )
  oc.drainJs = drainJs
  if (!oc.originHalted && !signal.aborted && jsQueue.length > 0 && maxJsChunks > 0) await drainJs()
}

/** Fetches one same-origin JS chunk and queues its module imports and asset references (true = fetched). */
async function harvestOriginJsChunk(
  oc: Phase0OriginCtx,
  jsStop: () => boolean,
  jsPath: string,
): Promise<boolean> {
  const { safeGet, queueJsonDoc, queueJsChunk } = oc
  if (jsStop()) return false
  const ex = await safeGet(jsPath, { exceedCap: oc.jsLateLane })
  if (!ex || ex.status >= 400 || !ex.body) return false
  oc.jsFetched += 1
  // Module imports + build-asset references (manifest/chunk maps) extend the BFS queue.
  for (const specifier of extractJsModuleImports(ex.body)) queueJsChunk(specifier, jsPath)
  for (const asset of extractAssetReferences(ex.body)) {
    if (/\.json(?:$|[?#])/i.test(asset)) queueJsonDoc(asset)
    else queueJsChunk(asset, jsPath)
  }
  return true
}

export async function phase0OriginJsonDocsAndTemplates(
  run: Phase0RunCtx,
  oc: Phase0OriginCtx,
): Promise<void> {
  const { capJsonDocListItems, capUniqueJsonDocs } = run.host
  const { noteTruncation, perOriginCap, signal } = run
  const {
    jsonDocCandidates,
    origin,
    safeGet,
    softNotFoundResponse,
    queueJsChunk,
    recordEndpoint,
    queueDiscoveredRoute,
    navSeeds,
    queueJsonDoc,
  } = oc
  // 2b-bis. Fetch same-origin JSON/YAML documents referenced by the SPA (OIDC discovery,
  // Vite/webpack asset manifests, JSON link targets) in a bounded inner pool.
  const uniqueJsonDocs = [...new Set(jsonDocCandidates)]
  if (uniqueJsonDocs.length > 16)
    noteTruncation('json_doc_fetches', 16, uniqueJsonDocs.length, origin)
  await runBoundedPool(
    capUniqueJsonDocs(uniqueJsonDocs),
    PHASE0_INNER_CONCURRENCY,
    async docPath => {
      if (oc.originHalted || oc.originUsed >= perOriginCap - 4 || signal.aborted) return
      const ex = await safeGet(docPath)
      if (!ex || ex.status >= 400 || !ex.body) return
      if (softNotFoundResponse(ex)) {
        run.soft404Rejected += 1
        return
      }
      const isStructured = /json|yaml/i.test(ex.mediaType) || /^\s*[{[]/.test(ex.body)
      if (!isStructured) {
        // A manifest-like JS body: follow the chunk references it lists.
        for (const asset of extractAssetReferences(ex.body)) queueJsChunk(asset, docPath)
        return
      }
      const inspection = await inspectJsonOrYamlInWorker(ex.body, signal)
      if (inspection.kind === 'incomplete')
        noteIncompleteInspection(run.storage, run.runId, {
          origin,
          stage: 'json_doc',
          path: docPath,
          reason: inspection.reason,
        })
      const doc = inspection.kind === 'inspected' ? inspection.value : null
      if (doc && typeof doc === 'object') {
        // Declared-surface hydration: an OIDC discovery document and a CDN asset manifest both
        // name routes the origin actually serves. Absolute discovery URLs are accepted only when
        // they stay on the document's own origin; manifest entries resolve against the document.
        const docOrigin = originOrRaw(origin)
        const recordDeclared = (method: string, pathname: string): void => {
          if (
            !pathname.startsWith('/') ||
            pathname.startsWith('//') ||
            /[:{}\s]/.test(pathname) ||
            hasUnexpandedJsTemplateArtifact(pathname)
          )
            return
          recordEndpoint(method, pathname, 'spa_crawl', { authRequirement: 'none' })
          queueDiscoveredRoute(method, pathname)
        }
        for (const key of [
          'authorization_endpoint',
          'token_endpoint',
          'jwks_uri',
          'userinfo_endpoint',
          'end_session_endpoint',
          'introspection_endpoint',
          'revocation_endpoint',
          'registration_endpoint',
        ]) {
          const value = (doc as Record<string, unknown>)[key]
          if (typeof value !== 'string') continue
          try {
            const parsed = new URL(value, docOrigin)
            if (parsed.origin !== docOrigin) continue
            recordDeclared(
              /token|introspection|revocation|registration/.test(key) ? 'POST' : 'GET',
              parsed.pathname,
            )
          } catch {
            /* malformed declaration */
          }
        }
        for (const key of ['chunks', 'files', 'assets', 'scripts', 'entrypoints']) {
          const list = (doc as Record<string, unknown>)[key]
          if (!Array.isArray(list)) continue
          for (const item of capJsonDocListItems(list)) {
            const raw =
              typeof item === 'string'
                ? item
                : item && typeof item === 'object'
                  ? ((item as Record<string, unknown>).file ??
                    (item as Record<string, unknown>).src ??
                    (item as Record<string, unknown>).path)
                  : null
            if (typeof raw !== 'string' || !raw.trim()) continue
            const clean =
              (raw.startsWith('/') ? raw : `/${raw.replace(/^\.?\//, '')}`).split('?')[0] ?? ''
            if (
              !clean ||
              clean.startsWith('//') ||
              !/^\/[A-Za-z0-9._~!$&'()*+,;=:@%/-]{1,512}$/.test(clean)
            )
              continue
            recordEndpoint('GET', clean, 'spa_crawl')
            if (/\.(?:js|mjs)$/i.test(clean)) queueJsChunk(clean, docPath)
          }
        }
        for (const link of extractJsonLinkTargets(ex.body, origin))
          navSeeds.push({ path: link, depth: 0 })
      }
      for (const asset of extractAssetReferences(ex.body)) {
        if (/\.json(?:$|[?#])/i.test(asset)) queueJsonDoc(asset)
        else queueJsChunk(asset, docPath)
      }
    },
    () => oc.originHalted || oc.originUsed >= perOriginCap - 4 || signal.aborted,
  )
  await probeOriginSafeTemplates(run, oc)
}

/** Runs tech-matched safe templates against the origin within the remaining per-origin budget. */
async function probeOriginSafeTemplates(run: Phase0RunCtx, oc: Phase0OriginCtx): Promise<void> {
  const { STATIC_ASSET_RE, capTemplateApiPaths, capTemplateProtectedPaths } = run.host
  const {
    perOriginCap,
    signal,
    storage,
    runId,
    params,
    grant,
    emitPhase0Stage,
    hostsTotal,
    techFingerprint,
    requestTimeoutMs,
    broker,
  } = run
  const {
    origin,
    recordEndpoint,
    originIndex,
    readPaged,
    discoveredCandidatePaths,
    protectedPaths,
    noteDiscoveryResponse,
  } = oc
  // 2c. Tech-matched safe templates (strictly bounded by remaining per-origin budget). Generic
  // exposure templates run even when no fingerprint matched, so they must not be gated on a
  // non-empty tag set. Reserve a small slice for Playwright when a browser is attached to an HTML
  // origin so template probing cannot starve SPA state-graph discovery under adaptive caps.
  const browserReserve =
    params.browser && oc.htmlResponsesObserved > 0 && perOriginCap >= 24
      ? Math.min(6, Math.floor(perOriginCap * 0.15))
      : 0
  const remainingForTemplates = perOriginCap - oc.originUsed - browserReserve
  if (!oc.originHalted && !signal.aborted && remainingForTemplates >= 4 && grant.canRead(origin)) {
    emitPhase0Stage(
      'api_templates',
      `Probing API templates & methods on ${origin} (${originIndex + 1}/${hostsTotal}).`,
      { origin, hostsDone: run.hostsDone, hostsTotal },
    )
    const templateBudget = Math.min(SAFE_TEMPLATE_STAGE_REQUESTS, remainingForTemplates)
    const templateApiPaths = new Set<string>()
    const considerApiPath = (rawPath: string): void => {
      const bare = rawPath.split('?')[0] || '/'
      if (!bare.startsWith('/') || /[:{}[\]]/.test(bare) || STATIC_ASSET_RE.test(bare)) return
      if (!/^\/(?:api|rest|graphql|trpc|v\d+)(?:\/|$)/i.test(bare)) return
      if (templateApiPaths.size < 24) templateApiPaths.add(bare)
    }
    for (const ep of readPaged('template_api_paths')) considerApiPath(ep.pathTemplate)
    for (const p of discoveredCandidatePaths) considerApiPath(p)
    let stagedTemplateExchanges = 0
    try {
      const tplRes = await runSafeTemplates(
        {
          origin,
          techFingerprint: [...techFingerprint],
          discoveredPaths: {
            protectedPaths: capTemplateProtectedPaths([...protectedPaths]),
            apiPaths: capTemplateApiPaths([...templateApiPaths]),
          },
          maxTemplates: Math.max(1, Math.floor(templateBudget / 2)),
          maxRequests: templateBudget,
          timeoutMs: Math.min(surfaceProbeTimeoutMs, requestTimeoutMs),
          ...(oc.discoveryPersona ? { persona: oc.discoveryPersona } : {}),
          runId,
          assignmentId: params.assignmentId,
          storage,
          onExchange: ex => {
            stagedTemplateExchanges += 1
            oc.originUsed += 1
            run.requestsUsed += 1
            if (isHtmlLikeResponse(ex.status, ex.mediaType, ex.body)) oc.htmlResponsesObserved += 1
            noteDiscoveryResponse(ex)
            return params.onExchange?.(ex)
          },
        },
        broker,
        grant,
        params.canaryBroker,
        signal,
      )
      const unaccounted = Math.max(0, tplRes.requestsSent - stagedTemplateExchanges)
      oc.originUsed += unaccounted
      run.requestsUsed += unaccounted
      for (const m of tplRes.matches) {
        recordEndpoint(m.method, m.path, 'surface_probe', { riskScore: 85 })
      }
    } catch (err) {
      if (err instanceof BrokerCircuitOpen && err.scope !== 'route') {
        oc.originHalted = true
        if (!run.stoppedReason) run.stoppedReason = 'circuit_open'
      }
    }
  }
}
