/**
 * Live-page script-chunk archiving (Rung-1, hermetic, < 1s): every in-scope script a rendered page loads, lazy /
 * dynamically imported route chunks included, flows WireTap `onJsChunk` -> the scoped-browser grant's chunk sink ->
 * the round's run-shared bundle archive (`/kovo-shared/bundles/<sha12>.js`, one `index.jsonl` line each), the same
 * content-addressed writer `kovo.fetchPageBundles` uses, so a bundle reached both ways is ONE `rg`-able file.
 * Off-scope scripts are never archived, a WireTap-clipped chunk is archived `bodyTruncated` and counted, and an
 * archive write failure fails the page's close instead of vanishing inside the WireTap's sink guard.
 *
 * Defensive QA verification only: a real `RequestBroker` over a stub outer-edge wire transport, a real archive on a
 * temp dir, benign canary markers, no network, no Chromium.
 */
import assert from 'node:assert/strict'
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'

import { createBrowserPort } from '../src/server/boundary/browser/port.ts'
import { bindScopedBrowserGrant } from '../src/server/boundary/browser/scoped-browser-grant.ts'
import {
  classifyBrowserHttpRequest,
  resolvePersonaForBrowserRequest,
} from '../src/server/boundary/browser/scoped-browser-request-policy.ts'
import type { LivePageRequest } from '../src/server/boundary/browser/scoped-browser-live-page-types.ts'
import type {
  BrowserVisitRequest,
  BrowserVisitResult,
} from '../src/server/boundary/browser/scoped-browser-types.ts'
import {
  interceptBrowserRequest,
  type WireTapContext,
  type WireTapRoute,
  type WireTapSite,
  HOP_LEASE_ONLY,
} from '../src/server/boundary/browser/wire-tap.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type {
  Grant,
  PublicAddress,
  RawHttpResponse,
} from '../src/server/boundary/transport/broker.ts'
import type { PageBundleArchive } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { kovoFetchPageBundles } from '../src/server/verify/coding-prove/prove-page-bundles.ts'
import { frameProveHttpResponse } from '../src/server/verify/coding-prove/prove-web-response.ts'
import {
  openPageBundleArchive,
  SHARED_BUNDLES_INDEX_FILE,
  SHARED_BUNDLES_SUBDIR,
} from '../src/server/verify/coding-prove/prove-shared-plane.ts'
import { CANONICAL_LOGIN } from '../src/server/broker-session-isolation.ts'
import { drivenLivePage, visitLivePage } from './helpers/captured-live-page.ts'
import { UNGUARDED_REQUESTS } from './helpers/unguarded-requests.ts'
import { QUIESCED_VISIT_OUTCOME } from './helpers/browser-visit-outcome.ts'

const APP = 'https://app.chunks.example'
const OTHER = 'https://cdn.other.example'
const ENTRY_JS = 'import("./route-settings.chunk.js");console.log("entry-canary-7d1e")'
const LAZY_JS = 'export const routes=["/internal/lazy-canary-4b9f"]'
/** Past the WireTap's per-chunk ceiling, so the archived copy is clipped upstream. */
const HUGE_JS = `/*${'x'.repeat(600_000)}*/`
const PAGE_HTML =
  '<html><head><script src="/assets/entry.js"></script></head><body>dash</body></html>'

const ASSETS: Record<string, { mediaType: string; body: string }> = {
  '/dash': { mediaType: 'text/html', body: PAGE_HTML },
  '/assets/entry.js': { mediaType: 'text/javascript', body: ENTRY_JS },
  '/assets/route-settings.chunk.js': { mediaType: 'text/javascript', body: LAZY_JS },
  '/assets/huge.js': { mediaType: 'text/javascript', body: HUGE_JS },
  '/api/me': { mediaType: 'application/json', body: '{"id":1}' },
}

const publicAddr: PublicAddress = { address: '93.184.216.34', family: 4 }

/** Real `RequestBroker` over a stub outer-edge wire transport serving `ASSETS` (404 for anything else). */
function assetBroker(): RequestBroker {
  const transport = async (url: URL): Promise<RawHttpResponse> => {
    const asset = ASSETS[`${url.pathname}${url.search}`]
    const body = asset?.body ?? 'missing'
    return {
      status: asset ? 200 : 404,
      headers: { 'content-type': asset?.mediaType ?? 'text/plain' },
      body,
      bodyBytes: Buffer.byteLength(body),
    }
  }
  return new RequestBroker({ resolve: async () => [publicAddr], transport })
}

const tapContext: WireTapContext = {
  route: async () => undefined,
}

function route(url: string, resourceType: string): WireTapRoute {
  return {
    request: () => ({
      url: () => url,
      method: () => 'GET',
      headers: (): Record<string, string> =>
        resourceType === 'document' ? {} : { referer: `${APP}/dash` },
      postData: () => null,
      resourceType: () => resourceType,
      isNavigationRequest: () => resourceType === 'document',
      frame: () => ({ parentFrame: () => null }),
    }),
    abort: async () => undefined,
    fulfill: async () => undefined,
  }
}

type ChunkSink = NonNullable<BrowserVisitRequest['onJsChunk']>

/** The chunk sink a live page's request carries (`undefined`: a proof round's page captures nothing). */
const chunkSinkOf = (req: LivePageRequest): ChunkSink | undefined =>
  req.capture.kind === 'scratch' ? req.capture.onJsChunk : undefined

/**
 * A BrowserPort whose live page and isolated visit drive the REAL WireTap interceptor the way each installs it (site
 * built from the request's own chunk sink): the document, its entry script, the entry's lazy
 * `import()` chunk, an over-ceiling script, an XHR, and an off-grant CDN script.
 */
function wireTapPort(
  seen: { onJsChunk: boolean[] },
  extraChunk?: (onJsChunk: ChunkSink | undefined) => void,
) {
  const broker = assetBroker()
  const load = async (
    persona: string | undefined,
    onJsChunk: ChunkSink | undefined,
    grant: Grant,
    signal: AbortSignal,
  ): Promise<void> => {
    seen.onJsChunk.push(onJsChunk !== undefined)
    const site: WireTapSite = {
      broker,
      grant,
      tier: 2,
      allowLocalLab: false,
      assetScope: undefined,
      pageOrigin: APP,
      persona,
      brokerScope: {},
      beforeWireSend: async () => undefined,
      quiesceOf: HOP_LEASE_ONLY,
      requestGuard: { kind: 'unguarded' },
      secrets: [],
      timeoutMs: 5_000,
      signal,
      xhrBodyBudget: { chars: 0 },
      ...(onJsChunk ? { onJsChunk } : {}),
      onDenied: () => undefined,
      onRecord: () => undefined,
    }
    const deps = {
      classify: classifyBrowserHttpRequest,
      resolvePersona: resolvePersonaForBrowserRequest,
    }
    for (const [url, kind] of [
      [`${APP}/dash`, 'document'],
      [`${APP}/assets/entry.js`, 'script'],
      [`${APP}/assets/route-settings.chunk.js`, 'script'],
      [`${APP}/assets/huge.js`, 'script'],
      [`${APP}/api/me`, 'fetch'],
      [`${OTHER}/vendor.js`, 'script'],
    ] as const) {
      await interceptBrowserRequest(route(url, kind), tapContext, deps, site)
    }
    extraChunk?.(onJsChunk)
  }
  return createBrowserPort({
    openBrowser: async () => ({
      browser: {
        openLivePage: drivenLivePage((req, grant, signal) =>
          load(req.persona ?? undefined, chunkSinkOf(req), grant, signal),
        ),
        visitPage: async (req: BrowserVisitRequest, grant: Grant, signal: AbortSignal) => {
          await load(req.persona, req.onJsChunk, grant, signal)
          return {
            ...QUIESCED_VISIT_OUTCOME,
            status: 200,
            finalUrl: `${APP}/dash`,
            title: 't',
            domSnippet: 'd',
            xhrRequests: [],
            consoleMessages: [],
            exchangeIds: [],
          } as unknown as BrowserVisitResult
        },
      },
      close: async () => undefined,
    }),
  })
}

const OWNER: ResolvedPersona = {
  id: 'p-owner',
  handle: 'owner',
  roleLabel: 'owner',
  tenantRef: null,
  originAllowlist: [APP],
  authKind: 'bearer',
  headerName: null,
  secret: 'tok_owner_onjschunk_persona_secret',
  canaryMarkers: [],
}

/** The run grant: it can read BOTH origins, but the bound browser grant is narrowed to the approved `APP` only. */
const runGrant: Grant = {
  origin: APP,
  tier: 2,
  maxRpsPerOrigin: 1000,
  canRead: (origin: string) => origin === APP || origin === OTHER,
  audit: () => undefined,
  personas: new Map([[OWNER.handle, OWNER]]),
}

/** The explore page of `owner`: `visit` opens, navigates and closes it. */
function explorePage(
  root: string,
  bundles: PageBundleArchive,
  seen: { onJsChunk: boolean[] },
  extra?: (onJsChunk: ChunkSink | undefined) => void,
) {
  const runtime = bindScopedBrowserGrant({
    port: wireTapPort(seen, extra),
    grant: runGrant,
    allowedOrigins: [APP],
    maxConcurrent: 1,
  })
  const counters: string[] = []
  const scratch = {
    dir: join(root, 'browser'),
    containerDir: '/kovo-scratch/browser',
    shared: { dir: join(root, 'shared'), containerDir: '/kovo-shared' },
    bundles,
    onCounter: (name: string) => void counters.push(name),
  }
  const visit = (path: string) =>
    visitLivePage(runtime, 'owner', `${APP}${path}`, { kind: 'scratch', scratch })
  return { visit, counters }
}

interface IndexLine {
  readonly url: string
  readonly persona: string
  readonly path: string
  readonly bytes: number
  readonly bodyTruncated: boolean
}

describe('a captured live page archives every in-scope loaded script chunk into /kovo-shared/bundles', () => {
  test('lazy chunks are archived content-addressed, deduped with fetchPageBundles, off-scope never archived', async t => {
    const root = mkdtempSync(join(tmpdir(), 'kovo-onjschunk-'))
    const prevUmask = process.umask(0o077)
    t.after(() => {
      process.umask(prevUmask)
      rmSync(root, { recursive: true, force: true })
    })
    const shared = { dir: join(root, 'shared'), containerDir: '/kovo-shared' }
    const archive = openPageBundleArchive({ shared, scrub: s => s, onCounter: undefined })
    const seen = { onJsChunk: [] as boolean[] }
    // A misbehaving emitter forwarding an off-scope chunk straight to the sink is still refused by the grant.
    const offScope = (onJsChunk: ChunkSink | undefined) =>
      onJsChunk?.({
        url: `${OTHER}/smuggled.js`,
        origin: OTHER,
        status: 200,
        body: { kind: 'complete', text: 'off-scope-canary-91aa' },
        pageUrl: `${APP}/dash`,
      })
    const { visit, counters } = explorePage(root, archive, seen, offScope)
    await visit('/dash')
    assert.deepEqual(seen.onJsChunk, [true], 'the grant binds onJsChunk on a scratch-bound page')

    const bundlesDir = join(root, 'shared', SHARED_BUNDLES_SUBDIR)
    const index = readFileSync(join(bundlesDir, SHARED_BUNDLES_INDEX_FILE), 'utf8')
      .trim()
      .split('\n')
      .map(l => JSON.parse(l) as IndexLine)
    assert.deepEqual(
      index.map(l => l.url),
      [`${APP}/assets/entry.js`, `${APP}/assets/route-settings.chunk.js`, `${APP}/assets/huge.js`],
      'documents, XHRs and off-scope scripts are never archived as chunks',
    )
    assert.ok(
      index.every(
        l => l.persona === 'owner' && /^\/kovo-shared\/bundles\/[0-9a-f]{12}\.js$/.test(l.path),
      ),
    )
    assert.equal(counters.filter(c => c === 'browser.js_chunk.archived').length, 3)
    assert.equal(counters.filter(c => c === 'browser.js_chunk.off_scope').length, 1)

    // The lazy chunk is on disk, `rg`-able and container-readable (uid 10001) despite the host umask 0077.
    const lazy = index[1]!
    const lazyFile = join(bundlesDir, lazy.path.split('/').pop()!)
    assert.equal(readFileSync(lazyFile, 'utf8'), LAZY_JS)
    assert.equal(statSync(lazyFile).mode & 0o004, 0o004, 'world-readable for the container uid')
    assert.equal(lazy.bodyTruncated, false)

    // The over-ceiling script is archived clipped, marked, and counted (never silently dropped).
    const huge = index[2]!
    assert.equal(huge.bodyTruncated, true)
    assert.ok(huge.bytes < HUGE_JS.length)
    assert.equal(counters.filter(c => c === 'browser.js_chunk.truncated').length, 1)
    const disk = readdirSync(bundlesDir)
    assert.equal(
      disk.some(f => readFileSync(join(bundlesDir, f), 'utf8').includes('off-scope-canary')),
      false,
    )

    // `kovo.fetchPageBundles` over the same archive lands the entry bundle in the SAME content-addressed file.
    const get = async (_persona: unknown, url: unknown) => {
      const pathAndQuery = String(url)
      const asset = ASSETS[pathAndQuery] ?? { mediaType: 'text/plain', body: 'missing' }
      return frameProveHttpResponse(
        {
          method: 'GET',
          status: ASSETS[pathAndQuery] ? 200 : 404,
          origin: APP,
          pathAndQuery,
          responseHeaders: { 'content-type': asset.mediaType },
          exchangeId: `gx-${pathAndQuery}`,
        },
        asset.body,
        t => t,
      )
    }
    const fetched = await kovoFetchPageBundles(get, archive)('owner', '/dash')
    const entryViaFetch = fetched.bundleFiles.find(f => f.url === '/assets/entry.js')
    assert.equal(
      entryViaFetch?.path,
      index[0]!.path,
      'one file per identical body across both paths',
    )
    const jsFiles = readdirSync(bundlesDir).filter(f => f.endsWith('.js'))
    assert.equal(jsFiles.length, 3, 'entry + lazy + huge; the re-fetched entry bundle adds no file')
  })

  test('an archive write failure fails the page instead of vanishing in the WireTap sink guard', async t => {
    const root = mkdtempSync(join(tmpdir(), 'kovo-onjschunk-fail-'))
    // A real archive over a read-only (0500) shared plane: its first `bundles/` write fails with EACCES. The visit's
    // own scratch plane (`root/shared`) stays writable, so the failure can only come from the archive.
    const archiveDir = join(root, 'archive-shared')
    mkdirSync(archiveDir)
    chmodSync(archiveDir, 0o500)
    t.after(() => {
      chmodSync(archiveDir, 0o700)
      rmSync(root, { recursive: true, force: true })
    })
    const shared = { dir: archiveDir, containerDir: '/kovo-shared' }
    const readOnly = openPageBundleArchive({ shared, scrub: s => s, onCounter: undefined })
    const { visit } = explorePage(root, readOnly, { onJsChunk: [] })
    await assert.rejects(visit('/dash'), /EACCES[^\n]*archive-shared/)
  })

  test('a scratch-less visit or live page (proof round) binds no chunk sink', async () => {
    const seen = { onJsChunk: [] as boolean[] }
    const runtime = bindScopedBrowserGrant({
      port: wireTapPort(seen),
      grant: runGrant,
      allowedOrigins: [APP],
      maxConcurrent: 1,
    })
    await runtime.visitPage('owner', `${APP}/dash`, {
      universe: CANONICAL_LOGIN,
      requestGuard: UNGUARDED_REQUESTS,
      onCounter: () => undefined,
      signal: undefined,
    })
    await visitLivePage(runtime, 'owner', `${APP}/dash`, { kind: 'none' })
    assert.deepEqual(seen.onJsChunk, [false, false])
  })
})
