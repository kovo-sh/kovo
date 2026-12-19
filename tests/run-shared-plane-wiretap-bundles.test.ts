/**
 * Run-shared `/kovo-shared` plane (Rung-1 loopback):
 *
 *   (a) wire-index / `RuntimeBrowserExchange` request templates keep non-credential header values (`x-team-id: 42`,
 *       `x-org-id`, `x-workspace-id`) while `authorization` / `cookie` stay strictly `[redacted]` and an exact persona
 *       secret smuggled into any other header value never persists;
 *   (b) `kovo.fetchPageBundles` inside a real explore round (`runExploreRound` over a `node:vm` realm) archives the
 *       exact-scrubbed page HTML + script bundle bodies to `<shared>/bundles/<sha12>.{html,js}` and returns
 *       `bundleFiles` cited under `/kovo-shared/bundles/`;
 *   (c) a `kovo.browser` visit's captured same-origin exchanges are appended to `<shared>/wire-index.jsonl` and
 *       counted in the outcome's `browserExchanges`.
 *
 * Defensive QA verification only: hermetic fakes, benign canary values, no network.
 */
import assert from 'node:assert/strict'
import { checkPerfBudget } from './helpers/perf-budget.ts'
import { mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { createContext } from 'node:vm'
import { describe, test } from 'node:test'

import { kovoFetchPageBundles } from '../src/server/verify/coding-prove/prove-page-bundles.ts'
import {
  openBrowserScratchVisit,
  REDACTED_HEADER_VALUE,
  type WireIndexRecord,
  wireRequestTemplate,
} from '../src/server/boundary/browser/har-scratch-sink.ts'
import type { WireTapCapturedFrame } from '../src/server/boundary/browser/wire-tap.ts'
import type { RuntimeBrowserVisitResult } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { redactExactValues } from '../src/server/redact.ts'
import type { ProveBrowserPort } from '../src/server/verify/coding-prove/prove-browser.ts'
import {
  type ExploreRecordedExchange,
  type ExploreRoundIo,
  roundBrowserApi,
  runExploreRound,
} from '../src/server/verify/coding-prove/prove-explore.ts'
import { openVmRejectionScope } from '../src/server/verify/coding-prove/vm-rejection-scope.ts'
import { testBrowserCustody } from './helpers/prove-browser-custody.ts'
import { ProveRoundClock } from '../src/server/verify/coding-prove/prove-realm-microtasks.ts'
import { unexpectedRuntimeLivePage } from './helpers/live-page-test-fakes.ts'

const APP = 'https://app.example'
const PERSONA_NEEDLE = 'kovo-persona-canary-c44a7e'
const COOKIE_CANARY = 'sid-canary-c44-0b9f3e71'
const MARKER = 'routeRef:"/internal/c44-marker"'
const scrub = (t: string) =>
  redactExactValues(t, [{ value: PERSONA_NEEDLE, placeholder: '[redacted:persona]' }])

function frame(headers: Record<string, string>): WireTapCapturedFrame {
  return {
    method: 'GET',
    url: `${APP}/api/projects?team=42`,
    origin: APP,
    resourceType: 'fetch',
    persona: 'alice',
    requestHeaders: headers,
    requestBody: null,
    requestBodyTruncated: false,
    status: 200,
    mediaType: 'application/json',
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: '[]',
    responseBodyTruncated: false,
    frameworkRpc: false,
    capturedAt: new Date().toISOString(),
  }
}

const TENANT_HEADERS = {
  authorization: `Bearer ${PERSONA_NEEDLE}`,
  cookie: `sid=${COOKIE_CANARY}`,
  'x-team-id': '42',
  'x-org-id': 'org_7',
  'x-workspace-id': 'ws-3',
  'x-trace-context': `trace-${PERSONA_NEEDLE}`,
  accept: 'application/json',
}

function tempRoot(t: { after(fn: () => void): void }): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-c44-shared-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  return root
}

describe('run-shared plane: wiretap header values + page bundle archive', () => {
  test('(a) x-team-id / x-org-id / x-workspace-id survive; credentials and persona secrets are redacted', t => {
    const template = wireRequestTemplate(frame(TENANT_HEADERS), scrub)
    assert.equal(template.requestHeaders['x-team-id'], '42')
    assert.equal(template.requestHeaders['x-org-id'], 'org_7')
    assert.equal(template.requestHeaders['x-workspace-id'], 'ws-3')
    assert.equal(template.requestHeaders.accept, 'application/json')
    assert.equal(template.requestHeaders.authorization, REDACTED_HEADER_VALUE)
    assert.equal(template.requestHeaders.cookie, REDACTED_HEADER_VALUE)
    assert.equal(template.requestHeaders['x-trace-context'], 'trace-[redacted:persona]')

    const root = tempRoot(t)
    const shared = { dir: join(root, 'shared'), containerDir: '/kovo-shared' }
    const visit = openBrowserScratchVisit(
      { dir: join(root, 'ws', 'browser'), containerDir: '/kovo-scratch/browser', shared },
      { scrub },
    )
    visit.onFrame(frame(TENANT_HEADERS))
    const summary = visit.close()
    assert.equal(summary.wireIndex, '/kovo-shared/wire-index.jsonl')
    const raw = readFileSync(join(shared.dir, 'wire-index.jsonl'), 'utf8')
    const [line] = raw
      .trimEnd()
      .split('\n')
      .map(l => JSON.parse(l) as WireIndexRecord)
    assert.equal(line?.requestHeaders['x-team-id'], '42')
    for (const secret of [PERSONA_NEEDLE, COOKIE_CANARY]) assert.ok(!raw.includes(secret), secret)
  })

  test('(b)+(c) explore round archives scrubbed bundles and indexes browser exchanges in the shared plane', async t => {
    const root = tempRoot(t)
    const shared = { dir: join(root, 'shared'), containerDir: '/kovo-shared' }
    const scratchDir = join(root, 'ws')
    const pages: Record<string, string> = {
      '/dash': `<html><script src="/assets/app.js"></script><p>${PERSONA_NEEDLE}</p></html>`,
      '/assets/app.js': `const r = ${MARKER}; const s = "${COOKIE_CANARY}";`,
    }
    const exchanges: ExploreRecordedExchange[] = []
    const http = async (persona: unknown, url: unknown) => {
      const path = String(url)
      const body = pages[path] ?? ''
      exchanges.push({
        exchangeId: `x${exchanges.length + 1}`,
        actorPersona: String(persona),
        method: 'GET',
        origin: APP,
        pathAndQuery: path,
        status: body ? 200 : 404,
        requestHeaders: { cookie: `sid=${COOKIE_CANARY}` },
        requestBody: undefined,
        responseHeaders: { 'content-type': path.endsWith('.js') ? 'text/javascript' : 'text/html' },
        responseBody: body,
      })
      return { status: body ? 200 : 404, body }
    }
    const port: ProveBrowserPort = {
      openLivePage: unexpectedRuntimeLivePage,
      async visitPage(persona, url, opts): Promise<RuntimeBrowserVisitResult> {
        assert.ok(opts?.scratch, 'explore visits bind the scratch target')
        const visit = openBrowserScratchVisit(opts.scratch, { scrub })
        visit.onFrame(frame(TENANT_HEADERS))
        const template = visit.takeRequestTemplate('GET', `${APP}/api/projects?team=42`)
        return {
          status: 200,
          finalUrl: url,
          title: 'dash',
          domText: '',
          domHtml: '',
          domHtmlTruncated: false,
          exchangesOmitted: 0,
          exchanges: [
            { method: 'GET', url: `${APP}/api/projects?team=42`, status: 200, ...template },
          ],
          console: [],
          steps: [],
          c8Attested: false,
          c8Attestation: null,
          har: visit.close(),
        }
      },
      runSession: () => Promise.reject(new Error('unused')),
    }
    const counters = new Map<string, number>()
    const onCounter = (name: string, delta = 1) =>
      void counters.set(name, (counters.get(name) ?? 0) + delta)
    const open = (io: ExploreRoundIo) => {
      const browser = roundBrowserApi(
        {
          kind: 'bound',
          forRound: () => port,
          crossOriginRead: { kind: 'unavailable', reason: 'test_no_cors_reader' },
        },
        op => op(),
        io,
        {
          origin: APP,
          origins: [APP],
          personas: ['alice'],
          emitCounter: onCounter,
          custody: testBrowserCustody(),
          quiesceOf: async () => ({ kind: 'hop_lease' }),
        },
      )
      const vmContext = createContext({
        kovo: { fetchPageBundles: kovoFetchPageBundles(http, io.bundleArchive ?? null), browser },
      })
      return {
        vmContext,
        clock: new ProveRoundClock(),
        scope: openVmRejectionScope(vmContext),
        roundAbort: new AbortController(),
        deferred: [],
        cleanupWarnings: [],
        notes: new Map(),
        exchanges,
        consoleSnapshot: () => [],
        redirectCanaryOrigins: () => new Set<string>(),
        personaCanaries: () => [],
        scrub,
      }
    }
    const script = `
      const b = await kovo.fetchPageBundles('alice', '/dash')
      const v = await kovo.browser.visit('alice', '/dash')
      return { files: b.bundleFiles, wireIndex: v.har.wireIndex, teamId: v.exchanges[0].requestHeaders['x-team-id'] }`
    const started = Date.now()
    const out = await runExploreRound(
      { script, archive: { scratchDir, shared, runTag: 'r1' } },
      open,
      {
        timeoutMs: 2_000,
        onCounter,
        reasonCodeOf: () => undefined,
        errorClassOf: () => 'script_error',
      },
    )
    assert.equal(out.error, undefined, JSON.stringify(out.error))
    checkPerfBudget({
      file: import.meta.filename,
      name: 'shared-plane-wiretap-round',
      ms: Date.now() - started,
      budgetMs: 5_000,
    })

    // (b) bundle files: content-addressed, exact-scrubbed, visible in the shared dir and cited under /kovo-shared.
    const value = out.returnValue as {
      files: { url: string; path: string; bytes: number; bodyTruncated: boolean }[]
      wireIndex: string
      teamId: string
    }
    assert.deepEqual(
      value.files.map(f => f.url),
      ['/dash', '/assets/app.js'],
    )
    for (const f of value.files) {
      assert.match(f.path, /^\/kovo-shared\/bundles\/[0-9a-f]{12}\.(?:html|js)$/)
      assert.equal(f.bodyTruncated, false)
    }
    const onDisk = readdirSync(join(shared.dir, 'bundles'))
      .filter(n => n !== 'index.jsonl')
      .sort()
    assert.deepEqual(onDisk, value.files.map(f => f.path.split('/').at(-1)!).sort())
    // One `bundles/index.jsonl` line per archived body: url + persona NAME + path + bytes + bodyTruncated.
    const bundleIndex = readFileSync(join(shared.dir, 'bundles', 'index.jsonl'), 'utf8')
      .trim()
      .split('\n')
      .map(l => JSON.parse(l) as Record<string, unknown>)
    assert.deepEqual(
      bundleIndex.map(r => [r.url, r.persona, r.path, r.bodyTruncated]),
      value.files.map(f => [f.url, 'alice', f.path, false]),
    )
    assert.ok(!JSON.stringify(bundleIndex).includes(PERSONA_NEEDLE))
    const js = readFileSync(
      join(shared.dir, 'bundles', value.files[1]!.path.split('/').at(-1)!),
      'utf8',
    )
    assert.ok(js.includes(MARKER), 'the live bundle body is archived for rg')
    const allBytes = onDisk
      .map(n => readFileSync(join(shared.dir, 'bundles', n), 'utf8'))
      .join('\n')
    for (const secret of [PERSONA_NEEDLE, COOKIE_CANARY])
      assert.ok(!allBytes.includes(secret), secret)
    assert.equal(counters.get('coding_prove.page_bundles.archived'), 2)

    // (c) browser exchanges: run-shared wire index populated + counted in the outcome.
    assert.equal(out.browserExchanges, 1)
    assert.equal(value.wireIndex, '/kovo-shared/wire-index.jsonl')
    assert.equal(value.teamId, '42')
    const index = readFileSync(join(shared.dir, 'wire-index.jsonl'), 'utf8').trimEnd().split('\n')
    assert.equal(index.length, 1)
    assert.equal((JSON.parse(index[0]!) as WireIndexRecord).requestHeaders['x-team-id'], '42')
  })
})
