/**
 * `LLM-FIRST-LIVE-DISCOVERY: a` — framework-agnostic live page / bundle inspection (`kovo.fetchPageBundles`) and the
 * broker `bodyTruncated` signal, end to end through the production live seam (`buildCodingSwarmRuntimeFromSeam`
 * over a real `RequestBroker` via `createV9BrokerTransport`) against one real loopback target.
 *
 * The nested page `/orgs/org_1/items/itm_99/summary` is in NO Phase-0 surface list: an explore script resolves it
 * on demand, pulls its lazily referenced same-origin chunk (400 KiB, benign reference marker past byte 390K), and
 * returns a compact snippet — never the whole bundle. A cross-origin `<script src>` is never requested, and a body
 * past the broker's response-size cap comes back marked `bodyTruncated`.
 *
 * Defensive QA verification only: every exchange is a benign loopback GET against a host-owned fixture.
 */
import { randomUUID } from 'node:crypto'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { UNTRACKED_DISPOSABLE_OBJECTS } from '../src/server/boundary/transport/run-disposable-objects.ts'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, describe, test } from 'node:test'

import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import type { RequestBroker, Grant } from '../src/server/boundary/transport/broker.ts'
import { defaultMaxBodyBytes } from '../src/server/boundary/transport/broker-types.ts'
import type { KovoScanRuntime } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { buildCodingSwarmRuntimeFromSeam } from '../src/server/engine/coding-swarm/index.ts'
import type { EngineHttpRequest } from '../src/server/engine/engine-contracts.ts'
import {
  OriginBudgetBreaker,
  resolveHostTimeoutConfig,
} from '../src/server/boundary/transport/origin-budget-breaker.ts'
import type { V9Option7ExecutionSeam } from '../src/server/engine/index.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  createV9BrokerTransport,
  type V9EgressCtx,
  type V9EngineHttpRequest,
} from '../src/server/engine/live-egress.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'
import { primedEventStore } from './helpers/primed-event-store.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'

const brokerStore = primedEventStore('llm-first-page-bundle-discovery', after)
const { id: brokerProjectId } = brokerStore.createProject({
  requestId: randomUUID(),
  name: 'Page bundles',
  seeds: ['https://app-a.example'],
  environment: 'public',
})
/** Real run row: the broker's custody events key on the run id (`events.run_id` foreign key). */
const { id: RUN_ID } = brokerStore.createRun({
  ...{
    requestId: randomUUID(),
    projectId: brokerProjectId,
    goal: 'page bundles',
    sourceMode: 'public',
  },
  ...{ capabilityTier: 3, budgetUsd: 5, budgetRequests: 1_000, maxRpsPerOrigin: 300 },
  ...{ workerConcurrency: 1, workerMaxTurns: 1 },
})

/** Direct kernel explore calls with no engine stop gate (auto-matrix proofs always admitted). */
const UNGATED_AUTO_MATRIX = { kind: 'ungated', reason: 'no_engine_stop_gate' } as const

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const TOKEN = 'Bearer tok-principal-a-71c2e9'
const PAGE = '/orgs/org_1/items/itm_99/summary'
const BIG_PAGE = '/orgs/org_1/items/itm_99/export'
const MARKER = 'exportId:"ref_42hex_marker_99887766"'
const LAZY_JS = `/* lazy */${' '.repeat(390 * 1024 + 1000)};var ref={${MARKER}};`.padEnd(
  400 * 1024,
  ' ',
)
const HUGE_JS = 'y'.repeat(defaultMaxBodyBytes + 1)

const PAGE_HTML = `<!doctype html><html><head>
<link rel="modulepreload" href="/static/chunks/runtime-boot.mjs">
<script src="https://evil.example/a.js"></script>
<script src="//evil.example/b.js"></script>
<script>self.__boot=(self.__boot||[]).concat(["\\/static\\/chunks\\/ignored-escaped.js",
"/static/chunks/inline-ref.js", "/static/chunks/inline-ref.js"])</script>
</head><body><div id="root"></div>
<script defer src="/static/chunks/summary-lazy.js?v=3"></script>
</body></html>`
const BIG_HTML = `<html><body><script src="/static/chunks/huge.js"></script></body></html>`

const hits: { path: string; authed: boolean }[] = []
const dirs: string[] = []
let origin = ''

function reply(res: ServerResponse, status: number, body: string, type: string): void {
  res.writeHead(status, { 'content-type': type, 'content-length': Buffer.byteLength(body) })
  res.end(body)
}

function handle(req: IncomingMessage, res: ServerResponse): void {
  const url = new URL(req.url ?? '/', 'http://fixture.local')
  const authed = req.headers.authorization === TOKEN
  hits.push({ path: url.pathname, authed })
  if (!authed) return reply(res, 401, '{"error":"unauthenticated"}', 'application/json')
  const js = 'application/javascript'
  const routes: Record<string, () => void> = {
    [PAGE]: () => reply(res, 200, PAGE_HTML, 'text/html; charset=utf-8'),
    [BIG_PAGE]: () => reply(res, 200, BIG_HTML, 'text/html; charset=utf-8'),
    '/static/chunks/summary-lazy.js': () => reply(res, 200, LAZY_JS, js),
    '/static/chunks/runtime-boot.mjs': () => reply(res, 200, 'export const boot=1', js),
    '/static/chunks/inline-ref.js': () => reply(res, 200, 'self.inlineRef=1', js),
    '/static/chunks/huge.js': () => reply(res, 200, HUGE_JS, js),
  }
  const route = routes[url.pathname]
  if (route) return route()
  reply(res, 404, 'not found', 'text/plain')
}

const server = createServer(handle)

before(async () => {
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
})

after(async () => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
  await new Promise<void>(resolve => server.close(() => resolve()))
})

interface RuntimeUnderTest {
  readonly runtime: KovoScanRuntime
  /** Wire requests the seam handed the broker. */
  readonly sent: EngineHttpRequest[] | null
  close(): Promise<void>
}

/** The live seam over a real `RequestBroker` (the production `createV9BrokerTransport` egress). */
function seamRuntime(): RuntimeUnderTest {
  const persona = {
    id: 'persona-principal_a',
    handle: 'principal_a',
    roleLabel: 'member',
    privilege: 'member',
    tenantRef: 'tenant-a',
    originAllowlist: [origin],
    authKind: 'bearer',
    headerName: null,
    secret: TOKEN.slice('Bearer '.length),
    canaryMarkers: [],
  } as unknown as ResolvedPersona
  const grant: Grant = {
    origin,
    tier: 3,
    maxRpsPerOrigin: 300,
    allowLocalLab: true,
    canRead: o => o === origin,
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
    audit: () => {},
    personas: new Map([['principal_a', persona]]),
  }
  let n = 0
  // The run's ONE host fact log: the transport records into it and the prove host reads it.
  const factLog = new HostFactLog()
  const egress = {
    host: {
      runtime: liveHostRuntime,
      signal: new AbortController().signal,
      broker: new SealedRunBroker({
        rejectUnauthorized: false,
        storage: brokerStore,
      }),
      storage: { checkBudgetExceeded: () => false, noteEndpointProbe: () => {}, event: () => {} },
      exchangeRecorder: { record: () => ({ id: `bx-${++n}` }) },
      trace: { count: () => {} },
    },
    run: { id: RUN_ID, scopeRevision: 1 },
    assignmentId: 'asg-page-bundles',
    grant,
    secrets: [],
    metrics: { terminationReason: 'completed', probesSent: 0 },
    recordedExchanges: [],
    exchangeMeta: new Map(),
    disposableObjects: UNTRACKED_DISPOSABLE_OBJECTS,
    principalTiers: new Map(),
    deadlineMs: Date.now() + 120_000,
    breaker: new OriginBudgetBreaker(resolveHostTimeoutConfig()),
    factLog,
  } as unknown as V9EgressCtx
  const transport = createV9BrokerTransport(egress)
  const sent: EngineHttpRequest[] = []
  const dir = mkdtempSync(join(tmpdir(), 'page-bundles-'))
  dirs.push(dir)
  const seam = {
    hostRuntime: liveHostRuntime,
    storage: {
      event: () => {},
      listEndpoints: () => [],
      run: (id: string) => ({ id, approvedPersonaIds: ['principal_a'], budgetUsd: 5, spentUsd: 0 }),
    },
    v9Transport: (req: V9EngineHttpRequest) => {
      sent.push(req)
      return transport(req)
    },
    allowedOrigins: [origin],
    hostRolePremises: [],
    principals: [
      {
        id: 'principal_a',
        tenantId: 'tenant-a',
        role: 'member',
        privilegeTier: 'low',
        authState: 'active',
        multiTenant: false,
      },
    ],
    swarmRuntime: {
      persistSwarmLead: () => {}, // no durable run board in this harness
      factLog,
      personas: new Map([['principal_a', {}]]),
      hostBreaker: { check: () => ({ quarantined: false }) },
      closeWorkerShellPool: async () => {},
    },
    transcript: { directory: dir, sessionId: 'session-page-bundles' },
    getMetrics: () => ({ probesSent: n, costUsd: 0, tokens: 0, elapsedMs: 1 }),
  } as unknown as V9Option7ExecutionSeam
  const bridge = buildCodingSwarmRuntimeFromSeam(seam, { id: RUN_ID })
  return { runtime: bridge.runtime, sent, close: async () => void (await bridge.close()) }
}

const DISCOVERY_SCRIPT = `
  const anon = await kovo.http('anonymous', '${PAGE}')
  const found = await kovo.fetchPageBundles('principal_a', '${PAGE}', { match: 'ref_42hex_marker' })
  const viaRegex = await kovo.fetchPageBundles('principal_a', '${PAGE}', {
    match: /exportId:"(ref_[0-9a-z_]+)"/, contextChars: 8, maxBundles: 1,
  })
  return { anon: anon.status, anonTruncated: anon.bodyTruncated, found, viaRegex }
`

const RUNTIMES: readonly [string, () => RuntimeUnderTest][] = [
  ['live seam (RequestBroker + createV9BrokerTransport)', seamRuntime],
]

for (const [label, make] of RUNTIMES) {
  describe(`kovo.fetchPageBundles omitted-from-phase-0 discovery: ${label}`, () => {
    test('resolves the unmapped page, its lazy chunk marker near byte 400K, and never leaves the origin', async () => {
      hits.length = 0
      const rt = make()
      const started = Date.now()
      try {
        const out = await rt.runtime.kernel.runExploreScript!({
          autoMatrix: UNGATED_AUTO_MATRIX,
          script: DISCOVERY_SCRIPT,
        })
        const elapsed = Date.now() - started
        assert.equal(out.ok, true, JSON.stringify(out.error))
        const value = out.returnValue as {
          anon: number
          anonTruncated: boolean
          found: Record<string, unknown> & {
            matches: { url: string; index: number; snippet: string; bodyTruncated: boolean }[]
          }
          viaRegex: Record<string, unknown> & { matches: { index: number; snippet: string }[] }
        }
        assert.equal(value.anon, 401, 'anonymous access to the nested page fails closed')
        assert.equal(value.anonTruncated, false)

        const found = value.found
        assert.equal(found.status, 200)
        assert.equal(found.pagePath, PAGE)
        assert.equal(found.bodyTruncated, false)
        assert.deepEqual(found.bundleUrls, [
          '/static/chunks/inline-ref.js',
          '/static/chunks/summary-lazy.js?v=3',
          '/static/chunks/runtime-boot.mjs',
        ])
        assert.equal(found.fetchedBundles, 3)
        assert.ok((found.fetchedBundles as number) >= 1)
        assert.equal(found.omittedBundles, 0)
        assert.equal(
          found.skippedCrossOrigin,
          2,
          'absolute + protocol-relative foreign scripts skipped',
        )
        assert.deepEqual(found.truncatedBundles, [])
        assert.equal(found.matches.length, 1)
        const [m] = found.matches
        assert.equal(m!.url, '/static/chunks/summary-lazy.js?v=3')
        assert.equal(m!.bodyTruncated, false)
        assert.equal(m!.index, LAZY_JS.indexOf('ref_42hex_marker'))
        assert.ok(m!.index > 390 * 1024, `marker found past byte 390K (index ${m!.index})`)
        assert.ok(m!.snippet.includes(MARKER), 'snippet carries the exact marker')
        assert.ok(m!.snippet.length < 400, 'a compact snippet, never the whole bundle')
        const bundles = found['bundles'] as { url: string; bytes: number; bodyTruncated: boolean }[]
        const lazy = bundles.find(b => b.url.startsWith('/static/chunks/summary-lazy.js'))
        assert.equal(lazy?.bytes, 400 * 1024, 'the 400 KiB chunk arrived whole')
        assert.equal(lazy?.bodyTruncated, false)

        // RegExp matching runs over a script-realm RegExp; maxBundles bounds the fetches and counts the rest.
        assert.equal(value.viaRegex.fetchedBundles, 1)
        assert.equal(value.viaRegex.omittedBundles, 2)
        assert.deepEqual(value.viaRegex.matches, [])

        assert.ok(
          !hits.some(h => h.path.endsWith('/a.js') || h.path.endsWith('/b.js')),
          'cross-origin scripts are never requested',
        )
        assert.ok(hits.some(h => h.path === '/static/chunks/summary-lazy.js' && h.authed))
        if (rt.sent) {
          assert.ok(
            rt.sent.every(r => r.origin === origin),
            'every live wire request stays on origin',
          )
        }
        checkPerfBudget({
          file: import.meta.filename,
          name: 'discovery-round',
          ms: elapsed,
          budgetMs: 3000,
        })
      } finally {
        await rt.close()
      }
    })

    test('a regex finds the reference id; oversized bundles come back marked bodyTruncated', async () => {
      const rt = make()
      try {
        const out = await rt.runtime.kernel.runExploreScript!({
          autoMatrix: UNGATED_AUTO_MATRIX,
          script: `
            const page = await kovo.fetchPageBundles('principal_a', '${BIG_PAGE}', { match: 'zzz' })
            const direct = await kovo.http('principal_a', '/static/chunks/huge.js')
            const re = await kovo.fetchPageBundles('principal_a', '${PAGE}', {
              match: /exportId:"(ref_[0-9a-z_]+)"/, contextChars: 4,
            })
            return { page, direct: direct.bodyTruncated, re: re.matches.map(m => m.snippet) }
          `,
        })
        assert.equal(out.ok, true, JSON.stringify(out.error))
        const value = out.returnValue as {
          page: Record<string, unknown>
          direct: boolean
          re: string[]
        }
        assert.equal(value.direct, true, 'kovo.get surfaces the broker truncation')
        assert.deepEqual(value.page['truncatedBundles'], ['/static/chunks/huge.js'])
        assert.equal(value.page['bodyTruncated'], false)
        const at = LAZY_JS.indexOf(MARKER)
        assert.deepEqual(value.re, [LAZY_JS.substring(at - 4, at + MARKER.length + 4)])
      } finally {
        await rt.close()
      }
    })

    test('misuse fails closed with the usage signature', async () => {
      const rt = make()
      try {
        const out = await rt.runtime.kernel.runExploreScript!({
          autoMatrix: UNGATED_AUTO_MATRIX,
          script: `return kovo.fetchPageBundles('principal_a', '${PAGE}', { match: 42 })`,
        })
        assert.equal(out.ok, false)
        assert.equal(out.error?.reasonCode, 'sandbox_api_misuse')
        assert.match(out.error?.message ?? '', /kovo\.fetchPageBundles\(persona, pagePath/)
      } finally {
        await rt.close()
      }
    })
  })
}
