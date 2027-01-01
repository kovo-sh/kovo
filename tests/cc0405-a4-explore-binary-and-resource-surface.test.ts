/**
 * What an explore round reads beyond JSON and HTML (Rung 1, `$0`, no Chromium):
 *  - a planted value inside a ZIP, a `.tar.gz` or a PDF answer is a hit, and the same export without it is none;
 *  - an image or media a route produced joins the operation ledger and the round ledger, a static file does not;
 *  - in an app with no tenants, a seed one persona holds is foreign to its peers, a seed two personas hold is not.
 *
 * Real `CodingProveHost.runExploreScript` and real `openIsolatedLivePage` -> WireTap -> broker over a `127.0.0.1` app;
 * only the Chromium process is a double.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer, type OutgoingHttpHeaders } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, test } from 'node:test'
import { deflateSync } from 'node:zlib'

import { createSubresourcePinStore } from '../src/server/boundary/browser/passive-subresource-gate.ts'
import type { IsolatedBrowserHost } from '../src/server/boundary/browser/scoped-browser-isolated-visit.ts'
import { openIsolatedLivePage } from '../src/server/boundary/browser/scoped-browser-live-page.ts'
import {
  answeredSurfaceOf,
  carriesOperation,
  requestSurfaceOf,
} from '../src/server/boundary/browser/wire-tap-resource-types.ts'
import { HOP_LEASE_ONLY, type WireTapRoute } from '../src/server/boundary/browser/wire-tap.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import { operationLedgerForRun } from '../src/server/boundary/ledger/operation-ledger.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { OriginQuiesceBarrierRegistry } from '../src/server/boundary/transport/origin-quiesce-barrier.ts'
import { CANONICAL_LOGIN } from '../src/server/broker-session-isolation.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { RUN_SESSION_CALLER } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { decodedBodyTextsOf } from '../src/server/verify/coding-prove/prove-explore-decoded-body.ts'
import {
  foreignCanaryHitsOf,
  GRANT_SEED_FOREIGN_HIT_COUNTER,
  ownedPlantedCanariesOf,
  type PlantedPersonaView,
  renderForeignCanaryHit,
  seedOwnershipScopeOf,
} from '../src/server/verify/coding-prove/prove-explore-foreign-canary.ts'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import { CANONICAL_DIAL } from '../src/server/verify/coding-prove/prove-fork-round-ledger.ts'
import { buildProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { roundLiveEntry } from '../src/server/verify/coding-prove/prove-live-nav-arms.ts'
import { openPlaywrightRoundRecorder } from '../src/server/verify/coding-prove/prove-playwright-round-recorder.ts'
import { PLAIN_LIVE_PAGE } from './helpers/live-page-test-fakes.ts'
import {
  attestedPersonas,
  barrierQuiescePort,
  proveHostTestPorts,
} from './helpers/prove-host-test-ports.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
// @ts-expect-error: an untyped .mjs fixture helper
import { entry, tgz } from './helpers/tar-fixture.mjs'
import { UNGUARDED_REQUESTS } from './helpers/unguarded-requests.ts'
import { xlsx } from './helpers/xlsx-export.ts'
import { makeLabGrant } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const SEED = 'kovo_seed_benign_marker_4b8e1f0a'
const OTHER = 'kovo_seed_benign_marker_00000000'

/** A PDF whose compressed content stream shows `text`, split across one `TJ` run. */
function pdf(text: string): Buffer {
  const half = text.length >> 1
  const z = deflateSync(`BT [(${text.slice(0, half)}) -20 (${text.slice(half)})] TJ ET`)
  return Buffer.concat([
    Buffer.from('%PDF-1.7\n%\xe2\xe3\xcf\xd3\n1 0 obj\n', 'latin1'),
    Buffer.from(`<< /Length ${z.length} /Filter /FlateDecode >>\nstream\n`),
    z,
    Buffer.from('\nendstream\nendobj\ntrailer\n<< /Root 1 0 R >>\nstartxref\n9\n%%EOF\n'),
  ])
}
const exportOf: Record<string, (text: string) => Buffer> = {
  xlsx: text => xlsx(['note'], [text]),
  tgz: text => tgz([entry({ name: 'notes.csv', data: `note\n${text}\n` })]),
  pdf,
  // An export that bundles a PDF.
  zipped: text => tgz([entry({ name: 'invoice.pdf', data: pdf(text) })]),
}

const PNG = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x00, 0xff, 0xfe, 0x01])
const IMAGE = { 'content-type': 'image/png' }
const MODIFIED = { 'last-modified': 'Tue, 01 Dec 2026 00:00:00 GMT' }
const RESPONSES: Record<string, { headers: OutgoingHttpHeaders; body: string | Buffer }> = {
  '/page': { headers: { 'content-type': 'text/html' }, body: '<p>ok</p>' },
  '/api/scans/7': { headers: IMAGE, body: PNG },
  '/api/clips/7': { headers: { 'content-type': 'video/mp4', ...MODIFIED }, body: PNG },
  '/logo.png': {
    headers: { ...IMAGE, ...MODIFIED, 'cache-control': 'public, max-age=0' },
    body: PNG,
  },
  '/app.css': { headers: { 'content-type': 'text/css' }, body: 'p{}' },
}
const server = createServer((req, res) => {
  const { pathname } = new URL(req.url ?? '/', 'http://x')
  const [, , kind = '', text = ''] = pathname.split('/')
  const answer = pathname.startsWith('/export/')
    ? { headers: { 'content-type': 'application/octet-stream' }, body: exportOf[kind]!(textOf(text)) }
    : RESPONSES[pathname]!
  res.writeHead(200, answer.headers).end(answer.body)
})
const textOf = (row: string): string => (row === 'leaky' ? SEED : OTHER)
let origin = ''
before(async () => {
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
})
after(() => {
  server.closeAllConnections()
  server.close()
})

const planted = (
  id: string,
  tenant: string | null,
  seedMarkers: readonly string[] = [],
  role = 'member',
): PlantedPersonaView => ({ id, tenant, role, authenticated: true, seedMarkers })

/** One explore round of `script` over the loopback app, its binary bodies in broker-style custody. */
async function explore(personas: readonly PlantedPersonaView[], script: string) {
  const counters = new Map<string, number>()
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    runId: 'explore-binary',
    targetOrigin: origin,
    personas: attestedPersonas(
      personas.map(p => ({ ...p, seedMarkers: [...(p.seedMarkers ?? [])], routingHeaders: {} })),
    ),
    onCounter: (name, delta = 1) => counters.set(name, (counters.get(name) ?? 0) + delta),
    send: async (_persona, req) => {
      const res = await fetch(new URL(req.url, origin))
      const bytes = Buffer.from(await res.arrayBuffer())
      return {
        status: res.status,
        headers: Object.fromEntries(res.headers),
        body: bytes.toString('utf8'),
        binaryCustody: { bodyBase64: bytes.toString('base64'), truncated: false },
      }
    },
  })
  const out = await host.runExploreScript({ script })
  assert.equal(out.ok, true, JSON.stringify(out.error))
  return { exchanges: out.exchanges, counters }
}

describe('explore canary scan: archives and PDFs', () => {
  const roster = [planted('alice', 't-a', [SEED]), planted('bob', 't-b')]

  test("TP: another tenant's export hides the seed in compressed bytes, and the scan names it", async () => {
    const kinds = Object.keys(exportOf)
    const { exchanges, counters } = await explore(
      roster,
      kinds.map(k => `await kovo.user('bob').fetch('/export/${k}/leaky')`).join('\n'),
    )
    assert.deepEqual(
      exchanges.map(ex => ex.foreignCanaryHits.map(h => [h.persona, h.carrier])),
      [
        [['alice', 'archive_member']],
        [['alice', 'archive_member']],
        [['alice', 'pdf_text']],
        [['alice', 'pdf_text']],
      ],
    )
    for (const ex of exchanges) {
      assert.ok(!ex.preview.includes(SEED), 'the raw body never shows it')
      const line = renderForeignCanaryHit(ex.foreignCanaryHits[0]!)
      assert.match(line, /^\[foreign-canary-hit: persona=alice in=(archive_member|pdf_text) offset=/)
      assert.ok(line.includes('[planted_marker:alice]') && !line.includes(SEED), line)
    }
    assert.equal(counters.get(GRANT_SEED_FOREIGN_HIT_COUNTER), kinds.length)
  })

  test('clean twin: an export without the seed, and the owner reading her own, are no hits', async () => {
    const { exchanges, counters } = await explore(
      roster,
      Object.keys(exportOf)
        .flatMap(k => [
          `await kovo.user('bob').fetch('/export/${k}/clean')`,
          `await kovo.user('alice').fetch('/export/${k}/leaky')`,
        ])
        .join('\n'),
    )
    assert.equal(exchanges.length, 8)
    for (const ex of exchanges) assert.deepEqual(ex.foreignCanaryHits, [], ex.path)
    assert.equal(counters.get(GRANT_SEED_FOREIGN_HIT_COUNTER), undefined)
  })

  test('an export the host cannot read whole is reported, never guessed', () => {
    const unread: string[] = []
    const read = (bytes: Buffer, truncated: boolean) =>
      decodedBodyTextsOf(
        {
          responseBody: bytes.toString('utf8'),
          binaryCustody: { bodyBase64: bytes.toString('base64'), truncated },
        },
        why => void unread.push(why),
      )
    const sheet = exportOf.xlsx!(SEED)
    assert.deepEqual(read(sheet, true), [])
    assert.deepEqual(read(sheet.subarray(0, sheet.length - 30), false), [])
    assert.deepEqual(read(PNG, false), [])
    assert.deepEqual(unread, ['truncated', 'undecodable'])
  })
})

interface Load {
  readonly path: string
  readonly type: string
}

/** The Chromium edge: `goto` sends the document request, then one request per entry of `loads`. */
function chromiumContext(loads: readonly Load[]) {
  let handler: ((route: WireTapRoute) => unknown) | null = null
  const frame = { parentFrame: () => null }
  const request = async (url: string, type: string) => {
    assert.ok(handler, 'the WireTap installed its route')
    const sent = {
      url: () => url,
      method: () => 'GET',
      headers: () => ({}),
      postData: () => null,
      postDataBuffer: () => null,
      resourceType: () => type,
      isNavigationRequest: () => type === 'document',
      redirectedFrom: () => null,
      frame: () => frame,
    }
    await handler({
      request: () => sent,
      abort: async (code?: string) => assert.fail(`page hop aborted: ${code}`),
      fulfill: async () => undefined,
    } as unknown as WireTapRoute)
  }
  const page = {
    goto: async (url: string) => {
      await request(url, 'document')
      for (const { path, type } of loads) await request(new URL(path, url).href, type)
      return null
    },
    on: () => undefined,
    locator: () => undefined,
    route: async () => undefined,
    waitForEvent: async () => undefined,
    keyboard: { press: async () => undefined },
    mainFrame: () => frame,
    close: async () => undefined,
  }
  return {
    on: () => undefined,
    clearCookies: async () => undefined,
    addCookies: async () => undefined,
    addInitScript: async () => undefined,
    exposeBinding: async () => undefined,
    routeWebSocket: async () => undefined,
    route: async (_url: string, h: (route: WireTapRoute) => unknown) => void (handler = h),
    newPage: async () => page,
    close: async () => undefined,
  }
}

/** What one round's ledgers hold after the owner's page loaded `/page` and `loads`. */
async function visited(runId: string, loads: readonly Load[]) {
  const broker = new SealedRunBroker({})
  const core = buildProveHostCore({
    ...proveHostTestPorts(),
    runId,
    targetOrigin: origin,
    personas: attestedPersonas([
      { id: 'owner', tenant: 'tenant-a', role: 'member', authenticated: true, routingHeaders: {} },
    ]),
    send: async () => assert.fail('no script send in this test'),
    originQuiesce: barrierQuiescePort(
      new OriginQuiesceBarrierRegistry(liveHostRuntime).forRun(runId),
      'a1',
    ),
  })
  const input = { args: {}, caller: RUN_SESSION_CALLER }
  const { state } = openRoundSandbox(
    core,
    7,
    1,
    input,
    new Set(),
    new Map(),
    [],
    PROOF_ROUND_IO,
    null,
  )
  const owner: ResolvedPersona = {
    id: 'p-owner',
    handle: 'owner',
    roleLabel: 'member',
    originAllowlist: [origin],
    authKind: 'cookie',
    headerName: null,
    secret: 'sid=kovo-owner-sess-0b1c2d3e',
    canaryMarkers: [],
  }
  const grant = makeLabGrant(origin, {
    tier: 3,
    personas: new Map([['owner', owner]]),
    scopePolicy: { runId, mode: 'staging_isolated', targetOrigins: [origin] },
  }) as unknown as Grant
  const host = {
    broker,
    options: {},
    helpers: { hasDestructiveInput: () => false },
    assetScopeFor: () => undefined,
    subresourcePins: createSubresourcePinStore(),
    createVisitLoopbackProxy: async () => ({
      proxyConfig: { server: 'http://127.0.0.1:9', username: 'u', password: 'p' },
      close: async () => undefined,
    }),
    newContext: async () => chromiumContext(loads),
  } as unknown as IsolatedBrowserHost
  try {
    const session = await openIsolatedLivePage(
      host,
      {
        persona: 'owner',
        runId,
        universe: CANONICAL_LOGIN,
        quiesceOf: HOP_LEASE_ONLY,
        requestGuard: UNGUARDED_REQUESTS,
        dialogNonces: () => [],
        onExchange: null,
        scrub: text => text,
        entry: { kind: 'navigate' },
        jar: { jar: 'round', tap: openPlaywrightRoundRecorder(core, state, CANONICAL_DIAL) },
        ...PLAIN_LIVE_PAGE,
      },
      grant,
      AbortSignal.timeout(5_000),
    )
    await roundLiveEntry(state)('owner', session.navCustody, () =>
      session.page.goto(`${origin}/page`),
    )
    await session.page.close()
  } finally {
    await broker.closeTransport()
  }
  return { state, operations: operationLedgerForRun(runId).snapshot() }
}

describe('BrowserResourceSurface: what a page loads', () => {
  test('TP: an image and a clip a route serves join the round and operation ledgers', async () => {
    const { state, operations } = await visited('surface-dynamic', [
      { path: '/api/scans/7', type: 'image' },
      { path: '/api/clips/7', type: 'media' },
    ])
    assert.deepEqual(
      state.exchanges.map(e => [e.path, e.actorPersona]),
      [
        ['/page', 'owner'],
        ['/api/scans/7', 'owner'],
        ['/api/clips/7', 'owner'],
      ],
    )
    assert.equal(state.exchanges[1]!.binaryCustody?.bodyBase64, PNG.toString('base64'))
    const rows = JSON.stringify(operations)
    assert.ok(rows.includes('/api/scans') && rows.includes('/api/clips'), rows)
  })

  test('clean twin: a static image and the page bundle stay out of both', async () => {
    const { state, operations } = await visited('surface-static', [
      { path: '/logo.png', type: 'image' },
      { path: '/app.css', type: 'stylesheet' },
    ])
    assert.deepEqual(
      state.exchanges.map(e => e.path),
      ['/page'],
    )
    const rows = JSON.stringify(operations)
    assert.ok(rows.includes('/page') && !rows.includes('logo') && !rows.includes('app.css'), rows)
  })

  test('media is undecided until answered; then only a plain file served to everybody is static', () => {
    const kindOf = (path: string, headers: Record<string, string>) =>
      answeredSurfaceOf('image', new URL(path, origin), headers).kind
    assert.equal(requestSurfaceOf('image').kind, 'unanswered_media')
    assert.equal(carriesOperation(requestSurfaceOf('media')), false)
    assert.equal(kindOf('/a/logo.png', { 'Last-Modified': MODIFIED['last-modified'] }), 'static_media')
    const hashed = { 'cache-control': 'public, max-age=31536000, immutable' }
    assert.equal(kindOf('/a/logo.3fa9.png', hashed), 'static_media')
    const dynamic: [string, Record<string, string>][] = [
      ['/scans/7', MODIFIED],
      ['/scan.png?id=7', MODIFIED],
      ['/scans/7.png', {}],
      ['/scans/7.png', { ...MODIFIED, 'cache-control': 'private, max-age=60' }],
      ['/scans/7.png', { ...MODIFIED, 'cache-control': 'no-store' }],
      ['/scans/7.png', { ...hashed, vary: 'Accept, Cookie' }],
    ]
    for (const [path, headers] of dynamic)
      assert.equal(kindOf(path, headers), 'dynamic_media', `${path} ${JSON.stringify(headers)}`)
    for (const type of ['stylesheet', 'font', 'script', 'manifest', 'texttrack'])
      assert.equal(answeredSurfaceOf(type, new URL('/x', origin), {}).kind, 'static_bundle', type)
  })
})

describe('SeedOwnershipScope: an app with no tenants', () => {
  const hitsOf = (roster: readonly PlantedPersonaView[], actorPersona: string) => {
    const actorTenant = roster.find(p => p.id === actorPersona)?.tenant ?? null
    const ex = {
      ...{ actorPersona, actorTenant, pathAndQuery: '/api/notes/1', requestBody: undefined },
      responseBody: JSON.stringify({ note: SEED }),
    }
    return foreignCanaryHitsOf(ex, ex.responseBody, ownedPlantedCanariesOf(roster)).map(h => [
      h.relation,
      h.persona,
    ])
  }

  test("TP: a peer, or a signed-out reader, of one persona's seed is a foreign hit in a real round", async () => {
    const roster = [planted('alice', null, [SEED]), planted('bob', null)]
    const { exchanges, counters } = await explore(
      roster,
      "await kovo.user('bob').fetch('/export/xlsx/leaky')\n" +
        "await kovo.user('alice').fetch('/export/xlsx/leaky')",
    )
    assert.deepEqual(
      exchanges.map(ex => ex.foreignCanaryHits.map(h => [h.relation, h.persona])),
      [[['foreign_canary', 'alice']], []],
    )
    assert.equal(counters.get(GRANT_SEED_FOREIGN_HIT_COUNTER), 1)
    assert.deepEqual(hitsOf(roster, 'anonymous'), [['foreign_canary', 'alice']])
  })

  test('clean twin: a shared seed has no owner, an admin is entitled, a tenant colleague stays home', () => {
    assert.deepEqual(
      hitsOf([planted('alice', null, [SEED]), planted('carol', null, [SEED]), planted('bob', null)], 'bob'),
      [],
    )
    assert.deepEqual(
      hitsOf([planted('alice', null, [SEED]), planted('root', null, [], 'admin')], 'root'),
      [],
    )
    assert.deepEqual(hitsOf([planted('alice', 't-a', [SEED]), planted('bob', 't-a')], 'bob'), [])
  })

  test("a lower role reading the admin's seed is the vertical hit it is inside a tenant", () => {
    const roster = [planted('root', null, [SEED], 'admin'), planted('bob', null)]
    assert.deepEqual(hitsOf(roster, 'bob'), [['vertical_canary', 'root']])
  })

  test('the scope is sole_owner only when no persona of the run has a tenant', () => {
    const alice = planted('alice', null, [SEED])
    const bob = planted('bob', null)
    assert.deepEqual(seedOwnershipScopeOf([alice], [alice, bob]), {
      kind: 'sole_owner',
      personaId: 'alice',
    })
    assert.deepEqual(seedOwnershipScopeOf([alice], [alice, planted('eve', 't-b')]), {
      kind: 'unowned',
    })
    const inTenant = planted('alice', ' T-A ', [SEED])
    assert.deepEqual(seedOwnershipScopeOf([inTenant], [inTenant]), {
      kind: 'named_tenant',
      tenant: 't-a',
    })
  })
})
