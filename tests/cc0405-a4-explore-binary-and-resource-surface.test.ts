/**
 * What an explore round reads beyond JSON and HTML (Rung 1, `$0`):
 *  - a planted value inside a ZIP, a `.tar.gz` or a PDF answer is a hit, and the same export without it is none;
 *  - an image or media a route produced joins the operation ledger and the round ledger, a static file does not;
 *  - in an app with no tenants, a seed one persona holds is foreign to its peers, a seed two personas hold is not.
 *
 * Real `CodingProveHost.runExploreScript`, and real Chromium pages through the WireTap, the broker and the round ledger,
 * over a `127.0.0.1` app (the page tests skip on a node without Chromium; the surface rules are also checked without one).
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer, type OutgoingHttpHeaders } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, test, type TestContext } from 'node:test'
import { setTimeout as sleep } from 'node:timers/promises'
import { deflateSync } from 'node:zlib'

import {
  answeredSurfaceOf,
  carriesOperation,
  requestSurfaceOf,
} from '../src/server/boundary/browser/wire-tap-resource-types.ts'
import { operationLedgerForRun } from '../src/server/boundary/ledger/operation-ledger.ts'
import { OriginQuiesceBarrierRegistry } from '../src/server/boundary/transport/origin-quiesce-barrier.ts'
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
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { roundLiveEntry } from '../src/server/verify/coding-prove/prove-live-nav-arms.ts'
import { openPlaywrightRoundRecorder } from '../src/server/verify/coding-prove/prove-playwright-round-recorder.ts'
import { loopbackLivePages } from './helpers/loopback-live-pages.ts'
import {
  attestedPersonas,
  barrierQuiescePort,
  proveHostTestPorts,
  testProveHostCore,
  testProvePersona,
} from './helpers/prove-host-test-ports.ts'
// @ts-expect-error: an untyped .mjs fixture helper
import { entry, tgz } from './helpers/tar-fixture.mjs'
import { xlsx } from './helpers/xlsx-export.ts'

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
  '/api/scans/7': { headers: IMAGE, body: PNG },
  '/api/clips/7': { headers: { 'content-type': 'video/mp4', ...MODIFIED }, body: PNG },
  '/logo.png': {
    headers: { ...IMAGE, ...MODIFIED, 'cache-control': 'public, max-age=0' },
    body: PNG,
  },
  '/app.css': { headers: { 'content-type': 'text/css' }, body: 'p{}' },
}
/** `/export/<kind>/<leaky|clean>`: an export with the seed in it, or its twin without. */
const server = createServer((req, res) => {
  const [, , kind = '', text = ''] = (req.url ?? '/').split('/')
  res
    .writeHead(200, { 'content-type': 'application/octet-stream' })
    .end(exportOf[kind]!(textOf(text)))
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
      assert.match(
        line,
        /^\[foreign-canary-hit: persona=alice in=(archive_member|pdf_text) offset=/,
      )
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

/** What one round's ledgers hold once the viewer's page showed `html`, which loads `paths` (`null`: no Chromium). */
async function visited(
  t: TestContext,
  runId: string,
  html: string,
  paths: readonly string[],
  round: 0 | 1 = 0,
) {
  const app = await loopbackLivePages(
    t,
    (hit, res) => {
      const answer =
        hit.path === '/page'
          ? { headers: { 'content-type': 'text/html' }, body: html }
          : RESPONSES[hit.path]
      if (answer === undefined) return void res.writeHead(404).end()
      res.writeHead(200, answer.headers).end(answer.body)
    },
    undefined,
    runId,
  )
  if (app === null) return null
  const core = testProveHostCore({
    runId,
    targetOrigin: app.origin,
    personas: [testProvePersona('viewer', 'org-a')],
    originQuiesce: barrierQuiescePort(
      new OriginQuiesceBarrierRegistry(liveHostRuntime).forRun(runId),
      'a1',
    ),
  })
  const { state } = openRoundSandbox(
    core,
    7,
    round,
    { args: {}, caller: RUN_SESSION_CALLER },
    new Set(),
    new Map(),
    [],
    PROOF_ROUND_IO,
    null,
  )
  const tap = openPlaywrightRoundRecorder(core, state, CANONICAL_DIAL)
  const page = await app.open({ jar: 'round', tap })
  await roundLiveEntry(state)('viewer', page.navCustody, () => page.goto(`${app.origin}/page`))
  // Every request ends in a ledger or is passed over before the page closes.
  const deadline = Date.now() + 3_000
  const isLoaded = () => paths.every(p => app.hits.some(h => h.path === p))
  while (!isLoaded() && Date.now() < deadline) await sleep(20)
  assert.ok(isLoaded(), `the page loaded ${app.hits.map(h => h.path).join(' ')}`)
  await sleep(100)
  await page.close()
  return { state, operations: JSON.stringify(operationLedgerForRun(runId).snapshot()) }
}

describe('BrowserResourceSurface: what a page loads', () => {
  test('TP: an image and a clip a route serves join the round and operation ledgers', async t => {
    const html = '<img src="/api/scans/7"><video src="/api/clips/7" preload="auto"></video>'
    const seen = await visited(t, 'surface-dynamic', html, ['/api/scans/7', '/api/clips/7'])
    if (seen === null) return
    const { state, operations } = seen
    const rows = new Map(state.exchanges.map(e => [e.path, e]))
    assert.deepEqual([...rows.keys()].sort(), ['/api/clips/7', '/api/scans/7', '/page'])
    for (const row of rows.values()) assert.equal(row.actorPersona, 'viewer', row.path)
    assert.equal(rows.get('/api/scans/7')!.binaryCustody?.bodyBase64, PNG.toString('base64'))
    assert.ok(operations.includes('/api/scans') && operations.includes('/api/clips'), operations)
  })

  test('a proof round keeps the same image out of its evidence', async t => {
    const seen = await visited(t, 'surface-proof', '<img src="/api/scans/7">', ['/api/scans/7'], 1)
    if (seen === null) return
    assert.deepEqual(
      seen.state.exchanges.map(e => e.path),
      ['/page'],
    )
  })

  test('clean twin: a static image and the page bundle stay out of both', async t => {
    const html = '<link rel="stylesheet" href="/app.css"><img src="/logo.png">'
    const seen = await visited(t, 'surface-static', html, ['/logo.png', '/app.css'])
    if (seen === null) return
    const { state, operations } = seen
    assert.deepEqual(
      state.exchanges.map(e => e.path),
      ['/page'],
    )
    assert.ok(operations.includes('/page'), operations)
    assert.ok(!operations.includes('logo') && !operations.includes('app.css'), operations)
  })

  test('media is undecided until answered; then only a plain file not meant for one user is static', () => {
    const kindOf = (path: string, headers: Record<string, string>) =>
      answeredSurfaceOf('image', new URL(path, origin), headers).kind
    assert.equal(requestSurfaceOf('image').kind, 'unanswered_media')
    assert.equal(carriesOperation(requestSurfaceOf('media')), false)
    assert.equal(
      kindOf('/a/logo.png', { 'Last-Modified': MODIFIED['last-modified'] }),
      'static_media',
    )
    const hashed = { 'cache-control': 'public, max-age=31536000, immutable' }
    assert.equal(kindOf('/a/logo.3fa9.png', hashed), 'static_media')
    assert.equal(
      kindOf('/a/logo.png', {}),
      'static_media',
      'a file server may send no cache header',
    )
    const dynamic: [string, Record<string, string>][] = [
      ['/scans/7', MODIFIED],
      ['/scan.png?id=7', MODIFIED],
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
      hitsOf(
        [planted('alice', null, [SEED]), planted('carol', null, [SEED]), planted('bob', null)],
        'bob',
      ),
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
