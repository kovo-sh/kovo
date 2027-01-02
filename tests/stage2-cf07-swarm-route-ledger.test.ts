/**
 * Stage-2 CF-07 (Rung 1, hermetic, `$0`, < 5s) over the REAL `RunSurfaceAdapter`, hop tap and browser wire-index sink:
 *
 *   (a) one oracle's `not_applicable`, or another defect's confirmation, never retires a raw differential; a later
 *       access-control confirmation does;
 *   (b) a GET prove that settled nothing, and a GET that drew no live answer, leave the route owed;
 *   (c) a browser frame's decoded `operationKey` survives into the ledger, so multiplexed operations stay distinct;
 *   (d) a front-controller `POST` is keyed by its dispatch query; REST queries and reads never fragment;
 *   (e) a `POST` method override is recorded under its effective verb;
 *   (f) two corroborating routes activate a mount prefix, one does not.
 */
import { confirmedOn, decisiveOn } from './helpers/attested-operation.ts'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'

import { openBrowserScratchVisit } from '../src/server/boundary/browser/har-scratch-sink.ts'
import { wireFrameOperationOf } from '../src/server/boundary/browser/wire-frame-operation.ts'
import type { WireTapCapturedFrame } from '../src/server/boundary/browser/wire-tap.ts'
import { proveDispositionOf } from '../src/server/engine/coding-swarm/prove-rejection-disposition.ts'
import type { WireAnomaly } from '../src/server/engine/coding-swarm/seam-surface-anomaly.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { type HopSpec, tappedHop } from './helpers/route-hops.ts'
import { answered2xxOps, discoveredOps, liveRoutes } from './helpers/route-coverage.ts'

const TARGET = 'http://app-a.test'
const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})

let seq = 0

function harness() {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-cf07-'))
  dirs.push(dir)
  const shared = join(dir, 'shared')
  mkdirSync(shared)
  const counters: Record<string, number> = {}
  const posted: WireAnomaly[] = []
  const ledger = new RunSurfaceAdapter({
    ledger: new RunSurfaceLedger(),
    target: TARGET,
    counter: (n, d = 1) => void (counters[n] = (counters[n] ?? 0) + d),
    personas: [
      { id: 'alice', authenticated: true },
      { id: 'bob', authenticated: true },
    ],
    onAnomaly: a => void posted.push(a),
  })
  const hop = (method: string, path: string, o: Partial<HopSpec> = {}) =>
    tappedHop({
      url: `${TARGET}${path}`,
      method,
      persona: 'alice',
      status: 200,
      exchangeId: `h${(seq += 1)}`,
      ...o,
    })
  const send = (method: string, path: string, o: Partial<HopSpec> = {}) =>
    ledger.recordHop(hop(method, path, o))
  /** One explore round whose exchanges crossed the tapped send. */
  const explore = (roundId: string, sends: [string, string, string, number][]) => {
    const exchanges = sends.map(([persona, method, path, status]) => {
      const h = hop(method, path, { persona, status, round: 0 })
      ledger.recordHop(h)
      return {
        exchangeId: h.exchangeId,
        persona,
        method,
        path,
        status,
        bytes: 2,
        preview: '{}',
        bodyDigest: `sha256:${h.exchangeId}`,
        universe: { kind: 'canonical' as const },
        foreignCanaryHits: [],
      }
    })
    ledger.foldExplore({ workerId: 'w1', roundId, exchanges, personaCount: 2, plane: shared })
  }
  /** Capture `frames` through the real browser sink, then fold the wire index it wrote. */
  const browse = (frames: WireTapCapturedFrame[]) => {
    const visit = openBrowserScratchVisit(
      {
        dir: join(dir, 'browser'),
        containerDir: '/kovo-scratch/browser',
        shared: { dir: shared, containerDir: '/kovo-shared' },
      },
      { scrub: t => t },
    )
    for (const f of frames) visit.onFrame(f)
    visit.close([])
    const wireIndexFile = join(shared, 'wire-index.jsonl')
    ledger.foldWireIndex(wireIndexFile)
  }
  const settle = (oracle: string, opId: string, reasonCode: string | null) =>
    ledger.settleProve(
      proveDispositionOf(
        { oracle },
        reasonCode === null
          ? confirmedOn(opId, `rc-${oracle}`)
          : { confirmed: false, reasonCode, ...decisiveOn(opId) },
      ),
    )
  const answered = () => answered2xxOps(ledger)
  const postedOps = () => posted.map(a => `${a.kind} ${a.route}`)
  return { ledger, counters, send, explore, browse, settle, answered, postedOps }
}

function frame(
  method: string,
  path: string,
  body: string | null = null,
  contentType = 'application/json',
): WireTapCapturedFrame {
  const url = `${TARGET}${path}`
  const headers = new Map([['content-type', contentType]])
  return {
    ...wireFrameOperationOf({ origin: TARGET, method, url, headers, body }),
    method,
    url,
    origin: TARGET,
    resourceType: 'fetch',
    persona: 'alice',
    requestHeaders: headers,
    requestBody: body,
    requestBodyTruncated: false,
    status: 200,
    mediaType: 'application/json',
    responseHeaders: new Map(),
    responseBody: '{}',
    responseBodyTruncated: false,
    frameworkRpc: false,
    capturedAt: '2026-01-01T00:00:00.000Z',
  }
}

const gql = (name: string) =>
  frame('POST', '/graphql', JSON.stringify({ query: `mutation ${name} { ${name} { id } }` }))

describe('(a) not_applicable never retires a raw differential', () => {
  test('only an access-control confirmation retires it, the same oracle upgrading its own verdict included', () => {
    const { counters, explore, settle, postedOps } = harness()
    explore('r1', [
      ['alice', 'GET', '/api/docs/5', 200],
      ['bob', 'GET', '/api/docs/5', 404],
    ])
    assert.deepEqual(postedOps(), ['principal_split GET /api/docs/:id'])
    settle('intra_tenant_rbac', 'GET /api/docs/5', 'not_applicable')
    settle('open_redirect', 'GET /api/docs/5', null)
    assert.equal(counters['wire_lead.retired.principal_split'], undefined)
    settle('intra_tenant_rbac', 'GET /api/docs/5', null)
    assert.equal(counters['wire_lead.retired.principal_split'], 1)
    settle('intra_tenant_rbac', 'GET /api/docs/5', 'not_applicable')
    assert.equal(counters['wire_lead.retired.principal_split'], 1)
  })

  test('a differential seen after a not_applicable still posts; after a confirmation it does not', () => {
    const { counters, explore, settle, postedOps } = harness()
    settle('intra_tenant_rbac', 'GET /api/a/1', 'not_applicable')
    settle('open_redirect', 'GET /api/a/1', null)
    settle('intra_tenant_rbac', 'GET /api/b/1', null)
    explore('r1', [
      ['alice', 'GET', '/api/a/1', 200],
      ['bob', 'GET', '/api/a/1', 404],
      ['alice', 'GET', '/api/b/1', 200],
      ['bob', 'GET', '/api/b/1', 404],
    ])
    assert.deepEqual(postedOps(), ['principal_split GET /api/a/:id'])
    assert.equal(counters['wire_lead.settled_before_post'], 1)
  })
})

describe('(c) the browser operationKey survives the wire-index tail', () => {
  const READ = 'POST /graphql#gql:mutation:rename'
  const WIPE = 'POST /graphql#gql:mutation:wipe'

  test('each multiplexed operation is discovered, posted and answered on its own', () => {
    const { ledger, send, browse, answered, postedOps } = harness()
    send('POST', '/graphql', { operationKey: READ })
    browse([gql('rename'), gql('wipe')])
    assert.deepEqual(postedOps(), [`unexplored_template ${WIPE}`])
    assert.deepEqual(discoveredOps(ledger), [READ, WIPE])
    assert.deepEqual(answered(), [READ])
    send('POST', '/graphql', { operationKey: WIPE })
    assert.deepEqual(answered(), [READ, WIPE])
  })

  test('a REST frame is still covered by its explored route', () => {
    const { send, browse, postedOps } = harness()
    send('GET', '/api/items/7')
    browse([frame('GET', '/api/items/8?tab=open')])
    assert.deepEqual(postedOps(), [])
  })
})

describe('(d) front-controller dispatch keys actions, REST queries never fragment', () => {
  const REMOVE = 'POST /index.php?action=remove'
  const EXPORT = 'POST /index.php?action=export'

  test('two actions on one entry script are two operations, whatever their object id', () => {
    const { send, answered } = harness()
    for (const persona of ['alice', 'bob'])
      for (const path of [
        '/index.php?action=remove&id=7',
        '/index.php?id=9&action=remove',
        '/index.php?action=export',
      ])
        send('POST', path, { persona })
    assert.deepEqual(answered(), [REMOVE, EXPORT])
  })

  test('a browser action no round sent is posted beside a sent one', () => {
    const { ledger, send, browse, postedOps } = harness()
    send('POST', '/index.php?action=export')
    browse([
      frame('POST', '/index.php?action=export'),
      frame('POST', '/index.php?action=remove&id=3'),
    ])
    assert.deepEqual(discoveredOps(ledger), [EXPORT, REMOVE])
    assert.deepEqual(postedOps(), [`unexplored_template ${REMOVE}`])
  })

  test('?sort= / ?tab= / ?filter= never key a REST route or a read', () => {
    const { ledger, send } = harness()
    for (const q of ['?sort=name', '?tab=open', '?filter=mine', '']) {
      send('GET', `/api/items${q}`)
      send('POST', `/api/items${q}`)
      send('GET', `/list.php${q}`)
    }
    assert.equal(ledger.tally().wireSent, 3)
  })

  test('an id, an opaque token and a round mint never enter a key', () => {
    const { ledger, send } = harness()
    const mint = 'round-mint-value'
    const req = { roundMints: [mint] }
    send('POST', '/index.php?id=77&csrf=aB3dE5gH7jK9mN2p')
    send('POST', `/index.php?name=${mint}`, { req })
    send('POST', '/index.php')
    assert.equal(ledger.tally().wireSent, 1)
  })
})

describe('(e) a method override is recorded under its effective verb', () => {
  const FORM = 'application/x-www-form-urlencoded'

  test('header, form and multipart carriers cover the DELETE, never the POST', () => {
    const carriers: NonNullable<HopSpec['req']>[] = [
      { headers: { 'X-HTTP-Method-Override': 'DELETE' } },
      { headers: { 'content-type': FORM }, body: '_method=delete' },
      { multipartParts: [{ name: '_method', value: 'DELETE' }] },
    ]
    for (const req of carriers) {
      const { send, answered } = harness()
      send('POST', '/api/items/7', { req })
      assert.deepEqual(answered(), ['DELETE /api/items/:id'], JSON.stringify(req))
    }
  })

  test('an override on a GET, or to a read, changes nothing', () => {
    const { send, answered } = harness()
    send('GET', '/api/items/7', { req: { headers: { 'x-http-method-override': 'DELETE' } } })
    send('POST', '/api/items/7', { req: { headers: { 'x-http-method-override': 'GET' } } })
    assert.deepEqual(answered(), ['GET /api/items/:id', 'POST /api/items/:id'])
  })

  test('a browser form override joins the explored override of the same operation', () => {
    const { send, browse, postedOps } = harness()
    send('POST', '/api/items/7', { req: { headers: { 'x-http-method-override': 'DELETE' } } })
    browse([frame('POST', '/api/items/8', '_method=delete', FORM)])
    assert.deepEqual(postedOps(), [])
  })
})

describe('(f) live mounted traffic never rewrites the declared spec', () => {
  test('every declared route stays verbatim beside the live mounted paths', () => {
    const { ledger, send } = harness()
    ledger.seedDeclaredRoutes([
      { method: 'GET', pathTemplate: '/api/items' },
      { method: 'GET', pathTemplate: '/api/users' },
      { method: 'POST', pathTemplate: '/api/users' },
    ])
    send('GET', '/ctx/api/items')
    send('GET', '/ctx/api/users')
    assert.deepEqual(discoveredOps(ledger), ['GET /api/items', 'GET /api/users', 'POST /api/users'])
    assert.deepEqual(
      liveRoutes(ledger).map(r => r.liveExemplar),
      ['/ctx/api/items', '/ctx/api/users'],
    )
  })
})
