/**
 * Stage-2 CF-07 (Rung 1, hermetic, `$0`, < 5s) over the REAL `SwarmRouteLedger`, hop tap and browser wire-index sink:
 *
 *   (a) one oracle's `not_applicable` never retires a raw differential, a later confirmation by that oracle still does;
 *   (b) a GET prove that settled nothing, and a GET that drew no live answer, leave the route owed;
 *   (c) a browser frame's decoded `operationKey` survives into the ledger, so multiplexed operations stay distinct;
 *   (d) a front-controller `POST` is keyed by its dispatch query; REST queries and reads never fragment;
 *   (e) a `POST` method override is recorded under its effective verb;
 *   (f) two corroborating routes activate a mount prefix, one does not.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'

import { openBrowserScratchVisit } from '../src/server/boundary/browser/har-scratch-sink.ts'
import type { WireTapCapturedFrame } from '../src/server/boundary/browser/wire-tap.ts'
import { proveDispositionOf } from '../src/server/engine/coding-swarm/prove-rejection-disposition.ts'
import type { WireAnomaly } from '../src/server/engine/coding-swarm/swarm-route-ledger.ts'
import { SwarmRouteLedger } from '../src/server/engine/coding-swarm/swarm-route-ledger.ts'
import { type HopSpec, tappedHop } from './helpers/route-hops.ts'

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
  const ledger = new SwarmRouteLedger({
    target: TARGET,
    counter: (n, d = 1) => void (counters[n] = (counters[n] ?? 0) + d),
    personas: [
      { id: 'alice', authenticated: true, tenant: 't1', role: 'member' },
      { id: 'bob', authenticated: true, tenant: 't2', role: 'member' },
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
    ledger.foldRound({ workerId: 'w1', roundId: 'r1', autoMatrix: [], wireIndexFile })
  }
  const settle = (oracle: string, opId: string, reasonCode: string | null) =>
    ledger.settleProve(
      proveDispositionOf(
        { oracle, opId },
        reasonCode === null
          ? { confirmed: true, receiptId: `rc-${oracle}` }
          : { confirmed: false, reasonCode },
      ),
    )
  const unprobed = () => ledger.probeCoverage().unprobedRoutes
  const unproved = () => ledger.unprovedLive2xxOps().map(r => r.op)
  const postedOps = () => posted.map(a => `${a.kind} ${a.method} ${a.pathTemplate}`)
  return { ledger, counters, send, explore, browse, settle, unprobed, unproved, postedOps }
}

function frame(
  method: string,
  path: string,
  body: string | null = null,
  contentType = 'application/json',
): WireTapCapturedFrame {
  return {
    method,
    url: `${TARGET}${path}`,
    origin: TARGET,
    resourceType: 'fetch',
    persona: 'alice',
    requestHeaders: { 'content-type': contentType },
    requestBody: body,
    requestBodyTruncated: false,
    status: 200,
    mediaType: 'application/json',
    responseHeaders: {},
    responseBody: '{}',
    responseBodyTruncated: false,
    frameworkRpc: false,
    capturedAt: '2026-01-01T00:00:00.000Z',
  }
}

const gql = (name: string) =>
  frame('POST', '/graphql', JSON.stringify({ query: `mutation ${name} { ${name} { id } }` }))

describe('(a) not_applicable never retires a raw differential', () => {
  test('only a confirmation retires it, the same oracle upgrading its own verdict included', () => {
    const { counters, explore, settle, postedOps } = harness()
    explore('r1', [
      ['alice', 'GET', '/api/docs/5', 200],
      ['bob', 'GET', '/api/docs/5', 404],
    ])
    assert.deepEqual(postedOps(), ['principal_split GET /api/docs/:id'])
    settle('open_redirect', 'GET /api/docs/5', 'not_applicable')
    assert.equal(counters['wire_lead.retired.principal_split'], undefined)
    settle('open_redirect', 'GET /api/docs/5', null)
    assert.equal(counters['wire_lead.retired.principal_split'], 1)
    settle('open_redirect', 'GET /api/docs/5', 'not_applicable')
    assert.equal(counters['wire_lead.retired.principal_split'], 1)
  })

  test('a differential seen after a not_applicable still posts; after a confirmation it does not', () => {
    const { counters, explore, settle, postedOps } = harness()
    settle('open_redirect', 'GET /api/a/1', 'not_applicable')
    settle('open_redirect', 'GET /api/b/1', null)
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

describe('(b) a failed GET leaves its route owed', () => {
  test('refused, setup-gap, transient and not_applicable GET proves close no route and no family', () => {
    const { ledger, send, settle, unprobed } = harness()
    ledger.seedDeclaredRoutes([{ method: 'GET', pathTemplate: '/api/docs/{docId}' }])
    send('GET', '/api/docs/5', { status: 404 })
    for (const code of ['enforced_control', 'no_isolated_id', 'not_applicable'])
      settle('cross_tenant_read', 'GET /api/docs/5', code)
    ledger.settleProve(
      proveDispositionOf(
        { oracle: 'cross_tenant_read', opId: 'GET /api/docs/5' },
        { confirmed: false, errorClass: 'http_error' },
      ),
    )
    assert.deepEqual(unprobed(), ['GET /api/docs/{docId}'])
    assert.deepEqual(ledger.unprobedRouteFamilies(), ['/api/docs'])
    settle('cross_tenant_read', 'GET /api/docs/5', null)
    assert.deepEqual(unprobed(), [])
    assert.deepEqual(ledger.unprobedRouteFamilies(), [])
  })

  test('a 404 / 422 / 500 read nothing; a 200, a redirect or a 401 / 403 did', () => {
    const { ledger, send, unprobed } = harness()
    const statuses = [200, 302, 401, 403, 404, 422, 500]
    ledger.seedDeclaredRoutes(statuses.map(s => ({ method: 'GET', pathTemplate: `/api/s${s}` })))
    for (const status of statuses) send('GET', `/api/s${status}`, { status })
    assert.deepEqual(unprobed(), ['GET /api/s404', 'GET /api/s422', 'GET /api/s500'])
  })
})

describe('(c) the browser operationKey survives the wire-index tail', () => {
  const READ = 'POST /graphql#gql:mutation:rename'
  const WIPE = 'POST /graphql#gql:mutation:wipe'

  test('each multiplexed operation is discovered, posted and covered on its own', () => {
    const { send, browse, unprobed, postedOps } = harness()
    send('POST', '/graphql', { operationKey: READ })
    browse([gql('rename'), gql('wipe')])
    assert.deepEqual(postedOps(), [`unexplored_template ${WIPE}`])
    assert.deepEqual(unprobed(), [WIPE])
    send('POST', '/graphql', { operationKey: WIPE })
    assert.deepEqual(unprobed(), [])
  })

  test('a REST frame is still covered by its explored route', () => {
    const { send, browse, unprobed, postedOps } = harness()
    send('GET', '/api/items/7')
    browse([frame('GET', '/api/items/8?tab=open')])
    assert.deepEqual(postedOps(), [])
    assert.deepEqual(unprobed(), [])
  })
})

describe('(d) front-controller dispatch keys actions, REST queries never fragment', () => {
  const REMOVE = 'POST /index.php?action=remove'
  const EXPORT = 'POST /index.php?action=export'

  test('two actions on one entry script settle one at a time, whatever their object id', () => {
    const { send, settle, unproved } = harness()
    for (const persona of ['alice', 'bob'])
      for (const path of [
        '/index.php?action=remove&id=7',
        '/index.php?id=9&action=remove',
        '/index.php?action=export',
      ])
        send('POST', path, { persona })
    assert.deepEqual(unproved(), [REMOVE, EXPORT])
    settle('cross_tenant_write', 'POST /index.php', null)
    assert.deepEqual(unproved(), [REMOVE, EXPORT], 'a bare entry script names no action')
    settle('cross_tenant_write', 'POST /index.php?action=remove&id=7', null)
    assert.deepEqual(unproved(), [EXPORT])
  })

  test('a browser action no round sent stays unprobed beside a sent one', () => {
    const { send, browse, unprobed, postedOps } = harness()
    send('POST', '/index.php?action=export')
    browse([
      frame('POST', '/index.php?action=export'),
      frame('POST', '/index.php?action=remove&id=3'),
    ])
    assert.deepEqual(unprobed(), [REMOVE])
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
  const seed = [
    { method: 'POST', pathTemplate: '/api/items/{id}' },
    { method: 'DELETE', pathTemplate: '/api/items/{id}' },
  ]

  test('header, form and multipart carriers cover the DELETE, never the POST', () => {
    const carriers: NonNullable<HopSpec['req']>[] = [
      { headers: { 'X-HTTP-Method-Override': 'DELETE' } },
      { headers: { 'content-type': FORM }, body: '_method=delete' },
      { multipartParts: [{ name: '_method', value: 'DELETE' }] },
    ]
    for (const req of carriers) {
      const { ledger, send, unprobed } = harness()
      ledger.seedDeclaredRoutes(seed)
      send('POST', '/api/items/7', { req })
      assert.deepEqual(unprobed(), ['POST /api/items/{id}'], JSON.stringify(req))
    }
  })

  test('an override on a GET, or to a read, changes nothing', () => {
    const { ledger, send } = harness()
    ledger.seedDeclaredRoutes(seed)
    send('GET', '/api/items/7', { req: { headers: { 'x-http-method-override': 'DELETE' } } })
    send('POST', '/api/items/7', { req: { headers: { 'x-http-method-override': 'GET' } } })
    assert.deepEqual(ledger.probeCoverage().unprobedRoutes, ['DELETE /api/items/{id}'])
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
    const { ledger, send, unprobed } = harness()
    ledger.seedDeclaredRoutes([
      { method: 'GET', pathTemplate: '/api/items' },
      { method: 'GET', pathTemplate: '/api/users' },
      { method: 'POST', pathTemplate: '/api/users' },
    ])
    send('GET', '/ctx/api/items')
    send('GET', '/ctx/api/users')
    assert.deepEqual(unprobed(), ['GET /api/items', 'GET /api/users', 'POST /api/users'])
    assert.deepEqual(
      ledger.probeCoverage().liveRoutes.map(r => r.liveExemplar),
      ['/ctx/api/items', '/ctx/api/users'],
    )
  })
})
