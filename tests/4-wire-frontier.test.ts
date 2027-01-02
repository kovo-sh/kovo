/**
 * Wire facts on the open-work list (Rung 1, `$0`, no internal mocks): a mount prefix is spelled once however much of it a
 * path repeats, an unsent operation a page's `<form>` declares is a row until it is sent, and an operation answered only by
 * a redirect is told apart from one that was refused.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, it } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import {
  extractFormActionCsrf,
  extractHtmlFormActions,
} from '../src/server/core/http/csrf-extract.ts'
import { joinMountPath } from '../src/server/core/url/mount-prefix.ts'
import {
  placeDeclaredRoute,
  readDeclaredSpecDocument,
} from '../src/server/discovery/graph/world-graph-openapi.ts'
import { buildMountedSpecProbePlan } from '../src/server/discovery/providers/runtime-spec-discovery.ts'
import { claimNameOf } from '../src/server/engine/coding-swarm/board-claim-names.ts'
import {
  claimOf,
  type FrontierItem,
  renderFrontierItem,
} from '../src/server/engine/coding-swarm/board-frontier.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { servedSpecRoutesOf } from '../src/server/engine/coding-swarm/served-openapi-ops.ts'
import { rootCaller, tappedHop, type HopSpec } from './helpers/route-hops.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const A = 'http://app-a.test'

function surface(target = A) {
  const ledger = new RunSurfaceLedger()
  const adapter = new RunSurfaceAdapter({
    ...{ target, ledger },
    personas: [{ id: 'ada', authenticated: true }],
    counter: () => {},
    onAnomaly: () => {},
  })
  let seq = 0
  const hop = (op: string, status: number, spec: Partial<HopSpec> = {}): void => {
    const [method, path] = op.split(' ') as [string, string]
    const exchangeId = `x${++seq}`
    adapter.recordHop(
      tappedHop({ url: `${target}${path}`, method, persona: 'ada', status, exchangeId, ...spec }),
    )
  }
  const siblings = () =>
    adapter
      .frontier()
      .flatMap(i => (i.kind === 'unsent_sibling' ? [[i.op.route, i.basis.kind]] : []))
  return { ledger, adapter, hop, siblings }
}

describe('joining a mount prefix and a path', () => {
  for (const [prefix, path, joined] of [
    ['/api/v1', '/api/v1/items', '/api/v1/items'],
    ['/x/api', '/api/items', '/x/api/items'],
    ['/x/api/v1', '/api/v1/items', '/x/api/v1/items'],
    ['/app', '/items', '/app/items'],
    ['/api', '/apis/items', '/api/apis/items'], // whole segments only
    ['/api/v1', '/api/items', '/api/v1/api/items'], // the prefix does not end in what the path opens with
    ['/a/a', '/a/a/b', '/a/a/b'], // the longest overlap
    ['/api', '/api', '/api'],
    ['/app/', 'items', '/app/items'],
    ['/app', '/', '/app/'],
    ['/app', '/items/', '/app/items/'],
    ['', '/items', '/items'],
    ['/', '/items', '/items'],
    ['/', '/', '/'],
  ] as const)
    it(`'${prefix}' + '${path}' is '${joined}'`, () => {
      assert.equal(joinMountPath(prefix, path), joined)
    })

  it('a declared route is its key appended to the server, unless the key carries the whole prefix', () => {
    const routeOf = (basePrefix: string, rawPath: string) =>
      placeDeclaredRoute(
        { rawPath, mounts: [{ kind: 'relative', basePrefix }] },
        [A],
        () => true,
      ).routes.map(r => r.routePath)
    assert.deepEqual(routeOf('/api/v1', '/api/v1/items'), ['/api/v1/items'])
    assert.deepEqual(routeOf('/x/api', '/api/items'), ['/x/api/api/items'])
    assert.deepEqual(routeOf('/api', '/apis/items'), ['/api/apis/items'])
    assert.deepEqual(routeOf('/app', '/items'), ['/app/items'])
    assert.deepEqual(routeOf('/app', '/'), ['/app/'])
    assert.deepEqual(routeOf('', '/items'), ['/items'])
    assert.deepEqual(routeOf('', '/'), ['/'])
  })

  it('a declared segment that repeats the end of its server prefix is kept', () => {
    const doc = {
      openapi: '3.0.3',
      info: { title: 'app-a', version: '1' },
      servers: [{ url: '/x/items' }],
      paths: { '/items/{id}': { get: {} }, '/labels': { get: {} } },
    }
    const { operations } = readDeclaredSpecDocument(doc, { kind: 'single_document' })
    assert.deepEqual(
      operations.map(o => o.routePath),
      ['/x/items/items/{id}', '/x/items/labels'],
    )
    const served = servedSpecRoutesOf(JSON.stringify(doc), '/kovo-scratch/exchanges/x.body', {
      served: A,
      target: A,
    })
    assert.deepEqual(served.rows.map(r => r.op).sort(), [
      'GET /x/items/items/:id',
      'GET /x/items/labels',
    ])
  })

  it('a spec probe under a mount never repeats its segments', () => {
    const under = buildMountedSpecProbePlan(['/x/swagger/v1']).directPaths
    assert.ok(under.includes('/x/swagger/v1/swagger.json'))
    assert.ok(under.includes('/x/swagger/v1/openapi.json'))
    assert.ok(!under.some(p => p.includes('/swagger/v1/swagger/v1/')), under.join(' '))
    assert.equal(new Set(under).size, under.length)
  })

  it('a source route that spells part of the mount closes with its mounted operation', () => {
    const unsent = (mount: string, source: string, live: string) => {
      const s = surface()
      s.ledger.recordMount({ kind: 'served_spec', origin: A, path: mount })
      s.adapter.declareSource([{ method: 'DELETE', pathTemplate: source }])
      s.hop(`GET ${live}`, 200)
      s.hop(`GET ${source}`, 404)
      return s.adapter.coverage().unsent_mutating_ops.map(r => r.op)
    }
    assert.deepEqual(unsent('/x/api', '/api/items', '/x/api/items'), ['DELETE /x/api/items'])
    assert.deepEqual(unsent('/app', '/items', '/app/items'), ['DELETE /app/items'])
    // Already under the whole mount: it stands as spelled.
    assert.deepEqual(unsent('/api/v1', '/api/v1/items', '/api/v1/other'), ['DELETE /api/v1/items'])
  })
})

describe('the operations a page declares by its forms', () => {
  const PAGE = new URL('https://app-a.test/app/settings?tab=2')
  const actionsOf = (html: string) =>
    extractHtmlFormActions('text/html', html, PAGE).map(f => `${f.method} ${f.path}`)

  it('reads every form, and a token only from the form that carries one', () => {
    const html =
      '<form action="/plain" method="POST"><input name="q"></form>' +
      '<form action="/guarded" method="post"><input type="hidden" name="_csrf" value="tok-1"></form>'
    assert.deepEqual(actionsOf(html), ['POST /plain', 'POST /guarded'])
    assert.deepEqual(extractFormActionCsrf('text/html', html, PAGE), [
      { actionPath: '/guarded', value: 'tok-1', detectedName: '_csrf' },
    ])
  })

  it('resolves actions and methods as a browser does', () => {
    assert.deepEqual(
      actionsOf(
        '<form></form><form method="post"></form><form action="save" method="bogus"></form>' +
          '<form action="/find?old=1"></form><form action="/run?command=approve" method="post"></form>' +
          '<form action="https://other.test/x" method="post"></form>' +
          '<form action="javascript:void(0)"></form><form action="/d" method="dialog"></form>' +
          '<form action="/find"></form><template><form action="/inert"></form></template>',
      ),
      [
        'GET /app/settings',
        'POST /app/settings?tab=2',
        'GET /app/save',
        'GET /find',
        'POST /run?command=approve',
      ],
    )
    assert.deepEqual(actionsOf('<base href="/v2/"><form action="save"></form>'), ['GET /v2/save'])
    assert.deepEqual(extractHtmlFormActions('application/json', '{"a":"<form>"}', PAGE), [])
  })

  it('a POST form that asks for another verb declares that verb', () => {
    const form = (method: string) =>
      `<form action="/items/7" method="${method}"><input type="hidden" name="_method" value="delete"></form>`
    assert.deepEqual(actionsOf(form('post')), ['DELETE /items/7'])
    assert.deepEqual(actionsOf(form('get')), ['GET /items/7'])
  })
})

describe('an unsent form action on the frontier', () => {
  const html =
    '<form action="/items/7/archive" method="post"></form>' +
    '<form action="/items/7" method="post"><input name="_method" value="DELETE"></form>'

  it('is one claimable row until its operation is sent', () => {
    const s = surface()
    s.hop('GET /items/7', 200, { html })
    s.hop('GET /items/8', 200, { html })
    assert.deepEqual(s.siblings(), [
      ['POST /items/:id/archive', 'html_form_action'],
      ['DELETE /items/:id', 'html_form_action'],
    ])
    const row = s.adapter.frontier().find(i => i.kind === 'unsent_sibling') as FrontierItem
    assert.equal(claimNameOf(claimOf(row)), `POST /items/:id/archive @${A}`)
    assert.equal(
      renderFrontierItem(row, { kind: 'open' }),
      `OP\tPOST /items/:id/archive @${A}\topen\tanswered=none\tdeclared_by=form:x1\tparams=undeclared`,
    )
    s.hop('POST /items/9/archive', 403)
    assert.deepEqual(s.siblings(), [['DELETE /items/:id', 'html_form_action']])
    s.hop('POST /items/9', 403, { req: { body: '_method=delete' } })
    assert.deepEqual(s.siblings(), [])
  })

  it('is no second row of an operation a header or a source route already names', () => {
    const s = surface()
    s.hop('PUT /items/7', 405, { allow: 'DELETE' })
    s.adapter.declareSource([{ method: 'POST', pathTemplate: '/items/{id}/archive' }])
    s.hop('GET /items/7', 200, { html })
    assert.deepEqual(s.siblings(), [['DELETE /items/:id', 'allow_header']])
    const names = s.adapter.frontier().map(i => claimNameOf(claimOf(i)))
    assert.equal(new Set(names).size, names.length, names.join(' '))
  })

  it('keeps the other action of one script entry open', () => {
    const s = surface()
    const entry = (action: string) => `<form method="post" action="/index.php?do=${action}"></form>`
    s.hop('GET /index.php', 200, { html: entry('save') + entry('drop') })
    s.hop('POST /index.php?do=save', 200)
    assert.deepEqual(s.siblings(), [['POST /index.php?do=drop', 'html_form_action']])
  })

  it('never spells a value the host minted', () => {
    const s = surface()
    const mint = 'zq-minted-slug'
    s.hop('GET /notes', 200, {
      html: `<form method="post" action="/notes/${mint}/pin?${mint}=1"></form>`,
      req: { roundMints: [mint] },
    })
    assert.deepEqual(s.siblings(), [['POST /notes/:id/pin', 'html_form_action']])
  })

  it('reaches the frontier off the real wire, read against the page a redirect landed on', async t => {
    const server = createServer((req, res) => {
      if (req.url === '/start') return res.writeHead(302, { location: '/account/sign-in' }).end()
      res.writeHead(200, { 'content-type': 'text/html' })
      res.end('<form method="post"></form><form method="post" action="forgot"></form>')
    })
    await new Promise<void>(done => server.listen(0, '127.0.0.1', done))
    t.after(() => {
      server.closeAllConnections()
      server.close()
    })
    const target = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
    const rt = await createSeamScanRuntime({
      target,
      personas: { ada: { headers: { 'x-persona': 'ada' }, tenant: 't1', role: 'member' } },
      seedTemplates: [],
    })
    t.after(() => rt.dispose())
    const s = surface(target)
    t.after(rt.hopTap.subscribe(hop => s.adapter.recordHop(hop)))
    const send = (method: string, path: string) =>
      rt.broker.send('ada', {
        method,
        url: `${target}${path}`,
        round: { kind: 'no_round', reason: 'test' },
        caller: rootCaller(),
      })
    await send('GET', '/start')
    assert.deepEqual(s.siblings(), [
      ['POST /account/sign-in', 'html_form_action'],
      ['POST /account/forgot', 'html_form_action'],
    ])
    await send('POST', '/account/sign-in')
    assert.deepEqual(s.siblings(), [['POST /account/forgot', 'html_form_action']])
  })
})

describe('an operation answered only by a redirect', () => {
  it('is told apart from a served one and from a refused one, for a read and for a write', () => {
    const s = surface()
    s.adapter.declareSource([
      { method: 'GET', pathTemplate: '/refused' },
      { method: 'GET', pathTemplate: '/unsent' },
    ])
    s.hop('GET /refused', 403)
    s.hop('GET /moved', 302, { location: '/sign-in' })
    s.hop('POST /moved-write', 302, { location: '/sign-in' })
    s.hop('GET /served', 200)
    s.hop('POST /served-write', 201)
    assert.deepEqual(
      s.adapter
        .frontier()
        .flatMap(i => (i.kind === 'operation' ? [[i.op.route, i.row.personaCoverage]] : [])),
      [
        ['GET /refused', 'unserved'],
        ['GET /unsent', 'unserved'],
        ['GET /moved', 'redirect_only'],
        ['POST /moved-write', 'redirect_only'],
        ['GET /served', 'single_persona_2xx'],
        ['POST /served-write', 'single_persona_2xx'],
      ],
    )
  })
})
