/**
 * One script serves several declared actions (`type=settings`, `type=noop`) and takes parameters nobody declared beside them
 * (`?p=alice`). Such a parameter neither hides the action nor makes an operation of its own, wherever the action rides: the
 * query, a form body, a JSON body, or the hidden input or button of a rendered form. Hermetic, over the real hop tap, surface
 * adapter and ledger.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  namesDispatch,
  OperationTemplateIndex,
} from '../src/server/core/coverage/operation-identity.ts'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import { extractHtmlFormActions } from '../src/server/core/http/csrf-extract.ts'
import type { RuntimeHttpRequest } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { surfaceOperationOf } from '../src/server/core/url/lead-operation-key.ts'
import {
  recordProveVerdict,
  RunSurfaceAdapter,
} from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { sentFormFieldsOf } from '../src/server/protocol/sent-form-fields.ts'
import { tappedHop } from './helpers/route-hops.ts'

const A = 'http://app-a.test'
const URLENCODED = { 'content-type': 'application/x-www-form-urlencoded' }
const JSON_TYPE = { 'content-type': 'application/json; charset=utf-8' }
const SETTINGS = 'POST /app.php?type=settings'
const NOOP = 'POST /app.php?type=noop'

type Sent = Pick<RuntimeHttpRequest, 'headers' | 'body' | 'bodyBase64'>
const form = (body: string): Sent => ({ headers: URLENCODED, body })
const json = (body: string): Sent => ({ headers: JSON_TYPE, body })

function harness(...declared: string[]) {
  const ledger = new RunSurfaceLedger()
  const adapter = new RunSurfaceAdapter({
    target: A,
    ledger,
    counter: () => {},
    personas: [{ id: 'mia', authenticated: true, role: 'member' }],
    onAnomaly: () => {},
  })
  adapter.declareSource(
    declared.map(op => {
      const [method = '', pathTemplate = ''] = op.split(' ')
      return { method, pathTemplate }
    }),
  )
  const factLog = new HostFactLog()
  let seq = 0
  const send = (op: string, req: Sent = {}, answer: { status?: number; html?: string } = {}) => {
    const [method = '', path = ''] = op.split(' ')
    const at = { url: `${A}${path}`, persona: 'mia', exchangeId: `x${++seq}`, method, req }
    adapter.recordHop(tappedHop({ ...at, status: 200, ...answer }))
  }
  const operations = () => ledger.snapshot().operations
  return {
    send,
    /** Settle a proof whose decisive request was `POST pathAndQuery` with `rawRequestBody`. */
    prove: (
      pathAndQuery: string,
      requestHeaders: Record<string, string>,
      rawRequestBody: string,
      status: 200 | 403,
    ) => {
      const exchangeId = `p${++seq}`
      factLog.recordExchange({
        ...{ exchangeId, origin: A, method: 'POST', pathAndQuery, status, actor: 'mia' },
        ...{ requestHeaders, rawRequestBody },
      })
      const verdict =
        status === 200
          ? { confirmed: true, receiptId: `rc${seq}`, reasonCode: 'confirmed' }
          : { confirmed: false, reasonCode: 'probe_denied' }
      recordProveVerdict(
        { ledger, factLog, servedIdParamsOf: () => [], bump: () => {} },
        {
          ...{ oracle: 'intra_tenant_rbac', round: 2, probeMethod: 'POST' },
          ...{ pathTemplate: pathAndQuery, ...verdict },
        },
        exchangeId,
      )
    },
    /** `operation key -> answered` of every row. */
    rows: () =>
      Object.fromEntries(operations().map(o => [o.identity.operation.key, o.answers.length > 0])),
    /** `operation key -> the verdict kinds of its proofs`. */
    proofs: () =>
      Object.fromEntries(
        operations().map(o => [o.identity.operation.key, o.proofs.map(p => p.verdict.kind)]),
      ),
    /** Every write the frontier lists that no request reached, declared by source or a form alike. */
    unsentWrites: () => {
      const answered = operations().filter(o => o.answers.length > 0)
      const sent = new Set<string>(answered.map(o => o.identity.operation.key))
      const routes = adapter.frontier().flatMap(i => (i.kind === 'source_dir' ? [] : [i.op.route]))
      return routes.filter(route => route.startsWith('POST ') && !sent.has(route)).sort()
    },
  }
}

describe('a declared action beside a parameter nobody declared', () => {
  const carriers: readonly (readonly [string, string, Sent])[] = [
    ['a form body', '/app.php?p=alice', form('type=noop&note=hello')],
    ['the query', '/app.php?p=alice&type=noop', {}],
    ['a JSON body', '/app.php?p=alice', json('{"type":"noop","n":7,"deep":{"type":"settings"}}')],
  ]
  for (const [name, path, req] of carriers)
    it(`is read from ${name}, and its sibling stays open`, () => {
      const h = harness(SETTINGS, NOOP)
      h.send(`POST ${path}`, req)
      assert.deepEqual(h.rows(), { [SETTINGS]: false, [NOOP]: true })
    })

  it('proving one leaves the other unproved', () => {
    const h = harness(SETTINGS, NOOP)
    h.prove('/app.php?p=alice', URLENCODED, 'type=noop', 200)
    assert.deepEqual(h.proofs(), { [SETTINGS]: [], [NOOP]: ['confirmed'] })
  })

  it('clean twin: a refused settings write confirms neither action', () => {
    const h = harness(SETTINGS, NOOP)
    h.prove('/app.php?p=alice', JSON_TYPE, '{"type":"settings"}', 403)
    const { [SETTINGS]: settings = [], ...others } = h.proofs()
    assert.equal(settings.length, 1)
    assert.ok(!settings.includes('confirmed'))
    assert.deepEqual(others, { [NOOP]: [] })
  })

  it('clean twin: undeclared parameters never split a declared operation', () => {
    const h = harness(SETTINGS)
    for (const q of ['', '?p=alice', '?p=bob&sort=asc', '?tab=main'])
      for (const req of [
        form('type=settings&color=red'),
        json('{"type":"settings","color":"red"}'),
      ])
        h.send(`POST /app.php${q}`, req)
    h.send('POST /app.php?color=blue&type=settings')
    assert.deepEqual(h.rows(), { [SETTINGS]: true })

    const rest = harness('POST /items')
    rest.send('POST /items?p=alice', json('{"type":"settings"}'))
    assert.deepEqual(rest.rows(), { 'POST /items': true })
  })

  it('a query that gives the parameter another value is not that action', () => {
    const h = harness(SETTINGS, NOOP)
    h.send('POST /app.php?type=other', form('type=settings'))
    h.send('POST /app.php?type=noop', form('type=settings'))
    assert.deepEqual(h.rows(), {
      [SETTINGS]: false,
      [NOOP]: true,
      'POST /app.php?type=other': true,
    })
  })

  it('a protocol operation keeps its own name', () => {
    const index = new OperationTemplateIndex()
    const declared = surfaceOperationOf('POST', '/app.php?type=noop', 'source')
    assert.ok(declared)
    index.declare(declared)
    assert.equal(index.resolve('POST', '/app.php?p=alice&type=noop')?.key, NOOP)
    const path = '/app.php?p=alice&type=noop#gql:mutation:createWidget'
    assert.equal(index.resolve('POST', path, ['type=noop'])?.key, `POST ${path}`)
  })

  it('a lead posted with the extra parameter still names the action row', () => {
    const lead = surfaceOperationOf('POST', '/app.php?p=alice&type=noop', 'concrete')
    assert.ok(lead)
    assert.ok(namesDispatch(lead, 'type=noop'))
    assert.ok(!namesDispatch(lead, 'type=settings'))
    assert.ok(!namesDispatch(lead, ''))
  })
})

describe('the action a rendered form names', () => {
  const PAGE = new URL(`${A}/app.php?p=alice`)
  const pairsOf = (html: string) =>
    extractHtmlFormActions('text/html', html, PAGE).map(a => a.formPairs.join('&'))
  const hidden = (name: string, value: string) =>
    `<input type="hidden" name="${name}" value="${value}">`
  const post = (inner: string) => `<form method="post">${inner}</form>`

  it('is read from hidden inputs and submit buttons, each button its own submit', () => {
    assert.deepEqual(
      pairsOf(
        post(hidden('type', 'settings')) +
          post('<button name="type" value="noop">x</button>') +
          post(
            `${hidden('area', 'team')}<button name="do" value="add">+</button>` +
              '<input type="submit" name="do" value="drop"><button>plain</button>' +
              '<button type="button" name="do" value="menu">m</button>',
          ),
      ),
      ['type=settings', 'type=noop', 'area=team&do=add', 'area=team&do=drop', 'area=team'],
    )
  })

  it('leaves out tokens, the method override, ids and what a user types', () => {
    const inner =
      hidden('_csrf', 'abc') +
      hidden('form_token', 'abc') +
      hidden('_method', 'delete') +
      hidden('id', '42') +
      hidden('ref', '5e0c2f4a-91b7-4d3e-8a66-0f1d2c3b4a59') +
      '<input name="title" value="hello">'
    assert.deepEqual(pairsOf(post(inner)), [''])
  })

  it('sending one form leaves the sibling form unsent', () => {
    const h = harness(SETTINGS, NOOP)
    const html =
      post(hidden('type', 'settings')) + post('<button name="type" value="noop">x</button>')
    h.send('GET /app.php?p=alice', {}, { html })
    assert.deepEqual(h.unsentWrites(), [NOOP, SETTINGS])
    h.send('POST /app.php?p=alice', form('type=noop'))
    assert.deepEqual(h.unsentWrites(), [SETTINGS])
  })

  it('clean twin: pairs nobody declared leave the forms one operation', () => {
    const h = harness('POST /app.php')
    const html = post(hidden('slug', 'red')) + post(hidden('slug', 'blue'))
    h.send('GET /home.php', {}, { html: html.replaceAll('<form', '<form action="/app.php"') })
    assert.deepEqual(h.unsentWrites(), ['POST /app.php'])
  })
})

describe('the fields of a JSON body', () => {
  it('are its top-level strings and integers', () => {
    const body = '{"a":"x","n":7,"f":1.5,"b":true,"z":null,"l":["y"],"o":{"k":"v"}}'
    const expected = [
      ['a', 'x'],
      ['n', '7'],
    ]
    assert.deepEqual(sentFormFieldsOf(json(body)), expected)
    const vendor = { 'content-type': 'application/vnd.api+json' }
    const bodyBase64 = Buffer.from(body).toString('base64')
    assert.deepEqual(sentFormFieldsOf({ headers: vendor, bodyBase64 }), expected)
  })

  it('are none when the body is no readable object, or repeats a key', () => {
    for (const body of ['', '["a"]', '"a"', '{"a":"x"', '{"a":"x","a":"y"}'])
      assert.deepEqual(sentFormFieldsOf(json(body)), [], body)
  })
})
