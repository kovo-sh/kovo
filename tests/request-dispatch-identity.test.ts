/**
 * A front controller serves many actions on one URL, named by whichever parameter its source or spec declares
 * (`mode=upload`, `mode=move_save`), in the query or in a form body. Each declared action is its own operation; a pair
 * nobody declared (`?page=2`, `?sort=asc`) names none. Hermetic, over the real hop tap, surface adapter and ledger.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { OperationTemplateIndex } from '../src/server/core/coverage/operation-identity.ts'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import type { RuntimeHttpRequest } from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  declarableFormPairsOf,
  declarableQueryOf,
  dispatchQueryOf,
} from '../src/server/core/http/request-dispatch-identity.ts'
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

type Sent = Pick<RuntimeHttpRequest, 'headers' | 'body' | 'multipartParts' | 'roundMints'>

const urlencoded = (body: string): Sent => ({ headers: URLENCODED, body })
const multipartText = (...fields: [string, string][]): Sent => ({
  headers: { 'content-type': 'multipart/form-data; boundary=b1' },
  body: `${fields.map(([n, v]) => `--b1\r\nContent-Disposition: form-data; name="${n}"\r\n\r\n${v}\r\n`).join('')}--b1--\r\n`,
})
const multipartParts = (...fields: [string, string][]): Sent => ({
  multipartParts: [
    ...fields.map(([name, value]) => ({ name, value })),
    { name: 'file', filename: 'a.txt', value: 'x' },
  ],
})

function harness(from: 'source' | 'spec', ...declared: string[]) {
  const ledger = new RunSurfaceLedger()
  const adapter = new RunSurfaceAdapter({
    target: A,
    ledger,
    counter: () => {},
    personas: [{ id: 'mia', authenticated: true, role: 'member' }],
    onAnomaly: () => {},
  })
  const routes = declared.map(op => {
    const [method = '', pathTemplate = ''] = op.split(' ')
    return { method, pathTemplate }
  })
  if (from === 'source') adapter.declareSource(routes)
  else adapter.seedDeclaredRoutes(routes)
  let seq = 0
  return {
    ledger,
    send: (op: string, req: Sent = {}) => {
      const [method = '', path = ''] = op.split(' ')
      const exchangeId = `x${++seq}`
      adapter.recordHop(
        tappedHop({ url: `${A}${path}`, persona: 'mia', exchangeId, method, status: 200, req }),
      )
    },
    /** `operation key -> answered` of every row. */
    rows: () =>
      Object.fromEntries(
        ledger
          .snapshot()
          .operations.map(o => [o.identity.operation.key, o.answers.length > 0] as const),
      ),
  }
}

describe('declared actions of a front controller', () => {
  for (const path of ['/gateway', '/index.php', '/app/files.php'])
    for (const from of ['source', 'spec'] as const) {
      const UPLOAD = `POST ${path}?mode=upload`
      const MOVE = `POST ${path}?mode=move_save`

      it(`${from}: ${path} keeps them apart by query`, () => {
        const h = harness(from, UPLOAD, MOVE)
        h.send(`POST ${path}?mode=upload&page=2`)
        assert.deepEqual(h.rows(), { [UPLOAD]: true, [MOVE]: false })
        h.send(MOVE)
        assert.deepEqual(h.rows(), { [UPLOAD]: true, [MOVE]: true })
      })

      it(`${from}: ${path} keeps them apart by form body`, () => {
        for (const form of [
          (mode: string) => urlencoded(`title=hello&mode=${mode}&id=7`),
          (mode: string) => multipartText(['title', 'hello'], ['mode', mode]),
          (mode: string) => multipartParts(['title', 'hello'], ['mode', mode]),
        ]) {
          const h = harness(from, UPLOAD, MOVE)
          h.send(`POST ${path}`, form('upload'))
          assert.deepEqual(h.rows(), { [UPLOAD]: true, [MOVE]: false })
          h.send(`POST ${path}`, form('move_save'))
          assert.deepEqual(h.rows(), { [UPLOAD]: true, [MOVE]: true })
        }
      })
    }

  it('a body names only a declared action, and only one', () => {
    const UPLOAD = 'POST /index.php?mode=upload'
    const h = harness('source', UPLOAD, 'POST /index.php?mode=move_save')
    // Sent on the wire is not declared: `sort=asc` keys its own query, never a body.
    h.send('POST /index.php?sort=asc')
    for (const body of ['mode=other', 'sort=asc', 'mode=upload&mode=move_save', 'mode={mode}'])
      h.send('POST /index.php', urlencoded(body))
    h.send('POST /index.php', { headers: { 'content-type': 'text/plain' }, body: 'mode=upload' })
    assert.deepEqual(h.rows(), {
      [UPLOAD]: false,
      'POST /index.php?mode=move_save': false,
      'POST /index.php?sort=asc': true,
      'POST /index.php': true,
    })
  })

  it('the query wins over a body that disagrees with it', () => {
    const h = harness('source', 'POST /gateway?mode=upload', 'POST /gateway?mode=move_save')
    h.send('POST /gateway?mode=upload', urlencoded('mode=move_save'))
    assert.equal(h.rows()['POST /gateway?mode=upload'], true)
    assert.equal(h.rows()['POST /gateway?mode=move_save'], false)
  })

  it('an action split over query and body is read whole', () => {
    const BOTH = 'POST /index.php?mode=upload&module=notes'
    const h = harness('source', BOTH, 'POST /index.php?mode=upload')
    h.send('POST /index.php?module=notes', urlencoded('mode=upload'))
    assert.deepEqual(h.rows(), { [BOTH]: true, 'POST /index.php?mode=upload': false })
  })

  it('a host mint in one pair hides neither the action beside it nor itself', () => {
    const h = harness('source', 'POST /gateway?mode=upload')
    const roundMints = ['mintedslug']
    h.send('POST /gateway?mode=upload&title=mintedslug', { roundMints })
    assert.deepEqual(h.rows(), { 'POST /gateway?mode=upload': true })
    const hop = tappedHop({
      ...{ url: `${A}/gateway`, method: 'POST', persona: 'mia', status: 200, exchangeId: 'x' },
      req: { roundMints, ...urlencoded('mode=upload&title=mintedslug') },
    })
    assert.deepEqual(hop.formPairs, ['mode=upload'])
    assert.equal(hop.surfacePath, '/gateway', 'no body value enters a route')
  })
})

describe('a prove verdict', () => {
  it('settles the declared action its form body names, and leaves the sibling open', () => {
    const UPLOAD = 'POST /index.php?mode=upload'
    const MOVE = 'POST /index.php?mode=move_save'
    const { ledger } = harness('source', UPLOAD, MOVE)
    const factLog = new HostFactLog()
    factLog.recordExchange({
      ...{ exchangeId: 'p1', origin: A, method: 'POST', pathAndQuery: '/index.php' },
      ...{ status: 200, actor: 'mia', requestHeaders: URLENCODED },
      rawRequestBody: 'mode=upload&id=7',
    })
    recordProveVerdict(
      { ledger, factLog, servedIdParamsOf: () => [], bump: () => {} },
      {
        ...{ confirmed: true, oracle: 'intra_tenant_rbac', round: 2, receiptId: 'rc1' },
        ...{ probeMethod: 'POST', pathTemplate: '/index.php', reasonCode: 'confirmed' },
      },
      'p1',
    )
    const proofs = ledger
      .snapshot()
      .operations.map(o => [o.identity.operation.key, o.proofs.length] as const)
    assert.deepEqual(Object.fromEntries(proofs), { [UPLOAD]: 1, [MOVE]: 0 })
  })
})

describe('declared GET pairs', () => {
  it('name operations of their own on a REST path, beside those of a write', () => {
    const LIST = 'GET /gateway?mode=list'
    const h = harness('source', LIST, 'POST /gateway?mode=upload')
    h.send('GET /gateway?mode=list&page=2')
    h.send('GET /gateway?mode=other')
    assert.deepEqual(h.rows(), {
      [LIST]: true,
      'POST /gateway?mode=upload': false,
      'GET /gateway': true,
    })
  })
})

describe('pairs nobody declared', () => {
  it('pagination and sorting collapse onto the base operation', () => {
    for (const method of ['GET', 'POST']) {
      const h = harness('source', `${method} /items`)
      for (const q of ['?page=2', '?page=3&sort=asc', '?sort=desc', '?ref=order_42', ''])
        h.send(`${method} /items${q}`)
      assert.deepEqual(h.rows(), { [`${method} /items`]: true })
    }
  })
})

describe('digit-bearing action tokens', () => {
  const query = (read: typeof dispatchQueryOf, op: string) => {
    const [method = '', path = ''] = op.split(' ')
    return read(method, new URL(path, A))
  }

  it('a word holding a number stays literal, declared or not', () => {
    for (const word of ['oauth2_link', 'login-2fa', 'upload_s3'])
      assert.equal(query(dispatchQueryOf, `POST /index.php?mode=${word}`), `?mode=${word}`)
    assert.equal(surfaceOperationOf('GET', '/oauth2_link', 'concrete')?.key, 'GET /oauth2_link')
  })

  it('a numbered step names an action only where declared', () => {
    for (const path of ['/gateway', '/index.php', '/wizard.php']) {
      const [ONE, TWO] = [`POST ${path}?mode=step_1`, `POST ${path}?mode=step_2`]
      const h = harness('source', ONE, TWO)
      h.send(TWO)
      assert.deepEqual(h.rows(), { [ONE]: false, [TWO]: true })
      h.send(`POST ${path}`, urlencoded('mode=step_1'))
      assert.deepEqual(h.rows(), { [ONE]: true, [TWO]: true })
      h.send(`POST ${path}?mode=step_3`)
      assert.deepEqual(h.rows(), { [ONE]: true, [TWO]: true, [`POST ${path}`]: true })
    }
    assert.equal(query(dispatchQueryOf, 'POST /index.php?item=order_42'), '')
  })

  it('ids, opaque tokens and credentials name nothing, declared or not', () => {
    for (const value of ['42', '550e8400-e29b-41d4-a716-446655440000', 'aB3dE5gH7jK9mN2p', ''])
      for (const path of ['/gateway', '/index.php'])
        assert.equal(query(declarableQueryOf, `POST ${path}?mode=${value}`), '', value)
  })
})

describe('the index and the form reader', () => {
  it('a declared body action keeps its row over a restored ledger', () => {
    const h = harness('source', 'POST /index.php?mode=upload')
    const restored = new RunSurfaceLedger()
    restored.restore(h.ledger.snapshot())
    const request = { origin: A, method: 'POST', path: '/index.php' }
    const named = restored.identityOf(request, ['mode=upload'])
    assert.ok(named.kind === 'identified')
    assert.equal(named.identity.operation.key, 'POST /index.php?mode=upload')
  })

  it('a protocol operation is never renamed by a form field', () => {
    const index = new OperationTemplateIndex()
    const declared = surfaceOperationOf('POST', '/graphql?mode=upload', 'source')
    assert.ok(declared)
    index.add(declared)
    const path = '/graphql#gql:mutation:createWidget'
    assert.equal(index.resolve('POST', path, ['mode=upload'])?.key, `POST ${path}`)
  })

  it('reads text fields only, a repeated one once per value', () => {
    assert.deepEqual(sentFormFieldsOf(urlencoded('a=x&a=y&b=z')), [
      ['a', 'x'],
      ['a', 'y'],
      ['b', 'z'],
    ])
    assert.deepEqual(sentFormFieldsOf(multipartParts(['a', 'x'])), [['a', 'x']])
    const bodyBase64 = Buffer.from('a=x').toString('base64')
    assert.deepEqual(sentFormFieldsOf({ headers: URLENCODED, bodyBase64 }), [['a', 'x']])
    assert.deepEqual(sentFormFieldsOf({ body: '{"a":"x"}' }), [])
    assert.deepEqual(
      declarableFormPairsOf([
        ['b', 'z'],
        ['a', 'x'],
        ['id', '7'],
      ]),
      ['a=x', 'b=z'],
    )
  })
})
