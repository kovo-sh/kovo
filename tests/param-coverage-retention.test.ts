/**
 * How far a run got on each declared parameter, and when `input_execution` closes (Rung 1, hermetic, `$0`): hops through the
 * real tap, the surface adapter and the production verdict recorder over a host fact log, read back off the board rows and
 * the checkpoint. No internal mock.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { renderFrontierItem } from '../src/server/engine/coding-swarm/board-frontier.ts'
import { recordProveVerdict } from '../src/server/engine/coding-swarm/prove-verdict-record.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import {
  parseSurfaceCheckpoint,
  surfaceCheckpointOf,
} from '../src/server/engine/coding-swarm/seam-surface-checkpoint.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { changedParamsOf, sentParamsOf } from '../src/server/protocol/sent-params.ts'
import { tappedHop } from './helpers/route-hops.ts'

const ORIGIN = 'http://app-a.test'
const JSON_TYPE = { 'content-type': 'application/json' }
/** A refutation the reject lattice settles, and a reject that faults only its own attempt. */
const REFUTED = 'public_operation_veto'
const ATTEMPT_DEFECT = 'missing_probe'

interface Sent {
  readonly method?: string
  readonly path: string
  readonly headers?: Record<string, string>
  readonly body?: string
}
const post = (path: string, fields: Record<string, unknown>): Sent => ({
  ...{ method: 'POST', path },
  ...{ headers: JSON_TYPE, body: JSON.stringify(fields) },
})

function run(ledger = new RunSurfaceLedger()) {
  const factLog = new HostFactLog()
  const adapter = new RunSurfaceAdapter({
    ...{ target: ORIGIN, ledger, counter: () => {}, onAnomaly: () => {} },
    personas: [{ id: 'bob', authenticated: true }],
  })
  let n = 0
  const send = (sent: Sent, status: number, proveHop: boolean, html?: string): string => {
    const { method = 'GET', path, headers = {}, body } = sent
    const exchangeId = `x${++n}`
    factLog.recordExchange({
      ...{ exchangeId, origin: ORIGIN, method, pathAndQuery: path, status, actor: 'bob' },
      ...{ requestHeaders: headers, rawRequestBody: body ?? null },
    })
    const hop = tappedHop({
      ...{ url: `${ORIGIN}${path}`, persona: 'bob', status, exchangeId, method, proveHop },
      req: { headers, ...(proveHop ? {} : { routeStamp: undefined }) },
      ...(html === undefined ? {} : { html }),
    })
    adapter.recordHop(hop)
    adapter.recordSentParams(hop, sentParamsOf({ origin: ORIGIN, method, path, headers, body }))
    return exchangeId
  }
  /** One round: its controls, then its probe, judged with `reasonCode`. */
  const prove = (
    { probe, controls = [], status = 200 }: { probe: Sent; controls?: Sent[]; status?: number },
    { oracle = 'xss_stored', reasonCode = REFUTED } = {},
  ): void => {
    const ids = [...controls, probe].map(sent => send(sent, status, true))
    const { method = 'GET', path } = probe
    const wireRoute = path.split('?', 1)[0]!
    const timeline = ids.map(exchangeId => ({
      ...{ exchangeId, persona: 'bob', method, path: wireRoute, wireRoute, status },
    }))
    const outcome: ProofScriptOutcome = {
      ...{ confirmed: false, round: 1, failedStage: 'kernel_prove', oracle, reasonCode, timeline },
      decisive: {
        probe: {
          ...{ probeMethod: method, dispatch: '', wireRoute, probeAnchor: 'tagged' },
          ...{ persona: 'bob', protocolOp: null, accessDecision: 'observed' },
        },
      },
    }
    const bumps: string[] = []
    const bump = (name: string) => void bumps.push(name)
    recordProveVerdict({ ledger, factLog, servedIdParamsOf: () => [], bump }, outcome, ids.at(-1)!)
    assert.match(bumps.join(), /^surface\.prove_outcome\./)
  }
  const item = (op: string) => {
    const found = adapter
      .frontier()
      .flatMap(i => (i.kind === 'operation' ? [i] : []))
      .find(i => `${i.row.method} ${i.row.pathTemplate}` === op)
    assert.ok(found, op)
    return found
  }
  return {
    ...{ adapter, ledger, prove },
    explore: (sent: Sent, status = 200, html?: string) => send(sent, status, false, html),
    declare: (op: string, ...slots: [location: string, name: string][]) => {
      const [method = '', pathTemplate = ''] = op.split(' ')
      const paramSlots = slots.map(([location, name]) => ({ name, location }))
      adapter.seedDeclaredRoutes([{ method, pathTemplate, paramSlots } as never])
    },
    /** The `unsentParams=` and `explored_only=` cells of a row. */
    cells: (op: string) =>
      renderFrontierItem(item(op), 'open')
        .split('\t')
        .filter(c => c.startsWith('unsentParams=') || c.startsWith('explored_only=')),
    row: (op: string) => item(op).row,
    owes: (op: string) => item(op).row.outstandingProofFamilies.includes('input_execution'),
  }
}

const OP = 'POST /search'

describe('a declared parameter', () => {
  for (const status of [400, 401, 403, 422])
    it(`stays unsent after a ${status}`, () => {
      const s = run()
      s.declare(OP, ['body', 'q'])
      s.explore(post('/search', { q: 'a' }), status)
      assert.deepEqual(s.cells(OP), ['unsentParams=body:q'])
    })

  for (const status of [200, 302])
    it(`is explored only after a ${status}, and a later refusal takes nothing back`, () => {
      const s = run()
      s.declare(OP, ['body', 'q'], ['body', 'sort'])
      s.explore(post('/search', { q: 'a' }), status)
      s.explore(post('/search', { q: 'a', sort: 'b' }), 422)
      assert.deepEqual(s.cells(OP), ['unsentParams=body:sort', 'explored_only=body:q'])
    })

  it('is not advanced by a prove round that settled nothing', () => {
    const s = run()
    s.declare(OP, ['body', 'q'])
    s.prove({ probe: post('/search', { q: 'a' }) }, { reasonCode: ATTEMPT_DEFECT })
    assert.deepEqual(s.cells(OP), ['unsentParams=body:q'])
    assert.equal(s.owes(OP), true)
  })

  it('keeps every source that declares it', () => {
    const s = run()
    s.declare('POST /notes', ['body', 'title'])
    const page = '<form action="/notes" method="post"><input name="title"><input name="tag"></form>'
    s.explore({ path: '/new' }, 200, page)
    assert.deepEqual(s.row('POST /notes').unsentParams.names, [
      { plane: 'body', name: 'title', sources: ['openapi', 'html_form'] },
      { plane: 'body', name: 'tag', sources: ['html_form'] },
    ])
    const tag = { plane: 'body', name: 'tag' } as const
    s.adapter.declareSource([{ method: 'POST', pathTemplate: '/notes', params: [tag] }])
    assert.deepEqual(s.row('POST /notes').unsentParams.names[1], {
      ...tag,
      sources: ['html_form', 'source_anchored'],
    })
  })
})

describe('input_execution', () => {
  it('stays open on a sole declared parameter no verdict tested, and closes once one did', () => {
    const s = run()
    s.declare(OP, ['body', 'q'])
    s.explore(post('/search', { q: 'a' }))
    // The verdict's own request never sent `q`.
    s.prove({ probe: post('/search', {}) })
    assert.equal(s.owes(OP), true)
    assert.deepEqual(s.cells(OP), ['explored_only=body:q'])
    s.prove({ probe: post('/search', { q: 'payload' }) })
    assert.equal(s.owes(OP), false)
    assert.deepEqual(s.cells(OP), [])
  })

  it('closes on several parameters once each was tested, whatever the order', () => {
    const s = run()
    s.declare(OP, ['body', 'q'], ['query', 'sort'])
    const base = post('/search?sort=asc', { q: 'a', note: 'n' })
    s.explore(base)
    s.prove({ probe: post('/search?sort=asc', { q: 'payload', note: 'n' }), controls: [base] })
    assert.deepEqual(s.cells(OP), ['explored_only=query:sort'])
    s.prove({ probe: post('/search?sort=payload', { q: 'a', note: 'n' }), controls: [base] })
    assert.deepEqual(s.cells(OP), [])
    assert.equal(s.owes(OP), true, 'the undeclared `note` was sent and never tested')
    s.prove({ probe: post('/search?sort=asc', { q: 'a', note: 'payload' }), controls: [base] })
    assert.equal(s.owes(OP), false)
  })

  it('a proof of another family leaves the parameter explored only', () => {
    const s = run()
    s.declare(OP, ['body', 'q'])
    s.explore(post('/search', { q: 'a' }))
    s.prove(
      { probe: post('/search', { q: 'b' }) },
      { oracle: 'intra_tenant_rbac', reasonCode: REFUTED },
    )
    assert.deepEqual(s.cells(OP), ['explored_only=body:q'])
    assert.equal(s.owes(OP), true)
  })

  it('credits no parameter to a round that varied the path', () => {
    const s = run()
    const op = 'GET /files/:id'
    s.declare('GET /files/{id}', ['query', 'inline'])
    const [control, probe] = [{ path: '/files/7?inline=1' }, { path: '/files/8?inline=1' }]
    s.explore(control)
    s.prove({ probe, controls: [control] })
    assert.deepEqual(s.cells(op), ['explored_only=query:inline'])
    s.prove({ probe: { path: '/files/7?inline=x' }, controls: [control] })
    assert.equal(s.owes(op), false, 'one verdict tested the path, the other the query')
  })

  it('survives a checkpoint, which names no undeclared parameter', () => {
    const s = run()
    s.declare(OP, ['body', 'q'], ['body', 'sort'])
    const base = post('/search', { q: 'a', sort: 'b', secretname: 'c' })
    s.explore(base)
    s.prove({ probe: post('/search', { q: 'p', sort: 'b', secretname: 'p' }), controls: [base] })
    const saved = JSON.stringify(surfaceCheckpointOf(s.ledger.snapshot()))
    for (const text of [saved, JSON.stringify(s.adapter.coverage())])
      assert.ok(!text.includes('secretname'))
    const read = parseSurfaceCheckpoint(JSON.parse(saved))
    assert.ok(read.kind === 'loaded')
    const ledger = new RunSurfaceLedger()
    ledger.restore(read.surface)
    const resumed = run(ledger)
    resumed.declare(OP, ['body', 'q'], ['body', 'sort'])
    assert.deepEqual(resumed.cells(OP), ['explored_only=body:sort'])
    assert.equal(resumed.owes(OP), true)
  })

  it('reads a checkpoint saved before parameters named their source or answer', () => {
    const s = run()
    s.explore(
      { path: '/new' },
      200,
      '<form action="/notes" method="post"><input name="tag"></form>',
    )
    s.explore(post('/notes', { tag: 'a' }))
    const body = JSON.parse(JSON.stringify(surfaceCheckpointOf(s.ledger.snapshot())))
    for (const o of body.operations)
      for (const p of [...(o.declaredParams ?? []), ...(o.sentParams ?? [])]) {
        delete p.sources
        delete p.explored
      }
    const read = parseSurfaceCheckpoint(body)
    assert.ok(read.kind === 'loaded')
    const row = read.surface.operations.find(o => o.identity.operation.key === 'POST /notes')
    const tag = { plane: 'body', name: 'tag' }
    assert.deepEqual(row?.declaredParams, [{ ...tag, sources: [] }])
    assert.deepEqual(row?.sentParams, [{ ...tag, explored: false }])
  })
})

describe('the header and cookie planes', () => {
  const names = (sent: ReturnType<typeof sentParamsOf>) =>
    sent.flatMap(s => s.names.map(p => `${p.plane}:${p.name}`))
  const headers = {
    ...{ Authorization: 'Bearer t', 'X-Tenant-Id': '1', Accept: '*/*', 'x-vaulted': 'k' },
    Cookie: 'sid=secret; theme=dark',
  }
  const custody = {
    kind: 'attested',
    cookieNames: new Set(['sid']),
    headerNames: new Set(['x-vaulted']),
  } as const

  it('leave out what the host holds in custody', () => {
    const req = { method: 'GET', path: '/a', headers }
    assert.deepEqual(names(sentParamsOf(req, custody)), ['header:x-tenant-id', 'cookie:theme'])
    // No record says which cookie is the session's, so none is read.
    assert.ok(!names(sentParamsOf(req)).some(name => name.startsWith('cookie:')))
  })

  it('a spec that declares a credential header declares no parameter', () => {
    const s = run()
    s.declare(OP, ['header', 'Authorization'], ['header', 'X-Region'], ['cookie', 'theme'])
    assert.deepEqual(s.cells(OP), ['unsentParams=header:x-region,cookie:theme'])
    s.explore({ method: 'POST', path: '/search', headers: { 'x-region': 'eu' } })
    assert.deepEqual(s.cells(OP), ['unsentParams=cookie:theme', 'explored_only=header:x-region'])
  })

  it('name the filename and type of a multipart part', () => {
    const upload = (filename: string) => ({
      ...{ method: 'POST', path: '/upload' },
      headers: { 'content-type': 'multipart/form-data; boundary=b' },
      body:
        `--b\r\nContent-Disposition: form-data; name="doc"; filename="${filename}"\r\n` +
        'Content-Type: text/plain\r\n\r\nx\r\n--b--\r\n',
    })
    assert.deepEqual(names(sentParamsOf(upload('a.txt'))), [
      ...['body:doc', 'header:doc.filename', 'header:doc.content-type'],
    ])
    const of = (filename: string) => ({ request: upload(filename), custody })
    assert.deepEqual(changedParamsOf(of('../a'), of('a.txt')), [
      { plane: 'header', name: 'doc.filename' },
    ])
  })

  it('a changed GraphQL variable is named by its schema path', () => {
    const query = 'mutation M($i: In!) { update(id: "7", input: $i) }'
    const of = (title: string) => ({
      request: {
        ...{ method: 'POST', path: '/graphql', headers: JSON_TYPE },
        body: JSON.stringify({ query, variables: { i: { title, tag: 't' } } }),
      },
      custody,
    })
    assert.deepEqual(changedParamsOf(of('payload'), of('a')), [
      { plane: 'graphql_arg', name: 'input.title' },
    ])
  })
})
