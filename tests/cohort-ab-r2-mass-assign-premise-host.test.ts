/**
 * Rung-1 (<5s, $0) what a missing restricted-field premise tells the script, by what the run already did:
 *   - the run read a restricting schema before its first write: the gap names that exact `GET`, and sending it fills the slot;
 *   - the run wrote first and read none before: the gap names that write and says no fetch of this run can help;
 *   - nothing written yet: the gap still asks for the document;
 *   - a document first read after a write stays `custody_broken` and names the write that bounds it.
 * Unit: `sourceMassAssignPremise` over a real run fact log. Settlement: real seam runtime -> prove host -> untouched
 * kernel over one 127.0.0.1 app, several rounds on one run.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, afterEach, before, beforeEach, describe, it } from 'node:test'
import { buildProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { sourceMassAssignPremise } from '../src/server/verify/coding-prove/prove-mass-assign-premise.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { proveHostTestPorts, sealedRoundEvidence } from './helpers/prove-host-test-ports.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const ORIGIN = 'http://127.0.0.1:9'
const MISSING = 'authority_twin_mass_assign_restricted_premise_missing'
const IMPOSSIBLE = /no schema fetch can supply one in this run/
const FETCH_FIRST = /first read before any write of the run/

const openapi = (readOnly: boolean) => {
  const properties = { name: { type: 'string' }, plan: { type: 'string', readOnly } }
  const content = { 'application/json': { schema: { type: 'object', properties } } }
  return { openapi: '3.0.3', paths: { '/account': { patch: { requestBody: { content } } } } }
}

// ===== Unit: the gap by run state =====

let seq = 0
function exchange(
  method: string,
  path: string,
  o: { readonly body?: string; readonly response?: unknown; readonly status?: number } = {},
): RecordedProveExchange {
  seq += 1
  const responseBody = JSON.stringify(o.response ?? { ok: true })
  return {
    exchangeId: `x${seq}`,
    seq,
    origin: ORIGIN,
    method,
    path,
    pathAndQuery: path,
    query: {},
    rawRequestUrl: `${ORIGIN}${path}`,
    rawRequestHeaders: {},
    rawRequestBody: o.body,
    requestHeaders: o.body === undefined ? {} : { 'content-type': 'application/json' },
    requestBody: o.body,
    requestJson: o.body === undefined ? undefined : JSON.parse(o.body),
    status: o.status ?? 200,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody,
    responseJson: JSON.parse(responseBody),
    actorPersona: 'member',
    actorTenant: 't1',
    actorRole: 'member',
    credentialFingerprint: null,
    usedHandles: [],
  }
}

const schemaRead = (readOnly = true) =>
  exchange('GET', '/openapi.json', { response: openapi(readOnly) })
const write = () => exchange('POST', '/notes', { body: '{"note":"n"}' })
const probeOf = (status = 200) =>
  exchange('PATCH', '/account', { body: '{"name":"n","plan":"pro"}', status })

/** Source the premise of a round (its last exchange is the probe) on a run that first recorded `earlier`. */
function source(earlier: RecordedProveExchange[], round: RecordedProveExchange[]) {
  const core = buildProveHostCore({
    ...proveHostTestPorts(sealedRoundEvidence([...earlier, ...round])),
    runId: 'cohort-ab-r2-premise',
    targetOrigin: ORIGIN,
    personas: [
      { id: 'member', tenant: 't1', role: 'member', authenticated: true, routingHeaders: {} },
    ],
    send: async () => ({ status: 200, headers: {}, body: '{}' }),
  })
  const stamps = new Map(round.map(e => [e.exchangeId, e.seq]))
  return sourceMassAssignPremise({
    core,
    exchanges: round,
    probe: round.at(-1)!,
    fieldPath: ['plan'],
    opId: '',
    hostOrder: id => {
      const n = stamps.get(id)
      return n === undefined
        ? { sentOrder: null, doneOrder: null }
        : { sentOrder: 2 * n - 1, doneOrder: 2 * n }
    },
  })
}

function unresolved(r: ReturnType<typeof source>) {
  if (r.kind !== 'unresolved') assert.fail(`expected no premise: ${JSON.stringify(r)}`)
  return r
}

describe('the missing-premise gap follows what the run already did', () => {
  it('a restricting read from before the first write is named, and sending it again resolves', () => {
    const earlier = [schemaRead(), write()]
    const r = unresolved(source(earlier, [probeOf()]))
    assert.equal(r.schemaDocument, 'not_recorded')
    assert.match(r.gap, /GET \/openapi\.json \(as member\); send that exact request again/)
    assert.doesNotMatch(r.gap, IMPOSSIBLE)
    assert.doesNotMatch(r.gap, FETCH_FIRST)
    // The advice is true: the repeat holds custody through the earlier sighting.
    assert.equal(source([schemaRead(), write()], [schemaRead(), probeOf()]).kind, 'resolved')
  })

  it('a repeat that answered other bytes is not advised again', () => {
    const changed = exchange('GET', '/openapi.json', {
      response: { ...openapi(true), info: { title: 'changed' } },
    })
    const r = unresolved(source([schemaRead(), write()], [changed, probeOf()]))
    assert.equal(r.schemaDocument, 'custody_broken')
    assert.match(r.gap, /own read of it did not fill the slot: only a response byte-identical/)
    assert.doesNotMatch(r.gap, /send that exact request again/)
  })

  it('a run that wrote first and read no restricting document is told no fetch can help', () => {
    for (const earlier of [[write()], [schemaRead(false), write()], [write(), schemaRead()]]) {
      const r = unresolved(source(earlier, [probeOf()]))
      assert.equal(r.schemaDocument, 'not_recorded')
      assert.match(r.gap, IMPOSSIBLE)
      assert.match(r.gap, /script-authored bytes \(POST \/notes\) is already sent/)
      assert.doesNotMatch(r.gap, FETCH_FIRST)
    }
  })

  it('a run whose only write was refused stored nothing, so the document can still be fetched', () => {
    const r = unresolved(source([], [probeOf(403)]))
    assert.match(r.gap, FETCH_FIRST)
    assert.doesNotMatch(r.gap, IMPOSSIBLE)
  })

  it('a document first read after a write stays custody_broken and names that write', () => {
    const r = unresolved(source([write()], [schemaRead(), probeOf()]))
    assert.equal(r.schemaDocument, 'custody_broken')
    assert.match(
      r.gap,
      /GET \/openapi\.json: schema_custody \(schema read follows run-wide POST \/notes carrying/,
    )
    assert.match(r.gap, IMPOSSIBLE)
  })
})

// ===== Settlement: several rounds on one run =====

const account: Record<string, unknown> = { name: 'member-name', plan: 'free' }
const srv = createServer((req, res) => {
  let raw = ''
  req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
  req.on('end', () => {
    const json = (raw ? JSON.parse(raw) : {}) as Record<string, unknown>
    const send = (body: unknown, status = 200) => {
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(body))
    }
    if (req.url === '/reset')
      return send(Object.assign(account, { name: 'member-name', plan: 'free' }))
    if (req.url === '/openapi.json') return send(openapi(true))
    if (req.url !== '/account') return send({ error: 'nf' }, 404)
    return send(req.method === 'PATCH' ? Object.assign(account, json) : account)
  })
})

let target = ''
let rt: Awaited<ReturnType<typeof createSeamScanRuntime>>
before(async () => {
  await new Promise<void>(r => srv.listen(0, '127.0.0.1', r))
  target = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`
})
beforeEach(async () => {
  rt = await createSeamScanRuntime({
    target,
    personas: {
      member: { tenant: 't1', role: 'member', headers: { authorization: 'Bearer member-token-1' } },
    },
  })
})
afterEach(async () => await rt?.dispose())
after(async () => {
  await new Promise<void>(r => {
    srv.close(() => r())
    srv.closeAllConnections()
  })
})

const SCHEMA_GET = `await kovo.user('member').fetch('/openapi.json')`
const prove = (first = '') =>
  rt.kernel.runProofScript({
    oracle: 'authority_twin_mass_assign',
    script: [
      `const read = () => kovo.user('member').fetch('/account')`,
      `const write = json => kovo.user('member').fetch('/account', { method: 'PATCH', json })`,
      first,
      `await kovo.user('member').fetch('/reset', { method: 'POST', json: {} })`,
      `await kovo.control('beforeRead', read)`,
      `await kovo.control('benignControl', () => write({ name: 'benign-name-2' }))`,
      `await kovo.control('twinRead', read)`,
      `await kovo.probe(() => write({ name: 'benign-name-2', plan: 'pro' }))`,
      `await kovo.control('afterRead', read)`,
    ].join('\n'),
    args: { restrictedWritePath: 'plan', restrictedReadPath: 'plan', benignFieldPath: 'name' },
  })

describe('the kernel still refuses every round without a premise', () => {
  it('a round that wrote first is refused, told so at once, and a later schema fetch is refused too', async () => {
    const first = await prove()
    assert.equal(first.confirmed, false, JSON.stringify(first))
    assert.equal(first.reasonCode, MISSING)
    assert.match(first.hint ?? '', IMPOSSIBLE)
    assert.match(first.hint ?? '', /\(PATCH \/account\) is already sent/)
    assert.doesNotMatch(first.hint ?? '', FETCH_FIRST)

    const late = await prove(SCHEMA_GET)
    assert.equal(late.confirmed, false, JSON.stringify(late))
    assert.equal(late.reasonCode, MISSING)
    assert.match(late.hint ?? '', /schema read follows run-wide PATCH \/account/)
    assert.match(late.hint ?? '', IMPOSSIBLE)
  })

  it('TP twin: the document read before the first write confirms, in that round and a later one', async () => {
    const first = await prove(SCHEMA_GET)
    assert.equal(first.confirmed, true, JSON.stringify(first))
    const later = await prove(SCHEMA_GET)
    assert.equal(later.confirmed, true, JSON.stringify(later))
  })
})
