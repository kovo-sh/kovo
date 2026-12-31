/**
 * systemic-804d6041c8 (Rung 1, hermetic, `$0`): an operation key sent as a url (`/settings#next-action:<id>`,
 * `/graphql#gql:<opId>`) keeps its fragment through the swarm / prove seam, so the egress translation names the
 * operation on the wire instead of the request silently hitting the bare page. A plain `#section` is dropped, as `fetch`
 * does. Real loopback app, broker, egress, fact log, seam send and prove host; no internal mock.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, beforeEach, describe, it } from 'node:test'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import {
  OriginBudgetBreaker,
  resolveHostTimeoutConfig,
} from '../src/server/boundary/transport/origin-budget-breaker.ts'
import { UNTRACKED_DISPOSABLE_OBJECTS } from '../src/server/boundary/transport/run-disposable-objects.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import type { RuntimeHttpRequest } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { createSeamKernelPort } from '../src/server/engine/coding-swarm/seam-kernel-port.ts'
import { createSeamSend } from '../src/server/engine/coding-swarm/seam-runtime-assembly.ts'
import { EXCHANGE_ID_HEADER } from '../src/server/engine/coding-swarm/swarm-floor.ts'
import { createV9BrokerTransport, type V9EgressCtx } from '../src/server/engine/live-egress.ts'
import { WireTemplateCatalog } from '../src/server/engine/wire-template-catalog.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  SyntheticWireTargetError,
  translateSyntheticWireTarget,
} from '../src/server/protocol/wire-target.ts'
import { asRawCallerHeaders } from '../src/server/core/http/header-planes.ts'
import { resolveProveWire } from '../src/server/verify/coding-prove/prove-chain-ablation.ts'
import { matchedFact } from '../src/server/verify/coding-prove/prove-prior-run-grants.ts'
import { decodedRequestOf } from '../src/server/verify/coding-prove/prove-request-targets.ts'
import { primedEventStore } from './helpers/primed-event-store.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { realRunStore } from './helpers/real-run-store.ts'
import { createTestExecutionSeam, createTestSeamBridgeState } from './helpers/seam-test-factory.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
const brokerStore = primedEventStore('seam-synthetic-wire-target', after)

const ACTION_A = 'a1'.repeat(20)
const ACTION_B = 'b2'.repeat(20)
const VIEWER = JSON.stringify({ query: 'query { viewer { id } }' })
const JSON_TYPE = { 'content-type': 'application/json' }

interface Hit {
  readonly line: string
  readonly action: string | null
}
const hits: Hit[] = []
const server = createServer((req, res) => {
  const action = req.headers['next-action']
  hits.push({
    line: `${req.method} ${req.url}`,
    action: typeof action === 'string' ? action : null,
  })
  req.resume()
  res.writeHead(200, JSON_TYPE)
  res.end('{"ok":true}')
})
let origin = ''
before(async () => {
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
})
after(async () => {
  server.closeAllConnections()
  await new Promise<void>(resolve => server.close(() => resolve()))
})
beforeEach(() => void hits.splice(0))

function harness() {
  const factLog = new HostFactLog()
  const grant: Grant = {
    origin,
    tier: 3,
    maxRpsPerOrigin: 300,
    allowLocalLab: true,
    canRead: o => o === origin,
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
    audit: () => {},
    personas: new Map(),
  }
  let n = 0
  const runId = 'run-synthetic-target'
  const ctx = {
    host: {
      runtime: liveHostRuntime,
      signal: new AbortController().signal,
      broker: new SealedRunBroker({ rejectUnauthorized: false, storage: brokerStore }),
      storage: { checkBudgetExceeded: () => false, noteEndpointProbe: () => {}, event: () => {} },
      exchangeRecorder: { record: () => ({ id: `bx-${++n}` }) },
      trace: { count: () => {} },
    },
    run: { id: runId, scopeRevision: 1 },
    assignmentId: 'asg-synthetic-target',
    grant,
    secrets: [],
    metrics: { terminationReason: 'completed', probesSent: 0 },
    recordedExchanges: [],
    exchangeMeta: new Map(),
    disposableObjects: UNTRACKED_DISPOSABLE_OBJECTS,
    principalTiers: new Map(),
    deadlineMs: Date.now() + 60_000,
    breaker: new OriginBudgetBreaker(resolveHostTimeoutConfig()),
    factLog,
    wireCatalog: new WireTemplateCatalog(),
  } as unknown as V9EgressCtx
  const transport = createV9BrokerTransport(ctx)
  const seam = createTestExecutionSeam({
    storage: realRunStore(after, { runs: [runId] }).store,
    swarmRuntime: { factLog, persistSwarmLead: () => {} },
    v9Transport: transport,
  })
  const st = createTestSeamBridgeState(runId, seam)
  const sends = createSeamSend(st, new Set(), () => {}, transport)
  const round = { kind: 'no_round', reason: 'test' } as const
  const request = (path: string, extra: Partial<RuntimeHttpRequest> = {}): RuntimeHttpRequest => ({
    method: 'POST',
    url: `${origin}${path}`,
    round,
    ...extra,
  })
  const lanes = {
    explore: (path: string, extra?: Partial<RuntimeHttpRequest>) =>
      sends.send('anonymous', request(path, extra)),
    prove: (path: string, extra?: Partial<RuntimeHttpRequest>) =>
      sends.proveSend(
        'anonymous',
        { ...request(path, extra), hopCustody: 'isolated_prove' },
        AbortSignal.timeout(5_000),
      ),
  }
  const kernel = createSeamKernelPort(st, sends.proveSend, [origin], [])
  return { lanes, kernel, factLog }
}

for (const lane of ['explore', 'prove'] as const) {
  describe(`a synthetic operation key sent on the ${lane} lane`, () => {
    it('#next-action: reaches the page with its Next-Action header, and the fact names the action', async () => {
      const h = harness()
      const res = await h.lanes[lane](`/settings?tab=1#next-action:${ACTION_A}`)
      assert.equal(res.status, 200)
      assert.deepEqual(hits, [{ line: 'POST /settings?tab=1', action: ACTION_A }])
      const fact = h.factLog.getExchange(res.headers[EXCHANGE_ID_HEADER]!)
      assert.equal(fact?.operation.operationKey, `POST /settings#next-action:${ACTION_A}`)
    })

    it('#gql: goes to the mount that operation was observed on', async () => {
      const h = harness()
      const body = { headers: JSON_TYPE, body: VIEWER }
      await h.lanes[lane]('/metadata', body)
      await h.lanes[lane]('/graphql#gql:query:viewer', body)
      assert.deepEqual(
        hits.map(x => x.line),
        ['POST /metadata', 'POST /metadata'],
      )
    })

    it('a key that names no sendable operation is refused before the wire', async () => {
      const h = harness()
      for (const [path, code] of [
        ['/graphql#gql:query:viewer', 'SYNTHETIC_OPKEY_NEEDS_GQL_BODY'],
        ['/settings#next-action:not-hex', 'SYNTHETIC_OPKEY_MALFORMED'],
      ] as const) {
        await assert.rejects(
          h.lanes[lane](path),
          (e: unknown) => e instanceof SyntheticWireTargetError && e.code === code,
        )
      }
      assert.deepEqual(hits, [])
    })

    it('a plain #section fragment is dropped and the request still goes out', async () => {
      const h = harness()
      const res = await h.lanes[lane]('/docs?page=2#section', { method: 'GET' })
      assert.equal(res.status, 200)
      assert.deepEqual(hits, [{ line: 'GET /docs?page=2', action: null }])
    })
  })
}

describe('a proof script', () => {
  it('sends an operation key to the path the round records, whatever mount the run saw it on', async () => {
    const h = harness()
    const body = { headers: JSON_TYPE, body: VIEWER }
    await h.lanes.explore('/metadata', body)
    for (const [url, sent] of [
      ['/graphql#gql:query:viewer', '/graphql'],
      ['/graphql?v=1#gql:query:viewer?tab=2', '/graphql?v=1&tab=2'],
    ] as const) {
      hits.splice(0)
      const wire = resolveProveWire(
        origin,
        new Map(),
        { kind: 'anonymous' },
        {
          method: 'POST',
          url,
          headers: asRawCallerHeaders(JSON_TYPE),
          wireBody: undefined,
          body: VIEWER,
        },
      )
      const { pathname: path, search, href } = wire.resolvedUrl
      assert.equal(wire.resolvedHref, href)
      const res = await h.lanes.prove(href.slice(origin.length), body)
      assert.deepEqual(
        hits.map(x => x.line),
        [`POST ${sent}`],
      )
      assert.equal(`${path}${search}`, sent)
      const exchangeId = res.headers[EXCHANGE_ID_HEADER]!
      assert.equal(h.factLog.getExchange(exchangeId)?.pathAndQuery, sent)
      const recorded = { exchangeId, method: 'POST', origin, path }
      assert.equal(matchedFact(h.factLog, recorded).kind, 'matched')
    }
  })

  it('reaches the path it wrote through the whole prove host, and a bodyless GraphQL key sends nothing', async () => {
    const h = harness()
    await h.lanes.explore('/metadata', { headers: JSON_TYPE, body: VIEWER })
    hits.splice(0)
    const out = await h.kernel.runExploreScript({
      script: `const url = '/graphql#gql:query:viewer'
        const headers = { 'content-type': 'application/json' }
        const r = await kovo.users.anon.fetch(url, { method: 'POST', headers, body: ${JSON.stringify(VIEWER)} })
        console.log('STATUS ' + r.status)
        await kovo.users.anon.fetch(url, { method: 'POST' }).catch(e => console.log('REFUSED ' + e.message))`,
      timeoutMs: 10_000,
    })
    assert.equal(out.ok, true, JSON.stringify(out))
    const lines = out.consoleLines.join('\n')
    assert.match(lines, /STATUS 200/)
    assert.match(lines, /REFUSED .*SYNTHETIC_OPKEY_NEEDS_GQL_BODY/)
    assert.deepEqual(
      hits.map(x => x.line),
      ['POST /graphql'],
    )
  })

  it('fetches an operation key through the whole prove host', async () => {
    const h = harness()
    const out = await h.kernel.runExploreScript({
      script: `const r = await kovo.users.anon.fetch('/settings#next-action:${ACTION_A}', { method: 'POST' })
        console.log('STATUS ' + r.status)`,
      timeoutMs: 10_000,
    })
    assert.equal(out.ok, true, JSON.stringify(out))
    assert.ok(out.consoleLines.includes('STATUS 200'), JSON.stringify(out.consoleLines))
    assert.deepEqual(hits, [{ line: 'POST /settings', action: ACTION_A }])
  })

  it('records two actions of one page as two operations, so neither passes for the control of the other', () => {
    const recordedOp = (id: string, headers: Record<string, string> = {}): string => {
      const wire = resolveProveWire(
        'http://app.test',
        new Map(),
        { kind: 'anonymous' },
        {
          method: 'POST',
          url: `/settings#next-action:${id}`,
          headers: asRawCallerHeaders(headers),
          wireBody: undefined,
          body: '[]',
        },
      )
      return decodedRequestOf({
        method: 'POST',
        origin: wire.resolvedUrl.origin,
        path: wire.resolvedUrl.pathname,
        pathAndQuery: wire.resolvedUrl.pathname,
        requestHeaders: wire.resolvedHeaders,
        requestBody: wire.resolvedBody,
      } as unknown as Parameters<typeof decodedRequestOf>[0]).operationKey
    }
    assert.equal(recordedOp(ACTION_A), `POST /settings#next-action:${ACTION_A}`)
    assert.equal(recordedOp(ACTION_B), `POST /settings#next-action:${ACTION_B}`)
    // The header a script set itself is what the egress sends, so it is what the round records.
    const explicit = recordedOp(ACTION_A, { 'next-action': ACTION_B })
    assert.equal(explicit, `POST /settings#next-action:${ACTION_B}`)
  })
})

describe('the GraphQL document an operation-key POST must carry', () => {
  const DOC = '{ viewer { id } }'
  const PERSISTED = JSON.stringify({ persistedQuery: { version: 1, sha256Hash: 'a'.repeat(64) } })
  const FORM = { 'Content-Type': 'application/x-www-form-urlencoded' }
  const MULTIPART = { 'Content-Type': 'multipart/form-data; boundary=b1' }
  const part = (name: string, value: string): string =>
    `--b1\r\nContent-Disposition: form-data; name="${name}"\r\n\r\n${value}\r\n--b1--\r\n`
  const q = encodeURIComponent
  const translate = (query: string, headers: Record<string, string>, body: string | null) =>
    translateSyntheticWireTarget({
      method: 'POST',
      path: `/graphql${query}#gql:query:viewer`,
      headers,
      body,
      multipartParts: undefined,
    })

  for (const lane of ['explore', 'prove'] as const) {
    it(`is read from unframed multipart parts and raw bytes on the ${lane} lane`, async () => {
      const h = harness()
      const base64 = (v: string | Buffer): string => Buffer.from(v).toString('base64')
      const file = {
        name: '0',
        contentBase64: base64(Buffer.alloc(300_000, 0xff)),
        filename: 'a.bin',
        contentType: 'application/octet-stream',
      }
      const operations = JSON.stringify({ query: DOC })
      const key = '/graphql#gql:query:viewer'
      for (const extra of [
        { multipartParts: [{ name: 'operations', value: operations }, file] },
        {
          multipartParts: [
            {
              name: 'operations',
              contentBase64: base64(operations),
              contentType: 'application/json',
            },
          ],
        },
        { bodyBase64: base64(operations), headers: JSON_TYPE },
      ]) {
        hits.splice(0)
        await h.lanes[lane](key, extra)
        assert.deepEqual(
          hits.map(x => x.line),
          ['POST /graphql'],
        )
      }
      hits.splice(0)
      await assert.rejects(
        h.lanes[lane](key, { multipartParts: [{ name: 'note', value: DOC }, file] }),
        (e: unknown) =>
          e instanceof SyntheticWireTargetError && e.code === 'SYNTHETIC_OPKEY_NEEDS_GQL_BODY',
      )
      assert.deepEqual(hits, [])
    })
  }

  for (const [name, query, headers, body] of [
    ['url query', `?query=${q(DOC)}`, {}, null],
    ['url persisted query', `?extensions=${q(PERSISTED)}`, {}, null],
    ['url query beside a variables-only body', `?query=${q(DOC)}`, JSON_TYPE, '{"variables":{}}'],
    ['form query', '', FORM, `query=${q(DOC)}`],
    ['form persisted query', '', FORM, `extensions=${q(PERSISTED)}`],
    ['multipart operations', '', MULTIPART, part('operations', JSON.stringify({ query: DOC }))],
    ['multipart query', '', MULTIPART, part('query', DOC)],
    ['json query', '', JSON_TYPE, JSON.stringify({ query: DOC })],
    ['json query with a syntax error', '', JSON_TYPE, '{"query":"{ viewer {"}'],
    ['json persisted query', '', JSON_TYPE, `{"extensions":${PERSISTED}}`],
    ['raw document', '', { 'Content-Type': 'application/graphql' }, DOC],
    ['raw document without a content type', '', {}, DOC],
  ] as const) {
    it(`is read from the ${name}`, () => {
      const out = translate(query, headers, body)
      assert.ok(out.ok, JSON.stringify(out))
      assert.equal(out.path, `/graphql${query}`)
    })
  }

  for (const [name, query, headers, body] of [
    ['a url search term', '?query=red+shoes', {}, null],
    ['url extensions without a persisted query', `?extensions=${q('{"a":1}')}`, {}, null],
    ['a form with other fields', '', FORM, 'name=viewer'],
    ['a multipart body with other parts', '', MULTIPART, part('file', 'x')],
    ['a json body with variables only', '', JSON_TYPE, '{"variables":{}}'],
  ] as const) {
    it(`is missing from ${name}, so the request is refused`, () => {
      const out = translate(query, headers, body)
      assert.equal(out.ok, false)
      assert.equal(!out.ok && out.errorCode, 'SYNTHETIC_OPKEY_NEEDS_GQL_BODY')
    })
  }
})
