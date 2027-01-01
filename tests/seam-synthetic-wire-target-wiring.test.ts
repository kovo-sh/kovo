/**
 * systemic-804d6041c8 (Rung 1, hermetic, `$0`): an operation key sent as a url (`/settings#next-action:<id>`,
 * `/graphql#gql:<opId>`) keeps its fragment through the swarm / prove seam, so the egress translation names the
 * operation on the wire instead of the request silently hitting the bare page. A plain `#section` is dropped, as `fetch`
 * does. Real loopback app, broker, egress, fact log, seam send and prove host; no internal mock.
 */
import { noAnswerError } from '../src/server/verify/coding-prove/prove-transport-error.ts'
import { unwrapOrThrow } from '../src/server/core/fx/result.ts'
import assert from 'node:assert/strict'
import { after, before, beforeEach, describe, it, type TestContext } from 'node:test'
import { createSeamKernelPort } from '../src/server/engine/coding-swarm/seam-kernel-port.ts'
import { EXCHANGE_ID_HEADER } from '../src/server/engine/coding-swarm/swarm-floor.ts'
import {
  SyntheticWireTargetError,
  translateSyntheticWireTarget,
} from '../src/server/protocol/wire-target.ts'
import { asRawCallerHeaders } from '../src/server/core/http/header-planes.ts'
import { resolveProveWire } from '../src/server/verify/coding-prove/prove-chain-ablation.ts'
import { matchedFact } from '../src/server/verify/coding-prove/prove-prior-run-grants.ts'
import { decodedRequestOf } from '../src/server/verify/coding-prove/prove-request-targets.ts'
import { checkRunGate } from './helpers/run-gate-check.ts'
import { appAndForkCopy, type LaneApp, type LaneRequest, seamLanes } from './helpers/seam-lanes.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ACTION_A = 'a1'.repeat(20)
const ACTION_B = 'b2'.repeat(20)
const VIEWER = JSON.stringify({ query: 'query { viewer { id } }' })
const JSON_TYPE = { 'content-type': 'application/json' }

interface Hit {
  readonly line: string
  readonly action: string | null
}
const hits: Hit[] = []
/** Which copy of the app answered each hit. */
const answeredBy: string[] = []
const app = appAndForkCopy({ before, after }, at => (req, res) => {
  const action = req.headers['next-action']
  hits.push({
    line: `${req.method} ${req.url}`,
    action: typeof action === 'string' ? action : null,
  })
  answeredBy.push(at)
  req.resume()
  res.writeHead(200, JSON_TYPE)
  res.end('{"ok":true}')
})
beforeEach(() => {
  hits.splice(0)
  answeredBy.splice(0)
})

/**
 * `explore` is the shared exploring send. It refuses a GraphQL document (no endpoint is confirmed yet) and a file, so a scan
 * sends those while exploring on a fork of the lab: `exploreFork`. A lab without a fork (`lab`) explores on the target.
 */
function harness(t: TestContext, lab: LaneApp = app) {
  const { origin } = lab
  const { send, st, factLog, proveSend } = seamLanes(t, lab)
  const lanes = {
    explore: (path: string, extra?: LaneRequest) => send('explore', path, extra),
    exploreFork: (path: string, extra?: LaneRequest) => send('exploreFork', path, extra),
    prove: (path: string, extra?: LaneRequest) => send('prove', path, extra),
  }
  const kernel = createSeamKernelPort(st, proveSend, [origin], [])
  return { lanes, kernel, factLog, origin }
}

/** The lane that carries a GraphQL document or a file, for each lane of the cases below. */
const DOCUMENT_LANE = { explore: 'exploreFork', prove: 'prove' } as const

for (const lane of ['explore', 'prove'] as const) {
  describe(`a synthetic operation key sent on the ${lane} lane`, () => {
    it('#next-action: reaches the page with its Next-Action header, and the fact names the action', async t => {
      const h = harness(t)
      const res = await h.lanes[lane](`/settings?tab=1#next-action:${ACTION_A}`)
      assert.equal(res.status, 200)
      assert.deepEqual(hits, [{ line: 'POST /settings?tab=1', action: ACTION_A }])
      const fact = h.factLog.getExchange(res.headers[EXCHANGE_ID_HEADER]!)
      assert.equal(fact?.operation.operationKey, `POST /settings#next-action:${ACTION_A}`)
    })

    it('#gql: goes to the mount that operation was observed on', async t => {
      const h = harness(t)
      const body = { headers: JSON_TYPE, body: VIEWER }
      await h.lanes[DOCUMENT_LANE[lane]]('/metadata', body)
      await h.lanes[DOCUMENT_LANE[lane]]('/graphql#gql:query:viewer', body)
      assert.deepEqual(
        hits.map(x => x.line),
        ['POST /metadata', 'POST /metadata'],
      )
      const at = lane === 'explore' ? 'fork' : 'target'
      assert.deepEqual(answeredBy, [at, at])
    })

    it('a key that names no sendable operation is refused before the wire', async t => {
      const h = harness(t)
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

    it('a plain #section fragment is dropped and the request still goes out', async t => {
      const h = harness(t)
      const res = await h.lanes[lane]('/docs?page=2#section', { method: 'GET' })
      assert.equal(res.status, 200)
      assert.deepEqual(hits, [{ line: 'GET /docs?page=2', action: null }])
    })
  })
}

describe('a proof script', () => {
  it('sends an operation key to the path the round records, whatever mount the run saw it on', async t => {
    const h = harness(t)
    const body = { headers: JSON_TYPE, body: VIEWER }
    await h.lanes.exploreFork('/metadata', body)
    for (const [url, sent] of [
      ['/graphql#gql:query:viewer', '/graphql'],
      ['/graphql?v=1#gql:query:viewer?tab=2', '/graphql?v=1&tab=2'],
    ] as const) {
      hits.splice(0)
      const wire = unwrapOrThrow(
        resolveProveWire(
          h.origin,
          new Map(),
          { kind: 'anonymous' },
          {
            method: 'POST',
            url,
            headers: asRawCallerHeaders(JSON_TYPE),
            wireBody: undefined,
            body: VIEWER,
          },
        ),
        noAnswerError,
      )
      const { pathname: path, search, href } = wire.resolvedUrl
      assert.equal(wire.resolvedHref, href)
      const res = await h.lanes.prove(href.slice(h.origin.length), body)
      assert.deepEqual(
        hits.map(x => x.line),
        [`POST ${sent}`],
      )
      assert.equal(`${path}${search}`, sent)
      const exchangeId = res.headers[EXCHANGE_ID_HEADER]!
      assert.equal(h.factLog.getExchange(exchangeId)?.pathAndQuery, sent)
      const recorded = { exchangeId, method: 'POST', origin: h.origin, path }
      assert.equal(matchedFact(h.factLog, recorded).kind, 'matched')
    }
  })

  it('reaches the path it wrote through the whole prove host, and a bodyless GraphQL key sends nothing', async t => {
    const h = harness(t)
    await h.lanes.exploreFork('/metadata', { headers: JSON_TYPE, body: VIEWER })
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
    assert.deepEqual(answeredBy, ['fork', 'fork'], 'exploring by script runs on a fork')
  })

  it('fetches an operation key through the whole prove host', async t => {
    const h = harness(t, { origin: app.origin })
    const out = await h.kernel.runExploreScript({
      script: `const r = await kovo.users.anon.fetch('/settings#next-action:${ACTION_A}', { method: 'POST' })
        console.log('STATUS ' + r.status)`,
      timeoutMs: 10_000,
    })
    assert.equal(out.ok, true, JSON.stringify(out))
    assert.ok(out.consoleLines.includes('STATUS 200'), JSON.stringify(out.consoleLines))
    assert.deepEqual(hits, [{ line: 'POST /settings', action: ACTION_A }])
    assert.deepEqual(answeredBy, ['target'])
  })

  it('records two actions of one page as two operations, so neither passes for the control of the other', () => {
    const recordedOp = (id: string, headers: Record<string, string> = {}): string => {
      const wire = unwrapOrThrow(
        resolveProveWire(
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
        ),
        noAnswerError,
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
    it(`is read from unframed multipart parts and raw bytes on the ${lane} lane`, async t => {
      const h = harness(t)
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
        await h.lanes[DOCUMENT_LANE[lane]](key, extra)
        assert.deepEqual(
          hits.map(x => x.line),
          ['POST /graphql'],
        )
      }
      hits.splice(0)
      await assert.rejects(
        h.lanes[DOCUMENT_LANE[lane]](key, { multipartParts: [{ name: 'note', value: DOC }, file] }),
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

it('the run of these cases still refuses what its operator did not allow', checkRunGate)
