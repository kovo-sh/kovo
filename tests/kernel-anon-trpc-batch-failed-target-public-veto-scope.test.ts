// @kernel
/**
 * Proof (QA bug-hunt 7243fdf82, recall-992d87b2df): the c60-0a80a4e2f2 batch-failure veto term
 * (`servedBesideBatchFailure`) mints one exchange-wide public veto, and its links read every call's input. An
 * anonymous tRPC / JSON-RPC batch `[record.get(42) -> BAD_REQUEST | INTERNAL_SERVER_ERROR, notice.list -> served]`
 * therefore vetoed a member's read of record 42: the FAILED call's own input carried `42`, and the
 * `objectIds.includes(target)` short-circuit fired before the member-scoped operation overlap. A failed call's input
 * is no public sighting: the veto links now read the batch as if the failed calls' inputs were never sent (the reply,
 * every error record, the path and the headers stay link sources). A refusal sibling (`servedBesideRefusal`) reads the
 * same way. Kept vetoes (noisy TP twins): a served member naming the target, an error echoing it, the same procedure
 * served anonymously, and any inexact (non-canonical JSON) request.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import { hasPublicAccessVeto } from '../src/server/kernel/fact-graph/predicates.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'

const ORIGIN = 'http://127.0.0.1:4000'
const JSON_CT = { 'content-type': 'application/json' }
const PRIVATE = '{"id":42,"title":"tenant-a private record"}'
const NOTICES = '[{"id":"nt-1","title":"maintenance window"}]'
const trpcErr = (code: string, http: number, path: string, extra = ''): string =>
  `{"error":{"message":"no${extra}","code":-32600,"data":{"code":"${code}","httpStatus":${http},"path":"${path}"}}}`
const q = (v: unknown): string => encodeURIComponent(JSON.stringify(v))

const ex = (
  id: string,
  seq: number,
  over: Partial<RawFactExchangeInput>,
): RawFactExchangeInput => ({
  exchangeId: id,
  seq,
  origin: ORIGIN,
  method: 'GET',
  pathAndQuery: '/',
  requestHeaders: JSON_CT,
  status: 200,
  responseHeaders: JSON_CT,
  actorPersona: null,
  ...over,
})
const member = { ...JSON_CT, authorization: 'Bearer member-b' }
const trpcProbe = ex('prb', 1, {
  pathAndQuery: `/api/trpc/record.get?batch=1&input=${q({ 0: { id: 42 } })}`,
  requestHeaders: member,
  actorPersona: 'member-b',
  tenant: 'tenant-b',
  responseBody: `[{"result":{"data":${PRIVATE}}}]`,
})
const BATCH_PATH = '/api/trpc/record.get,notice.list?batch=1&input='
const anonGet = (body: string, input: unknown = { 0: { id: 42 }, 1: {} }) =>
  ex('anon', 2, { pathAndQuery: `${BATCH_PATH}${q(input)}`, responseBody: body })
const vetoed = (raws: readonly RawFactExchangeInput[], target = '42'): boolean =>
  !hasPublicAccessVeto(buildEvidenceFactGraph({ exchanges: raws, mintedCanaries: [] }), {
    probeExchangeId: 'prb',
    targetObjectId: target,
  }).ok
const served = `{"result":{"data":${NOTICES}}}`

const FAILURES = [
  ['BAD_REQUEST', 400],
  ['INTERNAL_SERVER_ERROR', 500],
  ['FORBIDDEN', 403],
] as const

describe('anonymous tRPC batch: a failed target call beside a served public sibling is no sighting', () => {
  for (const [code, http] of FAILURES) {
    test(`GET ${code}: the failed record.get(42) input no longer vetoes the member read of 42`, () => {
      const anon = anonGet(`[${trpcErr(code, http, 'record.get')},${served}]`)
      const g = buildEvidenceFactGraph({ exchanges: [trpcProbe, anon], mintedCanaries: [] })
      assert.deepEqual(
        g.publicVetoes.map(v => v.exchangeId),
        ['anon'],
      )
      assert.equal(g.publicVetoes[0]!.objectIds.includes('42'), false)
      assert.equal(vetoed([trpcProbe, anon]), false)
    })
    test(`POST ${code}: the failed body input no longer vetoes`, () => {
      const anon = ex('anon', 2, {
        method: 'POST',
        pathAndQuery: '/api/trpc/record.get,notice.list?batch=1',
        requestBody: JSON.stringify({ 0: { id: 42 }, 1: {} }),
        responseBody: `[${trpcErr(code, http, 'record.get')},${served}]`,
      })
      assert.equal(vetoed([trpcProbe, anon]), false)
    })
  }
  test('noisy TP twin: the served member is the target read (the failure is the sibling) -> veto kept', () => {
    const anon = anonGet(
      `[{"result":{"data":${PRIVATE}}},${trpcErr('BAD_REQUEST', 400, 'notice.list')}]`,
    )
    assert.equal(vetoed([trpcProbe, anon]), true)
  })
  test('noisy TP twin: a served sibling result names the target -> veto kept', () => {
    const anon = anonGet(
      `[${trpcErr('BAD_REQUEST', 400, 'record.get')},{"result":{"data":[{"id":42,"title":"x"}]}}]`,
    )
    assert.equal(vetoed([trpcProbe, anon]), true)
  })
  test('noisy TP twin: the error record echoes the target -> veto kept (over-approximate)', () => {
    const anon = anonGet(`[${trpcErr('BAD_REQUEST', 400, 'record.get', ' 42')},${served}]`)
    assert.equal(vetoed([trpcProbe, anon]), true)
  })
  test('noisy TP twin: the same procedure served anonymously for another id -> veto kept', () => {
    const anon = ex('anon', 2, {
      pathAndQuery: `/api/trpc/record.get,record.get?batch=1&input=${q({ 0: { id: 42 }, 1: { id: 7 } })}`,
      responseBody: `[${trpcErr('BAD_REQUEST', 400, 'record.get')},{"result":{"data":{"id":7,"title":"public"}}}]`,
    })
    assert.equal(vetoed([trpcProbe, anon]), true)
  })
  test('fail closed: a non-canonical (re-serialization-lossy) input keeps every link', () => {
    const raw = '{"0": {"id":42},"1":{}}'
    const anon = ex('anon', 2, {
      pathAndQuery: `${BATCH_PATH}${encodeURIComponent(raw)}`,
      responseBody: `[${trpcErr('BAD_REQUEST', 400, 'record.get')},${served}]`,
    })
    assert.equal(vetoed([trpcProbe, anon]), true)
  })
  test('fail closed: a reply whose item count differs from the procedure list keeps every link', () => {
    const anon = anonGet(`[${trpcErr('BAD_REQUEST', 400, 'record.get')},${served},${served}]`)
    assert.equal(vetoed([trpcProbe, anon]), true)
  })
  test('fail closed: a non-canonical query spelling or a repeated input member keeps every link', () => {
    const body = `[${trpcErr('BAD_REQUEST', 400, 'record.get')},${served}]`
    const input = JSON.stringify({ 0: { id: 42 }, 1: {} })
    const loose = ex('anon', 2, { pathAndQuery: `${BATCH_PATH}${input}`, responseBody: body })
    assert.equal(vetoed([trpcProbe, loose]), true)
    const twice = ex('anon', 2, {
      pathAndQuery: `${BATCH_PATH}${q({ 1: {} })}&input=${encodeURIComponent(input)}`,
      responseBody: body,
    })
    assert.equal(vetoed([trpcProbe, twice]), true)
  })
})

const rpcProbe = ex('prb', 1, {
  method: 'POST',
  pathAndQuery: '/rpc',
  requestHeaders: member,
  actorPersona: 'member-b',
  tenant: 'tenant-b',
  requestBody: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'record.get', params: { id: 42 } }),
  responseBody: `{"jsonrpc":"2.0","id":1,"result":${PRIVATE}}`,
})
const rpcAnon = (reply: string) =>
  ex('anon', 2, {
    method: 'POST',
    pathAndQuery: '/rpc',
    requestBody: JSON.stringify([
      { jsonrpc: '2.0', id: 1, method: 'record.get', params: { id: 42 } },
      { jsonrpc: '2.0', id: 2, method: 'notice.list', params: {} },
    ]),
    responseBody: reply,
  })
const rpcServed = `{"jsonrpc":"2.0","id":2,"result":${NOTICES}}`

describe('anonymous JSON-RPC batch: a failed target call beside a served sibling is no sighting', () => {
  for (const code of [-32603, -32602]) {
    test(`${code}: the errored record.get(42) params no longer veto`, () => {
      const anon = rpcAnon(
        `[{"jsonrpc":"2.0","id":1,"error":{"code":${code},"message":"no"}},${rpcServed}]`,
      )
      assert.equal(vetoed([rpcProbe, anon]), false)
    })
  }
  test('noisy TP twin: the served call is the target read -> veto kept', () => {
    const anon = rpcAnon(
      `[{"jsonrpc":"2.0","id":1,"result":${PRIVATE}},{"jsonrpc":"2.0","id":2,"error":{"code":-32603,"message":"no"}}]`,
    )
    assert.equal(vetoed([rpcProbe, anon]), true)
  })
})
