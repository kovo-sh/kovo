// @kernel
/**
 * recall-f31f77a32d (B): an anonymous JSON-RPC batch `[record.get(target) -> typed -32001, notice.list() -> result]`
 * was read as a public sighting of the target (its exchange-wide object ids hold the REFUSED call's params, and one
 * member served). Correlated call by call (`id`), the served member is an unrelated call, so the public veto is scoped
 * out. Every ambiguity keeps the veto: a repeated / missing / extra / uncorrelated id, a served target call, an untyped
 * error, a sibling (or an error record) naming the target object or an owner canary, a probe that cannot be paired, or a
 * sealed reading that disagrees with the wire. The commit reading (QA-CF0E-A, Leak 6) is untouched: the batch's served
 * sibling may have committed (a JSON-RPC call is never a read), so it is never credited as a refusal.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  buildEvidenceFactGraph,
  mutationMayHaveCommitted,
} from '../src/server/kernel/fact-graph/builder.ts'
import {
  hasPublicAccessVeto,
  servedBesideRefusal,
} from '../src/server/kernel/fact-graph/predicates.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { exchangeRefusal } from '../src/server/kernel/support/canonical-refusal.ts'
import { jsonRpcBatchVetoScopedOut } from '../src/server/kernel/fact-graph/jsonrpc-batch-veto-scope.ts'
import { correlateJsonRpcBatch } from '../src/server/protocol/codecs/jsonrpc-reply-ids.ts'

const JSON_CT = { 'content-type': 'application/json' }
const ORIGIN = 'http://127.0.0.1:4000'
const TARGET = 'r-1001'
const CANARY = 'kovo_tc_5d1e8a3f7b9c2e4a6f0d8b1c3e5a7f9d'
const RECORD = { id: TARGET, body: CANARY }
const NOTICE = { notice: 'maintenance on sunday' }
const FORBIDDEN = { code: -32001, message: 'Forbidden' }

type Item = Record<string, unknown>
const call = (id: unknown, method: string, params: unknown): Item => ({
  jsonrpc: '2.0',
  id,
  method,
  params,
})
const ok = (id: unknown, result: unknown): Item => ({ jsonrpc: '2.0', id, result })
const err = (id: unknown, error: unknown): Item => ({ jsonrpc: '2.0', id, error })
const READ_BATCH = [call(1, 'record.get', { id: TARGET }), call(2, 'notice.list', {})]

const exchange = (
  exchangeId: string,
  seq: number,
  persona: string | null,
  request: unknown,
  reply: unknown,
  extra: Partial<RawFactExchangeInput> = {},
): RawFactExchangeInput => ({
  exchangeId,
  seq,
  origin: ORIGIN,
  method: 'POST',
  pathAndQuery: '/rpc',
  requestHeaders: persona === null ? JSON_CT : { ...JSON_CT, authorization: `Bearer ${persona}` },
  requestBody: JSON.stringify(request),
  status: 200,
  responseHeaders: JSON_CT,
  responseBody: JSON.stringify(reply),
  actorPersona: persona,
  ...extra,
})

/** owner (entitled) -> attacker probe (served the record) -> anonymous control batch. */
function graphOf(
  anonRequest: unknown,
  anonReply: unknown,
  opts: { probeReply?: unknown; anonExtra?: Partial<RawFactExchangeInput> } = {},
) {
  const served = [ok(1, RECORD), ok(2, NOTICE)]
  return buildEvidenceFactGraph({
    exchanges: [
      exchange('owner', 1, 'owner-a', READ_BATCH, served),
      exchange('probe', 2, 'member-b', READ_BATCH, opts.probeReply ?? served),
      exchange('anon', 3, null, anonRequest, anonReply, opts.anonExtra),
    ],
    mintedCanaries: [{ value: CANARY, tenant: 'tenant-a', persona: 'owner-a', objectId: TARGET }],
  })
}
type Graph = ReturnType<typeof graphOf>
const vetoed = (g: Graph, targetObjectId: string | null = TARGET): boolean =>
  !hasPublicAccessVeto(g, { probeExchangeId: 'probe', targetObjectId }).ok
const factOf = (g: Graph, id: string) => {
  const f = g.exchangesById.get(id)
  assert.ok(f)
  return f
}
const scopedOut = (g: Graph, target = TARGET): boolean =>
  jsonRpcBatchVetoScopedOut(factOf(g, 'anon'), factOf(g, 'probe'), target, g.mintedCanaries)
/** Fail closed: the call-scoped reading never scopes the anon batch out, and any veto fact it left still vetoes. */
function keepsVeto(g: Graph, label: string): void {
  assert.equal(scopedOut(g), false, label)
  if (g.publicVetoes.some(v => v.exchangeId === 'anon')) assert.equal(vetoed(g), true, label)
}

describe('recall-f31f77a32d (B): call-scoped public veto of a correlated JSON-RPC batch', () => {
  test('a typed refusal of the target beside an unrelated served sibling is no public sighting', () => {
    const g = graphOf(READ_BATCH, [err(1, FORBIDDEN), ok(2, NOTICE)])
    // The exchange-wide veto fact is still recorded; only the call-scoped reading scopes it out.
    assert.deepEqual(
      g.publicVetoes.map(v => v.exchangeId),
      ['anon'],
    )
    assert.equal(scopedOut(g), true)
    assert.equal(vetoed(g), false)
    // Reply order never matters: correlation is by id.
    assert.equal(vetoed(graphOf(READ_BATCH, [ok(2, NOTICE), err(1, FORBIDDEN)])), false)
    // A typed not-found refusal of the target also serves nothing.
    assert.equal(
      vetoed(graphOf(READ_BATCH, [err(1, { code: -32004, message: 'Not found' }), ok(2, NOTICE)])),
      false,
    )
  })

  test('a bare JSON-RPC server code is no typed refusal (implementation-defined, no table-code message)', () => {
    for (const error of [
      { code: -32004, message: 'gone' },
      { code: -32003, message: 'transaction rejected' },
      { code: -32001 },
      { code: -32003, message: 'Not found' },
      { code: -32000, message: 'Forbidden' },
    ])
      keepsVeto(graphOf(READ_BATCH, [err(1, error), ok(2, NOTICE)]), JSON.stringify(error))
  })

  test('a sibling naming the owner canary or the target object still vetoes', () => {
    for (const sibling of [
      { notice: `see ${CANARY.toUpperCase()}` },
      { items: [{ ref: TARGET }] },
      { [TARGET]: true },
    ])
      assert.equal(vetoed(graphOf(READ_BATCH, [err(1, FORBIDDEN), ok(2, sibling)])), true)
    // The sibling's own params naming the target (another operation on the same object) still vetoes.
    const req = [call(1, 'record.get', { id: TARGET }), call(2, 'record.export', { id: TARGET })]
    assert.equal(vetoed(graphOf(req, [err(1, FORBIDDEN), ok(2, { ok: true })])), true)
    // An error record carrying the canary (e.g. in `error.data`) still vetoes.
    const leakyError = { ...FORBIDDEN, data: { record: RECORD } }
    assert.equal(vetoed(graphOf(READ_BATCH, [err(1, leakyError), ok(2, NOTICE)])), true)
  })

  test('a repeated, missing, extra or uncorrelated id still vetoes', () => {
    const dupCalls = [call(1, 'record.get', { id: TARGET }), call(1, 'notice.list', {})]
    for (const [req, reply] of [
      [dupCalls, [err(1, FORBIDDEN), ok(1, NOTICE)]],
      [READ_BATCH, [err(1, FORBIDDEN), ok(2, NOTICE), ok(3, NOTICE)]],
      [READ_BATCH, [err(1, FORBIDDEN), ok(3, NOTICE)]],
      [READ_BATCH, [err(1, FORBIDDEN), ok(null, NOTICE)]],
      [
        [call(1, 'record.get', { id: TARGET }), { jsonrpc: '2.0', method: 'notice.list' }],
        [err(1, FORBIDDEN), ok(2, NOTICE)],
      ],
    ] as const)
      keepsVeto(graphOf(req, reply), JSON.stringify([req, reply]))
  })

  test('a served target call, an untyped error or a mixed member still vetoes', () => {
    for (const first of [
      ok(1, { id: TARGET }),
      err(1, { code: -32602, message: 'Invalid params' }),
      { jsonrpc: '2.0', id: 1, error: FORBIDDEN, result: null },
      { jsonrpc: '2.0', id: 1, error: FORBIDDEN, data: { id: TARGET } },
    ])
      keepsVeto(graphOf(READ_BATCH, [first, ok(2, NOTICE)]), JSON.stringify(first))
  })

  test('an unpaired or refused probe, a missing target id or a disagreeing sealed reading still vetoes', () => {
    const anonReply = [err(1, FORBIDDEN), ok(2, NOTICE)]
    // The probe's leaking call cannot be read off a reply that is not paired call by call, so the call-scoped reading
    // declines. recall-992d87b2df: the builder's veto links no longer read the refused call's own params (no sighting),
    // and the probe's served record.get overlaps no anon-served member, so the anon batch vetoes nothing.
    const unpaired = graphOf(READ_BATCH, anonReply, { probeReply: [ok(1, RECORD)] })
    assert.equal(scopedOut(unpaired), false, 'unpaired probe')
    assert.equal(vetoed(unpaired), false, 'unpaired probe: refused target call is no sighting')
    // Clean twin: the probe was refused the target too, so no probe call leaks and nothing is scoped out.
    const g = graphOf(READ_BATCH, anonReply, { probeReply: anonReply })
    keepsVeto(g, 'refused probe')
    assert.equal(vetoed(g), true)
    // No target object: nothing to scope; the exchange-wide overlap reading decides (the shared sibling overlaps).
    assert.equal(scopedOut(graphOf(READ_BATCH, anonReply), ''), false)
    assert.equal(vetoed(graphOf(READ_BATCH, anonReply), null), true)
    // A pre-parsed record that disagrees with the wire text is never the lossless reading.
    const anonExtra = { responseJson: [err(1, FORBIDDEN), ok(2, RECORD)] }
    keepsVeto(graphOf(READ_BATCH, anonReply, { anonExtra }), 'disagreeing pre-parsed record')
    // A cut wire body is never read as a whole batch.
    const cut = { responseBody: JSON.stringify(anonReply).slice(0, -2) }
    keepsVeto(graphOf(READ_BATCH, anonReply, { anonExtra: cut }), 'cut body')
  })

  test('QA-CF0E-A (Leak 6): the served sibling may have committed, so the batch is never a credited refusal', () => {
    const g = graphOf(READ_BATCH, [err(1, FORBIDDEN), ok(2, NOTICE)])
    const anon = g.exchangesById.get('anon')
    assert.ok(anon)
    assert.equal(anon.isReadOperation, false)
    assert.equal(servedBesideRefusal(anon), true)
    assert.equal(mutationMayHaveCommitted(anon), true)
    assert.equal(exchangeRefusal(anon), 'none')
    assert.ok(g.interveningMutations.some(m => m.exchangeId === 'anon'))
  })
})

describe('correlateJsonRpcBatch', () => {
  test('pairs calls with replies by id, in request order', () => {
    const got = correlateJsonRpcBatch(
      JSON.stringify(READ_BATCH),
      JSON.stringify([ok(2, NOTICE), err(1, FORBIDDEN)]),
    )
    assert.deepEqual(
      got?.calls.map(c => [JSON.parse(c.identity), c.reply.kind]),
      [
        [['record.get', [{ id: TARGET }]], 'errored'],
        [['notice.list', [{}]], 'served'],
      ],
    )
  })

  test('fails closed on any shape it cannot pair exactly', () => {
    const req = JSON.stringify(READ_BATCH)
    for (const reply of [
      '[{"jsonrpc":"2.0","id":1,"error":{"code":-32001}},{"jsonrpc":"2.0","id":2,"result":{"a":1,"a":2}}]',
      '[{"jsonrpc":"2.0","id":1,"error":{"code":-32001}},{"jsonrpc":"2.0","id":2,"result":null}]',
      '[{"jsonrpc":"2.0","id":1,"error":{"code":-32001}},{"jsonrpc":"2.0","id":2,"result":{},"x":1}]',
      '[{"jsonrpc":"2.0","id":1,"error":"denied"},{"jsonrpc":"2.0","id":2,"result":{}}]',
      '{"jsonrpc":"2.0","id":1,"error":{"code":-32001}}',
      '[{"jsonrpc":"2.0","id":1,"error":{"code":-32001}}',
    ])
      assert.equal(correlateJsonRpcBatch(req, reply), null, reply)
    assert.equal(
      correlateJsonRpcBatch(JSON.stringify(READ_BATCH[0]), JSON.stringify(err(1, FORBIDDEN))),
      null,
    )
  })
})
