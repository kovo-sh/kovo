// @kernel
/**
 * Post-merge P0 kernel-r305-recall-f31f-b-js-a4d65707ff73-p0-46f685011e: the call-scoped JSON-RPC batch public-veto
 * scope-out must be at least as broad as the builder's veto link reading (`publicVetoObjectIds`), which reads every
 * text raw AND through `canonicalizeReflectionText`, plus the path/query and link-bearing response headers. A served
 * anon sibling disclosing the target id or the owner canary split by zero-width format characters (or percent /
 * `\u` / entity encoded) is a veto link, so it must never scope the veto out.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import { hasPublicAccessVeto } from '../src/server/kernel/fact-graph/predicates.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { jsonRpcBatchVetoScopedOut } from '../src/server/kernel/fact-graph/jsonrpc-batch-veto-scope.ts'

const JSON_CT = { 'content-type': 'application/json' }
const ORIGIN = 'http://127.0.0.1:4000'
const TARGET = 'r-1001'
const CANARY = 'kovo_tc_5d1e8a3f7b9c2e4a6f0d8b1c3e5a7f9d'
const ZW = '​'
const RECORD = { id: TARGET, body: CANARY }
const NOTICE = { notice: 'maintenance on sunday' }
const FORBIDDEN = { code: -32001, message: 'Forbidden' }

type Item = Record<string, unknown>
const call = (id: number, method: string, params: unknown): Item => ({
  jsonrpc: '2.0',
  id,
  method,
  params,
})
const ok = (id: number, result: unknown): Item => ({ jsonrpc: '2.0', id, result })
const err = (id: number, error: unknown): Item => ({ jsonrpc: '2.0', id, error })
const READ_BATCH = [call(1, 'record.get', { id: TARGET }), call(2, 'notice.list', {})]

const exchange = (
  exchangeId: string,
  seq: number,
  persona: string | null,
  reply: unknown,
  extra: Partial<RawFactExchangeInput> = {},
): RawFactExchangeInput => ({
  exchangeId,
  seq,
  origin: ORIGIN,
  method: 'POST',
  pathAndQuery: '/rpc',
  requestHeaders: persona === null ? JSON_CT : { ...JSON_CT, authorization: `Bearer ${persona}` },
  requestBody: JSON.stringify(READ_BATCH),
  status: 200,
  responseHeaders: JSON_CT,
  responseBody: JSON.stringify(reply),
  actorPersona: persona,
  ...extra,
})

function graphOf(anonReply: unknown, anonExtra: Partial<RawFactExchangeInput> = {}) {
  const served = [ok(1, RECORD), ok(2, NOTICE)]
  return buildEvidenceFactGraph({
    exchanges: [
      exchange('owner', 1, 'owner-a', served),
      exchange('probe', 2, 'member-b', served),
      exchange('anon', 3, null, anonReply, anonExtra),
    ],
    mintedCanaries: [{ value: CANARY, tenant: 'tenant-a', persona: 'owner-a', objectId: TARGET }],
  })
}
type Graph = ReturnType<typeof graphOf>
const vetoed = (g: Graph): boolean =>
  !hasPublicAccessVeto(g, { probeExchangeId: 'probe', targetObjectId: TARGET }).ok
function scopedOut(g: Graph): boolean {
  const anon = g.exchangesById.get('anon'),
    probe = g.exchangesById.get('probe')
  assert.ok(anon && probe)
  return jsonRpcBatchVetoScopedOut(anon, probe, TARGET, g.mintedCanaries)
}
const split = (s: string): string => [...s].join(ZW)

describe('JSON-RPC batch veto scope-out reads texts as the builder veto link reading does', () => {
  test('noisy TP twin: a plain unrelated served sibling beside the typed refusal is still scoped out', () => {
    const g = graphOf([err(1, FORBIDDEN), ok(2, NOTICE)])
    assert.equal(scopedOut(g), true)
    assert.equal(vetoed(g), false)
  })

  test('a sibling disclosing the target or canary split by zero-width characters keeps the veto', () => {
    for (const sibling of [
      { notice: `see ${split(CANARY)}` },
      { notice: `ref ${TARGET.slice(0, 2)}${ZW}${TARGET.slice(2)}` },
      { items: [{ ref: split(TARGET) }] },
      { [split(TARGET)]: true },
      { notice: `see ${CANARY.slice(0, 8)}%E2%80%8B${CANARY.slice(8)}` },
      { notice: `ref ${TARGET.slice(0, 2)}&#8203;${TARGET.slice(2)}` },
    ]) {
      const g = graphOf([err(1, FORBIDDEN), ok(2, sibling)])
      assert.equal(scopedOut(g), false, JSON.stringify(sibling))
      assert.equal(vetoed(g), true, JSON.stringify(sibling))
    }
  })

  test('an error record carrying the canary split by zero-width characters keeps the veto', () => {
    const g = graphOf([err(1, { ...FORBIDDEN, data: { body: split(CANARY) } }), ok(2, NOTICE)])
    assert.equal(scopedOut(g), false)
    assert.equal(vetoed(g), true)
  })

  test('an exchange-level link source naming the target keeps the veto', () => {
    const reply = [err(1, FORBIDDEN), ok(2, NOTICE)]
    for (const extra of [
      { pathAndQuery: `/rpc?record=${TARGET}` },
      { pathAndQuery: `/rpc?record=${encodeURIComponent(split(TARGET))}` },
      { responseHeaders: { ...JSON_CT, location: `/records/${TARGET}` } },
      { responseHeaders: { ...JSON_CT, link: `</records/${split(TARGET)}>; rel="related"` } },
      {
        responseHeaders: {
          ...JSON_CT,
          'content-disposition': `attachment; filename="${CANARY}.json"`,
        },
      },
    ] satisfies Partial<RawFactExchangeInput>[]) {
      const g = graphOf(reply, extra)
      assert.equal(scopedOut(g), false, JSON.stringify(extra))
      assert.equal(vetoed(g), true, JSON.stringify(extra))
    }
  })

  test('a sibling whose token decodes past the whole-text reading keeps the veto (no canonical fixpoint)', () => {
    for (const notice of [
      'promo 50%zz see r%2D1001',
      'see &#37;72-1001',
      'x/&#92;u0072-1001',
      `promo 50%zz see ${CANARY.replaceAll('_', '%5F')}`,
    ]) {
      const g = graphOf([err(1, FORBIDDEN), ok(2, { notice })])
      assert.equal(scopedOut(g), false, notice)
      assert.equal(vetoed(g), true, notice)
    }
    const g = graphOf([err(1, FORBIDDEN), ok(2, NOTICE)], { pathAndQuery: '/rpc?x=%zz&y=r%2D1001' })
    assert.equal(scopedOut(g), false)
    assert.equal(vetoed(g), true)
  })

  test('noisy TP twin: a fixpoint sibling carrying a `+` timestamp is still scoped out', () => {
    const g = graphOf([err(1, FORBIDDEN), ok(2, { notice: 'up at 2026-01-01T00:00:00+00:00' })])
    assert.equal(scopedOut(g), true)
    assert.equal(vetoed(g), false)
  })
})
