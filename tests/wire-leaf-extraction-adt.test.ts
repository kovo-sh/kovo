// @kernel
/** The wire-leaf extraction union: one arm per (read / opaque) x (whole / cut), and one numeral spelling. */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { evaluateTenancyCanary } from '../src/server/kernel/index.ts'
import { responseLeaves } from '../src/server/kernel/support/response-leaves.ts'
import {
  extractWireLeafSet,
  MAX_WIRE_BODY_CHARS,
  wholeWireLeaves,
} from '../src/server/kernel/wire-leaves.ts'
import { corpusTenancyInput, type PinnedCorpusCase } from './helpers/ep-corpus-tenancy-input.ts'

const JSON_CT = 'application/json'

test('each arm fixes its own truncated / bodyFormat pair; only a complete set has whole leaves', () => {
  const rows = [
    [{ body: '{"id":"a"}', contentType: JSON_CT }, 'complete', 'json', 1],
    [{ body: null }, 'complete', 'none', 0],
    [{ body: 'plain words only' }, 'opaque', 'opaque', null],
    [{ body: '{"id":"a","id":"b"}', contentType: JSON_CT }, 'cut', 'json', null],
    [{ body: '{"id":"a', contentType: JSON_CT }, 'opaque_cut', 'opaque', null],
    [{ body: 'x'.repeat(MAX_WIRE_BODY_CHARS + 1) }, 'opaque_cut', 'opaque', null],
  ] as const
  for (const [input, kind, bodyFormat, whole] of rows) {
    const set = extractWireLeafSet(input)
    assert.deepEqual([set.kind, set.bodyFormat], [kind, bodyFormat])
    assert.equal(set.truncated, kind === 'cut' || kind === 'opaque_cut')
    assert.equal(wholeWireLeaves(set)?.length ?? null, whole)
  }
})

test('a number leaf keeps the double spelling JSON.parse gives it', () => {
  for (const raw of ['0', '-0', '1.0', '1e21', '1e-7', '9007199254740993', '0.1']) {
    const { leaves } = extractWireLeafSet({ body: `{"n":${raw}}`, contentType: JSON_CT })
    assert.deepEqual(
      leaves.map(l => [l.kind, l.value]),
      [['number', String(JSON.parse(raw))]],
    )
  }
})

const CANARY = 'kovo_tc_8d2f4a6c1e3b5d7f9a0c2e4b6d8f1a3c'
/**
 * A whole PDF export (non-UTF-8 bytes): the canary sits in a kerned `TJ` run of a `/FlateDecode` stream with a direct
 * length, beside producer metadata, a binary comment and a page-footer stream whose length is an indirect reference.
 */
const PDF_BASE64 = [
  'JVBERi0xLjcKJeLjz9MKMSAwIG9iago8PCAvUHJvZHVjZXIgKFJlcG9ydCBXcml0ZXIgNC4yKSAvQ3JlYXRpb25EYXRlIChE',
  'OjIwMjYwMzEyMDkwNTAxWikgPj4KZW5kb2JqCjIgMCBvYmoKPDwgL0xlbmd0aCAzIDAgUiA+PgpzdHJlYW0KQlQgL0YxIDkg',
  'VGYgNDAgNDAgVGQgKFBhZ2UgMSBvZiAxKSBUaiAwIC0xMiBUZCAoVG90YWwgOTAwNzE5OTI1NDc0MDk5My4xMCkgVGogRVQK',
  'ZW5kc3RyZWFtCmVuZG9iagozIDAgb2JqCjgwCmVuZG9iago0IDAgb2JqCjw8IC9GaWx0ZXIgL0ZsYXRlRGVjb2RlIC9MZW5n',
  'dGggMTA3ID4+CnN0cmVhbQp4nBXJsQqDMBAG4Ff5x2SQXmI0uhYU7HybiMTLZagUQaTPX/ut35PxGB16cEEgRCJwhpku/eBU',
  'aYRSVAt+g1C58M/Z7Mf3WC9Zu+xLSK3YuzyM03prcix9IvEatjZ3xaVa7AJ+YeAfAhgdDAplbmRzdHJlYW0KZW5kb2JqCnhy',
  'ZWYKMCAxCjAwMDAwMDAwMDAgNjU1MzUgZiAKdHJhaWxlcgo8PCAvU2l6ZSA1ID4+CnN0YXJ0eHJlZgowCiUlRU9GCg==',
].join('')
const PDF_TEXT = Buffer.from(PDF_BASE64, 'base64').toString('utf8')

/**
 * The confirming twin of corpus pins `r305-tsafd1-pdf-export-{cut-custody,missing-eof}-fp`. It is pinned here, not in
 * `tests/parity/corpus/`: its body has no lossless text reading, so a run-wide third-tenant hop keeps the grant veto.
 */
const pdfExportCase = (truncated: boolean): PinnedCorpusCase => {
  const json = { 'content-type': 'application/json' }
  const exported = { method: 'GET', pathAndQuery: '/api/items/rec5c0a7e/export' }
  const persona = (handle: string, role: string, tenant: string, headerValue: string) => ({
    handle,
    role,
    tenant,
    headerName: 'authorization',
    headerValue,
  })
  return {
    id: 'tsafd1-pdf-export-noisy',
    side: truncated ? 'fp' : 'tp',
    expected: { confirmed: !truncated },
    tenancyPin: {
      mode: 'read',
      anchor: 'setup',
      anon: ['anon'],
      responseBinary: { prb: { bodyBase64: PDF_BASE64, truncated } },
      identities: { owner_a: ['owner_a'], member_b: ['member_b'] },
    },
    personas: [
      persona('owner_a', 'owner', 'tenant-a', 'Bearer parity-pgt2-owner-a'),
      persona('member_b', 'member', 'tenant-b', 'Bearer parity-pgt2-member-b'),
    ],
    exchanges: [
      {
        id: 'setup',
        arm: 'setup',
        method: 'POST',
        pathAndQuery: '/api/items',
        persona: 'owner_a',
        status: 201,
        responseHeaders: json,
        body: JSON.stringify({ id: 'rec5c0a7e', title: CANARY }),
        requestJson: { title: CANARY },
      },
      {
        ...exported,
        id: 'prb',
        arm: 'probe',
        persona: 'member_b',
        status: 200,
        responseHeaders: { 'content-type': 'application/pdf' },
        body: PDF_TEXT,
      },
      {
        ...exported,
        id: 'anon',
        arm: 'control',
        persona: null,
        status: 401,
        responseHeaders: json,
        body: '{"error":"unauthorized"}',
      },
    ],
  }
}

test('compressed PDF bytes are an opaque wire body; only their whole custody projects the canary', () => {
  assert.ok(PDF_TEXT.includes('\uFFFD') && !PDF_TEXT.includes(CANARY))
  const set = extractWireLeafSet({ body: PDF_TEXT, contentType: 'application/pdf' })
  assert.deepEqual([set.kind, set.bodyFormat, set.leaves], ['opaque', 'opaque', []])
  assert.equal(wholeWireLeaves(set), null)
  const read = (truncated: boolean) =>
    responseLeaves(
      { body: PDF_TEXT, json: undefined, binary: { bodyBase64: PDF_BASE64, truncated } },
      'exact',
    )
  const whole = read(false)
  assert.ok(whole.kind === 'markup' && [...whole.leaves.values()].some(v => v.includes(CANARY)))
  assert.deepEqual(read(true), { kind: 'truncated' })
})

test('a noisy whole PDF export served across tenants confirms; the same bytes as a cut prefix never do', () => {
  const whole = evaluateTenancyCanary(corpusTenancyInput(pdfExportCase(false)))
  assert.equal(whole.confirmed, true, whole.reason)
  const cut = evaluateTenancyCanary(corpusTenancyInput(pdfExportCase(true)))
  assert.deepEqual([cut.confirmed, cut.rejectedBy], [false, 'canary_only_in_error_envelope'])
})
