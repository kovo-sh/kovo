/**
 * KFIX-2B: a REST `multipart/form-data` body decodes its argument metadata (`decodeSucceeded`) fail-closed. A framed upload
 * (header-declared boundary, within the parse bound, >= 1 part, every part named, no repeated or query-shadowing name)
 * decodes, so the sealed view reads its operation and a `200` upload folds to a credited `ok` (`served(p, write)`); every
 * ambiguous or unframed envelope stays `decodeSucceeded: false` and the sealed fold stays `unsealed`, never a guessed `ok`.
 * Pure, in-process, no network.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import {
  foldSealedOutcome,
  outcomeAdmits,
  projectFactEvidence,
  type SealedOutcome,
} from '../src/server/kernel/support/typed-outcome.ts'
import {
  decodeProtocolRequest,
  MAX_JSON_PARSE_CHARS,
  type ProtocolRequestInput,
} from '../src/server/protocol/operation-ir.ts'
import { decodeRequestArgsMeta } from '../src/server/protocol/operation-args.ts'

const ORIGIN = 'http://app.test'
const B = 'kfix2bBoundary'
const CT = `multipart/form-data; boundary=${B}`
type Part = { readonly name?: string; readonly filename?: string; readonly body: string }
const disposition = (p: Part): string =>
  [
    'form-data',
    ...(p.name === undefined ? [] : [`name="${p.name}"`]),
    ...(p.filename === undefined ? [] : [`filename="${p.filename}"`]),
  ].join('; ')
const envelope = (parts: readonly Part[]): string =>
  `${parts
    .map(
      p =>
        `--${B}\r\nContent-Disposition: ${disposition(p)}\r\n` +
        `${p.filename === undefined ? '' : 'Content-Type: application/octet-stream\r\n'}\r\n${p.body}\r\n`,
    )
    .join('')}--${B}--\r\n`
const UPLOAD: readonly Part[] = [
  { name: 'title', body: 'quarterly-report' },
  { name: 'file', filename: 'report.bin', body: 'opaque-file-bytes' },
]
const req = (body: string, path = '/api/docs', contentType = CT): ProtocolRequestInput => ({
  origin: ORIGIN,
  method: 'POST',
  path,
  headers: { 'content-type': contentType, cookie: 'sid=member' },
  body,
})
const meta = (r: ProtocolRequestInput) => decodeRequestArgsMeta(r, decodeProtocolRequest(r))

function sealedUpload(r: ProtocolRequestInput): SealedOutcome {
  const g = buildEvidenceFactGraph({
    exchanges: [
      {
        origin: ORIGIN,
        exchangeId: 'up-1',
        seq: 1,
        method: r.method ?? 'POST',
        pathAndQuery: r.path,
        requestHeaders: r.headers,
        ...(typeof r.body === 'string' ? { requestBody: r.body } : {}),
        status: 200,
        responseHeaders: { 'content-type': 'application/json' },
        responseBody: JSON.stringify({ id: 'doc_7d4a1e9c', title: 'quarterly-report' }),
      },
    ],
  })
  const p = projectFactEvidence(g.exchanges, sealLiveEvidenceView)
  assert.ok(p)
  const a = p.arm(g.exchanges[0]!)
  assert.ok(a)
  return foldSealedOutcome(p.view, a.ref)
}

test('a framed multipart upload decodes its args and its 200 write folds to a credited ok', () => {
  const r = req(envelope(UPLOAD))
  const m = meta(r)
  assert.equal(decodeProtocolRequest(r).transport, 'rest')
  assert.equal(m.decodeSucceeded, true)
  assert.equal(m.args.title, 'quarterly-report')
  const o = sealedUpload(r)
  assert.equal(o.kind, 'ok')
  assert.equal(outcomeAdmits(o, 'ok', 'credit'), true, 'served(p, write) admits the upload')
})

test('an unframed or ambiguous multipart body fails closed and its 200 never credits ok', () => {
  const cases: ReadonlyArray<readonly [string, ProtocolRequestInput]> = [
    ['no header boundary', req(envelope(UPLOAD), '/api/docs', 'multipart/form-data')],
    ['no parts', req(`--${B}--\r\n`)],
    ['repeated part name', req(envelope([...UPLOAD, { name: 'title', body: 'other' }]))],
    ['part name shadowing a query arg', req(envelope(UPLOAD), '/api/docs?title=draft')],
    ['nameless part', req(envelope([...UPLOAD, { body: 'unnamed' }]))],
    [
      'body over the parse bound',
      req(envelope([...UPLOAD, { name: 'pad', body: 'x'.repeat(MAX_JSON_PARSE_CHARS) }])),
    ],
    ['missing close delimiter', req(envelope(UPLOAD).replace(`--${B}--\r\n`, ''))],
  ]
  for (const [label, r] of cases) {
    assert.equal(meta(r).decodeSucceeded, false, label)
    const o = sealedUpload(r)
    assert.equal(outcomeAdmits(o, 'ok', 'credit'), false, `${label}: never a credited ok`)
  }
})
