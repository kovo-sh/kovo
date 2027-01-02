/**
 * KFIX-2B-MULTIPART-EGRESS-RFC2046: a live `user.fetch(..., { multipart })` upload's fact log carries the broker's own
 * `content-type: multipart/form-data; boundary=...` and the RFC 2046 envelope it framed (`broker-wire-body.ts`
 * `factWireRequestHeaders` + `recordedRequestBody`), so `decodeRequestArgsMeta` decodes the stored write and its `200`
 * folds to a credited `ok` (`served(p, write)`). A binary file part stays a content digest (never raw bytes); a wire
 * with no declared boundary records digests only and fails closed. Pure, in-process, no network.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { encodeMultipartParts } from '../src/server/boundary/transport/broker-helpers.ts'
import {
  asRawCallerHeaders,
  asScrubbedOutboundHeaders,
  sentHeaderFields,
} from '../src/server/core/http/header-planes.ts'
import type { EngineMultipartPart } from '../src/server/engine/engine-contracts.ts'
import {
  brokerBodyFields,
  factWireRequestHeaders,
  recordedRequestBody,
} from '../src/server/boundary/transport/broker-wire-body.ts'
import type { PersonaRoutingAttestation } from '../src/server/boundary/custody/vault-secret-needles.ts'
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
  type ProtocolRequestInput,
} from '../src/server/protocol/operation-ir.ts'
import { decodeRequestArgsMeta } from '../src/server/protocol/operation-args.ts'
import { sentHeadersOf } from '../src/server/boundary/transport/broker-outbound-request-plane.ts'

const ORIGIN = 'http://app-a.test'
const TEXT_PARTS: readonly EngineMultipartPart[] = [
  { name: 'title', value: 'quarterly-report' },
  { name: 'note', filename: 'note.txt', contentType: 'text/plain', value: '<b>kovo-canary-1</b>' },
]
const PNG = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0xff, 0x00])
const BINARY_PART: EngineMultipartPart = {
  name: 'file',
  filename: 'scan.png',
  contentType: 'image/png',
  contentBase64: PNG.toString('base64'),
}
/** The caller's script headers (`prove-http-body.ts` drops any script content type: the broker owns the boundary). */
const CALLER = asRawCallerHeaders({ accept: 'application/json' })

/** What live egress records for one upload: the broker encodes the parts, its outbound headers carry the boundary. */
function recorded(parts: readonly EngineMultipartPart[], wireContentType: 'broker' | 'none') {
  const req = { multipartParts: parts }
  const encoded = encodeMultipartParts(brokerBodyFields(req).multipartParts!)
  const outbound: Record<string, string> = { accept: 'application/json', cookie: '[redacted]' }
  if (wireContentType === 'broker') outbound['content-type'] = encoded.contentType
  const plane = asScrubbedOutboundHeaders<PersonaRoutingAttestation>({
    headers: sentHeadersOf(outbound),
    routingHeaders: {},
    credentialFingerprint: null,
  })
  return {
    encoded,
    headers: factWireRequestHeaders(req, CALLER, plane),
    body: recordedRequestBody(req, sentHeaderFields(plane.headers))!,
  }
}

const asRequest = (r: ReturnType<typeof recorded>): ProtocolRequestInput => ({
  origin: ORIGIN,
  method: 'POST',
  path: '/api/docs',
  headers: r.headers,
  body: r.body,
})
const meta = (r: ProtocolRequestInput) => decodeRequestArgsMeta(r, decodeProtocolRequest(r))

function sealedWrite(r: ProtocolRequestInput): SealedOutcome {
  const g = buildEvidenceFactGraph({
    exchanges: [
      {
        origin: ORIGIN,
        exchangeId: 'up-1',
        seq: 1,
        method: 'POST',
        pathAndQuery: r.path,
        requestHeaders: r.headers,
        requestBody: r.body as string,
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

test('a text multipart upload records the broker wire: its content-type and its exact RFC 2046 envelope', () => {
  const r = recorded(TEXT_PARTS, 'broker')
  assert.match(r.encoded.contentType, /^multipart\/form-data; boundary=/)
  assert.equal(r.headers['content-type'], r.encoded.contentType)
  assert.equal(r.headers.accept, 'application/json')
  assert.equal(r.headers.cookie, undefined, 'broker-injected credentials stay off the fact')
  assert.equal(typeof r.encoded.body, 'string')
  assert.equal(
    r.body,
    r.encoded.body,
    'the recorded envelope is byte-identical to the broker wire body',
  )
})

test('the recorded upload decodes its args and its 200 stored write folds to a credited ok', () => {
  const r = asRequest(recorded(TEXT_PARTS, 'broker'))
  const m = meta(r)
  assert.equal(m.decodeSucceeded, true)
  assert.equal(m.args.title, 'quarterly-report')
  const o = sealedWrite(r)
  assert.equal(o.kind, 'ok')
  assert.equal(outcomeAdmits(o, 'ok', 'credit'), true, 'served(p, write) admits the upload')
})

test('a binary file part is recorded as its content digest only, never its raw bytes', () => {
  const r = recorded([...TEXT_PARTS, BINARY_PART], 'broker')
  const boundary = r.encoded.contentType.split('boundary=')[1]!
  assert.ok(r.body.startsWith(`--${boundary}\r\n`))
  assert.ok(r.body.endsWith(`--${boundary}--\r\n`))
  assert.ok(r.body.includes('quarterly-report'))
  assert.ok(!r.body.includes(PNG.toString('latin1')), 'raw upload bytes never reach the fact log')
  assert.ok(!r.body.includes(PNG.toString('utf8')), 'raw upload bytes never reach the fact log')
})

test('fail closed: a wire with no declared boundary records digests only and never credits ok', () => {
  const rec = recorded(TEXT_PARTS, 'none')
  assert.equal(rec.headers['content-type'], undefined)
  assert.ok(
    !rec.body.includes('quarterly-report'),
    'no envelope is invented without the wire boundary',
  )
  const r = asRequest(rec)
  assert.equal(meta(r).decodeSucceeded, false)
  assert.equal(outcomeAdmits(sealedWrite(r), 'ok', 'credit'), false)
})
