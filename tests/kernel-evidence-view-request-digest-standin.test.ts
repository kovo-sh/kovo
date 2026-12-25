/**
 * @kernel
 * c60-9eb05ce9a4 (<1s, $0): a recorded request body the host only hashed is never read as wire text by the
 * EvidenceView seal or the impact-step binders (follow-up to c60-fb45f55456's `BodyObservation` codec).
 *
 * Before: `seal.ts` attested a digest stand-in as the request's raw body text, decoded the live multipart part list
 * (JSON naming each part, a file part only as its digest) and walked it, so a needle the client sent inside the
 * uploaded file settled `absent` and a veto on presence never fired; `decodedOperation` read the stand-in as args.
 * `impact-step-binding.ts` searched the stand-in text for a created id (`requestMayNameId`: "never named") and bound
 * two requests on their stand-in spellings (`sameImpactTarget`).
 *
 * After: the seal admits such a request as `pre_parsed_lossy` (`observedRequest`), and both binders read the body
 * through `observedCustodyText` (no single reading: binds nothing; may name every id). Every clean twin (the same
 * request with text-only parts) still reads, decodes, walks and binds, so each pin is non-vacuous. Host-recorded raw
 * bytes (NUL bytes) are observed wire and read verbatim; only a digest stand-in, wherever it sits, is unread.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { renderRecordedBody } from '../src/server/core/http/body-observation.ts'
import { recordedRequestBody } from '../src/server/boundary/transport/broker-wire-body.ts'
import { sealOfflineSnapshotForTests } from '../src/server/kernel/evidence-view/seal.ts'
import type { EvidenceView, SealInput } from '../src/server/kernel/evidence-view/types.ts'
import {
  requestMayNameId,
  sameImpactTarget,
  type BindingStep,
} from '../src/server/kernel/invariants/impact-step-binding.ts'
import type { AttestedExchangeRef } from '../src/shared/brands.ts'
import {
  proveWireBodyTranscript,
} from '../src/server/verify/coding-prove/prove-recorded-wire-body.ts'

/** Non-UTF-8 upload bytes carrying the id `7741` inside the file. */
const PNG = Buffer.from([
  0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0xff, 0x37, 0x37, 0x34, 0x31,
])
const ID = '7741'
const FILE_PART = {
  name: 'file',
  filename: 'scan.png',
  contentType: 'image/png',
  contentBase64: PNG.toString('base64'),
}
const TEXT_PART = { name: 'file', filename: 'scan.txt', contentType: 'text/plain', value: 'ok' }
const TITLE = { name: 'title', value: 'scan' }

/** The broker's outbound multipart `content-type` (its generated boundary frames the live envelope). */
const WIRE_MULTIPART = { 'content-type': 'multipart/form-data; boundary=x' }
/** The live recorder's RFC 2046 multipart envelope: the file part kept only as its digest. */
const LIVE_DIGEST = recordedRequestBody({ multipartParts: [TITLE, FILE_PART] }, WIRE_MULTIPART)!
/** Clean twin: the same part list with a text file part. */
const LIVE_TEXT = recordedRequestBody({ multipartParts: [TITLE, TEXT_PART] }, WIRE_MULTIPART)!
const PROVE_DIGEST = proveWireBodyTranscript({ multipartParts: [TITLE, FILE_PART] })
const WHOLE_DIGEST = recordedRequestBody({ bodyBase64: PNG.toString('base64') }, {})!
/** A JSON record whose `file` field holds a digest leaf, and its clean (text) twin. */
const DIGEST = renderRecordedBody({ kind: 'digest', sha256: 'ab'.repeat(32), bytes: PNG.length })
const JSON_DIGEST = JSON.stringify({ title: 'scan', file: DIGEST })
const JSON_TEXT = JSON.stringify({ title: 'scan', file: 'ok' })
/**
 * Host-recorded raw archive bytes (latin1 text with NUL bytes, the id `7741` stored in the clear): observed wire, read
 * verbatim. The same bytes beside a digest stand-in stay unread (the stand-in is never read as the bytes it hashed).
 */
const RAW_BYTES = Buffer.from([
  0x50, 0x4b, 0x03, 0x04, 0x00, 0x00, 0x37, 0x37, 0x34, 0x31, 0x00,
]).toString('latin1')
const RAW_BESIDE_DIGEST = `${RAW_BYTES}${DIGEST}`

const EPOCH = { id: 'c60-9eb05ce9a4' }
const exchange = (
  id: string,
  seq: number,
  body: string,
  contentType = 'application/json',
): SealInput => ({
  exchangeId: id,
  epoch: EPOCH,
  seq,
  sent: null,
  done: null,
  target: '/api/scans',
  status: 201,
  responseBody: {
    kind: 'raw_wire',
    text: '{"ok":true}',
    wireBytes: 11,
    declaredBytes: null,
    captureTruncated: false,
  },
  request: {
    origin: 'https://app-a.test',
    method: 'POST',
    headers: { 'content-type': contentType, authorization: 'Bearer tok-a' },
    attestedAuthHeaders: ['authorization'],
    body,
  },
})
const sealOne = (
  body: string,
  contentType?: string,
): readonly [EvidenceView, AttestedExchangeRef] => {
  const view = sealOfflineSnapshotForTests([exchange('x1', 1, body, contentType)])
  return [view, view.ref('x1') as AttestedExchangeRef]
}
const isUnobserved = (v: object): boolean => Reflect.get(v, 'kind') === 'unobserved'

describe('EvidenceView seal: a digest stand-in request body is never wire text', () => {
  it('rawBodyText never attests a stand-in (whole body, prove transcript, live part list); clean twin attests', () => {
    for (const body of [WHOLE_DIGEST, PROVE_DIGEST, LIVE_DIGEST]) {
      const [view, ref] = sealOne(body)
      const raw = view.rawBodyText(ref, 'request')
      assert.ok(isUnobserved(raw), `stand-in attested as text: ${body.slice(0, 40)}`)
      assert.deepEqual(raw, { kind: 'unobserved', suffix: 'pre_parsed_lossy' })
    }
    const [view, ref] = sealOne(LIVE_TEXT, WIRE_MULTIPART['content-type'])
    const raw = view.rawBodyText(ref, 'request')
    assert.ok(!isUnobserved(raw))
    assert.equal(view.read(raw as never), LIVE_TEXT)
  })

  it('host-recorded raw bytes (NUL bytes) stay observed; the same bytes beside a digest stand-in are unread', () => {
    const [view, ref] = sealOne(RAW_BYTES)
    const raw = view.rawBodyText(ref, 'request')
    assert.ok(!isUnobserved(raw), 'recorded bytes are the wire, never pre_parsed_lossy')
    assert.equal(view.read(raw as never), RAW_BYTES)
    const [hashed, hashedRef] = sealOne(RAW_BESIDE_DIGEST)
    assert.deepEqual(hashed.rawBodyText(hashedRef, 'request'), {
      kind: 'unobserved',
      suffix: 'pre_parsed_lossy',
    })
  })

  it('walkPayload over a live part list with a digest part is unwalked: the presence veto fires, never credits', () => {
    const [view, ref] = sealOne(LIVE_DIGEST, WIRE_MULTIPART['content-type'])
    const walk = view.walkPayload(ref, 'request', ID)
    assert.equal(walk.kind, 'unwalked', 'the hashed file may carry the needle: never `absent`')
    assert.equal(view.foldWalkForVeto(walk, 'present'), true)
    assert.deepEqual(view.foldWalkForCredit(walk, 'absent'), {
      kind: 'unobserved',
      suffix: 'pre_parsed_lossy',
    })
  })

  it('a text-only live envelope is observed wire but no JSON payload: unwalked, the veto fires, never credits', () => {
    // The live recorder frames multipart as the RFC 2046 envelope the target parsed (like every other multipart
    // spelling), never a JSON wrapper the server did not read, so the JSON payload walk stays fail-closed on it.
    const [view, ref] = sealOne(LIVE_TEXT, WIRE_MULTIPART['content-type'])
    const walk = view.walkPayload(ref, 'request', ID)
    assert.equal(walk.kind, 'unwalked')
    assert.equal(view.foldWalkForVeto(walk, 'present'), true)
  })

  it('clean twin: a text-only JSON body walks to `absent` and credits', () => {
    const [view, ref] = sealOne(JSON_TEXT)
    const walk = view.walkPayload(ref, 'request', ID)
    assert.equal(walk.kind, 'absent')
    assert.equal(view.foldWalkForVeto(walk, 'present'), false)
    assert.deepEqual(view.foldWalkForCredit(walk, 'absent'), { credited: true })
  })

  it('decodedOperation never decodes stand-in args (unnarrowed); the clean twin decodes', () => {
    const [view, ref] = sealOne(JSON_DIGEST)
    assert.deepEqual(view.decodedOperation(ref), {
      ok: false,
      source: 'pre_parsed_lossy',
      reason: 'pre_parsed_lossy',
    })
    assert.equal(view.isUnnarrowedArgs(ref), true)
    const [clean, cleanRef] = sealOne(JSON_TEXT)
    assert.equal(clean.decodedOperation(cleanRef).ok, true)
    assert.equal(clean.isUnnarrowedArgs(cleanRef), false)
  })
})

const step = (body: string): BindingStep => ({
  method: 'POST',
  pathAndQuery: '/api/scans',
  status: 201,
  actor: { handle: 'alice' },
  requestHeaders: { 'content-type': 'application/json' },
  requestBody: body,
})
const ids = (json: unknown): ReadonlySet<string> =>
  new Set(json && typeof json === 'object' && 'id' in json ? [String(json.id)] : [])

describe('impact-step binding: a digest stand-in body has no single reading', () => {
  it('requestMayNameId: the hashed file may name the created id (every spelling); clean twin does not', () => {
    for (const body of [WHOLE_DIGEST, PROVE_DIGEST, LIVE_DIGEST])
      assert.equal(requestMayNameId(step(body), ID, ids), true, body.slice(0, 40))
    assert.equal(requestMayNameId(step(LIVE_TEXT), ID, ids), false)
    assert.equal(requestMayNameId(step(JSON.stringify({ id: ID })), ID, ids), true)
    // Recorded bytes are read: raw bytes not holding the id never name it; beside a stand-in they may.
    assert.equal(requestMayNameId(step(RAW_BYTES.replace(ID, '0000')), ID, ids), false)
    assert.equal(requestMayNameId(step(`${RAW_BYTES.replace(ID, '0000')}${DIGEST}`), ID, ids), true)
  })

  it('sameImpactTarget (wireRequest): two stand-in bodies bind nothing; identical text bodies bind', () => {
    for (const body of [WHOLE_DIGEST, PROVE_DIGEST, LIVE_DIGEST, JSON_DIGEST])
      assert.equal(sameImpactTarget(step(body), step(body)), false, body.slice(0, 40))
    assert.equal(sameImpactTarget(step(LIVE_TEXT), step(LIVE_TEXT)), true)
    assert.equal(sameImpactTarget(step(JSON_TEXT), step(JSON_TEXT)), true)
  })
})
