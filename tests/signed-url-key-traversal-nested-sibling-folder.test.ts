/**
 * @kernel
 * c60-f24963b2a1: a benign presign that moves a documented `folder` parameter to a nested sibling (`images` ->
 * `docs/2024`) confirmed `signed_url_mint` `key_traversal`, because a path separator alone counted as a traversal
 * construct. Only a `..` binds the escape; the dot-segment twins keep confirming.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { test } from 'node:test'
import {
  hasTraversalOrSeparatorDifferential,
  normalizeRequestCarrier,
} from '../src/server/kernel/support/wire-carrier-primitives.ts'
import { verifyReceipt, type ReceiptTranscriptEntry } from '../src/server/proof-receipt.ts'
import { buildProofReceipt } from './helpers/proof-receipt-fixture.ts'

const ORIGIN = 'https://files-app.example.test'
const ROUTE = '/api/v1/files/presign'
const signedUrl = (key: string) =>
  `https://storage.googleapis.com/files-bucket/${key}?X-Goog-Algorithm=GOOG4-RSA-SHA256` +
  `&X-Goog-Credential=svc%2F20261211%2Fauto%2Fstorage%2Fgoog4_request&X-Goog-Date=20261211T000000Z` +
  `&X-Goog-Expires=300&X-Goog-SignedHeaders=host` +
  `&X-Goog-Signature=${createHash('sha256').update(key).digest('hex')}`

type Presign = { readonly folder: string; readonly key: string }
const CONTROL: Presign = { folder: 'images', key: 'u-41/images/report.pdf' }

function entry(arm: 'control' | 'probe', { folder, key }: Presign): ReceiptTranscriptEntry {
  const requestJson = { folder, name: 'report.pdf' }
  const json = { url: signedUrl(key) }
  return {
    exchangeId: arm,
    origin: ORIGIN,
    step: {
      id: arm,
      arm,
      method: 'POST',
      route: ROUTE,
      pathAndQuery: ROUTE,
      status: 200,
      actor: {
        handle: 'member_a',
        role: 'member',
        tenant: 'tenant-a',
        auth: 'bearer',
        sameSite: null,
      },
      requestHeaders: { 'content-type': 'application/json' },
      requestBody: JSON.stringify(requestJson),
      requestJson,
      responseHeaders: { 'content-type': 'application/json' },
      body: JSON.stringify(json),
      json,
    } as unknown as ReceiptTranscriptEntry['step'],
  }
}

const verify = (probe: Presign, control: Presign = CONTROL) =>
  verifyReceipt(
    buildProofReceipt({
      vulnClass: 'signed_url_mint',
      target: { origin: ORIGIN, method: 'POST', pathAndQuery: ROUTE },
      exchangeIds: ['control', 'probe'],
      claimedDelta: 'The presigned object key left the control folder.',
    }),
    { entries: [entry('control', control), entry('probe', probe)] },
  )

const assertBenign = (probe: Presign, control?: Presign) => {
  const res = verify(probe, control)
  assert.equal(res.confirmed, false, `${probe.folder}: ${res.reason}`)
  assert.equal(res.evidence?.rejectedBy, 'signed_url_no_traversal_input', probe.folder)
}

test('FP: a flat sibling folder is not key_traversal', () => {
  assertBenign({ folder: 'docs', key: 'u-41/docs/report.pdf' })
})

test('FP: a nested sibling folder is not key_traversal', () => {
  assertBenign({ folder: 'docs/2024', key: 'u-41/docs/2024/report.pdf' })
  // The client percent-encoded the folder value itself; the server decodes it to the same nested folder.
  assertBenign({ folder: 'docs%2F2024', key: 'u-41/docs/2024/report.pdf' })
})

test('FP: a nested sibling whose name extends the control folder name is not key_traversal', () => {
  assertBenign({ folder: 'images-old/2024', key: 'u-41/images-old/2024/report.pdf' })
  assertBenign(
    { folder: 'docs/2024/q1', key: 'u-41/docs/2024/q1/report.pdf' },
    { folder: 'docs/2', key: 'u-41/docs/2/report.pdf' },
  )
})

test('FP: a bare separator is no traversal differential in either mode, in JSON or query', () => {
  const json = (folder: string) =>
    normalizeRequestCarrier({ pathAndQuery: ROUTE, requestJson: { folder } })
  const query = (folder: string) =>
    normalizeRequestCarrier({ pathAndQuery: `${ROUTE}?folder=${encodeURIComponent(folder)}` })
  for (const carrier of [json, query])
    for (const mode of ['any_component', 'single_param'] as const) {
      const differs = (folder: string) =>
        hasTraversalOrSeparatorDifferential(carrier('images'), carrier(folder), mode)
      assert.equal(differs('docs/2024'), false, mode)
      assert.equal(differs('docs\\2024'), false, mode)
      assert.equal(differs('../u-77/docs'), true, mode)
    }
})

test('TP twin: a dot-segment traversal into another prefix confirms key_traversal', () => {
  for (const [folder, key] of [
    ['../u-77/docs', 'u-77/docs/report.pdf'],
    ['../archive', 'archive/report.pdf'],
    ['images/../../u-77/docs', 'u-77/docs/report.pdf'],
    ['%2e%2e%2fu-77%2fdocs', 'u-77/docs/report.pdf'],
  ] as const) {
    const res = verify({ folder, key })
    assert.equal(res.confirmed, true, `${folder}: ${res.reason}`)
    assert.equal(res.evidence?.variant, 'key_traversal', folder)
  }
})
