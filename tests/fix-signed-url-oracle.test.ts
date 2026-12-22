import assert from 'node:assert/strict'
import { createHash, randomBytes } from 'node:crypto'
import { dirname, resolve } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import { verifyReceipt } from '../src/server/proof-receipt.ts'
import { buildProofReceipt } from './helpers/proof-receipt-fixture.ts'
import { assessSignedUrlMintDifferential } from '../src/server/kernel/support/signed-url-mint.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')

function hexSig(seed: string): string {
  return createHash('sha256').update(seed, 'utf8').digest('hex')
}

test('P0 #2 Positive TP (Variant B) & Negative FP controls: Azure SAS write minting vs read-only & negative controls', () => {
  const origin = 'https://upload-app.example.test'
  const sasSig = Buffer.from(randomBytes(32)).toString('base64url')

  // Variant B positive TP (R4-C-6): anonymous 401 auth-denied control on same route & body vs unauthenticated 200 Azure SAS write URL
  const sasWrite = assessSignedUrlMintDifferential({
    control: {
      origin,
      method: 'POST',
      pathAndQuery: '/api/upload-token',
      status: 401,
      requestBody: JSON.stringify({ filename: 'report.json' }),
      responseBody: JSON.stringify({ error: 'authentication required' }),
    },
    probe: {
      origin,
      method: 'POST',
      pathAndQuery: '/api/upload-token',
      status: 200,
      requestBody: JSON.stringify({ filename: 'report.json' }),
      responseBody: JSON.stringify({
        uploadUrl: `https://myacct.blob.core.windows.net/uploads/report.json?sv=2022-11-02&se=2026-11-27T00:00:00Z&sp=cw&sig=${sasSig}`,
      }),
    },
  })
  assert.equal(sasWrite.confirmed, true, sasWrite.reason)
  assert.equal(sasWrite.variant, 'unauth_write_mint')
  assert.equal(sasWrite.provider, 'azure_blob')

  // Negative FP 1: Azure SAS read-only (`sp=r`) must be REJECTED
  const sasReadOnly = assessSignedUrlMintDifferential({
    control: {
      origin,
      method: 'POST',
      pathAndQuery: '/api/upload-token',
      status: 401,
      requestBody: '{"filename":"report.json"}',
      responseBody: '{"error":"authentication required"}',
    },
    probe: {
      origin,
      method: 'POST',
      pathAndQuery: '/api/upload-token',
      status: 200,
      requestBody: '{"filename":"report.json"}',
      responseBody: JSON.stringify({
        url: `https://myacct.blob.core.windows.net/uploads/report.json?sv=2022-11-02&se=2026-11-27T00:00:00Z&sp=r&sig=${sasSig}`,
      }),
    },
  })
  assert.equal(sasReadOnly.confirmed, false)

  // Negative FP 2: Unsigned URL -> REJECTED
  const unsigned = assessSignedUrlMintDifferential({
    control: {
      origin,
      method: 'POST',
      pathAndQuery: '/generate-upload-url',
      status: 200,
      requestBody: '{"extension":"png"}',
      responseBody: JSON.stringify({ uploadUrl: 'https://storage.googleapis.com/bucket/uploads/abc.png' }),
    },
    probe: {
      origin,
      method: 'POST',
      pathAndQuery: '/generate-upload-url',
      status: 200,
      requestBody: '{"extension":"../canary.json"}',
      responseBody: JSON.stringify({ uploadUrl: 'https://storage.googleapis.com/bucket/canary.json' }),
    },
  })
  assert.equal(unsigned.confirmed, false)
  assert.equal(unsigned.rejectedBy, 'signed_url_missing_or_invalid')

  // Negative FP 3: Echoed signature from request -> REJECTED
  const echoedSig = hexSig('attacker-echoed-sig')
  const echoed = assessSignedUrlMintDifferential({
    control: {
      origin,
      method: 'POST',
      pathAndQuery: '/generate-upload-url',
      status: 200,
      requestBody: '{"extension":"png"}',
      responseBody: JSON.stringify({
        uploadUrl: `https://storage.googleapis.com/bucket/uploads/abc.png?X-Goog-Algorithm=GOOG4-RSA-SHA256&X-Goog-Signature=${hexSig('ctl-sig')}`,
      }),
    },
    probe: {
      origin,
      method: 'POST',
      pathAndQuery: '/generate-upload-url',
      status: 200,
      requestBody: JSON.stringify({ extension: `../canary.json?X-Goog-Signature=${echoedSig}` }),
      responseBody: JSON.stringify({
        uploadUrl: `https://storage.googleapis.com/bucket/canary.json?X-Goog-Algorithm=GOOG4-RSA-SHA256&X-Goog-Signature=${echoedSig}`,
      }),
    },
  })
  assert.equal(echoed.confirmed, false)
  assert.equal(echoed.rejectedBy, 'signed_url_echoed')

  // Negative FP 4: Identical control/probe signature -> REJECTED
  const sameSig = hexSig('same-static-signature')
  const identicalSig = assessSignedUrlMintDifferential({
    control: {
      origin,
      method: 'POST',
      pathAndQuery: '/generate-upload-url',
      status: 200,
      requestBody: '{"extension":"png"}',
      responseBody: JSON.stringify({
        uploadUrl: `https://storage.googleapis.com/bucket/uploads/abc.png?X-Goog-Algorithm=GOOG4-RSA-SHA256&X-Goog-Signature=${sameSig}`,
      }),
    },
    probe: {
      origin,
      method: 'POST',
      pathAndQuery: '/generate-upload-url',
      status: 200,
      requestBody: '{"extension":"../canary.json"}',
      responseBody: JSON.stringify({
        uploadUrl: `https://storage.googleapis.com/bucket/canary.json?X-Goog-Algorithm=GOOG4-RSA-SHA256&X-Goog-Signature=${sameSig}`,
      }),
    },
  })
  assert.equal(identicalSig.confirmed, false)
  assert.equal(identicalSig.rejectedBy, 'signed_url_identical_signature')

  // Negative FP 5: Same-prefix benign filename (no directory/bucket escape) -> REJECTED
  const samePrefix = assessSignedUrlMintDifferential({
    control: {
      origin,
      method: 'POST',
      pathAndQuery: '/generate-upload-url',
      status: 200,
      requestBody: '{"extension":"png"}',
      responseBody: JSON.stringify({
        uploadUrl: `https://storage.googleapis.com/bucket/uploads/11111111-1111-4111-8111-111111111111.png?X-Goog-Algorithm=GOOG4-RSA-SHA256&X-Goog-Signature=${hexSig('same-prefix-1')}`,
      }),
    },
    probe: {
      origin,
      method: 'POST',
      pathAndQuery: '/generate-upload-url',
      status: 200,
      requestBody: '{"extension":"jpg"}',
      responseBody: JSON.stringify({
        uploadUrl: `https://storage.googleapis.com/bucket/uploads/22222222-2222-4222-8222-222222222222.jpg?X-Goog-Algorithm=GOOG4-RSA-SHA256&X-Goog-Signature=${hexSig('same-prefix-2')}`,
      }),
    },
  })
  assert.equal(samePrefix.confirmed, false)
  assert.equal(samePrefix.rejectedBy, 'signed_url_no_prefix_escape')

  // Negative FP 6: Non-storage host -> REJECTED
  const nonStorage = assessSignedUrlMintDifferential({
    control: {
      origin,
      method: 'POST',
      pathAndQuery: '/generate-upload-url',
      status: 200,
      requestBody: '{"extension":"png"}',
      responseBody: JSON.stringify({
        uploadUrl: `https://cdn.example.com/bucket/uploads/abc.png?X-Goog-Algorithm=GOOG4-RSA-SHA256&X-Goog-Signature=${hexSig('non-storage-1')}`,
      }),
    },
    probe: {
      origin,
      method: 'POST',
      pathAndQuery: '/generate-upload-url',
      status: 200,
      requestBody: '{"extension":"../canary.json"}',
      responseBody: JSON.stringify({
        uploadUrl: `https://cdn.example.com/bucket/canary.json?X-Goog-Algorithm=GOOG4-RSA-SHA256&X-Goog-Signature=${hexSig('non-storage-2')}`,
      }),
    },
  })
  assert.equal(nonStorage.confirmed, false)
  assert.equal(nonStorage.rejectedBy, 'signed_url_missing_or_invalid')

  // Direct verifyReceipt check on a forged/weak transcript fails closed
  const fakeReceipt = buildProofReceipt({
    vulnClass: 'signed_url_mint',
    target: { origin, method: 'POST', pathAndQuery: '/generate-upload-url' },
    exchangeIds: ['ex-ctl', 'ex-prb'],
    claimedDelta: 'same-prefix upload',
  })
  const receiptVerdict = verifyReceipt(fakeReceipt, {
    entries: [
      {
        exchangeId: 'ex-ctl',
        origin,
        step: {
          id: 'ex-ctl',
          arm: 'control',
          method: 'POST',
          route: '/generate-upload-url',
          pathAndQuery: '/generate-upload-url',
          status: 200,
          actor: { handle: null, role: null, tenant: null, auth: 'unknown', sameSite: 'unknown' },
          requestJson: { extension: 'png' },
          body: JSON.stringify({ uploadUrl: `https://storage.googleapis.com/bucket/uploads/a.png?X-Goog-Algorithm=GOOG4-RSA-SHA256&X-Goog-Signature=${hexSig('rc-1')}` }),
        },
      },
      {
        exchangeId: 'ex-prb',
        origin,
        step: {
          id: 'ex-prb',
          arm: 'probe',
          method: 'POST',
          route: '/generate-upload-url',
          pathAndQuery: '/generate-upload-url',
          status: 200,
          actor: { handle: null, role: null, tenant: null, auth: 'unknown', sameSite: 'unknown' },
          requestJson: { extension: 'jpg' },
          body: JSON.stringify({ uploadUrl: `https://storage.googleapis.com/bucket/uploads/b.jpg?X-Goog-Algorithm=GOOG4-RSA-SHA256&X-Goog-Signature=${hexSig('rc-2')}` }),
        },
      },
    ],
  })
  assert.equal(receiptVerdict.confirmed, false)
})

test('Clean-twin FP: unauthenticated GET download presigns signing read-compatible headers are not write-capable', () => {
  const origin = 'https://files-app.example.test'
  const date = '20261126T000000Z'
  const s3 = (hdrs: string, extra = '') =>
    'https://tenant-assets.s3.us-east-1.amazonaws.com/reports/q3.pdf?X-Amz-Algorithm=AWS4-HMAC-SHA256' +
    `&X-Amz-Credential=AKIAEXAMPLE/20261126/us-east-1/s3/aws4_request&X-Amz-Date=${date}&X-Amz-Expires=300` +
    `&X-Amz-SignedHeaders=${hdrs}${extra}&X-Amz-Signature=${hexSig(`s3-${hdrs}${extra}`)}`
  const gcs = (hdrs: string) =>
    'https://storage.googleapis.com/tenant-assets/reports/q3.pdf?X-Goog-Algorithm=GOOG4-RSA-SHA256' +
    `&X-Goog-Credential=svc%2F20261126%2Fauto%2Fstorage%2Fgoog4_request&X-Goog-Date=${date}&X-Goog-Expires=300` +
    `&X-Goog-SignedHeaders=${hdrs}&X-Goog-Signature=${hexSig(`gcs-${hdrs}`)}`
  const route = '/api/files/q3/download'
  const assess = (url: string) =>
    assessSignedUrlMintDifferential({
      control: { origin, method: 'GET', pathAndQuery: route, status: 401, responseBody: '{"error":"authentication required"}' },
      probe: { origin, method: 'GET', pathAndQuery: route, status: 200, responseBody: JSON.stringify({ downloadUrl: url }) },
    })
  for (const url of [
    s3('host%3Bx-amz-request-payer'),
    s3('host%3Bx-amz-server-side-encryption-customer-algorithm'),
    s3('host', '&partNumber=3'),
    s3('host', '&uploadType=media'),
    gcs('host%3Bx-goog-user-project'),
  ]) {
    const res = assess(url)
    assert.equal(res.confirmed, false, url)
    assert.equal(res.rejectedBy, 'signed_url_not_write_capable', url)
  }
  // Twin TPs: write-only signed headers keep the unauthenticated write-mint variant confirming.
  for (const url of [s3('host%3Bx-amz-acl'), gcs('content-type%3Bhost'), gcs('host%3Bx-goog-resumable')]) {
    const res = assess(url)
    assert.equal(res.confirmed, true, res.reason)
    assert.equal(res.variant, 'unauth_write_mint')
  }
})
