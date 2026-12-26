import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import {
  createHostVerifiedExchangeWitness,
} from '../src/server/kernel/support/host-exchange-witness.ts'
import {
  evaluateSignedUrlUploadPolicy,
  type SignedUrlUploadPolicyInput,
} from '../src/server/kernel/oracles/signed-url-upload-policy.ts'

// A signed POST policy binds the bucket its `bucket` condition names; S3/GCS match it exactly. A form posted to the
// URL bucket under a policy signed for another bucket cannot write the URL bucket, so it is never an unbounded upload.
const SIG = '8f3a9c2e7b41d0f6a82c5e91b37d4f20a6c8e1f4b9d2a5c7e0f3b6a9d1c4e7f2'
const NOW_MS = Date.UTC(2026, 5, 1, 12, 0, 0)
const EXPIRATION = '2026-06-02T00:00:00Z'
const b64 = (text: string): string => Buffer.from(text, 'utf8').toString('base64')
const policyOf = (conditions: unknown[]): string =>
  b64(JSON.stringify({ expiration: EXPIRATION, conditions }))

const HOSTS = [
  { name: 'S3 virtual-hosted', formUrl: 'https://uploads.s3.amazonaws.com/' },
  { name: 'R2 path-style', formUrl: 'https://acct0123.r2.cloudflarestorage.com/uploads/' },
] as const

function evalForm(formUrl: string, policy: string, scriptPolicy: string = policy) {
  const wireFields = { key: 'incoming/a.bin', 'X-Amz-Signature': SIG, policy }
  const input: SignedUrlUploadPolicyInput = {
    nowMs: NOW_MS,
    handler: {
      handlerFile: 'src/app/api/uploads/presign/route.ts',
      handlerSymbol: 'POST',
      missingSizeBoundInSource: true,
      allowedBuckets: ['uploads'],
      unauthenticatedMint: true,
    },
    exchange: {
      hostWitness: createHostVerifiedExchangeWitness('ex-form-001', 'broker_transcript'),
      status: 200,
      persona: 'anon',
      personaPrivilege: 'anon',
      wireCredentialProvenance: {
        authenticated: false,
        source: 'none',
        sources: [],
        personaHandle: null,
        session: null,
        vaultHeaderNames: [],
        vaultCookieNames: [],
        jarCookieNames: [],
      },
      requestBody: '{"filename":"report.pdf"}',
      requestHeaders: { 'content-type': 'application/json' },
      contentType: 'application/json',
      mintedMethod: 'POST',
      mintedUrl: formUrl,
      fields: { ...wireFields, policy: scriptPolicy },
      rawResponseBody: JSON.stringify({ url: formUrl, fields: wireFields }),
    },
  }
  return evaluateSignedUrlUploadPolicy(input)
}

const MISMATCH = 'signed_url_policy_bucket_mismatch'

describe('signed_url_upload_policy: POST policy bucket condition must name the URL bucket', () => {
  for (const { name, formUrl } of HOSTS) {
    it(`${name}: clean twin — policy signed for the URL bucket confirms`, () => {
      for (const conditions of [
        [{ bucket: 'uploads' }],
        [['eq', '$bucket', 'uploads']],
        [['starts-with', '$key', 'incoming/']],
      ]) {
        assert.equal(
          evalForm(formUrl, policyOf(conditions)).confirmed,
          true,
          JSON.stringify(conditions),
        )
      }
    })

    it(`${name}: policy signed for another bucket rejects`, () => {
      for (const conditions of [
        [{ bucket: 'other' }],
        [['eq', '$bucket', 'other']],
        [{ bucket: 'uploads' }, { bucket: 'other' }],
        [{ Bucket: 'other' }],
        [['starts-with', '$bucket', 'up']],
        [['eq', '$bucket', 'uploads', 'other']],
        [{ bucket: 'Uploads' }],
        [{ bucket: ['uploads'] }],
      ]) {
        const verdict = evalForm(formUrl, policyOf(conditions))
        assert.equal(verdict.confirmed, false, JSON.stringify(conditions))
        assert.equal(verdict.rejectedBy, MISMATCH, JSON.stringify(conditions))
      }
    })

    it(`${name}: a repeated bucket key (parser-dependent) and a script-claimed foreign policy reject`, () => {
      const dup = b64(
        `{"expiration":"${EXPIRATION}","conditions":[{"bucket":"other","bucket":"uploads"}]}`,
      )
      assert.equal(evalForm(formUrl, dup).rejectedBy, 'signed_url_unparseable_policy')
      // The same repeat under an escape spelling of the key (JSON.parse still keeps the last) fails closed too.
      const escDup = b64(
        `{"expiration":"${EXPIRATION}","conditions":[{"bucket":"other","\\u0062ucket":"uploads"}]}`,
      )
      assert.equal(evalForm(formUrl, escDup).rejectedBy, 'signed_url_unparseable_policy')
      const escTwin = b64(
        `{"expiration":"${EXPIRATION}","conditions":[{"b\\u0075cket":"uploads"},["starts-with","$key","\\u00e9\\/"]]}`,
      )
      assert.equal(evalForm(formUrl, escTwin).confirmed, true)
      const ok = policyOf([{ bucket: 'uploads' }])
      assert.equal(evalForm(formUrl, ok, policyOf([{ bucket: 'other' }])).rejectedBy, MISMATCH)
    })
  }
})
