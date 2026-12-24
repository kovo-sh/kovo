/**
 * QA kernel P1 c60-32d8cc7692: a signed cloud URL whose query repeats a name under the readers' case fold is not one
 * reading. `queryParamCI` kept the first non-empty copy while the storage service matches exact-case names (or rejects
 * the repeat), so `x-amz-signedheaders=content-type;host&X-Amz-SignedHeaders=host` read as a write-signed URL. Both
 * signed-URL readers (the `signed_url_mint` URL reader and the upload-policy oracle) now share `repeatedQueryKey`; the
 * mint reader yields an `ambiguous_repeated_query_key` reading that fails the arm closed, never a silent drop that
 * would cost a negative control its veto.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { HostFactLog, type WireCredentialProvenance } from '../src/server/host-fact-log.ts'
import {
  computeHostExchangeContentDigest,
  createHostVerifiedExchangeWitness,
} from '../src/server/kernel/oracles/sca-corroborated-cve.ts'
import {
  evaluateSignedUrlUploadPolicy,
  type SignedUrlUploadPolicyInput,
} from '../src/server/kernel/oracles/signed-url-upload-policy.ts'
import { assessSignedUrlMintDifferential } from '../src/server/kernel/support/signed-url-mint.ts'
import {
  parseSignedCloudUrl,
  readSignedCloudUrl,
  repeatedQueryKey,
} from '../src/server/kernel/support/signed-url-parse.ts'
import { defaultTerminalOracleRegistry } from '../src/server/terminal-oracle-registry.ts'

const S3_SIG = '9f3a7c1e5b2d8046af1c93e7b5d20864ce1fa37b9d5026e48c3f1a7b5e9d2c60'
const SAS_SIG = 'Vt3pQ8nZr1LkYw6XcB0mJ4hGsD9aE2uF7iTo5NqRyHb'
const S3_BASE =
  'https://app-a-exports.s3.us-east-1.amazonaws.com/exports/report.csv?X-Amz-Algorithm=AWS4-HMAC-SHA256' +
  '&X-Amz-Credential=TESTCREDENTIAL000001%2F20261210%2Fus-east-1%2Fs3%2Faws4_request' +
  '&X-Amz-Date=20261210T000000Z&X-Amz-Expires=900'
const s3Url = (signedHeadersQuery: string) =>
  `${S3_BASE}${signedHeadersQuery}&X-Amz-Signature=${S3_SIG}`
const SINGLE_WRITE = s3Url('&X-Amz-SignedHeaders=content-type%3Bhost')
const FOLDED_REPEAT = s3Url('&x-amz-signedheaders=content-type%3Bhost&X-Amz-SignedHeaders=host')
const SAS_BASE =
  'https://appa.blob.core.windows.net/uploads/report.json?sv=2022-11-02&se=2026-12-11T00:00:00Z'

const origin = 'https://app-a.example.test'
const body = JSON.stringify({ filename: 'report.csv' })
const unauthMint = (probeUrl: string, controlBody = JSON.stringify({ error: 'unauthorized' })) =>
  assessSignedUrlMintDifferential({
    control: {
      origin,
      method: 'POST',
      pathAndQuery: '/api/files/url',
      status: 401,
      requestBody: body,
      responseBody: controlBody,
    },
    probe: {
      origin,
      method: 'POST',
      pathAndQuery: '/api/files/url',
      status: 200,
      requestBody: body,
      responseBody: JSON.stringify({ url: probeUrl }),
    },
  })

describe('signed-URL repeated query key fold (c60-32d8cc7692)', () => {
  it('repeatedQueryKey folds case and surrounding space the way queryParamCI reads', () => {
    assert.equal(repeatedQueryKey(new URLSearchParams('a=1&b=2')), null)
    assert.equal(repeatedQueryKey(new URLSearchParams('sp=r&SP=cw')), 'sp')
    assert.equal(repeatedQueryKey(new URLSearchParams('x-amz-acl=1&%20X-Amz-Acl=2')), 'x-amz-acl')
    // Own data keys only: a `__proto__` / `constructor` name is just another query name.
    assert.equal(
      repeatedQueryKey(new URLSearchParams('__proto__=1&constructor=2&__PROTO__=3')),
      '__proto__',
    )
  })

  it('reads a case-folded SignedHeaders repeat as ambiguous, never as a signed URL', () => {
    const single = readSignedCloudUrl(SINGLE_WRITE)
    assert.equal(single.kind, 'signed')
    assert.equal(single.kind === 'signed' && single.url.writeCapable, true)

    const folded = readSignedCloudUrl(FOLDED_REPEAT)
    assert.deepEqual(folded, {
      kind: 'ambiguous_repeated_query_key',
      rawUrl: FOLDED_REPEAT,
      key: 'x-amz-signedheaders',
    })
    assert.equal(parseSignedCloudUrl(FOLDED_REPEAT), null)
    // Non-cloud URLs stay outside the reader whatever their query.
    assert.equal(readSignedCloudUrl('https://app-a.example.test/x?a=1&A=2').kind, 'not_signed')
  })

  it('unauth_write_mint fails closed on the folded repeat and still confirms the single-key twin', () => {
    const twin = unauthMint(SINGLE_WRITE)
    assert.equal(twin.confirmed, true, twin.reason)
    assert.equal(twin.variant, 'unauth_write_mint')

    const folded = unauthMint(FOLDED_REPEAT)
    assert.equal(folded.confirmed, false)
    assert.equal(folded.rejectedBy, 'signed_url_ambiguous_key')

    const sas = unauthMint(`${SAS_BASE}&sp=r&SP=cw&sig=${SAS_SIG}`)
    assert.equal(sas.confirmed, false)
    assert.equal(sas.rejectedBy, 'signed_url_ambiguous_key')
  })

  it('a 401 control minting a repeated-signature URL keeps its veto (fails closed, never drops the URL)', () => {
    // The first-non-empty fold read the short `sig` copy (low entropy, not signed) and lost the control's mint.
    const controlUrl = `${SAS_BASE}&sp=cw&sig=short&sig=${SAS_SIG}`
    const res = unauthMint(
      `${SAS_BASE}&sp=cw&sig=${SAS_SIG}`,
      JSON.stringify({ error: 'unauthorized', url: controlUrl }),
    )
    assert.equal(res.confirmed, false)
    assert.equal(res.rejectedBy, 'signed_url_ambiguous_key')
  })

  it('upload policy rejects any repeated query name, not only a fixed signing-param list', () => {
    const gcs =
      'https://storage.googleapis.com/demo-uploads/user/file.bin?X-Goog-Algorithm=GOOG4-RSA-SHA256' +
      `&X-Goog-Date=20260601T115500Z&X-Goog-Expires=900&X-Goog-SignedHeaders=host%3Bcontent-type&X-Goog-Signature=${S3_SIG}`
    const input = (mintedUrl: string): SignedUrlUploadPolicyInput => ({
      nowMs: Date.UTC(2026, 5, 1, 12, 0, 0),
      handler: {
        handlerFile: 'src/app/api/uploads/presign/route.ts',
        handlerSymbol: 'POST',
        missingSizeBoundInSource: true,
        allowedBuckets: ['demo-uploads'],
        unauthenticatedMint: true,
      },
      exchange: {
        hostWitness: createHostVerifiedExchangeWitness('ex-fold-001', 'broker_transcript'),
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
        responseJson: { uploadUrl: mintedUrl },
        mintedMethod: 'PUT',
        mintedUrl,
      },
    })
    const single = evaluateSignedUrlUploadPolicy(input(`${gcs}&uploadType=resumable`))
    assert.equal(single.confirmed, true, single.reason)
    const repeated = evaluateSignedUrlUploadPolicy(
      input(`${gcs}&uploadType=resumable&UploadType=media`),
    )
    assert.equal(repeated.confirmed, false)
    assert.equal(repeated.rejectedBy, 'signed_url_duplicate_auth_param')
  })
})

/**
 * Proof (P1 candidate 2): the signed_url_upload_policy custody projection must not fold a repeated response key
 * last-wins. A recorded mint body that repeats `method` (GET then PUT) or `x-amz-content-sha256` (a real hash then
 * UNSIGNED-PAYLOAD) is ambiguous wire evidence, so the verdict must fail closed. The clean twin (unique keys) confirms.
 */
const NOW_MS = Date.UTC(2026, 5, 1, 12, 0, 0)
const SIG = '8f3a9c2e7b41d0f6a82c5e91b37d4f20a6c8e1f4b9d2a5c7e0f3b6a9d1c4e7f2'
const MINTED_URL = `https://storage.googleapis.com/demo-uploads/user/file.bin?X-Goog-Algorithm=GOOG4-RSA-SHA256&X-Goog-Date=20260601T115500Z&X-Goog-Expires=900&X-Goog-SignedHeaders=host%3Bcontent-type&X-Goog-Signature=${SIG}`
const URL_JSON = JSON.stringify(MINTED_URL)
const HASH = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'

const MEMBER_WIRE: WireCredentialProvenance = {
  authenticated: true,
  source: 'persona_vault',
  sources: ['persona_vault'],
  personaHandle: 'member',
  session: null,
  headerNames: ['authorization'],
  cookieNames: [],
  vaultCookieNames: [],
  jarCookieNames: [],
  vaultHeaderNames: ['authorization'],
  callerAuthHeaderNames: [],
  authMutated: false,
}

/** Honest pointer: cites the recorded mint and carries the same JSON.parse reading of the body custody projects. */
function evaluateMint(recordedBody: string) {
  const log = new HostFactLog()
  const requestHeaders = { 'content-type': 'application/json' }
  const responseHeaders = { 'content-type': 'application/json' }
  const requestBody = '{"filename":"report.pdf"}'
  log.recordExchange({
    seq: 1,
    exchangeId: 'mint',
    origin: 'https://app.example.test',
    method: 'POST',
    pathAndQuery: '/api/uploads/presign',
    status: 200,
    requestHeaders,
    responseHeaders,
    rawRequestBody: requestBody,
    rawResponseBody: recordedBody,
    actor: 'member',
    wireCredentialProvenance: MEMBER_WIRE,
  })
  const input: SignedUrlUploadPolicyInput = {
    nowMs: NOW_MS,
    handler: {
      handlerFile: 'src/app/api/uploads/presign/route.ts',
      handlerSymbol: 'POST',
      missingSizeBoundInSource: true,
      allowedBuckets: ['demo-uploads'],
    },
    exchange: {
      hostWitness: createHostVerifiedExchangeWitness(
        'mint',
        'broker_transcript',
        computeHostExchangeContentDigest(log.getExchange('mint')!),
      ),
      status: 200,
      persona: 'member',
      personaPrivilege: 'unprivileged',
      wireCredentialProvenance: MEMBER_WIRE,
      requestBody,
      requestHeaders,
      pathAndQuery: '/api/uploads/presign',
      contentType: 'application/json',
      responseHeaders,
      responseJson: JSON.parse(recordedBody) as Record<string, unknown>,
      mintedMethod: 'PUT',
      mintedUrl: MINTED_URL,
    },
  }
  return defaultTerminalOracleRegistry.evaluate(log, {
    kind: 'modern_saas',
    oracle: 'signed_url_upload_policy',
    input,
  })
}

describe('signed_url_upload_policy custody: repeated response keys never fold last-wins (@kernel)', () => {
  it('clean twin: unique-keyed unbounded PUT mint confirms', () => {
    const res = evaluateMint(`{"uploadUrl":${URL_JSON},"method":"PUT"}`)
    assert.equal(res.confirmed, true, res.reason)
  })

  it('fails closed when the mint body repeats `method` (GET, then PUT)', () => {
    const res = evaluateMint(`{"uploadUrl":${URL_JSON},"method":"GET","method":"PUT"}`)
    assert.equal(res.confirmed, false, `confirmed over an ambiguous method: ${res.reason}`)
  })

  it('fails closed when the mint body repeats `x-amz-content-sha256` (hash, then UNSIGNED-PAYLOAD)', () => {
    const res = evaluateMint(
      `{"uploadUrl":${URL_JSON},"x-amz-content-sha256":"${HASH}","x-amz-content-sha256":"UNSIGNED-PAYLOAD"}`,
    )
    assert.equal(res.confirmed, false, `confirmed over a hidden size bound: ${res.reason}`)
  })

  it('control: the same bound without repetition is rejected as bounded', () => {
    const res = evaluateMint(`{"uploadUrl":${URL_JSON},"x-amz-content-sha256":"${HASH}"}`)
    assert.equal(res.confirmed, false)
  })
})

describe('signed_url_upload_policy repeated JSON keys: typed refusal and strict policy decoding (c60-17db9e4201)', () => {
  it('custody names the repeated-key refusal, including an escape-spelled repeat', () => {
    const plain = evaluateMint(`{"uploadUrl":${URL_JSON},"method":"GET","method":"PUT"}`)
    assert.equal(plain.modernSaasVerdict?.rejectedBy, 'host_fact_log_json_duplicate_key')
    const escaped = evaluateMint(`{"uploadUrl":${URL_JSON},"method":"GET","\\u006dethod":"PUT"}`)
    assert.equal(escaped.confirmed, false)
    assert.equal(escaped.modernSaasVerdict?.rejectedBy, 'host_fact_log_json_duplicate_key')
  })

  it('a nested repeat inside an object-valued response policy refuses custody', () => {
    const res = evaluateMint(
      `{"uploadUrl":${URL_JSON},"method":"PUT","policy":{"conditions":[],"conditions":[]}}`,
    )
    assert.equal(res.confirmed, false)
    assert.equal(res.modernSaasVerdict?.rejectedBy, 'host_fact_log_json_duplicate_key')
  })
})
