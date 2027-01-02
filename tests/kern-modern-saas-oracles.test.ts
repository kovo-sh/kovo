import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import {
  createHostVerifiedExchangeWitness,
  type HostVerifiedExchangeWitness,
} from '../src/server/kernel/support/host-exchange-witness.ts'
import {
  evaluateSignedUrlUploadPolicy,
  type SignedUrlUploadPolicyInput,
} from '../src/server/kernel/oracles/signed-url-upload-policy.ts'
import { assertXffCaseUnconfirmable } from './helpers/unregistered-xff-pointer.ts'

const HIGH_ENTROPY_SIG = '8f3a9c2e7b41d0f6a82c5e91b37d4f20a6c8e1f4b9d2a5c7e0f3b6a9d1c4e7f2'
const NOW_MS = Date.UTC(2026, 5, 1, 12, 0, 0)
const VALID_ISO_DATE = '20260601T115500Z'
const b64 = (obj: unknown): string => Buffer.from(JSON.stringify(obj), 'utf8').toString('base64')
const witness = (id: string): HostVerifiedExchangeWitness => createHostVerifiedExchangeWitness(id, 'broker_transcript')
const forgedWitness = (id: string): HostVerifiedExchangeWitness => ({ signedExchangeId: id, verifiedBy: 'broker_transcript' } as unknown as HostVerifiedExchangeWitness)

const ANON_PROVENANCE = {
  authenticated: false, source: 'none', sources: [] as readonly string[],
  personaHandle: null, session: null, vaultHeaderNames: [] as readonly string[], vaultCookieNames: [] as readonly string[], jarCookieNames: [] as readonly string[],
}

/** Authenticated mint wire carrying only the declared persona's own vault credentials. */
const memberProvenance = (personaHandle: string) => ({
  ...ANON_PROVENANCE, authenticated: true, source: 'persona_vault', sources: ['persona_vault'] as readonly string[],
  personaHandle, vaultHeaderNames: ['authorization'] as readonly string[],
})

/** A signed-URL exchange override; `responseJson` is the mint document recorded on the wire (serialized verbatim). */
type SignedUrlExchangeOverride = Partial<SignedUrlUploadPolicyInput['exchange']> & { readonly responseJson?: unknown }

function makeSignedUrlInput(overrides: Partial<{
  handler: Partial<SignedUrlUploadPolicyInput['handler']>
  exchange: SignedUrlExchangeOverride
  nowMs: number
}> = {}): SignedUrlUploadPolicyInput {
  const mintedUrl = overrides.exchange?.mintedUrl
    ?? `https://storage.googleapis.com/demo-uploads/user/file.bin?X-Goog-Algorithm=GOOG4-RSA-SHA256&X-Goog-Date=${VALID_ISO_DATE}&X-Goog-Expires=900&X-Goog-SignedHeaders=host%3Bcontent-type&X-Goog-Signature=${HIGH_ENTROPY_SIG}`
  const { responseJson = { uploadUrl: mintedUrl }, ...exchange } = overrides.exchange ?? {}
  return {
    nowMs: overrides.nowMs ?? NOW_MS,
    handler: {
      handlerFile: 'src/app/api/uploads/presign/route.ts', handlerSymbol: 'POST',
      missingSizeBoundInSource: true, allowedBuckets: ['demo-uploads'], unauthenticatedMint: true, ...overrides.handler,
    },
    exchange: {
      hostWitness: witness('ex-url-001'), status: 200, persona: 'anon', personaPrivilege: 'anon',
      wireCredentialProvenance: ANON_PROVENANCE, requestBody: '{"filename":"report.pdf"}', requestHeaders: { 'content-type': 'application/json' },
      contentType: 'application/json', rawResponseBody: JSON.stringify(responseJson), mintedMethod: 'PUT', mintedUrl,
      ...exchange,
    },
  }
}

/** The former confirming trace: three counted baselines, a spoofed pair on a fresh count, a control that keeps counting. */
function makeXffInput() {
  const arm = (id: string, offsetMs: number, remaining: number, reset: number, spoofed = false) => ({
    hostWitness: witness(id), origin: 'https://api.example.test', method: 'POST', path: '/api/auth/login',
    status: 401, ts: NOW_MS + offsetMs, actor: 'anon', credentialFingerprint: 'a'.repeat(64),
    requestBodyHash: '1'.repeat(32), egressIp: '93.184.216.5',
    requestHeaders: { 'content-type': 'application/json', ...(spoofed ? { 'X-Forwarded-For': '198.51.100.77' } : {}) },
    responseHeaders: { 'RateLimit-Limit': '10', 'RateLimit-Remaining': String(remaining), 'RateLimit-Reset': String(reset) },
  })
  return {
    baseline: [arm('ex-b1', 0, 9, 60), arm('ex-b2', 1000, 8, 59), arm('ex-b3', 2000, 7, 58)],
    spoofed: arm('ex-sp1', 3000, 9, 60, true),
    spoofedFollowUp: arm('ex-sp2', 4000, 8, 59, true),
    postSpoofControl: arm('ex-ctrl', 5000, 6, 55),
  }
}

describe('Oracle 2: evaluateSignedUrlUploadPolicy (@kernel)', () => {
  it('TP: confirms unbounded GCS V4, AWS S3 V4, Azure SAS sp=cw, and S3 POST policy with non-expired timestamps & bucket allowlist', () => {
    assert.equal(evaluateSignedUrlUploadPolicy(makeSignedUrlInput()).confirmed, true)

    const s3Url = `https://media-bucket.s3.us-east-1.amazonaws.com/uploads/item.png?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Date=${VALID_ISO_DATE}&X-Amz-Expires=900&X-Amz-SignedHeaders=host&X-Amz-Signature=${HIGH_ENTROPY_SIG}`
    assert.equal(evaluateSignedUrlUploadPolicy(makeSignedUrlInput({
      handler: { allowedBuckets: ['media-bucket'], unauthenticatedMint: false },
      exchange: {
        persona: 'user-a', personaPrivilege: 'unprivileged', wireCredentialProvenance: memberProvenance('user-a'),
        mintedMethod: 'PUT', mintedUrl: s3Url,
        responseJson: { url: s3Url, method: 'PUT' },
      },
    })).confirmed, true)
    // BH101: a host-only SigV4 presign is byte-identical for GET and PUT; a script-claimed PUT is never upload intent.
    assert.equal(evaluateSignedUrlUploadPolicy(makeSignedUrlInput({
      handler: { allowedBuckets: ['media-bucket'], unauthenticatedMint: false },
      exchange: {
        persona: 'user-a', personaPrivilege: 'unprivileged', wireCredentialProvenance: memberProvenance('user-a'),
        mintedMethod: 'PUT', mintedUrl: s3Url,
        responseJson: { url: s3Url },
      },
    })).rejectedBy, 'signed_url_missing_upload_intent')
    // BH101: distinct wire methods (download GET + upload PUT) never resolve last-wins.
    assert.equal(evaluateSignedUrlUploadPolicy(makeSignedUrlInput({
      handler: { allowedBuckets: ['media-bucket'], unauthenticatedMint: false },
      exchange: {
        persona: 'user-a', personaPrivilege: 'unprivileged', wireCredentialProvenance: memberProvenance('user-a'),
        mintedMethod: 'PUT', mintedUrl: s3Url,
        responseJson: { download: { url: s3Url, method: 'GET' }, upload: { method: 'PUT' } },
      },
    })).rejectedBy, 'signed_url_method_conflict_with_response')
    // BH101 review: wire facts count only when bound to the minted URL's own object (or the root for Location-only).
    const unbound = (exchange: SignedUrlExchangeOverride) => evaluateSignedUrlUploadPolicy(
      makeSignedUrlInput({
        handler: { allowedBuckets: ['media-bucket'] }, exchange: { mintedMethod: null, mintedUrl: s3Url, ...exchange },
      }))
    assert.equal(unbound({ responseJson: { url: s3Url, _links: { self: { href: '/api/presign', method: 'POST' } } } }).rejectedBy,
      'signed_url_missing_upload_intent')
    assert.equal(unbound({ responseJson: { id: 'r1', links: [{ rel: 'self', method: 'POST' }] }, responseHeaders: { location: s3Url } })
      .rejectedBy, 'signed_url_missing_upload_intent')
    const looseDoc = b64({ expiration: '2026-06-02T00:00:00Z', conditions: [{ bucket: 'media-bucket' }] })
    assert.equal(unbound({ responseJson: { url: s3Url, audit: { policy: looseDoc } } }).rejectedBy, 'signed_url_missing_upload_intent')
    // BH101 review 2: a policy is intent only for a POST form; a URL held twice binds nothing; a bound PUT is not a POST form.
    assert.equal(unbound({ responseJson: { url: s3Url, policy: looseDoc } }).rejectedBy, 'signed_url_missing_upload_intent')
    assert.equal(unbound({ responseJson: { download: { url: s3Url }, audit: { lastIssued: s3Url, method: 'PUT' } } }).rejectedBy,
      'signed_url_missing_upload_intent')
    const root = 'https://media-bucket.s3.amazonaws.com/'
    assert.equal(unbound({
      mintedUrl: root,
      responseJson: { url: root, method: 'PUT', fields: { key: 'u/a.bin', policy: looseDoc, 'X-Amz-Signature': HIGH_ENTROPY_SIG } },
    }).confirmed, false)
    // BH101 review 3: a method beside any other link in the holder (nested, array, relative path, second form key) binds nothing.
    const putU = s3Url.replace('item.png', 'other.png')
    for (const responseJson of [
      { url: s3Url, uploadMethod: 'PUT', parts: [{ partNumber: 1, url: putU }] },
      { url: s3Url, uploadMethod: 'PUT', uploadUrls: [putU] },
      { url: s3Url, uploadMethod: 'PUT', upload: { url: putU } },
      { url: s3Url, uploadMethod: 'POST', action: '/api/files/q4/content' },
      { url: s3Url, uploadMethod: 'PUT', fields: {}, ' Fields': { url: putU } },
    ]) assert.equal(unbound({ responseJson }).rejectedBy, 'signed_url_missing_upload_intent', JSON.stringify(responseJson))
    // BH101 review 4: a URL also listed in an array is held twice; an echoed request method is a client claim; a
    // query-signed URL never rides a sibling POST form.
    assert.equal(unbound({ responseJson: { url: s3Url, method: 'PUT', download: { hrefs: [s3Url], verb: 'GET' } } }).rejectedBy,
      'signed_url_missing_upload_intent')
    assert.equal(unbound({ pathAndQuery: '/api/presign?filename=q4.pdf&method=PUT', responseJson: { url: s3Url, method: 'PUT' } })
      .rejectedBy, 'signed_url_missing_upload_intent')
    assert.equal(unbound({ requestBody: '{"filename":"q4.pdf","uploadMethod":"PUT"}',
      responseJson: { filename: 'q4.pdf', uploadMethod: 'PUT', url: s3Url } }).rejectedBy, 'signed_url_missing_upload_intent')
    const v2Url = `https://media-bucket.s3.amazonaws.com/u/a.bin?AWSAccessKeyId=AKIAREALKEY1234&Expires=1999999999&Signature=${HIGH_ENTROPY_SIG}`
    assert.equal(unbound({ mintedUrl: v2Url, responseJson: {
      url: v2Url, fields: { key: 'u/a.bin', policy: looseDoc, 'X-Amz-Signature': HIGH_ENTROPY_SIG },
    } }).confirmed, false)
    // Clean twin: an unsigned bucket root is writable only through its bound POST form, so a sibling CDN link keeps it.
    assert.equal(unbound({ mintedUrl: root, responseJson: {
      url: root, fileUrl: 'https://cdn.example.test/u/a.bin', fields: { key: 'u/a.bin', policy: looseDoc, 'X-Amz-Signature': HIGH_ENTROPY_SIG },
    } }).confirmed, true)

    const azUrl = `https://demoacct.blob.core.windows.net/uploads/a.bin?sv=2022-11-02&se=2026-06-02T00:00:00Z&sp=cw&sig=${HIGH_ENTROPY_SIG}`
    assert.equal(evaluateSignedUrlUploadPolicy(makeSignedUrlInput({
      handler: { allowedBuckets: ['demoacct/uploads'] },
      exchange: { mintedMethod: undefined, mintedUrl: azUrl, responseJson: { url: azUrl } },
    })).confirmed, true)

    const policy = b64({ expiration: '2026-06-02T00:00:00Z', conditions: [{ bucket: 'media-bucket' }, ['starts-with', '$key', 'uploads/']] })
    assert.equal(evaluateSignedUrlUploadPolicy(makeSignedUrlInput({
      handler: { allowedBuckets: ['media-bucket'] },
      exchange: {
        mintedMethod: 'POST', mintedUrl: 'https://media-bucket.s3.amazonaws.com/',
        fields: { key: 'uploads/a.bin', 'X-Amz-Signature': HIGH_ENTROPY_SIG, policy },
        responseJson: { url: 'https://media-bucket.s3.amazonaws.com/', fields: { key: 'uploads/a.bin', 'X-Amz-Signature': HIGH_ENTROPY_SIG, policy } },
      },
    })).confirmed, true)
    // BH101: a POST signature present only in script-claimed fields (not on the wire) is never evidence.
    assert.equal(evaluateSignedUrlUploadPolicy(makeSignedUrlInput({
      handler: { allowedBuckets: ['media-bucket'] },
      exchange: {
        mintedMethod: 'POST', mintedUrl: 'https://media-bucket.s3.amazonaws.com/',
        fields: { key: 'uploads/a.bin', 'X-Amz-Signature': HIGH_ENTROPY_SIG, policy },
        responseJson: { url: 'https://media-bucket.s3.amazonaws.com/', fields: { key: 'uploads/a.bin', policy } },
      },
    })).confirmed, false)
    // BH101 review: an equal signature elsewhere in the response (not the URL's own object or form) is not the POST signature.
    assert.equal(evaluateSignedUrlUploadPolicy(makeSignedUrlInput({
      handler: { allowedBuckets: ['media-bucket'] },
      exchange: {
        mintedMethod: 'POST', mintedUrl: 'https://media-bucket.s3.amazonaws.com/', fields: { signature: HIGH_ENTROPY_SIG },
        responseJson: { url: 'https://media-bucket.s3.amazonaws.com/', policy, webhook: { signature: HIGH_ENTROPY_SIG } },
      },
    })).confirmed, false)
  })

  it('FP #1 (SU-H1): rejects attested privileged personas, alice without personaPrivilege, and anon without '
    + 'wireCredentialProvenance.authenticated === false', () => {
    // The host-attested personaPrivilege is the sole authority; persona handles are opaque labels (no name wordlist).
    const byPersona = (persona: string, personaPrivilege: SignedUrlUploadPolicyInput['exchange']['personaPrivilege']) =>
      evaluateSignedUrlUploadPolicy(makeSignedUrlInput({
        handler: { unauthenticatedMint: false },
        exchange: { persona, personaPrivilege, wireCredentialProvenance: memberProvenance(persona) },
      }))
    assert.equal(byPersona('user-b', 'privileged').rejectedBy, 'signed_url_invalid_persona_privilege')
    assert.equal(byPersona('admin1', 'unprivileged').confirmed, true)
    assert.equal(evaluateSignedUrlUploadPolicy(makeSignedUrlInput({ handler: { unauthenticatedMint: false }, exchange: { persona: 'alice', personaPrivilege: undefined as unknown as 'unprivileged' } })).rejectedBy, 'signed_url_invalid_persona_privilege')
    assert.equal(evaluateSignedUrlUploadPolicy(makeSignedUrlInput({ exchange: { personaPrivilege: 'anon', wireCredentialProvenance: { ...ANON_PROVENANCE, authenticated: true } } })).rejectedBy, 'signed_url_anon_wire_provenance_missing')
  })

  it('FP #1b (d3b9c4fcf): an unprivileged privilege label is never trusted without persona-bound vault wire provenance', () => {
    const member = (wireCredentialProvenance: SignedUrlUploadPolicyInput['exchange']['wireCredentialProvenance']) =>
      evaluateSignedUrlUploadPolicy(makeSignedUrlInput({
        handler: { unauthenticatedMint: false },
        exchange: { persona: 'user-a', personaPrivilege: 'unprivileged', wireCredentialProvenance },
      }))
    const unbound = 'signed_url_unprivileged_wire_provenance_unbound'
    assert.equal(member(memberProvenance('user-a')).confirmed, true)
    assert.equal(member(null).rejectedBy, unbound)
    assert.equal(member(ANON_PROVENANCE).rejectedBy, unbound)
    // Another persona's vault credentials on the wire (e.g. a privileged handle) never back the declared low persona.
    assert.equal(member(memberProvenance('user-b')).rejectedBy, unbound)
    // Caller-supplied, observed, or session-jar credentials are not attributable to the declared persona.
    for (const extra of ['caller_self_minted', 'ephemeral_observed', 'session_jar']) {
      assert.equal(member({ ...memberProvenance('user-a'), sources: ['persona_vault', extra] }).rejectedBy, unbound, extra)
    }
    assert.equal(member({ ...memberProvenance('user-a'), sources: [] }).rejectedBy, unbound)
    // R3-05 review: broker authMutation mutates the persona's own vault token in place (sources stays ['persona_vault']),
    // and contradictory provenance fields (source, jar/caller lists, empty vault lists, anon credentials) must fail closed.
    assert.equal(member({ ...memberProvenance('user-a'), authMutated: true }).rejectedBy, unbound)
    assert.equal(member({ ...memberProvenance('user-a'), source: 'persona_and_jar' }).rejectedBy, unbound)
    assert.equal(member({ ...memberProvenance('user-a'), jarCookieNames: ['sid'] }).rejectedBy, unbound)
    assert.equal(member({ ...memberProvenance('user-a'), callerAuthHeaderNames: ['x-api-key'] }).rejectedBy, unbound)
    assert.equal(member({ ...memberProvenance('user-a'), vaultHeaderNames: [], vaultCookieNames: [] }).rejectedBy, unbound)
    assert.equal(member({ ...memberProvenance('user-a'), sources: ['persona_vault', 'csrf_bind'], authMutated: false }).confirmed, true)

    const anon = (wireCredentialProvenance: SignedUrlUploadPolicyInput['exchange']['wireCredentialProvenance']) =>
      evaluateSignedUrlUploadPolicy(makeSignedUrlInput({ exchange: { personaPrivilege: 'anon', wireCredentialProvenance } }))
    const anonMissing = 'signed_url_anon_wire_provenance_missing'
    assert.equal(anon({ ...ANON_PROVENANCE, sources: ['csrf_bind'], authMutated: false }).confirmed, true)
    assert.equal(anon({ ...ANON_PROVENANCE, authMutated: true }).rejectedBy, anonMissing)
    assert.equal(anon({ ...ANON_PROVENANCE, personaHandle: 'user-a' }).rejectedBy, anonMissing)
    assert.equal(anon({ ...ANON_PROVENANCE, source: 'persona_vault' }).rejectedBy, anonMissing)
    assert.equal(anon({ ...ANON_PROVENANCE, sources: ['persona_vault'] }).rejectedBy, anonMissing)
    assert.equal(anon({ ...ANON_PROVENANCE, vaultHeaderNames: ['authorization'] }).rejectedBy, anonMissing)
    assert.equal(anon({ ...ANON_PROVENANCE, jarCookieNames: ['sid'] }).rejectedBy, anonMissing)
    assert.equal(anon({ ...ANON_PROVENANCE, callerAuthHeaderNames: ['x-api-key'] }).rejectedBy, anonMissing)
  })

  it('FP #2 (Med): rejects duplicate X-Goog-SignedHeaders where second carries x-goog-content-length-range', () => {
    const dupUrl = `https://storage.googleapis.com/demo-uploads/a.bin?X-Goog-Algorithm=GOOG4-RSA-SHA256&X-Goog-Date=${VALID_ISO_DATE}&X-Goog-Expires=900&X-Goog-SignedHeaders=host&X-Goog-SignedHeaders=host%3Bx-goog-content-length-range&X-Goog-Signature=${HIGH_ENTROPY_SIG}`
    const res = evaluateSignedUrlUploadPolicy(makeSignedUrlInput({ exchange: { mintedUrl: dupUrl, responseJson: { url: dupUrl } } }))
    assert.equal(res.confirmed, false)
    assert.equal(res.rejectedBy, 'signed_url_duplicate_auth_param')
  })

  it('FP #3 (Med): rejects signed content-md5, x-amz-checksum-sha256, non-UNSIGNED-PAYLOAD sha256, and responseJson hidden size headers', () => {
    const md5Url = `https://demo-uploads.s3.amazonaws.com/a.bin?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Date=${VALID_ISO_DATE}&X-Amz-Expires=900&X-Amz-SignedHeaders=content-md5%3Bhost&X-Amz-Signature=${HIGH_ENTROPY_SIG}`
    assert.equal(evaluateSignedUrlUploadPolicy(makeSignedUrlInput({ exchange: { mintedUrl: md5Url, responseJson: { url: md5Url } } })).rejectedBy, 'signed_url_bounded_signed_header')

    const csumUrl = `https://demo-uploads.s3.amazonaws.com/a.bin?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Date=${VALID_ISO_DATE}&X-Amz-Expires=900&X-Amz-SignedHeaders=x-amz-checksum-sha256%3Bhost&X-Amz-Signature=${HIGH_ENTROPY_SIG}`
    assert.equal(evaluateSignedUrlUploadPolicy(makeSignedUrlInput({ exchange: { mintedUrl: csumUrl, responseJson: { url: csumUrl } } })).rejectedBy, 'signed_url_bounded_signed_header')

    const baseUrl = makeSignedUrlInput().exchange.mintedUrl
    const respBound = evaluateSignedUrlUploadPolicy(makeSignedUrlInput({
      exchange: { responseJson: { url: baseUrl, headers: { 'x-goog-content-length-range': '0,1048576' } } },
    }))
    assert.equal(respBound.rejectedBy, 'signed_url_bounded_response_json')

    // M2: mintedUrl not in responseJson, and mintedMethod conflicting with responseJson.method
    const missingInResp = evaluateSignedUrlUploadPolicy(makeSignedUrlInput({
      exchange: { responseJson: { url: 'https://storage.googleapis.com/demo-uploads/different-file.bin' } },
    }))
    assert.equal(missingInResp.rejectedBy, 'signed_url_not_in_response')

    const methodConflict = evaluateSignedUrlUploadPolicy(makeSignedUrlInput({
      exchange: { mintedMethod: 'PUT', responseJson: { uploadUrl: baseUrl, method: 'POST' } },
    }))
    assert.equal(methodConflict.rejectedBy, 'signed_url_method_conflict_with_response')
  })

  it('BH110: a signed x-amz-content-sha256 is unbounded only on a wire UNSIGNED-PAYLOAD bound to the minted URL', () => {
    const shaUrl = `https://demo-uploads.s3.amazonaws.com/a.bin?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Date=${VALID_ISO_DATE}&X-Amz-Expires=900&X-Amz-SignedHeaders=host%3Bx-amz-content-sha256&X-Amz-Signature=${HIGH_ENTROPY_SIG}`
    const unsigned = { 'x-amz-content-sha256': 'UNSIGNED-PAYLOAD' }
    const run = (exchange: SignedUrlExchangeOverride) =>
      evaluateSignedUrlUploadPolicy(makeSignedUrlInput({ exchange: { mintedUrl: shaUrl, ...exchange } }))
    // Script-claimed mintedHeaders are reject-only: they never waive a signed content-sha256 bound.
    for (const responseJson of [
      { url: shaUrl, method: 'PUT' },
      // Unbound wire claims: beside another link, on a parent object, or in a holder of a URL held twice.
      { url: shaUrl, method: 'PUT', headers: unsigned, next: shaUrl.replace('a.bin', 'b.bin') },
      { headers: unsigned, upload: { url: shaUrl, method: 'PUT' } },
      { upload: { url: shaUrl, method: 'PUT', headers: unsigned }, audit: { url: shaUrl } },
    ]) assert.equal(run({ mintedHeaders: unsigned, responseJson }).confirmed, false, JSON.stringify(responseJson))
    assert.equal(run({ mintedHeaders: unsigned, responseJson: { url: shaUrl, method: 'PUT' } }).rejectedBy,
      'signed_url_bounded_signed_header')
    // Review: a value the mint request carries is a client echo; a non-string value is never the header value.
    const echoed = { requestBody: JSON.stringify({ headers: unsigned }), responseJson: { url: shaUrl, method: 'PUT', headers: unsigned } }
    assert.equal(run(echoed).rejectedBy, 'signed_url_bounded_signed_header')
    assert.equal(run({ responseJson: { url: shaUrl, method: 'PUT', headers: { 'x-amz-content-sha256': ['UNSIGNED-PAYLOAD'] } } })
      .confirmed, false)
    // Clean twins: the URL's own holder (or its `headers` sibling) names UNSIGNED-PAYLOAD on the wire.
    assert.equal(run({ responseJson: { url: shaUrl, method: 'PUT', headers: unsigned } }).confirmed, true)
    assert.equal(run({ responseJson: { url: shaUrl, method: 'PUT', ...unsigned } }).confirmed, true)
  })

  it('FP #4 (SU-H2): rejects reflected mintedUrl in requestBody and rejects out-of-allowlist bucket', () => {
    const base = makeSignedUrlInput()
    const refl = evaluateSignedUrlUploadPolicy(makeSignedUrlInput({
      exchange: { requestBody: JSON.stringify({ next: base.exchange.mintedUrl }) },
    }))
    assert.equal(refl.rejectedBy, 'signed_url_reflected_from_request')

    const evilUrl = `https://evil-bucket.s3.amazonaws.com/a.bin?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Date=${VALID_ISO_DATE}&X-Amz-Expires=900&X-Amz-SignedHeaders=host&X-Amz-Signature=${HIGH_ENTROPY_SIG}`
    const badBucket = evaluateSignedUrlUploadPolicy(makeSignedUrlInput({
      exchange: { mintedUrl: evilUrl, responseJson: { url: evilUrl } },
    }))
    assert.equal(badBucket.rejectedBy, 'signed_url_bucket_not_in_allowlist')
  })

  it('FP #6 (clean twin): rejects read-only GET download presigns that sign read-compatible x-amz-*/x-goog-* headers', () => {
    const s3Get = (signedHeaders: string, extra = '') =>
      'https://demo-uploads.s3.amazonaws.com/reports/a.pdf?X-Amz-Algorithm=AWS4-HMAC-SHA256'
      + `&X-Amz-Date=${VALID_ISO_DATE}&X-Amz-Expires=900&X-Amz-SignedHeaders=${signedHeaders}${extra}`
      + `&X-Amz-Signature=${HIGH_ENTROPY_SIG}`
    const gcsGet = (signedHeaders: string) =>
      'https://storage.googleapis.com/demo-uploads/reports/a.pdf?X-Goog-Algorithm=GOOG4-RSA-SHA256'
      + `&X-Goog-Date=${VALID_ISO_DATE}&X-Goog-Expires=900&X-Goog-SignedHeaders=${signedHeaders}`
      + `&X-Goog-Signature=${HIGH_ENTROPY_SIG}`
    const evalUrl = (url: string) => evaluateSignedUrlUploadPolicy(makeSignedUrlInput({
      exchange: { mintedMethod: null, mintedUrl: url, responseJson: { downloadUrl: url } },
    }))
    for (const url of [
      s3Get('host%3Bx-amz-request-payer'),
      s3Get('host%3Bx-amz-expected-bucket-owner%3Bx-amz-security-token'),
      s3Get('host%3Bx-amz-server-side-encryption-customer-algorithm%3Bx-amz-server-side-encryption-customer-key'),
      s3Get('host%3Bx-amz-checksum-mode'),
      s3Get('host', '&partNumber=2'),
      s3Get('host', '&uploadId=abc123'),
      gcsGet('host%3Bx-goog-user-project'),
      gcsGet('host%3Bx-goog-encryption-key%3Bx-goog-encryption-key-sha256'),
    ]) {
      const res = evalUrl(url)
      assert.equal(res.confirmed, false)
      assert.equal(res.rejectedBy, 'signed_url_missing_upload_intent', url)
    }
    // Twin TPs: protocol write-only signed headers / UploadPart sub-resource / hoisted write header still carry intent.
    for (const url of [
      s3Get('host%3Bx-amz-acl'),
      s3Get('host%3Bx-amz-meta-owner'),
      s3Get('host', '&uploadId=abc123&partNumber=2'),
      s3Get('host', '&x-amz-storage-class=STANDARD'),
      gcsGet('host%3Bx-goog-resumable'),
    ]) {
      assert.equal(evalUrl(url).confirmed, true, url)
    }
  })

  it('TP: non-v4 schemes (Azure SAS, POST policy) carry no protocol 7-day expiry cap (v4 X-Amz-Expires cap pinned in FP #5)', () => {
    const azUrl = `https://demoacct.blob.core.windows.net/uploads/a.bin?sv=2022-11-02&se=2026-07-01T00:00:00Z&sp=cw&sig=${HIGH_ENTROPY_SIG}`
    assert.equal(evaluateSignedUrlUploadPolicy(makeSignedUrlInput({
      handler: { allowedBuckets: ['demoacct/uploads'] },
      exchange: { mintedMethod: undefined, mintedUrl: azUrl, responseJson: { url: azUrl } },
    })).confirmed, true)
    const policy = b64({ expiration: '2026-07-01T00:00:00Z', conditions: [{ bucket: 'media-bucket' }] })
    assert.equal(evaluateSignedUrlUploadPolicy(makeSignedUrlInput({
      handler: { allowedBuckets: ['media-bucket'] },
      exchange: {
        mintedMethod: 'POST', mintedUrl: 'https://media-bucket.s3.amazonaws.com/',
        fields: { key: 'uploads/a.bin', 'X-Amz-Signature': HIGH_ENTROPY_SIG, policy },
        responseJson: { url: 'https://media-bucket.s3.amazonaws.com/', fields: { key: 'uploads/a.bin', 'X-Amz-Signature': HIGH_ENTROPY_SIG, policy } },
      },
    })).confirmed, true)
  })

  it('FP #5 (Med/Low): rejects expired, future-dated, >7d expiry, AWS example credential, double-encoded SignedHeaders, unbranded witness, and non-string mintedUrl', () => {
    const expUrl = `https://demo-uploads.s3.amazonaws.com/a.bin?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Date=20200101T000000Z&X-Amz-Expires=60&X-Amz-SignedHeaders=host&X-Amz-Signature=${HIGH_ENTROPY_SIG}`
    assert.equal(evaluateSignedUrlUploadPolicy(makeSignedUrlInput({
      exchange: { mintedUrl: expUrl, responseJson: { url: expUrl, method: 'PUT' } },
    })).rejectedBy, 'signed_url_expired')

    const futureUrl = `https://demo-uploads.s3.amazonaws.com/a.bin?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Date=20260601T121000Z&X-Amz-Expires=900&X-Amz-SignedHeaders=host&X-Amz-Signature=${HIGH_ENTROPY_SIG}`
    assert.equal(evaluateSignedUrlUploadPolicy(makeSignedUrlInput({
      exchange: { mintedUrl: futureUrl, responseJson: { url: futureUrl, method: 'PUT' } },
    })).rejectedBy, 'signed_url_future_dated')

    const longExpUrl = `https://demo-uploads.s3.amazonaws.com/a.bin?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Date=${VALID_ISO_DATE}&X-Amz-Expires=700000&X-Amz-SignedHeaders=host&X-Amz-Signature=${HIGH_ENTROPY_SIG}`
    assert.equal(evaluateSignedUrlUploadPolicy(makeSignedUrlInput({
      exchange: { mintedUrl: longExpUrl, responseJson: { url: longExpUrl, method: 'PUT' } },
    })).rejectedBy, 'signed_url_excessive_expiry')

    const exCredUrl = `https://demo-uploads.s3.amazonaws.com/a.bin?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE/20260601/us-east-1/s3/aws4_request&X-Amz-Date=${VALID_ISO_DATE}&X-Amz-Expires=900&X-Amz-SignedHeaders=host&X-Amz-Signature=${HIGH_ENTROPY_SIG}`
    assert.equal(evaluateSignedUrlUploadPolicy(makeSignedUrlInput({ exchange: { mintedUrl: exCredUrl, responseJson: { url: exCredUrl } } })).rejectedBy, 'signed_url_example_credential_rejected')

    const dblEncUrl = `https://storage.googleapis.com/demo-uploads/a.bin?X-Goog-Algorithm=GOOG4-RSA-SHA256&X-Goog-Date=${VALID_ISO_DATE}&X-Goog-Expires=900&X-Goog-SignedHeaders=host%253Bx-goog-content-length-range&X-Goog-Signature=${HIGH_ENTROPY_SIG}`
    assert.equal(evaluateSignedUrlUploadPolicy(makeSignedUrlInput({ exchange: { mintedUrl: dblEncUrl, responseJson: { url: dblEncUrl } } })).rejectedBy, 'signed_url_invalid_signed_header_token')

    assert.equal(evaluateSignedUrlUploadPolicy(makeSignedUrlInput({ exchange: { hostWitness: forgedWitness('ex-url-001') } })).rejectedBy, 'signed_url_unverified_exchange')
    assert.equal(evaluateSignedUrlUploadPolicy(makeSignedUrlInput({ exchange: { mintedUrl: 12345 as unknown as string } })).rejectedBy, 'signed_url_invalid_url')
  })
})

describe('Oracle 3: xff_ratelimit_bypass has no Tier-1 evaluator (@kernel)', () => {
  it('the former confirming trace, whole or cut short, reaches no kernel verdict', () => {
    const trace = makeXffInput()
    assertXffCaseUnconfirmable(trace)
    assertXffCaseUnconfirmable({ ...trace, postSpoofControl: undefined })
  })
})
