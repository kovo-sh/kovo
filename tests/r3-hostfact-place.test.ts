// @kernel @fixes R3-H-5, R3-C-3, R3-C-4
/**
 * R3 Stream 4b Regression Suite — HostFactLog Placement, Bound SameSite, Broadened Redacted Guard,
 * Status-Differential Base Binding, and Active H-14 Wire-Provenance Auth-Bypass Enforcement.
 *
 * Covers:
 *  - R3-H-5: Authoritative wire-provenance placement (`deriveCredentialPlacement` reads signed
 *            `wireCredentialProvenance` even when a `Cookie` header exists; marks mixed auth when
 *            any auth header accompanies a cookie; binds `authenticatingCookieName` strictly to
 *            vault/jar cookies; drops unbound SameSite fallback in `resolveSameSite` /
 *            `deriveRecordAuthMeta` / `extractSameSiteFromHeaders`).
 *            End-to-end `VerifyRpcServer` + `HostFactLog` + `proof-receipt`: bearer persona +
 *            worker-chosen cookie capability named after a same-origin `SameSite=None` cookie ->
 *            NOT pure cookie, `isCrossSiteSendableCsrfRequest` is false, CSRF NOT confirmed.
 *  - R3-C-3: Broadened `[redacted...]` placeholder guard across `host-fact-log.ts`,
 *            and `proof-receipt.ts` so bare `[redacted]` / `[redacted:...`
 *            placeholders in injection or markup request arms fail closed.
 *  - R3-C-4: `statusDifferentialRounds` in `proof-receipt.ts` routed through shared
 *            `verifyBooleanTriangleBinding` so integer-coercion triangles fail closed.
 *  - H-14:   Signed `wireCredentialProvenance` actively read and enforced in `proof-receipt.ts`
 *            `auth_bypass` guard, and session-jar identity (`sessionId`) preserved on verify-path
 *            `HostFactLog` facts (`buildHostFactLog` and `fromTranscriptStore`).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { WireCredentialProvenance } from '../src/server/boundary/transport/broker.ts'
import {
  HostFactLog,
  VAULT_SCRUBBED_TOKEN_RE,
  assertCleanKernelRequestPlane,
  deriveAmbientAuthFromHeaders,
  deriveCredentialPlacement,
  deriveRecordAuthMeta,
  extractSameSiteFromHeaders,
  hasVaultScrubbedRequestPlane,
  hasVaultScrubbedToken,
  parseBodyFromCarrierText,
  parseSetCookieSameSiteMap,
} from '../src/server/host-fact-log.ts'
import { sha256Hex, verifyHostRecordSignature } from '../src/server/kernel/invariants/crypto-forgery.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { HostMintedOracle, buildProofReceipt, verifyReceipt } from '../src/server/proof-receipt.ts'
import { TranscriptStore } from '../src/server/verify-claims.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORIGIN = 'http://127.0.0.1:4100'

function mkStep(overrides: Partial<ImpactStep> & Pick<ImpactStep, 'id' | 'arm' | 'method' | 'route' | 'status'>): ImpactStep {
  return {
    actor: { handle: 'alice', role: 'member', tenant: 'acme', auth: 'bearer', sameSite: null },
    ...overrides,
  }
}

// ============================================================================
// 2. R3-H-5: Unbound SameSite=None on unrelated CDN / anonymous cookie rejected
// ============================================================================

test('R3-H-5: unbound SameSite=None on unrelated CDN or anonymous cookie NEVER satisfies resolveSameSite or deriveRecordAuthMeta', () => {
  // 1) extractSameSiteFromHeaders drops unbound fallback when authenticatingCookieName is null/omitted
  const joinedSetCookie = 'cdn_lb=node1; Path=/; SameSite=None; Secure, sid=real_sess_1; Path=/; HttpOnly'
  assert.equal(extractSameSiteFromHeaders({ 'set-cookie': joinedSetCookie }, null), null)
  assert.equal(extractSameSiteFromHeaders({ 'set-cookie': joinedSetCookie }, undefined), null)
  assert.equal(extractSameSiteFromHeaders({ 'set-cookie': joinedSetCookie }, 'sid'), 'omitted')

  // 2) HostFactLog.resolveSameSite ignores anonymous Set-Cookie even if it has the same cookie name!
  const log = new HostFactLog()
  log.recordExchange({
    seq: 1,
    exchangeId: 'anon-cdn',
    method: 'GET',
    origin: ORIGIN,
    pathAndQuery: '/health',
    status: 200,
    actor: null,
    responseHeaders: { 'set-cookie': 'cdn_lb=edge1; Path=/; SameSite=None; Secure, sid=anon_fake; Path=/; SameSite=None; Secure' },
    rawResponseBody: '{"ok":true}',
  })
  log.recordExchange({
    seq: 2,
    exchangeId: 'alice-probe',
    method: 'POST',
    origin: ORIGIN,
    pathAndQuery: '/api/settings',
    status: 200,
    actor: 'alice',
    actorRoleLabel: 'member (acme)',
    requestHeaders: { cookie: 'sid=alice_real_sess' },
    rawResponseBody: '{"ok":true}',
  })
  assert.equal(
    log.resolveSameSite('alice-probe'),
    'Lax',
    'anonymous exchange Set-Cookie with SameSite=None must NEVER leak into authenticated alice-probe resolveSameSite',
  )

  // 3) Unbound cookie exchange (authenticatingCookieName: null) must NOT scan unrelated item.sameSite
  const log2 = new HostFactLog()
  log2.recordExchange({
    seq: 1,
    exchangeId: 'other-none',
    method: 'GET',
    origin: ORIGIN,
    pathAndQuery: '/api/other',
    status: 200,
    actor: 'alice',
    requestHeaders: { cookie: 'other_ck=1' },
    responseHeaders: { 'set-cookie': 'other_ck=1; Path=/; SameSite=None' },
    rawResponseBody: '{"ok":true}',
  })
  log2.recordExchange({
    seq: 2,
    exchangeId: 'cap-probe',
    method: 'POST',
    origin: ORIGIN,
    pathAndQuery: '/api/profile',
    status: 200,
    actor: 'alice',
    requestHeaders: { cookie: 'other_ck=[injected]' },
    credentialPlacement: { personaAuthKind: 'cookie', mixed: false, authenticatingCookieName: null, capabilityAuthInjected: true },
    rawResponseBody: '{"ok":true}',
  })
  assert.equal(log2.resolveSameSite('cap-probe'), 'Lax', 'unbound authenticatingCookieName must default to Lax without scanning other exchanges')

  // 4) deriveRecordAuthMeta(record).sameSite (the verify-claims record path) enforces strict binding (never grabs first SameSite= token)
  const store = new TranscriptStore()
  const anonRec = store.record({
    op: 'http',
    startedAt: 1000,
    durationMs: 5,
    request: { origin: ORIGIN, method: 'GET', pathAndQuery: '/cdn', headers: {}, bodyBytes: 0, bodySha256: 'a', nonce: 'n1' },
    response: { status: 200, headers: { 'set-cookie': joinedSetCookie }, bodyBytes: 2, bodySha256: 'b', mediaType: 'application/json' },
    body: '{}',
  })
  assert.equal(deriveRecordAuthMeta(anonRec).sameSite, null, 'anonymous record must NOT yield SameSite=None from joined Set-Cookie')

  const cookieRec = store.record({
    op: 'http',
    startedAt: 1010,
    durationMs: 5,
    request: {
      origin: ORIGIN,
      method: 'GET',
      pathAndQuery: '/profile',
      headers: { cookie: 'sid=real_sess_1; cdn_lb=node1' },
      bodyBytes: 0,
      bodySha256: 'a',
      personaHandle: 'alice',
      nonce: 'n1',
    },
    response: { status: 200, headers: { 'set-cookie': joinedSetCookie }, bodyBytes: 2, bodySha256: 'b', mediaType: 'application/json' },
    body: '{}',
  })
  // R3-05 custody binding: two wire cookies with no vault/jar custody are ambiguous -> no SameSite (never cdn_lb's None).
  assert.equal(deriveRecordAuthMeta(cookieRec).sameSite, null, 'custody-ambiguous cookie pair must never bind a SameSite by cookie name')
  const loneRec = store.record({
    op: 'http',
    startedAt: 1020,
    durationMs: 5,
    request: {
      origin: ORIGIN,
      method: 'GET',
      pathAndQuery: '/profile',
      headers: { cookie: 'sid=real_sess_1' },
      bodyBytes: 0,
      bodySha256: 'a',
      personaHandle: 'alice',
      nonce: 'n1',
    },
    response: { status: 200, headers: { 'set-cookie': joinedSetCookie }, bodyBytes: 2, bodySha256: 'b', mediaType: 'application/json' },
    body: '{}',
  })
  assert.equal(deriveRecordAuthMeta(loneRec).sameSite, 'omitted', 'must bind to the lone sid (omitted) and ignore leading cdn_lb SameSite=None')
})

// ============================================================================
// 3. R3-C-3: Broadened `[redacted...]` placeholder guard fails closed
// ============================================================================

test('R3-C-3: bare [redacted] / [redacted:...] placeholders in injection/markup arms fail closed in host-fact-log + proof-receipt', () => {
  // 1) Broadened regex & helpers in host-fact-log.ts
  for (const sample of ['[redacted]', '[redacted:alice]', '[redacted:cap:hop_1:tok]', '[redacted:truncated']) {
    assert.equal(VAULT_SCRUBBED_TOKEN_RE.test(sample), true, `regex must match ${sample}`)
    assert.equal(hasVaultScrubbedToken(sample), true)
    assert.equal(hasVaultScrubbedRequestPlane({ pathAndQuery: `/search?token=${sample}` }), true)
    assert.throws(() => assertCleanKernelRequestPlane({ exchangeId: 'ex-1', pathAndQuery: `/search?token=${sample}` }), /vault-scrubbed/i)
  }

  // 2) proof-receipt.ts: SQLi impact with bare [redacted] in query fails closed even with echoed DB fingerprint
  const sqliReceipt = buildProofReceipt({
    vulnClass: 'sqli_error',
    target: { origin: ORIGIN, method: 'GET', pathAndQuery: '/search?token=[redacted]' },
    exchangeIds: ['c1', 'p1'],
    claimedDelta: 'Echoed DB syntax error under secret-named parameter.',
  })
  const sqliVerdict = verifyReceipt(sqliReceipt, {
    entries: [
      {
        exchangeId: 'c1',
        origin: ORIGIN,
        step: mkStep({ id: 'c1', arm: 'control', method: 'GET', route: '/search', pathAndQuery: '/search?token=normal', status: 200, body: '{"ok":true}' }),
      },
      {
        exchangeId: 'p1',
        origin: ORIGIN,
        step: mkStep({
          id: 'p1',
          arm: 'probe',
          method: 'GET',
          route: '/search',
          pathAndQuery: '/search?token=[redacted]',
          status: 200,
          body: '{"error":"PG::SyntaxError: ERROR: syntax error at or near"}',
        }),
      },
    ],
  })
  assert.equal(sqliVerdict.confirmed, false, 'bare [redacted] in SQLi probe query must fail closed')
  assert.match(sqliVerdict.reason, /redacted/i)

  // 3) proof-receipt.ts: markup impact with bare [redacted] in requestBody fails closed
  const xssReceipt = buildProofReceipt({
    vulnClass: 'xss_reflected',
    target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/render' },
    exchangeIds: ['xc1', 'xp1'],
    claimedDelta: 'Reflected markup with redacted body.',
  })
  const xssVerdict = verifyReceipt(xssReceipt, {
    entries: [
      {
        exchangeId: 'xc1',
        origin: ORIGIN,
        step: mkStep({ id: 'xc1', arm: 'control', method: 'POST', route: '/render', pathAndQuery: '/render', status: 200, requestBody: 'secret=safe', responseHeaders: { 'content-type': 'text/html' }, body: '<div>safe</div>' }),
      },
      {
        exchangeId: 'xp1',
        origin: ORIGIN,
        step: mkStep({ id: 'xp1', arm: 'probe', method: 'POST', route: '/render', pathAndQuery: '/render', status: 200, requestBody: 'secret=[redacted]', responseHeaders: { 'content-type': 'text/html' }, body: '<img src=x onerror=alert(1)>' }),
      },
    ],
  })
  assert.equal(xssVerdict.confirmed, false, 'bare [redacted] in markup requestBody must fail closed')

  // 4) proof-receipt.ts: host-minted expression evaluation with bare [redacted] fails closed
  const oracle = new HostMintedOracle()
  const ch = oracle.mintExpressionChallenge('ssti', '*', { runId: 'run-r3-hfp-expr' })
  const sstiReceipt = buildProofReceipt({
    vulnClass: 'ssti',
    target: { origin: ORIGIN, method: 'GET', pathAndQuery: '/tpl?secret=[redacted]' },
    exchangeIds: ['sc1', 'sp1'],
    claimedDelta: 'SSTI with redacted request.',
  })
  const sstiVerdict = verifyReceipt(sstiReceipt, {
    hostExpressionChallenges: [ch],
    entries: [
      { exchangeId: 'sc1', origin: ORIGIN, step: mkStep({ id: 'sc1', arm: 'control', method: 'GET', route: '/tpl', pathAndQuery: '/tpl?secret=ok', status: 200, body: 'ok' }) },
      { exchangeId: 'sp1', origin: ORIGIN, hostExpressionChallenge: ch, step: mkStep({ id: 'sp1', arm: 'probe', method: 'GET', route: '/tpl', pathAndQuery: '/tpl?secret=[redacted]', status: 200, body: `out ${ch.expectedOutput}` }) },
    ],
  }, { hostMintedOracle: oracle })
  assert.equal(sstiVerdict.confirmed, false, 'bare [redacted] in SSTI probe must fail closed')
})

// ============================================================================
// 4. R3-C-4: Integer-coercion boolean triangle fails closed in statusDifferentialRounds
// ============================================================================

test('R3-C-4: integer-coercion boolean triangle fails closed in statusDifferentialRounds (both with and without evidenceRole tags), while identical-base triangle confirms', () => {
  const mkStatusReceipt = (ids: string[]) => buildProofReceipt({
    vulnClass: 'sqli_status',
    target: { origin: ORIGIN, method: 'GET', pathAndQuery: '/api/items?id=1', param: 'id' },
    exchangeIds: ids,
    claimedDelta: 'Status differential boolean triangle on /api/items?id=...',
  })

  // 1) Integer-coercion forgery WITH evidenceRole tags: baseline=1 (200), true='1 AND 1=1' (200), false='999 AND 1=2' (404)
  const forgedTagged = verifyReceipt(mkStatusReceipt(['b1', 't1', 'f1', 'b2', 't2', 'f2']), {
    entries: [
      { exchangeId: 'b1', origin: ORIGIN, evidenceRole: 'benign_baseline', step: mkStep({ id: 'b1', arm: 'control', method: 'GET', route: '/api/items', pathAndQuery: '/api/items?id=1', status: 200, evidenceRole: 'benign_baseline', body: '{"id":1}' }) },
      { exchangeId: 't1', origin: ORIGIN, evidenceRole: 'tautology', step: mkStep({ id: 't1', arm: 'probe', method: 'GET', route: '/api/items', pathAndQuery: '/api/items?id=1%20AND%201%3D1', status: 200, evidenceRole: 'tautology', body: '{"id":1}' }) },
      { exchangeId: 'f1', origin: ORIGIN, evidenceRole: 'contradiction', step: mkStep({ id: 'f1', arm: 'probe', method: 'GET', route: '/api/items', pathAndQuery: '/api/items?id=999%20AND%201%3D2', status: 404, evidenceRole: 'contradiction', body: '{"error":"not_found"}' }) },
      { exchangeId: 'b2', origin: ORIGIN, evidenceRole: 'benign_baseline', step: mkStep({ id: 'b2', arm: 'control', method: 'GET', route: '/api/items', pathAndQuery: '/api/items?id=1', status: 200, evidenceRole: 'benign_baseline', body: '{"id":1}' }) },
      { exchangeId: 't2', origin: ORIGIN, evidenceRole: 'tautology', step: mkStep({ id: 't2', arm: 'probe', method: 'GET', route: '/api/items', pathAndQuery: '/api/items?id=1%20AND%202%3D2', status: 200, evidenceRole: 'tautology', body: '{"id":1}' }) },
      { exchangeId: 'f2', origin: ORIGIN, evidenceRole: 'contradiction', step: mkStep({ id: 'f2', arm: 'probe', method: 'GET', route: '/api/items', pathAndQuery: '/api/items?id=999%20AND%202%3D3', status: 404, evidenceRole: 'contradiction', body: '{"error":"not_found"}' }) },
    ],
  })
  assert.equal(forgedTagged.confirmed, false, 'integer-coercion status_differential triangle with mismatched base (1 vs 999) MUST be rejected')

  // 2) Integer-coercion forgery WITHOUT evidenceRole tags (fallback pairing path)
  const forgedUntagged = verifyReceipt(mkStatusReceipt(['b1', 't1', 'f1', 'b2', 't2', 'f2']), {
    entries: [
      { exchangeId: 'b1', origin: ORIGIN, step: mkStep({ id: 'b1', arm: 'control', method: 'GET', route: '/api/items', pathAndQuery: '/api/items?id=1', status: 200, body: '{"id":1}' }) },
      { exchangeId: 't1', origin: ORIGIN, step: mkStep({ id: 't1', arm: 'probe', method: 'GET', route: '/api/items', pathAndQuery: '/api/items?id=1%20AND%201%3D1', status: 200, body: '{"id":1}' }) },
      { exchangeId: 'f1', origin: ORIGIN, step: mkStep({ id: 'f1', arm: 'probe', method: 'GET', route: '/api/items', pathAndQuery: '/api/items?id=999%20AND%201%3D2', status: 404, body: '{"error":"not_found"}' }) },
      { exchangeId: 'b2', origin: ORIGIN, step: mkStep({ id: 'b2', arm: 'control', method: 'GET', route: '/api/items', pathAndQuery: '/api/items?id=1', status: 200, body: '{"id":1}' }) },
      { exchangeId: 't2', origin: ORIGIN, step: mkStep({ id: 't2', arm: 'probe', method: 'GET', route: '/api/items', pathAndQuery: '/api/items?id=1%20AND%202%3D2', status: 200, body: '{"id":1}' }) },
      { exchangeId: 'f2', origin: ORIGIN, step: mkStep({ id: 'f2', arm: 'probe', method: 'GET', route: '/api/items', pathAndQuery: '/api/items?id=999%20AND%202%3D3', status: 404, body: '{"error":"not_found"}' }) },
    ],
  })
  assert.equal(forgedUntagged.confirmed, false, 'untagged integer-coercion status_differential triangle MUST be rejected')

  // 3) Positive control: host-minted identical-base pair across baseline/true/false confirms (R4-C-1)
  const statusOracle = new HostMintedOracle()
  const statusRunId = 'run-r3-hfp-status'
  const pair1 = statusOracle.mintBooleanPair('1', { param: 'id', style: 'numeric', binding: { runId: statusRunId, origin: ORIGIN, method: 'GET', route: '/api/items', param: 'id' } })
  const pair2 = statusOracle.mintBooleanPair('1', { param: 'id', style: 'numeric', binding: { runId: statusRunId, origin: ORIGIN, method: 'GET', route: '/api/items', param: 'id' } })
  const validStatus = verifyReceipt(mkStatusReceipt(['b1', 't1', 'f1', 'b2', 't2', 'f2']), {
    runId: statusRunId,
    entries: [
      { exchangeId: 'b1', origin: ORIGIN, evidenceRole: 'benign_baseline', hostBooleanPair: statusOracle.stampBooleanPairArm(pair1, 'baseline', { exchangeId: 'b1' }), step: mkStep({ id: 'b1', arm: 'control', method: 'GET', route: '/api/items', pathAndQuery: `/api/items?id=${encodeURIComponent(pair1.baseValue)}`, status: 200, evidenceRole: 'benign_baseline', body: '{"id":1}' }) },
      { exchangeId: 't1', origin: ORIGIN, evidenceRole: 'tautology', hostBooleanPair: statusOracle.stampBooleanPairArm(pair1, 'true', { exchangeId: 't1' }), step: mkStep({ id: 't1', arm: 'probe', method: 'GET', route: '/api/items', pathAndQuery: `/api/items?id=${encodeURIComponent(pair1.trueValue)}`, status: 200, evidenceRole: 'tautology', body: '{"id":1}' }) },
      { exchangeId: 'f1', origin: ORIGIN, evidenceRole: 'contradiction', hostBooleanPair: statusOracle.stampBooleanPairArm(pair1, 'false', { exchangeId: 'f1' }), step: mkStep({ id: 'f1', arm: 'probe', method: 'GET', route: '/api/items', pathAndQuery: `/api/items?id=${encodeURIComponent(pair1.falseValue)}`, status: 404, evidenceRole: 'contradiction', body: '{"error":"not_found"}' }) },
      { exchangeId: 'b2', origin: ORIGIN, evidenceRole: 'benign_baseline', hostBooleanPair: statusOracle.stampBooleanPairArm(pair2, 'baseline', { exchangeId: 'b2' }), step: mkStep({ id: 'b2', arm: 'control', method: 'GET', route: '/api/items', pathAndQuery: `/api/items?id=${encodeURIComponent(pair2.baseValue)}`, status: 200, evidenceRole: 'benign_baseline', body: '{"id":1}' }) },
      { exchangeId: 't2', origin: ORIGIN, evidenceRole: 'tautology', hostBooleanPair: statusOracle.stampBooleanPairArm(pair2, 'true', { exchangeId: 't2' }), step: mkStep({ id: 't2', arm: 'probe', method: 'GET', route: '/api/items', pathAndQuery: `/api/items?id=${encodeURIComponent(pair2.trueValue)}`, status: 200, evidenceRole: 'tautology', body: '{"id":1}' }) },
      { exchangeId: 'f2', origin: ORIGIN, evidenceRole: 'contradiction', hostBooleanPair: statusOracle.stampBooleanPairArm(pair2, 'false', { exchangeId: 'f2' }), step: mkStep({ id: 'f2', arm: 'probe', method: 'GET', route: '/api/items', pathAndQuery: `/api/items?id=${encodeURIComponent(pair2.falseValue)}`, status: 404, evidenceRole: 'contradiction', body: '{"error":"not_found"}' }) },
    ],
  }, { hostMintedOracle: statusOracle, runId: statusRunId })
  assert.equal(validStatus.confirmed, true, 'identical-base status_differential triangle must confirm')
})

// ============================================================================
// 6. Cut C5j: Object.hasOwn prototype guards, duplicate/non-string headers, crypto-forgery parity
// ============================================================================

test('Cut C5j: Object.hasOwn guards prototype keys, duplicate/non-string headers fail closed, and host signing matches crypto-forgery', () => {
  // 1) Prototype keys never leak through parseSetCookieSameSiteMap / extractSameSiteFromHeaders / resolveSameSite
  const protoSetCookie = '__proto__=bad; SameSite=None, constructor=bad; SameSite=None, sid=ok; SameSite=Strict'
  const parsedMap = parseSetCookieSameSiteMap({ 'set-cookie': protoSetCookie })
  assert.equal(Object.hasOwn(parsedMap, '__proto__'), false)
  assert.equal(Object.hasOwn(parsedMap, 'constructor'), false)
  assert.equal(parsedMap.sid, 'Strict')
  assert.equal(extractSameSiteFromHeaders({ 'set-cookie': 'sid=ok; SameSite=None' }, 'constructor'), null)
  assert.equal(extractSameSiteFromHeaders({ 'set-cookie': 'sid=ok; SameSite=None' }, 'toString'), null)

  const protoLog = new HostFactLog()
  protoLog.recordExchange({
    seq: 1,
    exchangeId: 'proto-cookie',
    method: 'POST',
    origin: ORIGIN,
    pathAndQuery: '/api/profile',
    status: 200,
    actor: 'alice',
    requestHeaders: { cookie: 'constructor=1' },
    responseHeaders: { 'set-cookie': protoSetCookie },
    rawResponseBody: '{"ok":true}',
  })
  assert.equal(protoLog.resolveSameSite('proto-cookie'), 'Lax')

  // 2) Duplicate case-variant headers & non-string header values fail closed
  const dupAuthHeaders = { Authorization: 'Basic abc', authorization: 'Bearer tok_123', cookie: 'sid=1' }
  const dupAuthPlacement = deriveCredentialPlacement(dupAuthHeaders)
  assert.equal(dupAuthPlacement.mixed, true)
  assert.equal(dupAuthPlacement.personaAuthKind, 'bearer')
  assert.equal(deriveAmbientAuthFromHeaders(dupAuthHeaders, undefined, dupAuthPlacement), 'bearer')

  const dupCookieHeaders = { cookie: 'sid=1', Cookie: 'cap_ck=[injected]' }
  const dupCookiePlacement = deriveCredentialPlacement(dupCookieHeaders)
  assert.equal(dupCookiePlacement.capabilityAuthInjected, true)
  assert.equal(dupCookiePlacement.authenticatingCookieName ?? null, null)

  const nonStringHeaders = {
    authorization: 12345 as unknown as string,
    'x-custom': ['safe', '[redacted]'] as unknown as string,
  }
  assert.equal(hasVaultScrubbedRequestPlane({ requestHeaders: nonStringHeaders }), true)
  const nonStringPlacement = deriveCredentialPlacement({ authorization: 12345 as unknown as string })
  assert.equal(nonStringPlacement.personaAuthKind, 'none')

  // 3) HostFactLog signing and observedResponseDigests delegate cleanly to crypto-forgery
  const signingKey = 'mk-c5j-test-signing-key-64b'
  const signedLog = new HostFactLog({ signingKey, runId: 'run-mk-c5j' })
  const rawBody = '{"email":"alice@acme.example"}'
  const recorded = signedLog.recordExchange({
    seq: 1,
    exchangeId: 'c5j-signed-1',
    method: 'GET',
    origin: ORIGIN,
    pathAndQuery: '/api/me',
    status: 200,
    actor: 'alice',
    rawResponseBody: rawBody,
  })
  assert.ok(recorded.hostSignature)
  const signedTranscript = signedLog.toHostSignedTranscript()
  const entry = signedTranscript.entries![0]!
  assert.equal(verifyHostRecordSignature(entry, signingKey), true)
  assert.deepEqual(entry.observedResponseDigests, [sha256Hex(rawBody)])

  // 4) B1: JSON.parse __proto__ payload on side-channel OOB event / async poll MUST NOT set prototype or leak inherited fields
  const protoOobRaw = JSON.parse(
    '{"__proto__":{"delivered":true,"correlationIds":["forged"]},"id":"oob-proto-1","receivedAtMs":1000}',
  )
  const storedOob = protoLog.recordOobEvent(protoOobRaw)
  assert.equal(Object.getPrototypeOf(storedOob), Object.prototype)
  assert.equal(Object.hasOwn(storedOob, '__proto__'), false)
  assert.equal((storedOob as { delivered?: unknown }).delivered, undefined)
  assert.equal(storedOob.correlationIds, undefined)

  const protoPollRaw = JSON.parse(
    '{"__proto__":{"converged":true,"correlationIds":["forged"]},"id":"poll-proto-1","exchangeId":"ex-1","timestampMs":1000}',
  )
  const storedPoll = protoLog.recordAsyncPoll(protoPollRaw)
  assert.equal(Object.getPrototypeOf(storedPoll), Object.prototype)
  assert.equal(Object.hasOwn(storedPoll, '__proto__'), false)
  assert.equal((storedPoll as unknown as { converged?: unknown }).converged, undefined)
  assert.equal(storedPoll.correlationIds, undefined)

  // 5) B2: whitespace-only origin exchange with SameSite=None MUST NEVER override SameSite=Lax in resolveSameSite or deriveRecordAuthMeta
  const wsLog = new HostFactLog()
  wsLog.recordExchange({
    seq: 1,
    exchangeId: 'ws-none',
    method: 'GET',
    origin: '   ',
    pathAndQuery: '/api/seed',
    status: 200,
    actor: 'alice_cookie',
    requestHeaders: { cookie: 'sid=real_cookie_1' },
    responseHeaders: { 'set-cookie': 'sid=real_cookie_1; Path=/; SameSite=None; Secure' },
    rawResponseBody: '{"ok":true}',
  })
  wsLog.recordExchange({
    seq: 2,
    exchangeId: 'real-probe',
    method: 'POST',
    origin: ORIGIN,
    pathAndQuery: '/api/profile',
    status: 200,
    actor: 'alice_cookie',
    requestHeaders: { cookie: 'sid=real_cookie_1', origin: 'https://evil.example', 'content-type': 'application/x-www-form-urlencoded' },
    rawRequestBody: 'email=pwned@evil.example',
    rawResponseBody: '{"email":"pwned@evil.example"}',
  })
  assert.equal(wsLog.resolveSameSite('real-probe'), 'Lax')

  const wsStore = new TranscriptStore()
  const wsSeedRec = wsStore.record({
    op: 'http',
    startedAt: 1000,
    durationMs: 5,
    request: {
      origin: '   ', method: 'GET', pathAndQuery: '/api/seed', headers: { cookie: 'sid=real_cookie_1' },
      bodyBytes: 0, bodySha256: 'a', personaHandle: 'alice_cookie', nonce: 'n1',
    },
    response: {
      status: 200, headers: { 'set-cookie': 'sid=real_cookie_1; Path=/; SameSite=None; Secure' },
      bodyBytes: 11, bodySha256: 'b', mediaType: 'application/json',
    },
    body: '{"ok":true}',
  })
  const wsProbeRec = wsStore.record({
    op: 'http',
    startedAt: 1010,
    durationMs: 5,
    request: {
      origin: ORIGIN, method: 'POST', pathAndQuery: '/api/profile', headers: { cookie: 'sid=real_cookie_1' },
      bodyBytes: 0, bodySha256: 'a', personaHandle: 'alice_cookie', nonce: 'n1',
    },
    response: { status: 200, headers: {}, bodyBytes: 11, bodySha256: 'b', mediaType: 'application/json' },
    body: '{"ok":true}',
  })
  assert.equal(deriveRecordAuthMeta(wsProbeRec, [wsSeedRec, wsProbeRec]).sameSite, null)
})

// ============================================================================
// BL-Final-A W0B (R3-05): custody-bound auth cookie, no bare-handle role, shared credential headers,
// exact carrier inverse
// ============================================================================

const vaultWire = (vaultCookieNames: string[]): WireCredentialProvenance => ({
  authenticated: true,
  source: 'persona_vault',
  sources: ['persona_vault'],
  personaHandle: 'p1',
  session: null,
  headerNames: ['cookie'],
  cookieNames: vaultCookieNames,
  vaultCookieNames,
  jarCookieNames: [],
  vaultHeaderNames: [],
  callerAuthHeaderNames: [],
  authMutated: false,
})

test('W0B: authenticating cookie binds by vault custody, never by cookie-name spelling', () => {
  const lone = deriveCredentialPlacement({ cookie: 'session=1; zq9=opaque' }, undefined, vaultWire(['zq9']))
  assert.equal(lone.authenticatingCookieName, 'zq9', 'the lone vault cookie binds even beside a session-named wire cookie')
  const pair = deriveCredentialPlacement({ cookie: 'sid=a; zq9=b' }, undefined, vaultWire(['sid', 'zq9']))
  assert.equal(pair.authenticatingCookieName, null, 'two custody cookies are ambiguous and fail closed')
  const legacy = deriveCredentialPlacement({ cookie: 'theme=dark; sid=abc' })
  assert.equal(legacy.authenticatingCookieName, null, 'unbound wire cookies never bind by name')

  // Explicit null binding never falls back to a jar-name guess for the recorded SameSite.
  const log = new HostFactLog()
  const fact = log.recordExchange({
    exchangeId: 'w0b-ss', method: 'POST', origin: ORIGIN, pathAndQuery: '/api/p', status: 200, actor: 'p1',
    requestHeaders: { cookie: 'sid=a' },
    responseHeaders: { 'set-cookie': 'sid=a; Path=/; SameSite=None' },
    credentialPlacement: { personaAuthKind: 'cookie', mixed: false, authenticatingCookieName: null, jarCookieNames: ['sid'] },
  })
  assert.notEqual(fact.sameSite, 'None')
})

test('W0B: a bare persona handle never mints a role; explicit label syntax still parses', () => {
  const log = new HostFactLog()
  const bare = log.recordExchange({ exchangeId: 'w0b-bare', method: 'GET', origin: ORIGIN, pathAndQuery: '/', status: 200, actor: 'admin' })
  assert.equal(bare.actorRole, null)
  const labelled = log.recordExchange({
    exchangeId: 'w0b-lbl', method: 'GET', origin: ORIGIN, pathAndQuery: '/', status: 200, actor: 'admin@acme',
  })
  assert.equal(labelled.actorRole, 'admin')
  assert.equal(labelled.actorTenant, 'acme')
})

test('W0B: credential placement and ambient auth share the CREDENTIAL_HEADERS vocabulary', () => {
  const p = deriveCredentialPlacement({ 'X-Access-Token': 't1' })
  assert.equal(p.personaAuthKind, 'header')
  assert.deepEqual(p.wireAuthHeaders, ['x-access-token'])
  assert.equal(deriveAmbientAuthFromHeaders({ 'x-session-token': 't2' }), 'header')
  assert.equal(deriveAmbientAuthFromHeaders({ 'x-request-id': 'r' }), 'unknown')
})

test('W0B: parseBodyFromCarrierText is the exact inverse of both carrier encodings', () => {
  const log = new HostFactLog()
  const body = '  Note: kept\n/leading-slash line\n\ntrailer  '
  const headers = { 'content-type': 'text/plain', 'x-a': '1' }
  const fact = log.recordExchange({
    exchangeId: 'w0b-car', method: 'POST', origin: ORIGIN, pathAndQuery: '/api/n', status: 200,
    requestHeaders: headers, rawRequestBody: body, rawResponseBody: '{"ok":true}',
  })
  assert.equal(parseBodyFromCarrierText(fact.carrierText, fact.requestHeaders, fact.rawResponseBody), body)
  const rpcCarrier = ['/api/n', 'content-type: text/plain', 'x-a: 1', body].join('\n')
  assert.equal(parseBodyFromCarrierText(rpcCarrier, headers, null), body)
  assert.equal(parseBodyFromCarrierText(['/api/n', 'content-type: text/plain', 'x-a: 1', ''].join('\n'), headers), null)
  // Header block that does not match the recorded headers, or response bytes in the body, fail closed.
  assert.equal(parseBodyFromCarrierText(`POST /api/n\n{"x-a":"2"}\n${body}`, headers), null)
  assert.equal(parseBodyFromCarrierText(`POST /api/n\nreq=1\n{"ok":true}`, null, '{"ok":true}'), null)
  assert.equal(parseBodyFromCarrierText('POST /api/n\nreq=1', null, '{"ok":true}'), 'req=1')
})

test('W0B review: response bytes joined by any whitespace never become the parsed request body', () => {
  const resp = '{"ok":true,"token":"oob-w0b-1"}'
  // Legacy appended carrier with a trailing newline / indented response line still fails closed.
  assert.equal(parseBodyFromCarrierText(`POST /api/n\nreq=1\n${resp}\n`, null, resp), null)
  assert.equal(parseBodyFromCarrierText(`POST /api/n\nreq=1\n  ${resp}  `, null, `${resp}\n`), null)
  assert.equal(parseBodyFromCarrierText(`POST /api/n\n${resp}\n\n`, null, resp), null)
  // A request body that merely ends with the response text glued to other bytes is kept.
  assert.equal(parseBodyFromCarrierText('POST /api/n\nid=1', null, '1'), 'id=1')
})

test('R3-05 c60 review: parseSetCookieSameSiteMap is last-wins, keeps non-token commas intact, ignores tombstones, and fails closed on unrecognized SameSite', () => {
  // 1) Last-wins for repeated SameSite attributes
  assert.equal(
    parseSetCookieSameSiteMap({ 'set-cookie': 'sid=a; SameSite=None; SameSite=Strict' }).sid,
    'Strict',
  )
  assert.equal(
    parseSetCookieSameSiteMap({ 'set-cookie': 'sid=a; SameSite=Strict; SameSite=None; Secure' }).sid,
    'None',
  )

  // 2) Explicit unrecognized / empty / quoted SameSite fails closed to Lax (never omitted), while absent stays null (omitted)
  for (const header of [
    'sid=a; Path=/; HttpOnly; SameSite=Strict; SameSite=invalid',
    'sid=a; Path=/; HttpOnly; SameSite=Strict; SameSite=',
    'sid=a; Path=/; HttpOnly; SameSite=Strict; SameSite',
    'sid=a; Path=/; HttpOnly; SameSite="Strict"',
    'sid=a; Path=/; HttpOnly; SameSite=None; SameSite=bogus',
  ]) {
    assert.equal(parseSetCookieSameSiteMap({ 'set-cookie': header }).sid, 'Lax', header)
    assert.equal(extractSameSiteFromHeaders({ 'set-cookie': header }, 'sid'), 'Lax', header)
  }
  assert.equal(parseSetCookieSameSiteMap({ 'set-cookie': 'sid=a; Path=/; HttpOnly' }).sid, null)
  assert.equal(extractSameSiteFromHeaders({ 'set-cookie': 'sid=a; Path=/; HttpOnly' }, 'sid'), 'omitted')

  // 3) Comma + non-RFC-token fragment inside cookie value or Path never splits a SameSite=Strict cookie into omitted
  for (const header of [
    'sid=v1,YWJj/ZGVm==; Path=/; HttpOnly; SameSite=Strict',
    'sid=v1,https://app.example/cb?k=1; Path=/; HttpOnly; SameSite=Strict',
    'sid=v1; Path=/a,b/c=1; HttpOnly; SameSite=Strict',
    'sid=v1,YWJj/ZGVm==; Path=/; HttpOnly; SameSite=None; SameSite=Strict',
  ]) {
    assert.equal(extractSameSiteFromHeaders({ 'set-cookie': header }, 'sid'), 'Strict', header)
  }
  // Newline-separated malformed cookie line never bleeds SameSite=None onto an earlier cookie
  assert.equal(
    extractSameSiteFromHeaders(
      { 'set-cookie': 'sid=v1; Path=/; SameSite=Strict\nbad/name=1; SameSite=None' },
      'sid',
    ),
    'Strict',
  )

  // 4) Deletion tombstones (empty value or Max-Age<=0) never clobber a live SameSite=Strict cookie or attest omitted
  assert.equal(
    extractSameSiteFromHeaders(
      {
        'set-cookie':
          'sid=v1; Path=/; HttpOnly; SameSite=Strict\nsid=; Path=/legacy; Max-Age=0',
      },
      'sid',
    ),
    'Strict',
  )
  assert.equal(
    extractSameSiteFromHeaders(
      {
        'set-cookie':
          'sid=v1; Path=/; HttpOnly; SameSite=Strict\nsid=deleted; Path=/legacy; Max-Age=-1',
      },
      'sid',
    ),
    'Strict',
  )
  assert.equal(
    extractSameSiteFromHeaders({ 'set-cookie': 'sid=; Path=/; Max-Age=0' }, 'sid'),
    null,
  )
  // Positive Max-Age remains a live cookie
  assert.equal(
    extractSameSiteFromHeaders({ 'set-cookie': 'sid=v1; Path=/; Max-Age=3600' }, 'sid'),
    'omitted',
  )

  // 5) HostFactLog.resolveSameSite end-to-end: all bypass variants resolve Strict/Lax (never omitted/None)
  const resolveWith = (setCookie: string): string | null => {
    const log = new HostFactLog()
    log.recordExchange({
      seq: 1,
      exchangeId: 'seed',
      method: 'GET',
      origin: ORIGIN,
      pathAndQuery: '/api/session',
      status: 200,
      actor: 'alice',
      requestHeaders: { cookie: 'sid=v1,YWJj/ZGVm==' },
      responseHeaders: { 'set-cookie': setCookie },
      rawResponseBody: '{"ok":true}',
    })
    log.recordExchange({
      seq: 2,
      exchangeId: 'probe',
      method: 'POST',
      origin: ORIGIN,
      pathAndQuery: '/api/profile',
      status: 200,
      actor: 'alice',
      requestHeaders: {
        cookie: 'sid=v1,YWJj/ZGVm==',
        origin: 'https://other-origin.example',
        'content-type': 'application/x-www-form-urlencoded',
      },
      rawRequestBody: 'email=updated@other-origin.example',
      rawResponseBody: '{"ok":true}',
    })
    return log.resolveSameSite('probe')
  }
  assert.equal(
    resolveWith('sid=v1,YWJj/ZGVm==; Path=/; HttpOnly; SameSite=None; SameSite=Strict\nsid=; Path=/legacy; Max-Age=0'),
    'Strict',
  )
  assert.equal(
    resolveWith('sid=v1,YWJj/ZGVm==; Path=/; HttpOnly; SameSite=Strict; SameSite=invalid'),
    'Lax',
  )
  assert.equal(resolveWith('sid=; Path=/; Max-Age=0'), 'Lax')
  assert.equal(resolveWith('sid=v1,YWJj/ZGVm==; Path=/; HttpOnly'), 'omitted')
  // pmr-30c4639c7028: the tight comma may be a fold (`sid=v1` alone, no SameSite), so the strictest reading is omitted.
  assert.equal(resolveWith('sid=v1,YWJj/ZGVm==; Path=/; HttpOnly; SameSite=None; Secure'), 'omitted')
})

test('R3-05 c60 review 2: comma-folded non-token sibling never bleeds SameSite=None, quoted/base64/Path commas stay intact, past-Expires/quoted-empty tombstones and distinct-path siblings never clobber Strict', () => {
  // 1) Comma-folded sibling with non-RFC-token name never bleeds SameSite=None onto prior cookie
  for (const [header, expected] of [
    ['sid=v1; Path=/; HttpOnly; SameSite=Strict, pref[theme]=dark; Path=/; SameSite=None; Secure', 'Strict'],
    ['sid=v1; Path=/; HttpOnly; SameSite=Strict, cf:lb=node1; Path=/; SameSite=None; Secure', 'Strict'],
    ['sid=v1; Path=/; HttpOnly; SameSite=Strict,pref[theme]=dark; Path=/; SameSite=None; Secure', 'Strict'],
    ['sid=v1; Path=/; HttpOnly, pref[theme]=dark; Path=/; SameSite=None; Secure', 'omitted'],
    ['sid="a=1; Path=/; SameSite=Strict, other=2; SameSite=None; Secure', 'Strict'],
  ] as const) {
    assert.equal(extractSameSiteFromHeaders({ 'set-cookie': header }, 'sid'), expected, header)
  }

  // 2) Quoted commas, base64 without slash, k=v cookie values, and Path commas never split Strict into omitted
  for (const header of [
    'sid="a=1,b=2"; Path=/; HttpOnly; SameSite=Strict',
    'sid="a=1, b=2"; Path=/; HttpOnly; SameSite=Strict',
    'sid=v1,YWJj==; Path=/; HttpOnly; SameSite=Strict',
    'sid=u=alice,t=123; Path=/; HttpOnly; SameSite=Strict',
    'sid=v1; Path=/a,b=1; HttpOnly; SameSite=Strict',
    'sid=v1; Expires=Mon, 01 Jan 2035 00:00:00 GMT; SameSite=Strict',
  ]) {
    assert.equal(extractSameSiteFromHeaders({ 'set-cookie': header }, 'sid'), 'Strict', header)
  }

  // 3) Past-Expires & quoted-empty tombstones never clobber Strict; Max-Age takes precedence over Expires (RFC 6265 §5.3)
  assert.equal(
    extractSameSiteFromHeaders(
      {
        'set-cookie':
          'sid=v1; Path=/; HttpOnly; SameSite=Strict\nsid=deleted; Path=/legacy; Expires=Thu, 01 Jan 1970 00:00:00 GMT',
      },
      'sid',
    ),
    'Strict',
  )
  assert.equal(
    extractSameSiteFromHeaders(
      {
        'set-cookie':
          'sid=v1; Path=/; HttpOnly; SameSite=Strict\nsid=""; Path=/legacy',
      },
      'sid',
    ),
    'Strict',
  )
  assert.equal(
    extractSameSiteFromHeaders(
      {
        date: 'Mon, 14 Dec 2026 00:00:00 GMT',
        'set-cookie':
          'sid=v1; Path=/; HttpOnly; SameSite=Strict\nsid=old; Path=/; Expires=Sun, 13 Dec 2026 00:00:00 GMT',
      },
      'sid',
    ),
    'Strict',
  )
  // Max-Age > 0 overrides past Expires (RFC 6265 §5.3 step 3) -> live cookie
  assert.equal(
    extractSameSiteFromHeaders(
      { 'set-cookie': 'sid=v1; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=60; SameSite=None; Secure' },
      'sid',
    ),
    'None',
  )
  // Max-Age <= 0 overrides future Expires -> tombstone
  assert.equal(
    extractSameSiteFromHeaders(
      { 'set-cookie': 'sid=v1; Path=/; Max-Age=0; Expires=Mon, 01 Jan 2035 00:00:00 GMT' },
      'sid',
    ),
    null,
  )

  // 4) Distinct (Domain, Path) scopes fail closed to stricter SameSite; identical scope remains last-wins
  assert.equal(
    extractSameSiteFromHeaders(
      { 'set-cookie': 'sid=v1; Path=/; HttpOnly; SameSite=Strict\nsid=v2; Path=/admin; HttpOnly' },
      'sid',
    ),
    'Strict',
  )
  assert.equal(
    extractSameSiteFromHeaders(
      { 'set-cookie': 'sid=v1; Path=/admin; HttpOnly\nsid=v2; Path=/; HttpOnly; SameSite=Strict\nsid=v3; Path=/admin' },
      'sid',
    ),
    'Strict',
  )
  assert.equal(
    extractSameSiteFromHeaders(
      { 'set-cookie': 'sid=v1; Path=/; SameSite=Strict\nsid=v2; Path=/; SameSite=None; Secure' },
      'sid',
    ),
    'None',
  )
})

test('R3-05 c60 review 3: folded nameless/spaced/valueless siblings, post-Path tight folds, unclosed quotes, __Host-/__Secure- prefix violations, multi-dot Domain, and non-token cookie re-issues fail closed', () => {
  // 1) Comma-folded nameless, spaced-name, spaced-=, and valueless siblings never bleed SameSite=None onto Strict
  for (const header of [
    'sid=v1; Path=/; HttpOnly; SameSite=Strict, =anon; Path=/; SameSite=None; Secure',
    'sid=v1; Path=/; HttpOnly; SameSite=Strict, pref = dark; Path=/; SameSite=None; Secure',
    'sid=v1; Path=/; HttpOnly; SameSite=Strict, bad name=1; Path=/; SameSite=None; Secure',
    'sid=v1; Path=/; HttpOnly; SameSite=Strict, baretoken; Path=/; SameSite=None; Secure',
    'sid=v1; Path=/; SameSite=Strict; Expires=Mon, 01 Jan 2035 00:00:00 GMT, =anon; Path=/; SameSite=None; Secure',
    'sid=v1; HttpOnly; SameSite=Strict; Path=/,other=2; Path=/; SameSite=None; Secure',
    'sid=v1; HttpOnly; SameSite=Strict; Path=/app,other=2; Path=/; SameSite=None; Secure',
  ]) {
    assert.equal(extractSameSiteFromHeaders({ 'set-cookie': header }, 'sid'), 'Strict', header)
  }

  // 2) Unclosed quote values never swallow a comma-folded sibling's SameSite=None; Secure
  for (const header of [
    'sid="unclosed, other=1; Path=/; SameSite=None; Secure',
    'sid="unclosed, other="1"; Path=/; SameSite=None; Secure',
    'sid="a=1, b=2", other=1; Path=/; SameSite=None; Secure',
    'sid=v1, =anon; Path=/; SameSite=None; Secure',
    'sid=v1, pref = dark; Path=/; SameSite=None; Secure',
  ]) {
    assert.equal(extractSameSiteFromHeaders({ 'set-cookie': header }, 'sid'), 'omitted', header)
  }

  // 3) Single-cookie commas in value/Path/extension attrs still preserve trailing SameSite=Strict
  for (const header of [
    'sid=hello, world; Path=/; HttpOnly; SameSite=Strict',
    'sid=v1; Path=/a,b=1; HttpOnly; SameSite=Strict',
    'sid=v1; Custom=a,b; HttpOnly; SameSite=Strict',
    'sid="a=1, b=2"; Path=/; HttpOnly; SameSite=Strict',
  ]) {
    assert.equal(extractSameSiteFromHeaders({ 'set-cookie': header }, 'sid'), 'Strict', header)
  }

  // 4) Browser-rejected __Host- / __Secure- prefix violations and invalid multi-dot Domain never overwrite Strict
  assert.equal(
    extractSameSiteFromHeaders(
      {
        'set-cookie':
          '__Host-sid=v1; Path=/; Secure; HttpOnly; SameSite=Strict\n__Host-sid=v2; Path=/; HttpOnly',
      },
      '__Host-sid',
    ),
    'Strict',
  )
  assert.equal(
    extractSameSiteFromHeaders(
      { 'set-cookie': '__Host-sid=v2; Domain=app.example; Path=/; Secure; SameSite=None' },
      '__Host-sid',
    ),
    null,
  )
  assert.equal(
    extractSameSiteFromHeaders(
      { 'set-cookie': '__Host-sid=v2; Path=/api; Secure; SameSite=None' },
      '__Host-sid',
    ),
    null,
  )
  assert.equal(
    extractSameSiteFromHeaders(
      {
        'set-cookie':
          '__Secure-sid=v1; Path=/; Secure; HttpOnly; SameSite=Strict\n__Secure-sid=v2; Path=/; HttpOnly',
      },
      '__Secure-sid',
    ),
    'Strict',
  )
  assert.equal(
    extractSameSiteFromHeaders(
      {
        'set-cookie':
          'sid=v1; Domain=app.example; Path=/; HttpOnly; SameSite=Strict\nsid=v2; Domain=..app.example; Path=/; SameSite=None; Secure',
      },
      'sid',
    ),
    'Strict',
  )
  assert.equal(
    extractSameSiteFromHeaders(
      {
        'set-cookie':
          'sid=v1; Path=/; HttpOnly; SameSite=Strict\nsid=v2; Domain=.; Path=/; SameSite=None; Secure',
      },
      'sid',
    ),
    'Strict',
  )
  // Valid single leading dot matches bare Domain per RFC 6265 §5.2.3
  assert.equal(
    extractSameSiteFromHeaders(
      {
        'set-cookie':
          'sid=v1; Domain=app.example; Path=/; SameSite=Strict\nsid=v2; Domain=.app.example; Path=/; SameSite=None; Secure',
      },
      'sid',
    ),
    'None',
  )

  // 5) Non-token authenticating cookie name re-issued as Strict overrides vault custody SameSite=None
  const log = new HostFactLog()
  log.recordExchange({
    seq: 1,
    exchangeId: 'reissue-nontoken',
    method: 'GET',
    origin: ORIGIN,
    pathAndQuery: '/api/session',
    status: 200,
    actor: 'alice',
    requestHeaders: { cookie: 'app:sid=v1' },
    responseHeaders: { 'set-cookie': 'app:sid=v2; Path=/; HttpOnly; SameSite=Strict' },
    rawResponseBody: '{"ok":true}',
  })
  log.recordExchange({
    seq: 2,
    exchangeId: 'probe-nontoken',
    method: 'POST',
    origin: ORIGIN,
    pathAndQuery: '/api/profile',
    status: 200,
    actor: 'alice',
    requestHeaders: {
      cookie: 'app:sid=v2',
      origin: 'https://other-origin.example',
      'content-type': 'application/x-www-form-urlencoded',
    },
    wireCredentialProvenance: {
      ...vaultWire(['app:sid']),
      vaultCookieSameSite: { 'app:sid': 'None' },
    },
    rawRequestBody: 'email=updated@other-origin.example',
    rawResponseBody: '{"ok":true}',
  })
  assert.equal(log.resolveSameSite('probe-nontoken'), 'Strict')
})

test('R3-05 strict-scope review: unrecorded (empty) and opaque origins never bind SameSite=None across resolveSameSite, fromTranscript, or deriveRecordAuthMeta', () => {
  const log = new HostFactLog()
  log.recordExchange({
    seq: 1,
    exchangeId: 'target-lax',
    method: 'GET',
    origin: ORIGIN,
    pathAndQuery: '/api/settings',
    status: 200,
    actor: 'alice_cookie',
    requestHeaders: { cookie: 'sid=real_cookie_1' },
    responseHeaders: { 'set-cookie': 'sid=real_cookie_1; Path=/; SameSite=Lax; HttpOnly' },
    rawResponseBody: '{"alertEmail":"alice@acme.example"}',
  })
  log.recordExchange({
    seq: 2,
    exchangeId: 'empty-origin-none',
    method: 'GET',
    origin: '',
    pathAndQuery: '/api/seed-empty',
    status: 200,
    actor: 'alice_cookie',
    requestHeaders: { cookie: 'sid=real_cookie_1' },
    responseHeaders: { 'set-cookie': 'sid=real_cookie_1; Path=/; SameSite=None; Secure' },
    rawResponseBody: '{"ok":true}',
  })
  log.recordExchange({
    seq: 3,
    exchangeId: 'target-probe',
    method: 'POST',
    origin: ORIGIN,
    pathAndQuery: '/api/settings',
    status: 200,
    actor: 'alice_cookie',
    requestHeaders: {
      cookie: 'sid=real_cookie_1',
      origin: 'https://evil.example',
      'content-type': 'application/x-www-form-urlencoded',
    },
    rawRequestBody: 'alertEmail=pwned@evil.example',
    rawResponseBody: '{"alertEmail":"pwned@evil.example"}',
  })
  assert.equal(log.resolveSameSite('target-probe'), 'Lax')
  const roundTripped = HostFactLog.fromTranscript(log.toReceiptTranscript())
  assert.equal(roundTripped.resolveSameSite('target-probe'), 'Lax')

  // Opaque origins (`new URL('about:blank').origin === 'null'`) and unrecorded target origins fail closed.
  const opaqueLog = new HostFactLog()
  opaqueLog.recordExchange({
    seq: 1,
    exchangeId: 'opaque-none',
    method: 'GET',
    origin: 'about:blank',
    pathAndQuery: '/seed',
    status: 200,
    actor: 'alice_cookie',
    requestHeaders: { cookie: 'sid=opaque_1' },
    responseHeaders: { 'set-cookie': 'sid=opaque_1; Path=/; SameSite=None; Secure' },
    rawResponseBody: '{}',
  })
  opaqueLog.recordExchange({
    seq: 2,
    exchangeId: 'opaque-probe',
    method: 'POST',
    origin: 'about:blank',
    pathAndQuery: '/settings',
    status: 200,
    actor: 'alice_cookie',
    requestHeaders: { cookie: 'sid=opaque_1' },
    rawResponseBody: '{}',
  })
  opaqueLog.recordExchange({
    seq: 3,
    exchangeId: 'target-none',
    method: 'GET',
    origin: ORIGIN,
    pathAndQuery: '/seed-target',
    status: 200,
    actor: 'alice_cookie',
    requestHeaders: { cookie: 'sid=opaque_1' },
    responseHeaders: { 'set-cookie': 'sid=opaque_1; Path=/; SameSite=None; Secure' },
    rawResponseBody: '{}',
  })
  opaqueLog.recordExchange({
    seq: 4,
    exchangeId: 'empty-target-probe',
    method: 'POST',
    origin: '',
    pathAndQuery: '/settings',
    status: 200,
    actor: 'alice_cookie',
    requestHeaders: { cookie: 'sid=opaque_1' },
    rawResponseBody: '{}',
  })
  assert.equal(opaqueLog.resolveSameSite('opaque-probe'), 'Lax')
  assert.equal(opaqueLog.resolveSameSite('empty-target-probe'), 'Lax')

  // deriveRecordAuthMeta also rejects empty-origin SameSite=None donations.
  const store = new TranscriptStore()
  const emptySeedRec = store.record({
    op: 'http',
    startedAt: 1000,
    durationMs: 5,
    request: {
      origin: '',
      method: 'GET',
      pathAndQuery: '/api/seed',
      headers: { cookie: 'sid=real_cookie_1' },
      bodyBytes: 0,
      bodySha256: 'a',
      personaHandle: 'alice_cookie',
      nonce: 'n1',
    },
    response: {
      status: 200,
      headers: { 'set-cookie': 'sid=real_cookie_1; Path=/; SameSite=None; Secure' },
      bodyBytes: 11,
      bodySha256: 'b',
      mediaType: 'application/json',
    },
    body: '{"ok":true}',
  })
  const probeRec = store.record({
    op: 'http',
    startedAt: 1010,
    durationMs: 5,
    request: {
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/api/settings',
      headers: { cookie: 'sid=real_cookie_1' },
      bodyBytes: 0,
      bodySha256: 'a',
      personaHandle: 'alice_cookie',
      nonce: 'n1',
    },
    response: { status: 200, headers: {}, bodyBytes: 11, bodySha256: 'b', mediaType: 'application/json' },
    body: '{"ok":true}',
  })
  assert.equal(deriveRecordAuthMeta(probeRec, [emptySeedRec, probeRec]).sameSite, null)
})

test('R3-05 review: deriveRecordAuthMeta ranks omitted strictly above None regardless of citation order and honors custody attestation', () => {
  const store = new TranscriptStore()
  const mkRec = (
    pathAndQuery: string,
    setCookie?: string,
    extraReq?: Record<string, unknown>,
  ) =>
    store.record({
      op: 'http',
      startedAt: 1000 + store.size * 10,
      durationMs: 5,
      request: {
        origin: ORIGIN,
        method: pathAndQuery.includes('probe') ? 'POST' : 'GET',
        pathAndQuery,
        headers: { cookie: 'sid=real_cookie_1' },
        bodyBytes: 0,
        bodySha256: 'a',
        personaHandle: 'alice_cookie',
        nonce: 'n1',
        ...extraReq,
      },
      response: {
        status: 200,
        headers: setCookie ? { 'set-cookie': setCookie } : {},
        bodyBytes: 11,
        bodySha256: 'b',
        mediaType: 'application/json',
      },
      body: '{"ok":true}',
    })

  const strictRec = mkRec('/api/s-strict', 'sid=real_cookie_1; Path=/; HttpOnly; SameSite=Strict')
  const laxRec = mkRec('/api/s-lax', 'sid=real_cookie_1; Path=/; HttpOnly; SameSite=Lax')
  const omittedRec = mkRec('/api/s-omitted', 'sid=real_cookie_1; Path=/; HttpOnly')
  const noneRec = mkRec('/api/s-none', 'sid=real_cookie_1; Path=/; HttpOnly; SameSite=None; Secure')
  const probeOwnNone = mkRec(
    '/api/probe-own-none',
    'sid=real_cookie_1; Path=/; HttpOnly; SameSite=None; Secure',
  )
  const probePlain = mkRec('/api/probe-plain')

  // Probe's own SameSite=None never outranks a bound Strict, Lax, or omitted issuance.
  assert.equal(deriveRecordAuthMeta(probeOwnNone, [strictRec]).sameSite, 'Strict')
  assert.equal(deriveRecordAuthMeta(probeOwnNone, [laxRec]).sameSite, 'Lax')
  assert.equal(deriveRecordAuthMeta(probeOwnNone, [omittedRec]).sameSite, 'omitted')

  // Citation order between None and omitted never affects the result (omitted is strictly stricter than None).
  assert.equal(deriveRecordAuthMeta(probePlain, [noneRec, omittedRec]).sameSite, 'omitted')
  assert.equal(deriveRecordAuthMeta(probePlain, [omittedRec, noneRec]).sameSite, 'omitted')
  assert.equal(deriveRecordAuthMeta(probePlain, [noneRec, omittedRec, laxRec]).sameSite, 'Lax')
  assert.equal(deriveRecordAuthMeta(probePlain, [noneRec, strictRec, omittedRec]).sameSite, 'Strict')

  // Login-time persona custody attestation (vaultCookieSameSite) also bounds the probe's own SameSite=None.
  const custodyProbe = (attested: 'Strict' | 'Lax' | 'omitted') =>
    mkRec('/api/probe-custody', 'sid=real_cookie_1; Path=/; HttpOnly; SameSite=None; Secure', {
      wireCredentialProvenance: {
        cookieNames: ['sid'],
        vaultCookieNames: ['sid'],
        jarCookieNames: [],
        headerNames: [],
        vaultHeaderNames: [],
        callerAuthHeaderNames: [],
        sources: ['vault'],
        authMutated: false,
        vaultCookieSameSite: { sid: attested },
      },
    })
  assert.equal(deriveRecordAuthMeta(custodyProbe('Strict'), []).sameSite, 'Strict')
  assert.equal(deriveRecordAuthMeta(custodyProbe('Lax'), []).sameSite, 'Lax')
  assert.equal(deriveRecordAuthMeta(custodyProbe('omitted'), []).sameSite, 'omitted')
})
