/**
 * Move A Part 3b (WS-12 + WS-13) regression suite:
 *   - H-5: default-deny `envelopeTrust` on `recipe` and `agentScript` envelopes
 *   - R2-H-29: linear verify-plane normalizers (< 20 ms on adversarial 100 KB inputs) + oversized value hashing
 *   - H-13: drop declared-auth fallbacks in `verify-claims.ts`
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { performance } from 'node:perf_hooks'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { LocalJqBackend } from './helpers/local-jq-backend.ts'
import { retestReplaySpec, verifyReplaySpec } from '../src/server/verify/replay/replay-verifier.ts'
import { TranscriptStore, causalFingerprints, evaluateClaims, normalizeDynamic } from '../src/server/verify-claims.ts'
import { assessStructuralDifferential, normalizeStructuralTokens } from '../src/server/kernel/support/structural-diff.ts'
import type { DeclarativeReplaySpec } from '../src/replay-spec.ts'
import { makeLabGrant } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORIGIN = 'http://127.0.0.1:4499'

function authzGrant() {
  const personas = new Map([
    ['admin', {
      handle: 'admin',
      roleLabel: 'Admin (acme)',
      authKind: 'bearer' as const,
      originAllowlist: [ORIGIN],
      secret: 'movea-admin-tok',
      session: { headerName: 'Authorization', headerType: 'Bearer', value: 'movea-admin-tok' },
    }],
    ['member', {
      handle: 'member',
      roleLabel: 'Member (acme)',
      authKind: 'bearer' as const,
      originAllowlist: [ORIGIN],
      secret: 'movea-member-tok',
      session: { headerName: 'Authorization', headerType: 'Bearer', value: 'movea-member-tok' },
    }],
    ['viewer', {
      handle: 'viewer',
      roleLabel: 'Viewer (acme)',
      authKind: 'bearer' as const,
      originAllowlist: [ORIGIN],
      secret: 'movea-viewer-tok',
      session: { headerName: 'Authorization', headerType: 'Bearer', value: 'movea-viewer-tok' },
    }],
  ])
  return makeLabGrant(ORIGIN, { tier: 3, personas: personas as never })
}

// ============================================================================
// 3. H-5: Default-deny `envelopeTrust` in `replay-verifier.ts`
// ============================================================================

test('H-5: replay verify/retest default-deny agentScript envelopes without envelopeTrust and retire recipe envelopes', async () => {
  let requestsSent = 0
  const broker = new RequestBroker({
    transport: async url => {
      requestsSent += 1
      const q = url.searchParams.get('q') ?? ''
      const body = q.includes('1=2') ? '{"items":[]}' : '{"items":["alpha","beta"]}'
      return { status: 200, headers: { 'content-type': 'application/json' }, body }
    },
  })
  const backend = new LocalJqBackend()
  const grant = authzGrant()
  const signal = AbortSignal.timeout(5_000)

  const recipeSpec = {
    version: 1,
    kind: 'sql_boolean_diff',
    origin: ORIGIN,
    title: 'Boolean SQLi',
    category: 'sqli',
    cwe: 'CWE-89',
    severity: 'high',
    severityRationale: 'High severity SQL injection test rationale.',
    impact: 'Boolean differential',
    remediation: 'Parameterize query',
    recheckInstructions: 'Replay the recipe',
    assertionsJq: '{ controlPassed: true, confirmed: true, observed: "ok", expected: "ok" }',
    targetOrigin: ORIGIN,
    method: 'GET',
    pathAndQuery: '/search?q=ok',
    paramName: 'q',
    paramLocation: 'query',
    baselineValue: 'ok',
    quoteStyle: 'single',
    recipe: {
      recipeId: 'boolean_or_timing',
      args: {
        origin: ORIGIN,
        method: 'GET',
        pathAndQuery: '/search?q=ok',
        controlPathAndQuery: '/search?q=ok%27%20AND%201%3D1--%20-',
        probePathAndQuery: '/search?q=ok%27%20AND%201%3D2--%20-',
        param: 'q',
        vulnClass: 'sqli',
        mode: 'boolean',
        rounds: 2,
      },
    },
  } as unknown as DeclarativeReplaySpec

  // Omitted envelopeTrust on verifyReplaySpec -> retired legacy recipe, 0 requests
  const verifyOmitted = await verifyReplaySpec({ spec: recipeSpec, broker, backend, grant, signal })
  assert.equal(verifyOmitted.verdict, 'inconclusive')
  assert.match(verifyOmitted.outcome.reason ?? '', /retired_legacy_spec_kind/)
  assert.equal(requestsSent, 0)

  // Omitted envelopeTrust on retestReplaySpec (recipe) -> legacy record without prove artifact, 0 requests
  const retestRecipeOmitted = await retestReplaySpec({ spec: recipeSpec, broker, backend, grant, signal })
  assert.equal(retestRecipeOmitted.verdict, 'inconclusive')
  assert.match(retestRecipeOmitted.replay.outcome.reason ?? '', /legacy_record_without_prove_artifact/)
  assert.equal(requestsSent, 0)

  // Omitted envelopeTrust on retestReplaySpec (agentScript) -> denied, never fixed
  const scriptSpec = {
    version: 1,
    kind: 'http_chain',
    origin: ORIGIN,
    title: 'Agent script proof',
    category: 'bola',
    cwe: 'CWE-639',
    severity: 'high',
    severityRationale: 'High severity BOLA test rationale.',
    impact: 'Broken object level authorization',
    remediation: 'Check ownership',
    recheckInstructions: 'Replay the proof',
    assertionsJq: '{ controlPassed: true, confirmed: true, observed: "ok", expected: "ok" }',
    steps: [
      { id: 'c', role: 'control', description: 'c', request: { origin: ORIGIN, method: 'GET', pathAndQuery: '/x', followRedirects: false } },
      { id: 'p', role: 'probe', description: 'p', request: { origin: ORIGIN, method: 'GET', pathAndQuery: '/x', followRedirects: false } },
    ],
    agentScript: {
      kind: 'agent_script',
      runtime: 'ts',
      script: 'return { ok: false, claims: [] }',
      scriptSha256: 'a'.repeat(64),
      verdict: 'confirmed',
      exchangeIds: [],
      transcriptDigests: [],
      confirmedAt: Date.now(),
    },
  } as unknown as DeclarativeReplaySpec
  const retestScriptOmitted = await retestReplaySpec({ spec: scriptSpec, broker, backend, grant, signal })
  assert.equal(retestScriptOmitted.verdict, 'inconclusive')
  assert.match(retestScriptOmitted.replay.outcome.reason ?? '', /Untrusted model-supplied agentScript/i)
  assert.equal(requestsSent, 0)

  // Explicit host_persisted no longer executes floor recipes: the envelope is retired and sends nothing.
  const trusted = await verifyReplaySpec({ spec: recipeSpec, broker, backend, grant, signal, envelopeTrust: 'host_persisted' })
  assert.equal(trusted.verdict, 'inconclusive')
  assert.equal(trusted.evidencePayload.retired, true)
  assert.equal(requestsSent, 0)
})

// ============================================================================
// 4. R2-H-29: Linear verify-plane normalizers (100 KB inputs, best-of-N backstop)
// ============================================================================

/**
 * CPU-load-resilient linearity guard (not a wall-clock benchmark). Unloaded cost is a few ms per
 * case; a single sample under merge-gate contention can be preempted past a tight threshold, so we
 * take the minimum of N samples against a backstop. A quadratic / backtracking regression on these
 * 100 KB inputs costs seconds, so the backstop still fails loudly on a real blowup.
 */
const NORM_TIMING_SAMPLES = 5
const NORM_LINEAR_BACKSTOP_MS = 200

/** Best-of-{@link NORM_TIMING_SAMPLES} wall time; `fn` must be pure/idempotent because it runs N times. */
function bestOfMs(fn: () => void): number {
  let best = Number.POSITIVE_INFINITY
  for (let i = 0; i < NORM_TIMING_SAMPLES; i += 1) {
    const start = performance.now()
    fn()
    best = Math.min(best, performance.now() - start)
  }
  return best
}

test('R2-H-29: adversarial 100 KB inputs normalize linearly (best-of-N backstop) and oversized observed values are hashed', () => {
  const advHtml1 = '<meta name="' + 'csrf'.repeat(25_000) + '" content="tok123">'
  const advHtml2 = '<input name="' + 'a'.repeat(100_000)
  const advIds1 = 'ab_' + 'a1'.repeat(50_000)
  const advIds2 = 'ord_' + '9a'.repeat(50_000) + '_xy'

  const dtStruct = bestOfMs(() => {
    normalizeStructuralTokens(advHtml1)
    normalizeStructuralTokens(advHtml2)
    assessStructuralDifferential(
      [advHtml1, advHtml2, advHtml2, advHtml1].map((body, i) => ({ arm: i === 1 || i === 2 ? 'variant' : 'control', seq: i, body })),
    )
  })
  assert.ok(
    dtStruct < NORM_LINEAR_BACKSTOP_MS,
    `normalizeStructuralTokens + assessStructuralDifferential took ${dtStruct.toFixed(2)} ms best-of-${NORM_TIMING_SAMPLES} (backstop ${NORM_LINEAR_BACKSTOP_MS} ms)`,
  )

  let normAdv1 = ''
  let normAdv2 = ''
  const dtDyn = bestOfMs(() => {
    normAdv1 = normalizeDynamic(advIds1, 'nonce-abc')
    normAdv2 = normalizeDynamic(advIds2, 'nonce-abc')
  })
  assert.ok(
    dtDyn < NORM_LINEAR_BACKSTOP_MS,
    `normalizeDynamic took ${dtDyn.toFixed(2)} ms best-of-${NORM_TIMING_SAMPLES} (backstop ${NORM_LINEAR_BACKSTOP_MS} ms)`,
  )
  assert.match(normAdv1, /<sha256:[0-9a-f]{16}:\d+>$/)
  assert.match(normAdv2, /<sha256:[0-9a-f]{16}:\d+>$/)

  // Functional correctness preserved for normal tokens and tags
  const htmlA = '<form><input type="hidden" name="csrf_token" value="rot-alpha-111"><span>Hello</span></form>'
  const htmlB = '<form><input type="hidden" name="csrf_token" value="rot-beta-222"><span>Hello</span></form>'
  // No key-name masking: a lone pair keeps the rotated hidden value; interleaved repeat reads explain it as drift.
  assert.notEqual(normalizeStructuralTokens(htmlA), normalizeStructuralTokens(htmlB))
  const driftReads = [htmlA, htmlB, htmlA, htmlB].map((body, i) => ({
    arm: i === 1 || i === 2 ? ('variant' as const) : ('control' as const),
    seq: i,
    body,
  }))
  const drift = assessStructuralDifferential(driftReads)
  assert.equal(drift.kind === 'compared' && drift.normalizedEqual, true)
  assert.equal(
    normalizeDynamic('order mh_ord_9_5ed534 job mh_job_export_38_c4f8e5 [redacted:cap:hop_1:id]'),
    normalizeDynamic('order mh_ord_10_7ab912 job mh_job_export_39_a1b2c3 [redacted]'),
  )
  assert.equal(
    normalizeDynamic('CWE-639 vs CWE-1321 with SHA-256 and AES-256 hop_1 tenant_1'),
    'CWE-639 vs CWE-1321 with SHA-256 and AES-256 hop_1 tenant_1',
  )

  // Oversized observed string (> 2 KB) is hashed in causalFingerprints (best-of-N linear backstop)
  const store = new TranscriptStore()
  const rec = store.record({
    op: 'http',
    startedAt: 1,
    durationMs: 5,
    request: { origin: ORIGIN, method: 'GET', pathAndQuery: '/api/big', headers: {}, bodyBytes: 0, bodySha256: '', nonce: 'n-obs-1' },
    response: { status: 200, mediaType: 'application/json', headers: {}, bodyBytes: 100_000, bodySha256: 'abc' },
    body: 'x',
  })
  let fps: ReturnType<typeof causalFingerprints> = []
  const dtFp = bestOfMs(() => {
    fps = causalFingerprints(store, [{
      claim: { kind: 'jsonpath', exchangeId: rec.exchangeId, path: '$.blob', equals: 'x' },
      passed: true,
      detail: 'ok',
      observed: { value: 'payload_' + 'a1'.repeat(50_000) },
    }], 'n-obs-1')
  })
  assert.ok(
    dtFp < NORM_LINEAR_BACKSTOP_MS,
    `causalFingerprints oversized observed took ${dtFp.toFixed(2)} ms best-of-${NORM_TIMING_SAMPLES} (backstop ${NORM_LINEAR_BACKSTOP_MS} ms)`,
  )
  const obsVal = (fps[0]?.observed as { value?: string })?.value ?? ''
  assert.match(obsVal, /^<hash:[0-9a-f]{16}:\d+>$/)
})

// ============================================================================
// 5. H-13: Drop declared fallbacks in verify-claims
// ============================================================================

test('H-13: verify-claims drops untrusted declared ambient/requestBody/oracleEvents fallbacks even without factLog', () => {
  const store = new TranscriptStore()
  const pre = store.record({
    op: 'http',
    startedAt: 1,
    durationMs: 5,
    request: {
      origin: ORIGIN,
      method: 'GET',
      pathAndQuery: '/api/v1/profile',
      headers: { authorization: 'Bearer real-tok' },
      bodyBytes: 0,
      bodySha256: '',
      nonce: 'n1',
      personaHandle: 'member',
      actorRoleLabel: 'member (acme)',
    },
    response: { status: 200, mediaType: 'application/json', headers: { 'content-type': 'application/json' }, bodyBytes: 24, bodySha256: 'h1' },
    body: '{"email":"old@acme.test"}',
  })
  const prb = store.record({
    op: 'http',
    startedAt: 2,
    durationMs: 5,
    request: {
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/api/v1/profile',
      headers: { authorization: 'Bearer real-tok', origin: 'https://evil.example' },
      bodyBytes: 25,
      bodySha256: 'h2',
      nonce: 'n1',
      personaHandle: 'member',
      actorRoleLabel: 'member (acme)',
    },
    response: { status: 200, mediaType: 'application/json', headers: { 'content-type': 'application/json' }, bodyBytes: 24, bodySha256: 'h3' },
    body: '{"email":"new@acme.test"}',
    rawRequestBody: '{"email":"new@acme.test"}',
  })
  const post = store.record({
    op: 'http',
    startedAt: 3,
    durationMs: 5,
    request: {
      origin: ORIGIN,
      method: 'GET',
      pathAndQuery: '/api/v1/profile',
      headers: { authorization: 'Bearer real-tok' },
      bodyBytes: 0,
      bodySha256: '',
      nonce: 'n1',
      personaHandle: 'member',
      actorRoleLabel: 'member (acme)',
    },
    response: { status: 200, mediaType: 'application/json', headers: { 'content-type': 'application/json' }, bodyBytes: 24, bodySha256: 'h4' },
    body: '{"email":"new@acme.test"}',
  })

  // Calling evaluateClaims WITHOUT factLog must STILL ignore claim.ambient, claim.oracleEvents, and claim.requestBody!
  const result = evaluateClaims(store, [{
    kind: 'impact',
    impactClass: 'csrf',
    beforeExchangeId: pre.exchangeId,
    probeExchangeId: prb.exchangeId,
    afterExchangeId: post.exchangeId,
    ambient: { kind: 'cookie', sameSite: 'None' },
    oracleEvents: ['csrf_state_change'],
    requestBody: { email: 'spoofed@evil.example' },
  }])
  assert.equal(result.passed, false, 'Bearer request must not pass CSRF via declared ambient/oracleEvents fallbacks')
})
