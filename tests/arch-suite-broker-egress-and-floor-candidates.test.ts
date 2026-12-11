/**
 * Broker egress sanitization and deterministic floor candidate planning suite.
 *
 * Consolidates former per-ticket files (typed egress boundary / capability seal / opaque handles,
 * Track D cut 2 floor candidate enumeration without the jq VM).
 * Each former file lives in its own `describe` block with its original cases and assertions unchanged.
 */

import { describe, test } from 'node:test'
import assert from 'node:assert/strict'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { DerivedCapabilityVault } from '../src/server/boundary/custody/derived.ts'
import { EgressSanitizer, redactSecrets } from '../src/server/boundary/egress/sanitizer.ts'
import { personaSecrets, type ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { redactExactSecrets, sanitizeProviderValue } from '../src/server/runtime/llm/provider-stream.ts'
import { redact } from '../src/server/redact.ts'
import { floorRecipeEnvelopeSchema, summarizeVerifiedReplaySpec } from '../src/replay-spec.ts'
import { RETIRED_LEGACY_SPEC_REASON, retestReplaySpec, verifyReplaySpec } from '../src/server/verify/replay/replay-verifier.ts'
import { LocalJqBackend } from './helpers/local-jq-backend.ts'
import { makeLabGrant } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

// Consolidated from tests/arch-egress-sanitizer.test.ts.
/**
 * Architectural regression tests for the Single Typed Egress Boundary + Raw Kernel Truth + Opaque Handles:
 *   - C-3: `capability.seal` rejects 1-char / short regex/value oracle probes, caps per-exchange seals,
 *     never exposes raw `sha256` / `sha256Prefix` digests to workers (in seal response, transcript.get,
 *     or crypto.* responses), and verifies `value` selectors against sanitized worker-visible content only.
 *   - H-9: Sealing a capability does NOT rewrite raw kernel `TranscriptStore` bytes or corrupt
 *     `buildHostSignedTranscript()` JSON, while worker-facing RPC and LLM/UI egress DO mask it.
 *   - H-10: Sealed capability handles are strictly immutable; re-sealing an existing handle cannot
 *     overwrite its underlying value or forge `value_binding` causal edges.
 *   - H-8: Browser tool result fields (`forms`, `cookieNames`, `localStorageKeys`, `sessionStorageKeys`,
 *     `domSnippet`, `title`, `consoleMessages`, `xhrRequests`, `webSockets`, `exchanges` headers)
 *     scrub vault/persona/jar secrets & sensitive headers uniformly via `EgressSanitizer`.
 *   - M-13 / M-14 + H-25: Exact-value redaction covers raw, URL-encoded (upper/lower/form), base64
 *     (padded/unpadded/URL-encoded), base64url, JSON-escaped, PHP slash-escaped, and HTML-entity forms;
 *     `personaSecrets` registers >= 8 char cookies; M-13 vendor keys & JSON-quoted headers scrub cleanly
 *     without corrupting JSON or mangling model tool-call code (`llm_tool_args`).
 */
describe('typed egress boundary, capability seal, and opaque handles', () => {
  // ============================================================================
  // M-13 / M-14 + H-25: Encodings, cookie registration, vendor/JSON redaction, and tool-arg preservation
  // ============================================================================
  test('M-13/M-14 + H-25: EgressSanitizer scrubs raw/URL/base64/base64url/JSON/HTML encodings without mangling tool-call code', () => {
    const SECRET = 's3cr3t/val+with=chars&"quote\' 99'
    const SHORT_COOKIE = 'sid98765432' // 11 chars (previously missed by >= 16 cookie threshold!)
    const PROVIDER_KEY = 'inert-provider-key-m14-55667788'
    // M-14: personaSecrets() registers 8..15 char individual cookies too
    const personas = new Map<string, ResolvedPersona>([[
      'alice',
      {
        id: 'p1',
        handle: 'alice',
        roleLabel: 'member',
        originAllowlist: ['https://app.example'],
        authKind: 'cookie',
        headerName: null,
        secret: `theme=dark; sid=${SHORT_COOKIE}`,
        canaryMarkers: [],
      },
    ]])
    const registered = personaSecrets(personas)
    assert.ok(registered.some(s => s.value === SHORT_COOKIE), 'personaSecrets must register >= 8 char cookie values')
    const vault = new DerivedCapabilityVault({ runId: 'run-m14' })
    const CAP_SECRET = 'derived/cap+token=12345678'
    vault.seal({ hopReceiptId: '1', slot: 'cap_tok', rawValue: CAP_SECRET })
    const sanitizer = new EgressSanitizer({
      providerKey: PROVIDER_KEY,
      secrets: [{ value: SECRET, placeholder: '[persona:vault:secret]' }, ...registered],
      capabilityVaults: [vault],
    })
    const variants = [
      SECRET,
      encodeURIComponent(SECRET),
      encodeURIComponent(SECRET).replace(/%[0-9A-F]{2}/g, m => m.toLowerCase()),
      encodeURIComponent(SECRET).replaceAll('%20', '+'),
      Buffer.from(SECRET, 'utf8').toString('base64'),
      Buffer.from(SECRET, 'utf8').toString('base64').replace(/=+$/, ''),
      Buffer.from(SECRET, 'utf8').toString('base64url'),
      JSON.stringify(SECRET).slice(1, -1),
      SECRET.replaceAll('/', '\\/'),
      SECRET.replaceAll('&', '&amp;').replaceAll('"', '&quot;').replaceAll("'", '&#39;'),
      SHORT_COOKIE,
      CAP_SECRET,
      encodeURIComponent(CAP_SECRET),
      Buffer.from(CAP_SECRET, 'utf8').toString('base64'),
      Buffer.from(CAP_SECRET, 'utf8').toString('base64url'),
      PROVIDER_KEY,
    ]
    const payload = variants.map((v, i) => `v${i}=${v}`).join('\n')
    const scrubbedExact = sanitizer.redactSecrets(payload)
    for (const variant of variants) {
      assert.equal(scrubbedExact.includes(variant), false, `Exact secret variant leaked: ${variant}`)
    }
    // Standalone redactSecrets() helper matches identically
    const standalone = redactSecrets(`b64url=${Buffer.from(SECRET, 'utf8').toString('base64url')}`, [{ value: SECRET, placeholder: '[p]' }])
    assert.equal(standalone, 'b64url=[p]')
    // H-25: Tool-call arguments & verification code MUST NOT be mangled by keyword heuristics
    const toolCode = [
      "const password = 'probe-password-123';",
      "const token = res.headers['x-csrf-token'];",
      "const secret = 'probe-secret-xyz';",
      "const authorization = 'Bearer eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0.';",
    ].join('\n')
    assert.equal(sanitizer.redactText(toolCode, 'llm_tool_args'), toolCode)
    assert.equal(redactExactSecrets(toolCode, PROVIDER_KEY, registered), toolCode)
    const toolCallValue = sanitizeProviderValue(
      {
        type: 'function_call',
        name: 'kovo_verify',
        arguments: JSON.stringify({
          script: toolCode,
          token: 'gn_canary_benign_001',
          leakedSecret: Buffer.from(SECRET, 'utf8').toString('base64url'),
          leakedCookie: SHORT_COOKIE,
          leakedProvider: PROVIDER_KEY,
        }),
      },
      PROVIDER_KEY,
      undefined,
      [{ value: SECRET, placeholder: '[persona:vault:secret]' }, ...registered],
    ) as { arguments: string }
    const parsedArgs = JSON.parse(toolCallValue.arguments) as Record<string, string>
    assert.equal(parsedArgs.script, toolCode, 'H-25: script code must pass through unmodified')
    assert.equal(parsedArgs.token, 'gn_canary_benign_001', 'H-25: benign canary token must pass through unmodified')
    assert.equal(parsedArgs.leakedSecret, '[persona:vault:secret]')
    assert.equal(parsedArgs.leakedCookie, '[persona:alice:secret]')
    assert.equal(parsedArgs.leakedProvider, '[redacted]')
    // M-13: Heuristic redact() catches vendor keys, Rails secret_key_base, and JSON-quoted headers while keeping valid JSON
    const jsonLeak = JSON.stringify({
      Authorization: 'Bearer raw_json_header_bearer_1234',
      Cookie: 'sid=raw_json_cookie_5678',
      secret_key_base: 'rails_master_secret_key_base_9999',
      aws: 'AKIAIOSFODNN7EXAMPLE',
      stripe: 'sk_live_51AbCdEfGhIjKlMnOpQrStUvWx',
      nullable_token: null,
      token_count: 4,
    })
    const redactedJson = JSON.parse(redact(jsonLeak)) as Record<string, unknown>
    assert.equal(redactedJson.Authorization, '[redacted]')
    assert.equal(redactedJson.Cookie, '[redacted]')
    assert.equal(redactedJson.secret_key_base, '[redacted]')
    assert.equal(redactedJson.aws, '[redacted]')
    assert.equal(redactedJson.stripe, '[redacted]')
    assert.equal(redactedJson.nullable_token, null, 'nullable_token must stay null')
    assert.equal(redactedJson.token_count, 4, 'token_count must stay 4')
  })
})

// Consolidated from tests/d2-floor-candidates.test.ts.
/**
 * Track D Cut 2 (`d2-delete-jq-vm`): the legacy `deterministic-specs.ts` synthesizer, the in-verifier
 * jq assertion VM, and the floor candidate planner are deleted. What remains pinned here is the
 * fail-closed retest of retired legacy spec kinds and the VerifiedReplaySpec currency.
 */
describe('deterministic floor candidate enumeration', () => {
  const ORIGIN = 'http://127.0.0.1:41990'
  describe('R3-05 independent review regressions: fail-closed retired retest and VerifiedReplaySpec currency', () => {
    const baseFields = {
      version: 1 as const,
      origin: ORIGIN,
      title: 'Retired legacy spec fixture',
      category: 'security-check',
      cwe: 'CWE-89',
      severity: 'high' as const,
      severityRationale: 'Regression test fixture.',
      impact: 'Verifies fail-closed retirement.',
      remediation: 'Use typed recipes.',
      recheckInstructions: 'Retest via typed recipe.',
      assertionsJq: '{ controlPassed: true, confirmed: true, observed: "ok", expected: "ok" }',
    }
    test('retired http_chain, ws_chain, and upload_probe specs fail closed on verify and NEVER return fixed on retest', async () => {
      const broker = new RequestBroker({ transport: async () => ({ status: 200, headers: {}, body: 'ok' }) })
      const backend = new LocalJqBackend()
      const grant = makeLabGrant(ORIGIN, { tier: 3, isStateChangeApproved: () => true })
      const signal = AbortSignal.timeout(5_000)
      const retiredSpecs = [
        {
          ...baseFields,
          kind: 'http_chain' as const,
          steps: [
            { id: 'c1', role: 'control' as const, description: 'ctl', request: { origin: ORIGIN, method: 'GET' as const, pathAndQuery: '/ok' } },
            { id: 'p1', role: 'probe' as const, description: 'prb', request: { origin: ORIGIN, method: 'GET' as const, pathAndQuery: '/prb' } },
          ],
        },
        {
          ...baseFields,
          kind: 'ws_chain' as const,
          steps: [
            { id: 'c1', role: 'control' as const, description: 'open control', origin: ORIGIN, pathAndQuery: '/ws', sendMessages: ['ping'] },
            { id: 'p1', role: 'probe' as const, description: 'open probe', origin: ORIGIN, pathAndQuery: '/ws', sendMessages: ['probe'] },
          ],
        },
        {
          ...baseFields,
          kind: 'upload_probe' as const,
          requiresTier3Approval: true as const,
          uploadStep: {
            id: 'u1',
            role: 'probe' as const,
            description: 'upload',
            origin: ORIGIN,
            method: 'POST' as const,
            pathAndQuery: '/upload',
            fieldName: 'file',
            filename: 'a.txt',
            contentType: 'text/plain',
            contentTemplate: 'benign {{upload_nonce}}',
          },
          fetchStep: { id: 'f1', role: 'probe' as const, description: 'fetch', request: { origin: ORIGIN, method: 'GET' as const, pathAndQuery: '/uploads/a.txt' } },
        },
      ]
      for (const spec of retiredSpecs) {
        const verify = await verifyReplaySpec({ spec, broker, backend, grant, signal, envelopeTrust: 'host_persisted' })
        assert.equal(verify.verdict, 'dismissed')
        assert.equal(verify.outcome.confirmed, false)
        assert.equal(verify.outcome.reason, RETIRED_LEGACY_SPEC_REASON)
        const retest = await retestReplaySpec({ spec, broker, backend, grant, signal, envelopeTrust: 'host_persisted' })
        assert.equal(retest.verdict, 'inconclusive', `${spec.kind} must never return fixed on retest`)
        assert.equal(retest.replay.outcome.confirmed, false)
        assert.match(retest.replay.outcome.reason ?? '', /^legacy_record_without_prove_artifact/)
        const health = retest.replay.evidencePayload.retestHealth as { failureReason?: string; code?: string } | undefined
        assert.equal(health?.failureReason, 'receipt_unbuildable')
        assert.equal(health?.code, 'receipt_unbuildable')
      }
    })
    test('summarizeVerifiedReplaySpec fails closed for unparsed specs, recipe envelopes, meta-only agent_script rows, and static specs', () => {
      const validRecipe = floorRecipeEnvelopeSchema.parse({
        recipeId: 'redirect',
        args: { origin: ORIGIN, method: 'GET', pathAndQuery: '/login' },
      })
      // Recipe envelopes never execute on retest, so every pairing stays legacy
      const disallowed = summarizeVerifiedReplaySpec({
        ...baseFields,
        kind: 'ws_chain',
        steps: [
          { id: 'c1', role: 'control', description: 'open control', origin: ORIGIN, pathAndQuery: '/ws' },
          { id: 'p1', role: 'probe', description: 'open probe', origin: ORIGIN, pathAndQuery: '/ws' },
        ],
        recipe: validRecipe,
      })
      assert.equal(disallowed.currency, 'legacy')
      assert.equal(disallowed.verificationTier, 'unverified')
      // Meta-only proofKind='agent_script' without valid envelope stays legacy
      const metaOnly = summarizeVerifiedReplaySpec({ origin: ORIGIN, agentScript: { invalid: true } }, { proofKind: 'agent_script' })
      assert.equal(metaOnly.currency, 'legacy')
      assert.equal(metaOnly.verificationTier, 'unverified')
      // Unparsed typed_runner kind stays legacy
      const malformedRunner = summarizeVerifiedReplaySpec({ kind: 'rce_proof', origin: ORIGIN })
      assert.equal(malformedRunner.currency, 'legacy')
      assert.equal(malformedRunner.verificationTier, 'unverified')
      // Schema-valid static_ast_proof is not host-verified: legacy/unverified
      const staticSpec = summarizeVerifiedReplaySpec({
        ...baseFields,
        kind: 'static_ast_proof',
        repo: 'acme/app',
        file: 'src/app.ts',
        startLine: 10,
        endLine: 12,
        engine: 'opengrep',
        ruleOrPattern: 'render($X)',
        runtimeProofGap: 'Static sink verified without live execution.',
      })
      assert.equal(staticSpec.currency, 'legacy')
      assert.equal(staticSpec.verificationTier, 'unverified')
    })
  })
})
