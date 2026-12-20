/**
 * Move A Part 3b (WS-12 + WS-13) regression suite:
 *   - H-5: default-deny `envelopeTrust` on `recipe` and `agentScript` envelopes
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { LocalJqBackend } from './helpers/local-jq-backend.ts'
import { retestReplaySpec, verifyReplaySpec } from '../src/server/verify/replay/replay-verifier.ts'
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
