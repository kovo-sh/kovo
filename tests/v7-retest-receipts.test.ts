/**
 * v7 M0 — retest receipts (Cut 3 retest migration).
 *
 * Typed floor recipe runners are retired. These tests pin:
 *   1. a persisted `{ recipeId, args }` envelope still survives the persisted-spec schema,
 *   2. a legacy recipe-owned record retests `inconclusive` (retired), never `reproduced`/`fixed`,
 *   3. only a sha-bound kernel_oracle corroboration exports as runtime-verified (no recipe/script/runner promotion).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { DeclarativeReplaySpec } from '../src/replay-spec.ts'
import { declarativeReplaySpecSchema, summarizeVerifiedReplaySpec } from '../src/replay-spec.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { retestReplaySpec } from '../src/server/verify/replay/replay-verifier.ts'
import { LocalJqBackend } from './helpers/local-jq-backend.ts'
import { makeLabGrant } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

interface BooleanOrTimingArgs {
  origin: string
  method: string
  pathAndQuery: string
  param?: string
  baselineValue?: string
  quoteStyle?: string
  [key: string]: unknown
}

/** Persisted record for a recipe-confirmed boolean SQLi proof (shape the retired floor recipe engine stored). */
function booleanRecipeSpecRecord(origin: string, args: BooleanOrTimingArgs): Record<string, unknown> {
  return {
    version: 1 as const,
    origin,
    title: 'SQL injection differential',
    category: 'sqli',
    cwe: 'CWE-89',
    severity: 'high',
    severityRationale: 'Deterministic differential evidence was reproduced by the Zero-LLM verifier.',
    impact: 'Attacker-controlled input alters the SQL query.',
    remediation: 'Use parameterized queries.',
    recheckInstructions: 'Replay the control and probe requests and compare the responses.',
    kind: 'sql_boolean_diff',
    targetOrigin: origin,
    method: args.method.toUpperCase(),
    pathAndQuery: args.pathAndQuery,
    paramName: args.param ?? 'q',
    paramLocation: 'query',
    baselineValue: args.baselineValue ?? '1',
    quoteStyle: args.quoteStyle ?? 'single',
    recipe: { recipeId: 'boolean_or_timing', args },
  }
}

test('v7 retest receipts: a recipe-confirmed spec persists its recipe envelope', () => {
  const origin = 'http://127.0.0.1:9'
  const args: BooleanOrTimingArgs = {
    origin,
    method: 'GET',
    pathAndQuery: '/api/search?q=widget',
    controlPathAndQuery: '/api/search?q=widget',
    probePathAndQuery: `/api/search?q=${encodeURIComponent("widget' AND 1=2-- -")}`,
    param: 'q',
    vulnClass: 'sqli',
    mode: 'boolean',
    rounds: 2,
  }
  const parsed = declarativeReplaySpecSchema.safeParse(booleanRecipeSpecRecord(origin, args))
  assert.equal(parsed.success, true, parsed.success ? '' : JSON.stringify(parsed.error.issues))
  if (!parsed.success) return
  assert.equal(parsed.data.recipe?.recipeId, 'boolean_or_timing')
  assert.deepEqual(parsed.data.recipe?.args.probePathAndQuery, args.probePathAndQuery)
  assert.equal(parsed.data.recipe?.args.vulnClass, 'sqli')
})

test('v7 retest receipts: a legacy recipe record retests inconclusive (retired), never reproduced or fixed', async () => {
  const origin = 'http://127.0.0.1:9'
  const grant = makeLabGrant(origin, { tier: 3 })
  const broker = new RequestBroker({ rejectUnauthorized: false })
  const backend = new LocalJqBackend()
  const signal = AbortSignal.timeout(20_000)
  const args: BooleanOrTimingArgs = {
    origin,
    method: 'GET',
    pathAndQuery: '/api/search?q=widget',
    controlPathAndQuery: '/api/search?q=widget',
    probePathAndQuery: `/api/search?q=${encodeURIComponent("widget' AND 1=2-- -")}`,
    param: 'q',
    vulnClass: 'sqli',
    mode: 'boolean',
    rounds: 2,
  }
  // A deliberately false assertion proves retest does not fall back to the legacy replay verdict.
  const spec = { ...booleanRecipeSpecRecord(origin, args), assertionsJq: '{ controlPassed: false, confirmed: false, observed: "legacy assertion must not run", expected: "never" }' } as unknown as DeclarativeReplaySpec

  // H-5 default-deny: without host provenance the persisted envelope never re-runs.
  const untrusted = await retestReplaySpec({ spec, broker, backend, grant, signal })
  assert.equal(untrusted.verdict, 'inconclusive', untrusted.replay.outcome.reason ?? 'no reason')

  const retested = await retestReplaySpec({ spec, broker, backend, grant, signal, envelopeTrust: 'host_persisted' })
  assert.equal(retested.verdict, 'inconclusive', retested.replay.outcome.reason ?? 'no reason')
  assert.equal(retested.replay.evidencePayload.retired, true)
  assert.equal(retested.replay.exchangeIds.length, 0)
})

test('v7 retest receipts: retired race_burst floor envelopes are not summarized as runtime-verified floor recipes', () => {
  const origin = 'http://127.0.0.1:9'
  const burstRequest = { origin, method: 'POST' as const, pathAndQuery: '/api/checkout/redeem', jsonBody: { code: 'GIFT-1' } }
  const raceArgs = { origin, method: 'POST', pathAndQuery: '/api/checkout/redeem', vulnClass: 'race_double_spend', burst: 3 }
  const base = {
    version: 1 as const,
    title: 'Persisted race recipe',
    cwe: 'CWE-362',
    category: 'race_double_spend',
    severity: 'high' as const,
    severityRationale: 'Concurrent redemption race on checkout endpoint.',
    impact: 'Repeated redemption beyond single-use limit.',
    remediation: 'Enforce atomic transaction isolation on redemption.',
    recheckInstructions: 'Re-run the floor recipe.',
    origin,
  }
  const raceSpec = (recipeId: string) => ({ ...base, kind: 'race_burst' as const, burst: [burstRequest, burstRequest], recipe: { recipeId, args: raceArgs } })
  const httpChainSpec = (recipeId: string) => ({
    ...base,
    kind: 'http_chain' as const,
    steps: [
      { id: 'c1', role: 'control', description: 'read balance', request: { origin, method: 'GET', pathAndQuery: '/api/checkout/balance' } },
      { id: 'p1', role: 'probe', description: 'redeem', request: { origin, method: 'POST', pathAndQuery: '/api/checkout/redeem' } },
    ],
    recipe: { recipeId, args: raceArgs },
  })

  // Both envelopes stay schema-valid (the ReplaySpec union keeps `race_burst`); only the summary changes.
  for (const spec of [raceSpec('race_burst'), httpChainSpec('race_burst')]) {
    const parsed = declarativeReplaySpecSchema.safeParse(spec)
    assert.equal(parsed.success, true, parsed.success ? '' : JSON.stringify(parsed.error.issues))
    const summary = summarizeVerifiedReplaySpec(spec)
    assert.equal(summary.currency, 'legacy', `${spec.kind} + retired race_burst recipe must not export as floor_recipe`)
    assert.equal(summary.verificationTier, 'unverified')
  }

  // No floor recipe executes on retest any more, so even an active recipe id is never runtime-verified.
  const active = summarizeVerifiedReplaySpec(raceSpec('conserved_balance'), { proofKind: 'floor_recipe' })
  assert.deepEqual(active, { currency: 'legacy', verificationTier: 'unverified', specKind: 'race_burst', proofKind: 'floor_recipe' })
})

test('v7 retest receipts: only a sha-bound kernel_oracle corroboration exports as runtime-verified', () => {
  const origin = 'http://127.0.0.1:9'
  const sha = 'a'.repeat(64)
  const base = {
    version: 1 as const,
    kind: 'http_chain' as const,
    title: 'Persisted proof envelope',
    cwe: 'CWE-639',
    category: 'bola',
    severity: 'high' as const,
    severityRationale: 'Cross-tenant object read.',
    impact: 'Tenant B reads tenant A objects.',
    remediation: 'Scope object lookups by tenant.',
    recheckInstructions: 'Re-run the proof.',
    origin,
    steps: [
      { id: 'c1', role: 'control', description: 'owner read', request: { origin, method: 'GET', pathAndQuery: '/api/items/1' } },
      { id: 'p1', role: 'probe', description: 'foreign read', request: { origin, method: 'GET', pathAndQuery: '/api/items/1' } },
    ],
  }
  const agentScript = (verdict: 'confirmed' | 'dismissed' | 'inconclusive') => ({
    kind: 'agent_script',
    runtime: 'ts',
    script: 'await kovo.http("/api/items/1")',
    scriptSha256: sha,
    verdict,
    confirmedAt: 1,
  })
  const kernelCorroboration = {
    kind: 'modern_saas_corroborated',
    oracleId: 'xff_ratelimit_bypass',
    verdict: 'confirmed',
    exchangeIds: ['gx-1'],
    receiptSha256: sha,
    confirmedAt: 1,
  }
  const legacy = (specKind: string | null) => ({ currency: 'legacy', verificationTier: 'unverified', specKind })

  // Agent-script envelopes of every verdict (even with a matching host sha) stay legacy: none re-runs on retest.
  for (const verdict of ['confirmed', 'dismissed', 'inconclusive'] as const) {
    const spec = { ...base, agentScript: agentScript(verdict) }
    assert.equal(declarativeReplaySpecSchema.safeParse(spec).success, true)
    assert.deepEqual(summarizeVerifiedReplaySpec(spec, { proofScriptSha256: sha }), legacy('http_chain'), verdict)
  }

  // Retired typed-runner kinds (schema-valid or not) are never runtime- or static-verified.
  assert.deepEqual(summarizeVerifiedReplaySpec({ kind: 'rce_proof', origin }), legacy('rce_proof'))
  const staticSpec = {
    ...base,
    kind: 'static_ast_proof' as const,
    steps: undefined,
    repo: 'acme/app',
    file: 'src/app.ts',
    startLine: 10,
    endLine: 12,
    engine: 'opengrep',
    ruleOrPattern: 'render($X)',
    runtimeProofGap: 'Static sink verified without live execution.',
  }
  assert.equal(declarativeReplaySpecSchema.safeParse(staticSpec).success, true)
  assert.deepEqual(summarizeVerifiedReplaySpec(staticSpec), legacy('static_ast_proof'))

  // Kernel corroboration without, or with a mismatched, host-bound sha stays legacy.
  const corroborated = { ...base, kernelCorroboration }
  assert.deepEqual(summarizeVerifiedReplaySpec(corroborated), legacy('http_chain'))
  assert.deepEqual(summarizeVerifiedReplaySpec(corroborated, { proofScriptSha256: 'b'.repeat(64) }), legacy('http_chain'))

  // The sha-bound kernel_oracle corroboration is the only runtime currency.
  assert.deepEqual(summarizeVerifiedReplaySpec(corroborated, { proofScriptSha256: sha.toUpperCase() }), {
    currency: 'kernel_oracle',
    verificationTier: 'runtime',
    specKind: 'http_chain',
    proofKind: 'modern_saas_corroborated',
    scriptSha256: sha,
  })
})
