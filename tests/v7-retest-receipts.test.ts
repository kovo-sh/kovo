/**
 * v7 M0 — retest receipts (Cut 3 retest migration).
 *
 * Typed floor recipe runners are retired. These tests pin:
 *   1. a persisted `{ recipeId, args }` envelope still survives the persisted-spec schema,
 *   2. a legacy recipe-owned record retests `inconclusive` (retired), never `reproduced`/`fixed`,
 *   3. retired race_burst envelopes are not summarized as runtime-verified floor recipes.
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
    assert.equal(summary.recipeId, undefined)
  }

  // The active conserved_balance recipe still confirms the race_burst spec kind.
  const active = summarizeVerifiedReplaySpec(raceSpec('conserved_balance'))
  assert.equal(active.currency, 'floor_recipe')
  assert.equal(active.verificationTier, 'runtime')
  assert.equal(active.recipeId, 'conserved_balance')
})
