/**
 * v7 M0 Cut 3 — retired floor recipe envelopes fail closed.
 *
 * The typed floor recipe runners are deleted; persisted recipe envelopes must settle as retired/inconclusive
 * with zero network calls, and the kernel allowlists must keep refusing the retired race_burst recipe.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { isKernelRecipeAllowedForSpecKind } from '../src/server/kernel/support/conversion-guards.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { LinuxWorkerBackend } from '../src/server/runtime/sandbox/worker-backend.ts'
import { RETIRED_LEGACY_SPEC_REASON, retestReplaySpec, verifyReplaySpec } from '../src/server/verify/replay/replay-verifier.ts'

const ORIGIN = 'https://app.example.invalid'

test('legacy floor race_burst recipe is retired from registries, kernel allowlists, and persisted replay/retest', async () => {
  assert.equal(isKernelRecipeAllowedForSpecKind('race_burst', 'race_burst'), false)
  assert.equal(isKernelRecipeAllowedForSpecKind('http_chain', 'race_burst'), false)
  assert.equal(isKernelRecipeAllowedForSpecKind('race_burst', 'conserved_balance'), true)

  let transportCalls = 0
  const broker = new RequestBroker({
    transport: async () => {
      transportCalls += 1
      return { status: 200, headers: { 'content-type': 'application/json' }, body: '{"balance":0}' }
    },
  })
  const grant: Grant = {
    tier: 3,
    allowLocalLab: true,
    canRead: (origin: string) => origin === ORIGIN,
    audit: () => {},
  } as unknown as Grant
  const legacyEnvelope = {
    recipeId: 'race_burst' as const,
    args: {
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/api/checkout/redeem',
      vulnClass: 'race_double_spend',
      actor: { handle: 'member', role: 'member', tenant: 'acme' },
      body: { code: 'GIFT-1' },
      burst: 3,
    },
  }
  const legacySpec = {
    version: 1 as const,
    kind: 'race_burst' as const,
    title: 'Legacy persisted race_burst recipe',
    cwe: 'CWE-362',
    category: 'race_double_spend',
    severity: 'high' as const,
    severityRationale: 'Concurrent redemption race on checkout endpoint.',
    impact: 'Repeated redemption beyond single-use limit.',
    remediation: 'Enforce atomic transaction isolation on redemption.',
    recheckInstructions: 'Re-run conserved_balance recipe.',
    origin: ORIGIN,
    burst: [
      { origin: ORIGIN, method: 'POST' as const, pathAndQuery: '/api/checkout/redeem', jsonBody: { code: 'GIFT-1' } },
      { origin: ORIGIN, method: 'POST' as const, pathAndQuery: '/api/checkout/redeem', jsonBody: { code: 'GIFT-1' } },
    ],
    recipe: legacyEnvelope,
  }

  const backend = new LinuxWorkerBackend()
  const verified = await verifyReplaySpec({
    spec: legacySpec,
    broker,
    backend,
    grant,
    signal: AbortSignal.timeout(5_000),
    envelopeTrust: 'host_persisted',
  })
  assert.equal(verified.verdict, 'inconclusive')
  assert.equal(verified.outcome.confirmed, false)
  assert.equal(verified.evidencePayload.retired, true)
  assert.equal(verified.outcome.reason, RETIRED_LEGACY_SPEC_REASON)

  const retested = await retestReplaySpec({
    spec: legacySpec,
    broker,
    backend,
    grant,
    signal: AbortSignal.timeout(5_000),
    envelopeTrust: 'host_persisted',
  })
  assert.equal(retested.verdict, 'inconclusive')
  assert.equal(retested.replay.verdict, 'inconclusive')
  assert.equal(retested.replay.outcome.confirmed, false)
  assert.equal(retested.replay.evidencePayload.retired, true)
  assert.match(retested.replay.outcome.reason ?? '', /^legacy_record_without_prove_artifact/)
  assert.equal(transportCalls, 0, 'retired race_burst floor recipe must perform zero network calls')
})
