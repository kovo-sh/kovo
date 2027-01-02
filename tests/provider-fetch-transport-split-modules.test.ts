/**
 * Rung-1 (<5s, no network): the modules beside `provider-fetch-transport.ts`, each imported directly so
 * `scripts/mutate-fp-guards.mts` maps them to a suite, and the facade that still exports the public classifier.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { EgressDeniedError } from '../src/server/boundary/egress/gateway.ts'
import {
  chargeOfStream,
  neverConnected,
} from '../src/server/runtime/llm/provider-attempt-charge.ts'
import {
  BudgetExceededError,
  LlmCallOverBudgetError,
  ProviderFailureError,
} from '../src/server/runtime/llm/provider-core-errors.ts'
import {
  noProviderTestSeams,
  type AttemptUsageSettlement,
} from '../src/server/runtime/llm/provider-core-options.ts'
import { classifyProviderFailure } from '../src/server/runtime/llm/provider-failure-classifier.ts'
import { providerWireFetch } from '../src/server/runtime/llm/provider-wire-fetch.ts'
import * as facade from '../src/server/runtime/llm/provider.ts'

const denied = () => new EgressDeniedError('private_ip_blocked', 'denied')

test('the provider facade exports the same classifier', () => {
  assert.equal(facade.classifyProviderFailure, classifyProviderFailure)
})

test('a typed failure keeps its type and takes the context of the caller', () => {
  const stall = new ProviderFailureError('stalled', { kind: 'stall', emitted: false })
  const carried = Object.assign(new Error('wrapped'), { providerFailure: stall })
  for (const error of [stall, carried]) {
    const typed = classifyProviderFailure(error, { emitted: true, profileId: 'p1' })
    assert.equal(typed?.kind, 'stall')
    assert.equal(typed?.emitted, true)
    assert.equal(typed?.profileId, 'p1')
  }
})

test('a refusal of our own is never a provider failure, whatever status came with it', () => {
  const refusals = [new BudgetExceededError('over'), denied(), new LlmCallOverBudgetError('over')]
  for (const error of refusals) assert.equal(classifyProviderFailure(error, { status: 503 }), null)
  assert.equal(classifyProviderFailure(new Error('busy'), { status: 503 })?.status, 503)
})

test('only a connection that never opened counts as never connected', () => {
  const coded = (code: string) => Object.assign(new Error(code), { code })
  const unopened = [
    ...['ECONNREFUSED', 'ENOTFOUND', 'EAI_AGAIN'],
    ...['EHOSTUNREACH', 'ENETUNREACH', 'UND_ERR_CONNECT_TIMEOUT'],
  ]
  for (const code of unopened) {
    assert.equal(neverConnected(coded(code)), true, code)
    assert.equal(neverConnected(new Error('fetch failed', { cause: coded(code) })), true, code)
  }
  assert.equal(neverConnected(denied()), true)
  for (const code of ['response_too_large', 'redirect_blocked', 'redirect_limit'] as const)
    assert.equal(neverConnected(new EgressDeniedError(code, 'sent')), false, code)
  assert.equal(neverConnected(coded('ECONNRESET')), false, 'the provider may have read the request')
  assert.equal(neverConnected('ECONNREFUSED'), false)
})

test('a stream charge is final only when the provider counted it or served nothing', () => {
  const settled = (
    costSource: AttemptUsageSettlement['usage']['costSource'],
    reported: boolean,
  ): AttemptUsageSettlement => ({
    usage: { inputTokens: 10, cachedInputTokens: 0, outputTokens: 5, costUsd: 0.25, costSource },
    reported,
  })
  const served = { failed: false, refusedUnserved: false }
  const cut = { failed: true, refusedUnserved: false }
  const spent = { usd: 0.25, tokens: 15 }
  const counted = { ...spent, outputTokens: 5 }
  const nothing = { usd: 0, tokens: 0 }
  const from = (costSource: AttemptUsageSettlement['usage']['costSource']) => ({
    origin: { upstreamProvider: null, costSource, cachedInputTokens: 0 },
  })
  const reported = from('provider_reported')
  const priced = from('token_rates')
  const charge = chargeOfStream
  assert.deepEqual(charge(settled('provider_reported', true), cut), {
    ...{ kind: 'known', ...counted, ...reported },
  })
  assert.deepEqual(charge(settled('token_rates', true), served), {
    ...{ kind: 'known', ...counted, ...priced },
  })
  assert.deepEqual(charge(settled('token_rates', true), cut), {
    ...{ kind: 'unknown', ...spent, ...priced },
  })
  assert.deepEqual(charge(settled('token_rates', false), served), {
    ...{ kind: 'unknown', ...nothing, ...priced },
  })
  assert.deepEqual(charge(settled('token_rates', false), { failed: true, refusedUnserved: true }), {
    ...{ kind: 'known', ...nothing, ...priced },
    outputTokens: 0,
  })
})

test('a provider request leaves through the test seam, else through the egress gateway', async () => {
  const sent: unknown[] = []
  const init = { method: 'POST', body: '{}' }
  const reply = new Response('ok')
  const seam = async (...args: unknown[]) => {
    sent.push(args)
    return reply
  }
  const viaSeam = providerWireFetch({}, { fetch: seam as typeof fetch }, 1_000)
  assert.equal(await viaSeam('https://provider.example/v1', init), reply)
  assert.deepEqual(sent, [['https://provider.example/v1', init]])
  const viaGateway = providerWireFetch({}, noProviderTestSeams, 1_000)
  await assert.rejects(viaGateway('https://169.254.169.254/v1', init), EgressDeniedError)
})
