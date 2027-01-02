/**
 * A name lookup of the model provider that failed ends like a connection the provider refused: the backup is asked, a lone
 * provider is asked again, and a run that got nowhere names the outage. Every call goes through the real gateway; only the
 * system's lookup is answered by the test. What our own policy refuses is still no failure of the provider.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer } from 'node:net'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import {
  EgressDeniedError,
  egressFetchStream,
  type EgressDenyCode,
} from '../src/server/boundary/egress/gateway.ts'
import { type HostRuntime, liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { err, isErr } from '../src/server/core/fx/result.ts'
import { classifySwarmRunFailure } from '../src/server/engine/coding-swarm/run-failure-settlement.ts'
import type { Option7TurnRequest } from '../src/server/engine/engine-contracts.ts'
import {
  createTurnDriverSubstrate,
  createV9TurnDriver,
} from '../src/server/engine/live-turn-driver.ts'
import { providerOptionsFor } from '../src/server/provider-runtime-policy.ts'
import { listModelProviders, saveModelProvider } from '../src/server/runtime/llm/model-providers.ts'
import { checkModelConnection } from '../src/server/runtime/llm/model-settings.ts'
import { neverConnected } from '../src/server/runtime/llm/provider-attempt-charge.ts'
import { ProviderFailureError } from '../src/server/runtime/llm/provider-core-errors.ts'
import { connectionErrorOf } from '../src/server/runtime/llm/provider-core-pool.ts'
import { classifyProviderFailure } from '../src/server/runtime/llm/provider-failure-classifier.ts'
import { providerPool, testProvider } from '../src/server/runtime/llm/provider.ts'
import { DUST_USD, profile, runWith } from './helpers/billing-provider.ts'
import { modelServer } from './helpers/post-loop-close.ts'
import { servedBy } from './helpers/served-turn.ts'
import { testRunHorizon } from './helpers/synth-turn-driver.ts'
import { dnsError, systemDns } from './helpers/system-dns.ts'

const HOST = 'model-a.example.com'
const LOOKUP_FAILED = `Refused ${HOST}: its name lookup failed (getaddrinfo EAI_AGAIN).`
const REPLY = [{ text: 'the turn was served', calls: [] }]

/** What keeps the provider away. `refused` is the control: everything asked of the lookup is asked of it too. */
const OUTAGES = ['lookup_failed', 'refused'] as const
type Outage = (typeof OUTAGES)[number]

async function closedPort(): Promise<number> {
  const server = createServer().listen(0, '127.0.0.1')
  await once(server, 'listening')
  const { port } = server.address() as { port: number }
  server.close()
  await once(server, 'close')
  return port
}

/** One provider at `HOST` that cannot be reached until `end`, and a healthy one beside it, on one loopback server. */
async function unreachable(t: TestContext, outage: Outage) {
  const { bodies, profile: healthy } = await modelServer(t, REPLY)
  const port = await closedPort()
  let isDown = true
  let sends = 0
  systemDns(t, outage === 'lookup_failed' ? dnsError('EAI_AGAIN') : '127.0.0.1')
  const gateway: typeof fetch = (input, init) => {
    const url = new URL(String(input))
    if (url.hostname === HOST) {
      sends += 1
      if (isDown && outage === 'refused') url.port = String(port)
    }
    return egressFetchStream(url.href, init, {
      allowHttp: true,
      allowedLoopbackOnlyHosts: [HOST, '127.0.0.1'],
    })
  }
  const endpoint = new URL(healthy.endpoint)
  endpoint.hostname = HOST
  return {
    bodies,
    gateway,
    sends: () => sends,
    down: profile({ id: 'down', name: 'down', endpoint: endpoint.href, priority: 200 }),
    backup: profile({ id: 'backup', name: 'backup', endpoint: healthy.endpoint }),
    end: () => {
      isDown = false
      systemDns(t, '127.0.0.1')
    },
  }
}

/** One turn of the real driver on a real run. `onBackoff` stands for the wait before a re-send. */
async function turnOn(
  t: TestContext,
  seam: typeof fetch,
  pool: Parameters<typeof providerPool>[0],
  again: { readonly maxTransportRetries?: number; readonly onBackoff?: () => void },
) {
  const { storage, runId } = await runWith(t, 1)
  const waits: number[] = []
  const runtime: HostRuntime = {
    ...liveHostRuntime,
    sleep: async ms => {
      waits.push(ms)
      again.onBackoff?.()
    },
  }
  const metrics = {
    ...{ probesSent: 0, costUsd: 0, tokens: 0, confirmedPersisted: 0 },
    ...{ startedAt: Date.now(), terminationReason: 'completed' as const },
  }
  const own = { runtime, storage, run: storage.run(runId), metrics }
  const driver = createV9TurnDriver({
    ...{ ...own, signal: new AbortController().signal, pool: [...pool], secrets: [] },
    ...{ providerSeams: { fetch: seam }, horizon: testRunHorizon(Date.now() + 600_000) },
    ...{ substrate: createTurnDriverSubstrate(own, 'main') },
    ...{ checkRunLimit: () => null, assertRunLimit: () => undefined },
    ...(again.maxTransportRetries === undefined
      ? {}
      : { maxTransportRetries: again.maxTransportRetries }),
  })
  const turn = driver({
    ...{ asset: { assetId: 'a' }, branchId: 'w', turn: 0, toolNames: [], role: 'tactical' },
    messages: [
      { role: 'system', content: 'Verify the operation.' },
      { role: 'user', content: 'Case.' },
    ],
  } as unknown as Option7TurnRequest)
  return { turn, waits, metrics, reservedUsd: () => storage.run(runId).reservedUsd }
}

for (const outage of OUTAGES) {
  test(`${outage}: the backup serves the call of a pool`, async t => {
    const at = await unreachable(t, outage)
    const failed: unknown[] = []
    const { models, model } = providerPool(
      [at.down, at.backup],
      'worker',
      providerOptionsFor(undefined, 'tactical', 'worker', {
        transportRetryBaseMs: 0,
        onProfileFailure: (id, _message, hard, meta) => void failed.push([id, hard, meta?.kind]),
      }),
      { fetch: at.gateway },
    )
    const stream = models.streamSimple(model, {
      messages: [{ role: 'user', content: 'Case.', timestamp: 0 }],
    })
    const { content } = await stream.result()
    assert.deepEqual(
      content.flatMap(part => (part.type === 'text' ? [part.text] : [])),
      ['the turn was served'],
    )
    assert.equal(at.bodies.length, 1)
    assert.ok(failed.length > 0)
    for (const one of failed) assert.deepEqual(one, ['down', false, 'server'])
  })

  test(`${outage}: the backup serves the turn of a run`, async t => {
    const at = await unreachable(t, outage)
    const { turn } = await turnOn(t, at.gateway, [at.down, at.backup], {})
    await servedBy(turn)
    assert.equal(at.bodies.length, 1)
  })

  test(`${outage} once: a lone provider is asked again`, async t => {
    const at = await unreachable(t, outage)
    const { turn, waits } = await turnOn(t, at.gateway, [at.down], { onBackoff: at.end })
    await servedBy(turn)
    assert.deepEqual([at.sends(), waits.length, at.bodies.length], [2, 1, 1])
  })

  test(`${outage} for good: the run ends as an outage of the provider, and it cost nothing`, async t => {
    const at = await unreachable(t, outage)
    const { turn, metrics, reservedUsd } = await turnOn(t, at.gateway, [at.down], {
      maxTransportRetries: 0,
    })
    // An untyped failure is thrown by the driver, a typed one is an arm of its result.
    const failure: unknown = await turn.then(
      ended => (isErr(ended) && ended.error.kind === 'provider_failed' ? ended.error.failure : ended),
      (thrown: unknown) => thrown,
    )
    assert.deepEqual(classifySwarmRunFailure([failure], { provesRun: 0, confirmed: 0 }), {
      ...{ kind: 'provider_outage_no_progress', providerFailureKind: 'server' },
      ...{ status: null, failedSessions: 1 },
    })
    assert.ok(failure instanceof ProviderFailureError)
    assert.deepEqual([failure.retryable, failure.hard, failure.emitted], [true, false, false])
    if (outage === 'lookup_failed') assert.ok(failure.message.includes(LOOKUP_FAILED))
    assert.equal(at.sends(), 1)
    assert.equal(metrics.costUsd, 0)
    assert.ok(reservedUsd() < DUST_USD, 'nothing stays set aside')
  })
}

test('the connection test reports the failed lookup as a refusal, and the stored key keeps its health', async t => {
  const { storage } = await runWith(t, 1)
  const key = 'inert-lookup-fixture-key'
  const at = { endpoint: `https://${HOST}/v1`, protocol: 'responses' as const }
  const saved = saveModelProvider({ name: 'Provider A', ...at, key }, storage)
  const health = () =>
    listModelProviders(storage).find(provider => provider.id === saved.providerId)?.keyHealth
  const before = health()
  assert.ok(before)
  systemDns(t, dnsError('EAI_AGAIN'))
  const tested = await testProvider({ ...at, key, model: 'vendor/model-x' })
  const denial = { code: 'dns_failed', reason: LOOKUP_FAILED }
  assert.deepEqual(tested, err({ kind: 'egress_denied', denial }))
  assert.ok(isErr(tested))
  const thrown = connectionErrorOf(tested.error)
  assert.ok(thrown instanceof EgressDeniedError)
  assert.deepEqual([thrown.code, thrown.message], ['dns_failed', LOOKUP_FAILED])
  const model = { providerId: saved.providerId, name: 'One', model: 'vendor/model-x' }
  const prices = { inputCostPerMtok: 0, cachedInputCostPerMtok: 0, outputCostPerMtok: 0 }
  await assert.rejects(
    checkModelConnection({ ...model, ...prices, contextWindow: 128_000 }, storage),
    { name: 'EgressDeniedError', message: LOOKUP_FAILED },
  )
  assert.deepEqual(health(), before)
})

test('only the failed lookup is a failure of the provider: every other refusal is our own', () => {
  const refusals: Record<EgressDenyCode, 'server' | null> = {
    ...{ invalid_url: null, scheme_blocked: null, userinfo_blocked: null, host_denied: null },
    ...{ scope_denied: null, dns_empty: null, dns_failed: 'server', metadata_blocked: null },
    ...{ private_ip_blocked: null, public_ip_blocked: null, loopback_blocked: null },
    ...{ lab_not_running: null, redirect_blocked: null, redirect_limit: null },
    ...{ response_too_large: null, proxy_connect_denied: null, proxy_auth_required: null },
    ...{ kill_switch_active: null, tunnel_lifetime_exceeded: null },
  }
  for (const [code, kind] of Object.entries(refusals)) {
    const refused = new EgressDeniedError(code as EgressDenyCode, 'why')
    const typed = classifyProviderFailure(refused, { emitted: false, profileId: 'p1' })
    assert.equal(typed?.kind ?? null, kind, code)
    if (typed === null) continue
    assert.deepEqual([typed.message, typed.profileId, typed.cause], ['why', 'p1', refused])
    assert.deepEqual([typed.retryable, typed.hard, typed.emitted], [true, false, false])
    assert.equal(neverConnected(refused), true)
  }
})

test('an address our policy refuses is not asked again and does not move to the backup', async t => {
  const at = await unreachable(t, 'lookup_failed')
  systemDns(t, '10.0.0.7')
  const { models, model } = providerPool(
    [at.down, at.backup],
    'worker',
    providerOptionsFor(undefined, 'tactical', 'worker', { transportRetryBaseMs: 0 }),
    { fetch: at.gateway },
  )
  const stream = models.streamSimple(model, {
    messages: [{ role: 'user', content: 'Case.', timestamp: 0 }],
  })
  const ended = await stream.result()
  assert.equal(ended.stopReason, 'error')
  assert.match(ended.errorMessage ?? '', /refused by SSRF policy/)
  assert.equal(Reflect.get(ended, 'providerFailure'), undefined)
  assert.deepEqual([at.sends(), at.bodies.length], [1, 0])
})
