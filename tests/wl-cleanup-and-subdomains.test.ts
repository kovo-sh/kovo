import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { RequestBroker, Grant } from '../src/server/boundary/transport/broker.ts'
import type { ScopePolicy } from '../src/server/core/scope/policy.ts'
import { tenantTagForRun } from '../src/server/core/scope/policy.ts'
import { cleanupStagedEntities } from '../src/server/discovery/detectors/deterministic-engine.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'

const origin = 'https://staging.example.com'
const runId = 'run-wl-cleanup-1'
const publicAddress = { address: '93.184.216.34', family: 4 as const }

function stagingGrant(): Grant {
  const scopePolicy: ScopePolicy = {
    mode: 'staging_isolated',
    targetOrigins: [origin],
    routeDenylist: [],
    tenantTag: tenantTagForRun(runId),
    runId,
  }
  return { tier: 3, canRead: value => value === origin, scopePolicy, audit: () => {} }
}

function recordingBroker(calls: Array<{ method: string; url: string }>): RequestBroker {
  return new SealedRunBroker({
    resolve: async () => [publicAddress],
    transport: async (url: URL, _address, _signal, options) => {
      calls.push({ method: options?.method ?? 'GET', url: url.href })
      return { status: 200, headers: { 'content-type': 'application/json' }, body: '{"removed":3}' }
    },
  })
}

describe('staging teardown is operator-declared only', () => {
  test('a discovered POST /admin/jobs/cleanup route never triggers an unsolicited cleanup POST', async () => {
    const calls: Array<{ method: string; url: string }> = []
    const events: Array<{ kind: string; data: Record<string, unknown> }> = []
    const removed = await cleanupStagedEntities({
      teardownHooks: [],
      runId,
      broker: recordingBroker(calls),
      grant: stagingGrant(),
      signal: new AbortController().signal,
      log: (kind, _message, data) => events.push({ kind, data: data ?? {} }),
    })
    assert.equal(removed, 0)
    assert.deepEqual(calls, [], 'no request may be sent without a declared hook')
    assert.deepEqual(
      events.map(event => event.kind),
      ['staging.cleanup_skipped'],
    )
  })

  test('malformed declared hooks fail closed instead of being rewritten', async () => {
    const calls: Array<{ method: string; url: string }> = []
    const removed = await cleanupStagedEntities({
      teardownHooks: [
        { origin, path: 'admin/jobs/cleanup' },
        { origin, path: '/teardown?all=1' },
        { origin: '', path: '/teardown' },
      ],
      runId,
      broker: recordingBroker(calls),
      grant: stagingGrant(),
      signal: new AbortController().signal,
    })
    assert.equal(removed, 0)
    assert.deepEqual(calls, [])
  })

  test('only the declared hook is invoked, run-scoped by query parameter', async () => {
    const calls: Array<{ method: string; url: string }> = []
    const removed = await cleanupStagedEntities({
      teardownHooks: [{ origin, path: '/__operator__/teardown' }],
      runId,
      broker: recordingBroker(calls),
      grant: stagingGrant(),
      signal: new AbortController().signal,
    })
    assert.equal(removed, 3)
    assert.equal(calls.length, 1)
    assert.equal(calls[0]!.method, 'POST')
    const url = new URL(calls[0]!.url)
    assert.equal(url.pathname, '/__operator__/teardown')
    assert.equal(url.searchParams.get('runId'), runId)
  })
})
