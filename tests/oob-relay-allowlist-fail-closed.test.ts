/**
 * OOB relay source allowlists fail closed: an empty allowlist admits nothing (allow-all needs an explicit `*`), and a
 * malformed / non-string persisted allowlist decodes to deny-all instead of widening to the relay default.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { OobRelay } from '../src/server/storage/oob-relay.ts'
import { ipInAllowlist } from '../src/server/storage/oob-relay-ip.ts'
import { subscriptionFromRow } from '../src/server/storage/oob-relay-rows.ts'
import type { OobSubscriptionRow } from '../src/server/storage/repos/oob-relay-repo.ts'

const TOKEN = 'kovo-canary-0123456789abcdef01234567'

test('empty allowlist denies every source; explicit entries and `*` admit', () => {
  assert.equal(ipInAllowlist('127.0.0.1', []), false)
  assert.equal(ipInAllowlist('203.0.113.4', []), false)
  assert.equal(ipInAllowlist('203.0.113.4', ['*']), true)
  assert.equal(ipInAllowlist('203.0.113.4', ['203.0.113.0/24']), true)
  assert.equal(ipInAllowlist('198.51.100.4', ['203.0.113.0/24']), false)
})

const row = (allowlist: string | null): OobSubscriptionRow => ({
  id: 'oob_1',
  run_id: 'run-1',
  assignment_id: 'assign-1',
  canary_id: 'canary-1',
  token: TOKEN,
  artifact: '',
  protocol: 'http',
  status: 'pending',
  created_at: 1,
  immediate_ms: 0,
  window_ms: 1000,
  expires_at: 1001,
  promoted_at: null,
  callback_id: null,
  allowlist,
})

test('malformed or non-string persisted allowlists decode to deny-all', () => {
  for (const raw of ['{not json', '"*"', '{"0":"*"}', '["*", 7]', null]) {
    const sub = subscriptionFromRow(row(raw))
    assert.deepEqual(sub.allowlist, [], String(raw))
    assert.equal(ipInAllowlist('127.0.0.1', sub.allowlist), false, String(raw))
  }
  assert.deepEqual(subscriptionFromRow(row('["10.0.0.0/8"]')).allowlist, ['10.0.0.0/8'])
})

test('relay with no configured allowlist rejects callbacks instead of allowing all', () => {
  const relay = new OobRelay({ env: {}, immediateMs: 0 })
  try {
    relay.registerCanary({ token: TOKEN, canaryId: 'canary-1', runId: 'run-1' })
    relay.subscribe({
      token: TOKEN,
      canaryId: 'canary-1',
      runId: 'run-1',
      assignmentId: 'assign-1',
      artifact: 'ex-1',
    })
    const out = relay.recordCallback({ token: TOKEN, artifact: 'ex-1', sourceIp: '127.0.0.1' })
    assert.equal(out.accepted, false)
    if (!out.accepted) assert.equal(out.rejection.reason, 'source_not_allowlisted')
  } finally {
    relay.close()
  }
})

test('a subscription with an empty allowlist never falls back to the wider relay default', () => {
  const relay = new OobRelay({ env: {}, immediateMs: 0, allowlist: ['*'] })
  try {
    relay.registerCanary({ token: TOKEN, canaryId: 'canary-1', runId: 'run-1' })
    relay.subscribe({
      token: TOKEN,
      canaryId: 'canary-1',
      runId: 'run-1',
      assignmentId: 'a-1',
      artifact: 'ex-1',
      allowlist: [],
    })
    const out = relay.recordCallback({ token: TOKEN, artifact: 'ex-1', sourceIp: '127.0.0.1' })
    assert.equal(out.accepted, false)
    if (!out.accepted) assert.equal(out.rejection.reason, 'source_not_allowlisted')
  } finally {
    relay.close()
  }
})

test('binding-only token honors an explicit operator allowlist', () => {
  const relay = new OobRelay({ env: {}, immediateMs: 0, allowlist: ['127.0.0.1'] })
  try {
    relay.registerCanary({ token: TOKEN, canaryId: 'canary-1', runId: 'run-1' })
    assert.equal(relay.recordCallback({ token: TOKEN, sourceIp: '127.0.0.1' }).accepted, true)
    assert.equal(
      relay.recordCallback({ token: TOKEN, sourceIp: '198.51.100.9', path: '/x' }).accepted,
      false,
    )
  } finally {
    relay.close()
  }
})
