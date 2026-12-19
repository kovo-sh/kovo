/**
 * OOB relay source allowlists fail closed: an empty allowlist admits nothing (allow-all needs an explicit `*`), and a
 * malformed / non-string persisted allowlist decodes to deny-all instead of widening to the relay default. Late correlation
 * applies the same deny-all rule, and CIDR matching (IPv4 + IPv6) runs on ipaddr.js.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { test } from 'node:test'
import { OobRelay } from '../src/server/storage/oob-relay.ts'
import { ipInAllowlist } from '../src/server/storage/oob-relay-ip.ts'
import { subscriptionFromRow } from '../src/server/storage/oob-relay-rows.ts'
import {
  OobRelayRepo,
  type OobSubscriptionRow,
} from '../src/server/storage/repos/oob-relay-repo.ts'

const TOKEN = 'kovo-canary-0123456789abcdef0123456701234567'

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

test('late correlation never lets an empty-allowlist subscription claim a sibling-admitted callback', () => {
  let clock = 1_000
  const relay = new OobRelay({ env: {}, immediateMs: 0, now: () => clock })
  try {
    // Created first, so `promoteLate` visits it first; its empty allowlist must stay deny-all.
    const open = relay.subscribe({
      token: TOKEN,
      canaryId: 'canary-1',
      runId: 'run-1',
      assignmentId: 'a-open',
      artifact: '',
      allowlist: [],
    })
    clock += 1
    const scoped = relay.subscribe({
      token: TOKEN,
      canaryId: 'canary-1',
      runId: 'run-1',
      assignmentId: 'a-scoped',
      artifact: 'ex-1',
      allowlist: ['127.0.0.1'],
    })
    clock += 1
    const out = relay.recordCallback({ token: TOKEN, artifact: 'ex-1', sourceIp: '127.0.0.1' })
    assert.equal(out.accepted, true)
    const promotions = relay.promoteLate({ now: clock })
    assert.deepEqual(
      promotions.map(p => p.subscription.id),
      [scoped.id],
    )
    assert.equal(relay.subscription(open.id).status, 'pending')
  } finally {
    relay.close()
  }
})

test('allowlist CIDR matching covers IPv6 and IPv4-mapped sources and rejects malformed entries', () => {
  assert.equal(ipInAllowlist('2001:db8::42', ['2001:db8::/32']), true)
  assert.equal(ipInAllowlist('2001:db9::42', ['2001:db8::/32']), false)
  assert.equal(ipInAllowlist('2001:DB8:0:0::1', ['2001:db8::1']), true)
  assert.equal(ipInAllowlist('::ffff:10.1.2.3', ['10.0.0.0/8']), true)
  assert.equal(ipInAllowlist('::ffff:0a01:0203', ['10.0.0.0/8']), true)
  assert.equal(ipInAllowlist('10.1.2.3', ['::/0']), false)
  assert.equal(
    ipInAllowlist('10.1.2.3', ['10.0.0.0/33', '10.0.0.0/x', '10.0.0.0/8/1', '/8', 'nope']),
    false,
  )
  assert.equal(ipInAllowlist('10.1.2.3', ['0.0.0.0/0']), true)
  assert.equal(ipInAllowlist('', ['*']), false)
})

test('canary and run lookups on bindings and callbacks are index-backed', () => {
  const dir = mkdtempSync(join(tmpdir(), 'oob-relay-idx-'))
  try {
    new OobRelayRepo(dir).close()
    const db = new DatabaseSync(join(dir, 'oob-relay.sqlite'))
    try {
      const plan = (sql: string): string =>
        (db.prepare(`EXPLAIN QUERY PLAN ${sql}`).all() as Array<{ detail: string }>)
          .map(row => row.detail)
          .join(' | ')
      assert.match(
        plan('SELECT * FROM oob_bindings WHERE canary_id = ?'),
        /USING INDEX oob_bindings_canary/,
      )
      assert.match(
        plan('DELETE FROM oob_bindings WHERE run_id = ?'),
        /USING INDEX oob_bindings_run/,
      )
      assert.match(
        plan('SELECT * FROM oob_callbacks WHERE canary_id = ? ORDER BY received_at ASC LIMIT ?'),
        /USING INDEX oob_callbacks_canary/,
      )
    } finally {
      db.close()
    }
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})
