/**
 * Explore rounds open the round disposable pool like any proof round. A round that never calls `kovo.users.disposable()`
 * leases and retires nothing, so however many of them ran first, the next caller gets the run's first account.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import {
  DISPOSABLE_LEASED_COUNTER,
  DISPOSABLE_RETIRED_COUNTER,
  disposableRotationOf,
  openDisposableRunPool,
  openRoundDisposablePool,
  type DisposableRunPool,
} from '../src/server/verify/coding-prove/prove-disposable-pool.ts'
import type { SecretPlaceholderEntry } from '../src/server/verify/coding-prove/prove-secret-placeholders.ts'

function openRound(run: DisposableRunPool, policy: 'honor' | 'raw_429', counters: string[]) {
  const deferred: (() => void)[] = []
  const placeholders = new Map<string, SecretPlaceholderEntry>()
  const pool = openRoundDisposablePool({
    run,
    placeholders,
    watch: () => {},
    atRoundEnd: fn => deferred.push(fn),
    rotation: disposableRotationOf(policy, {}),
    onCounter: name => counters.push(name),
  })
  return { pool, placeholders, end: () => deferred.forEach(fn => fn()) }
}

describe('rounds that never ask for a disposable account', () => {
  it('lease nothing; a later caller leases the first account, held for its round', () => {
    const run = openDisposableRunPool()
    const counters: string[] = []
    for (let i = 0; i < 5; i++) openRound(run, 'honor', counters).end()
    assert.deepEqual(counters, [])
    assert.equal(run.retired.size, 0)

    const reader = openRound(run, 'honor', counters)
    const account = reader.pool.account()
    assert.equal(reader.pool.account(), account, 'held stably for the round')
    const entry = reader.placeholders.get(account.email)
    assert.ok(entry?.kind === 'ephemeral')
    assert.equal(entry.lease.ordinal, 0)
    reader.end()
    assert.deepEqual(counters, [DISPOSABLE_LEASED_COUNTER, DISPOSABLE_RETIRED_COUNTER])
  })
})
