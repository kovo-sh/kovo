/**
 * Post-merge P0 pmr-94d9725e9a70 pin: explore rounds (round 0, `honor` policy -> `rotating`) open the round disposable
 * pool like any proof round. A round that never reads `kovo.users.disposableUser` must claim, retire and drain no vault
 * pool slot, so a later closed-registration proof still gets a pool user (never `vault_pool_empty`) however many
 * explore rounds ran first.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import {
  DISPOSABLE_VAULT_ALLOCATED_COUNTER,
  DISPOSABLE_VAULT_RETIRED_COUNTER,
  disposableRotationOf,
  openDisposableRunPool,
  openRoundDisposablePool,
  type DisposableRunPool,
} from '../src/server/verify/coding-prove/prove-disposable-pool.ts'

function openRound(run: DisposableRunPool, policy: 'honor' | 'raw_429', counters: string[]) {
  const deferred: (() => void)[] = []
  const pool = openRoundDisposablePool({
    run,
    placeholders: new Map(),
    watch: () => {},
    atRoundEnd: fn => deferred.push(fn),
    rotation: disposableRotationOf(policy, 0, {}),
    round: {},
    onCounter: name => counters.push(name),
  })
  return { pool, end: () => deferred.forEach(fn => fn()) }
}

describe('pmr-94d9725e9a70: unread explore rounds never drain the vault pool', () => {
  it('many unread honor rounds leave every slot unused; a later reader still allocates', () => {
    const run = openDisposableRunPool(`pmr-94d9725e9a70-${process.pid}-${Date.now()}`, [
      { id: 'pool-a', lifecycle: 'round_owned_disposable' },
      { id: 'pool-b', lifecycle: 'round_owned_disposable' },
      { id: 'shared-a' },
    ])
    const counters: string[] = []
    // More unread explore rounds than pool personas: the eager allocation drained the pool after 2.
    for (let i = 0; i < 5; i++) openRound(run, 'honor', counters).end()
    assert.deepEqual(counters, [])
    assert.deepEqual(
      [...run.vaultUsers.values()].map(s => s.kind),
      ['unused', 'unused'],
    )

    const reader = openRound(run, 'honor', counters)
    assert.equal(reader.pool.vaultUser(), 'pool-a')
    assert.equal(reader.pool.vaultUser(), 'pool-a', 'held stably for the round')
    reader.end()
    assert.deepEqual(counters, [
      DISPOSABLE_VAULT_ALLOCATED_COUNTER,
      DISPOSABLE_VAULT_RETIRED_COUNTER,
    ])
    assert.equal(run.vaultUsers.get('pool-a')?.kind, 'retired')
    assert.equal(run.vaultUsers.get('pool-b')?.kind, 'unused')
  })

  it('a round read only after it ended claims nothing', () => {
    const run = openDisposableRunPool(`pmr-94d9725e9a70-late-${process.pid}-${Date.now()}`, [
      { id: 'pool-a', lifecycle: 'round_owned_disposable' },
    ])
    const counters: string[] = []
    const round = openRound(run, 'honor', counters)
    round.end()
    assert.equal(round.pool.vaultUser(), undefined)
    assert.equal(run.vaultUsers.get('pool-a')?.kind, 'unused')
    assert.deepEqual(counters, [])
  })
})
