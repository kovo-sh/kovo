/**
 * P29 truth hygiene (Fixes 1 & 2):
 *  1. A refused shared-explore write's board lead advises `kovo.fork()` only while the host attests a forkable
 *     universe; an unbound universe or a checkout answering `unavailable` (`engine_unforkable`) surfaces the raw
 *     `fork unavailable (<reason>)` host fact and points straight at `kovo.prove(...)`.
 *  2. The ONE shared numeric mount-prefix helper (`sharedNumericPrefixesOf`) tells a static numeric mount prefix the
 *     round roots unrelated trees under from an object id.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import type { RefusedWriteForkFact } from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  forkFactOf,
  recordingForkUniverse,
  RefusedWriteFrontier,
  refusedWriteLeadSink,
} from '../src/server/engine/coding-swarm/refused-write-lead.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import {
  prefixKeyOf,
  sharedNumericPrefixesOf,
} from '../src/server/verify/coding-prove/prove-tenancy-reject-facts.ts'
import type {
  ProveForkRefusal,
  ProveForkUniversePort,
} from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { forkableAtS0, refusedAtS0 } from './helpers/forkable-at-s0.ts'
import { FORK_IDLE, NO_FORK_DB, FRESH_FORK_POD } from './helpers/fork-db-ports.ts'

const ORIGIN = 'http://127.0.0.1:4100'

/** Post one refusal through the real sink + board and return the lead's text. */
function leadTextFor(fork: RefusedWriteForkFact): string {
  const board = new SwarmBoard(() => assert.fail('no truncation expected'))
  const counters: string[] = []
  const sink = refusedWriteLeadSink(board, new RefusedWriteFrontier(), 'w1', n => {
    counters.push(n)
  })
  sink.refusedWrite('DELETE', '/api/items/{id}', fork)
  assert.deepEqual(counters, ['board.refused_write_posted'])
  const leads = board
    .readDeltaSince(0)
    .events.filter(e => e.kind === 'note' && e.audience === 'lead')
  assert.equal(leads.length, 1)
  const lead = leads[0]!
  assert.ok(lead.kind === 'note')
  return lead.text
}

/** A bound fork universe whose every checkout answers `outcome` (the outer process edge: the lab's fork port). */
function boundUniverse(
  outcome: { kind: 'unavailable'; reason: ProveForkRefusal } | { kind: 'forked' },
): ProveForkUniversePort {
  return {
    kind: 'bound',
    port: {
      forkability: outcome.kind === 'forked' ? forkableAtS0 : refusedAtS0(outcome.reason),
      fork: async () =>
        outcome.kind === 'forked'
          ? {
              kind: 'forked',
              fork: {
                forkId: 'f1',
                origin: ORIGIN,
                fsSentinel: { kind: 'not_armed' },
                ...FRESH_FORK_POD,
                ...FORK_IDLE,
                dbSnapshots: NO_FORK_DB,
                dispose: async () => {},
              },
            }
          : outcome,
    },
  }
}

describe('refused-write lead: honest host fork fact', () => {
  test('a forkable universe keeps the kovo-run --prove / kovo.fork() alternative', async () => {
    const universe = boundUniverse({ kind: 'forked' })
    assert.deepEqual(forkFactOf(universe), { kind: 'fork_available' }) // no checkout yet
    const recorded = recordingForkUniverse(universe, () => assert.fail('no refusal'))
    assert.ok(recorded.kind === 'bound')
    assert.equal(
      (await recorded.port.fork(new AbortController().signal, 'explore', { kind: 'fresh_state' }))
        .kind,
      'forked',
    )
    assert.deepEqual(forkFactOf(universe), { kind: 'fork_available' })
    const text = leadTextFor(forkFactOf(universe))
    assert.ok(text.includes('shared_recon_destructive_refused'))
    assert.ok(text.includes('kovo-run --prove'))
    assert.ok(text.includes('kovo.fork()'))
    assert.ok(!text.includes('fork unavailable'))
  })

  test('a bound universe whose checkout answers engine_unforkable surfaces the raw fact + kovo.prove(...)', async () => {
    const persisted: string[] = []
    const universe = boundUniverse({ kind: 'unavailable', reason: 'engine_unforkable' })
    const recorded = recordingForkUniverse(universe, reason => void persisted.push(reason))
    assert.ok(recorded.kind === 'bound')
    const out = await recorded.port.fork(new AbortController().signal, 'explore', {
      kind: 'fresh_state',
    })
    assert.equal(out.kind, 'unavailable')
    assert.deepEqual(forkFactOf(universe), {
      kind: 'fork_unavailable',
      reason: 'engine_unforkable',
    })
    assert.deepEqual(persisted, ['engine_unforkable'])
    const text = leadTextFor(forkFactOf(universe))
    assert.ok(text.includes('fork unavailable (engine_unforkable)'))
    assert.ok(text.includes('kovo.prove(...)'))
    assert.ok(!text.includes('kovo.fork()'))
  })

  test('an unbound universe (and an undeclared one) is fork unavailable with its own reason', () => {
    const text = leadTextFor(forkFactOf({ kind: 'unavailable', reason: 'run_no_lab_runner' }))
    assert.ok(text.includes('fork unavailable (run_no_lab_runner)'))
    assert.ok(text.includes('kovo.prove(...)'))
    assert.ok(!text.includes('kovo.fork()'))
    assert.deepEqual(forkFactOf(undefined), {
      kind: 'fork_unavailable',
      reason: 'seam_fork_universe_undeclared',
    })
  })

  test('a thrown checkout records checkout failed and rethrows', async () => {
    const persisted: string[] = []
    const universe: ProveForkUniversePort = {
      kind: 'bound',
      port: {
        forkability: forkableAtS0,
        fork: async () => {
          throw new Error('launch refused')
        },
      },
    }
    const recorded = recordingForkUniverse(universe, reason => void persisted.push(reason))
    assert.ok(recorded.kind === 'bound')
    await assert.rejects(
      recorded.port.fork(new AbortController().signal, 'explore', { kind: 'fresh_state' }),
      /launch refused/,
    )
    assert.deepEqual(forkFactOf(universe), {
      kind: 'fork_unavailable',
      reason: 'checkout failed: launch refused',
    })
    assert.deepEqual(persisted, ['checkout failed: launch refused'])
  })
})

describe('sharedNumericPrefixesOf: shared numeric mount prefix', () => {
  test('a slot rooting two unrelated trees is a mount prefix; the object id slot is not', () => {
    const shared = sharedNumericPrefixesOf([
      { path: '/en/123/users/me' },
      { path: '/en/123/items/42' },
    ])
    assert.deepEqual([...shared], [prefixKeyOf(['en', '123'], 1)])
  })

  test('with one recorded tree the slot stays a candidate object id (no prefix evidence)', () => {
    assert.equal(sharedNumericPrefixesOf([{ path: '/en/123/items/42' }]).size, 0)
  })

  test('a slot recorded with another id stays an object id', () => {
    const paths = ['/en/123/users/me', '/en/123/items/42', '/en/456/users/me']
    assert.equal(sharedNumericPrefixesOf(paths.map(path => ({ path }))).size, 0)
  })
})
