/**
 * P29 truth hygiene (Fixes 1 & 2):
 *  1. The host attests `fork_available` only for a forkable universe; an unbound universe or a checkout answering
 *     `unavailable` (`engine_unforkable`) is `fork_unavailable` with its raw reason.
 *  2. The ONE shared numeric mount-prefix helper (`sharedNumericPrefixesOf`) tells a static numeric mount prefix the
 *     round roots unrelated trees under from an object id.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import {
  forkFactOf,
  recordingForkUniverse,
} from '../src/server/engine/coding-swarm/refused-write-lead.ts'
import type {
  ProveForkRefusal,
  ProveForkUniversePort,
} from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { forkableAtS0, refusedAtS0 } from './helpers/forkable-at-s0.ts'
import { FORK_IDLE, NO_FORK_DB, FRESH_FORK_POD } from './helpers/fork-db-ports.ts'

const ORIGIN = 'http://127.0.0.1:4100'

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

describe('honest host fork fact', () => {
  test('a forkable universe is fork_available, before and after a checkout', async () => {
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
  })

  test('a bound universe whose checkout answers engine_unforkable surfaces the raw fact', async () => {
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
  })

  test('an unbound universe (and an undeclared one) is fork unavailable with its own reason', () => {
    assert.deepEqual(forkFactOf({ kind: 'unavailable', reason: 'run_no_lab_runner' }), {
      kind: 'fork_unavailable',
      reason: 'run_no_lab_runner',
    })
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
