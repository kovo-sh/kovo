/**
 * C17 Default-ON Swarm + pre-swarm `$0` matrix-sweep handoff replay gate (auto-run by `scripts/sim-gate.sh`).
 *
 * Guards the REAL production default (zero pipeline feature flags):
 *   1. Seam defaults: zero Recall/pipeline env flags remain (retired opt-outs are inert).
 *   2. Cassette inventory: >=1 committed `recallProfile: 'v10-default-on'` cassette stays on disk for the
 *      Synth-LLM corpus. (The Option-7-era end-to-end `Execution` replay retired with the Option-7 engine, C38 W3.)
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  applyEnv,
  DEFAULT_ON_RECALL_PROFILE,
  discoverCassettes,
  RECALL_PROFILE_ENV,
  RETIRED_RECALL_FLAGS,
} from './cassette-replay-harness.ts'

function withDefaultOnEnv<T>(fn: () => Promise<T> | T): Promise<T> {
  const restore = applyEnv(RECALL_PROFILE_ENV[DEFAULT_ON_RECALL_PROFILE])
  return Promise.resolve().then(fn).finally(restore)
}

test('default profile: zero Recall env flags remain, and the retired opt-outs are inert', () =>
  withDefaultOnEnv(() => {
    assert.deepEqual(
      RECALL_PROFILE_ENV[DEFAULT_ON_RECALL_PROFILE],
      {},
      'the default profile pins no Recall env flag',
    )
    for (const flag of RETIRED_RECALL_FLAGS) {
      assert.equal(
        flag in RECALL_PROFILE_ENV[DEFAULT_ON_RECALL_PROFILE],
        false,
        `${flag} stays retired`,
      )
    }
  }))

const defaultOnCassettes = discoverCassettes().filter(c => c.profile === DEFAULT_ON_RECALL_PROFILE)

test('default-ON cassette inventory: at least one committed v10-default-on cassette', () => {
  assert.ok(
    defaultOnCassettes.length >= 1,
    "expected >=1 committed cassette with manifest recallProfile 'v10-default-on' under tests/sim/cassettes/",
  )
})
