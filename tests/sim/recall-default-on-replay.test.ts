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
import { buildV9LiveRepoBashSeam } from '../../src/server/engine/repo-bash.ts'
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
    for (const optOut of ['0', 'false', 'off', 'no']) {
      const env = Object.fromEntries(RETIRED_RECALL_FLAGS.map(f => [f, optOut]))
      // Retired flags are inert: the live seam extras depend only on the repo + backend, never on a Recall env flag.
      assert.deepEqual(
        buildV9LiveRepoBashSeam({ repoDir: null, runId: 'run_sim_retired_opt_out', env }),
        {},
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
