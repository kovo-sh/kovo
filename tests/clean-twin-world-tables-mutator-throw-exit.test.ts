/**
 * Proof (P1 candidate 10, `infra-fault-read-as-blame`): a clean-twin mutator that throws while the main thread builds
 * the property-world tables (`worldTables` in `scripts/lib/clean-twin-property-fuzzer.mts`, called from the async
 * `runPropertyWorlds`) is a deterministic harness fault, so the fuzzer CLI must exit 2 (blame), never 75
 * (`POOL_FAULT_EXIT`: infra, retried with no verdict).
 *
 * The throwing mutator is appended to the main thread's `CLEAN_TWIN_MUTATORS` only: the pool's `worker_threads` load
 * their own module instances, so the single-mutator fuzz shards and the model check never see it and resolve — exactly
 * the scenario where only `worldTables` throws (e.g. a mutator that trips on a corpus seed whose baseline no longer
 * confirms, which the fuzz lane skips but `worldTables` still probes).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import { main } from '../scripts/kernel-clean-twin-fuzzer.mts'
import {
  CLEAN_TWIN_MUTATORS,
  type CleanTwinMutator,
  type MutatorName,
} from '../scripts/lib/clean-twin-mutator.mts'

test('a mutator throw inside worldTables exits 2 (deterministic harness fault), never 75 (infra)', async () => {
  const registry = CLEAN_TWIN_MUTATORS as CleanTwinMutator[]
  const throwing: CleanTwinMutator = {
    name: 'swap403To401' as MutatorName,
    variant: null,
    mutate: () => {
      throw new Error('mutator precondition trips on a non-confirming seed shape')
    },
  }
  registry.push(throwing)
  let out = ''
  let err = ''
  let code: number
  try {
    code = await main(
      ['--fast', '--worlds', '4'],
      { stdout: c => void (out += c), stderr: c => void (err += c) },
      { kind: 'absent' },
    )
  } finally {
    registry.splice(registry.indexOf(throwing), 1)
  }
  assert.match(err, /property worlds: mutator precondition trips/, `stderr: ${err}\nstdout: ${out}`)
  assert.equal(code, 2, `a deterministic mutator throw must exit 2, got ${code}; stderr: ${err}`)
})
