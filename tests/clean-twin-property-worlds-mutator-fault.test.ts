/**
 * Proof (P1 candidate 11): a clean-twin mutator that throws while the property lane builds its world tables is a
 * deterministic harness fault, exactly like a job that throws inside a pool worker, so `runPropertyWorlds` must reject
 * with `PoolJobThrew` (the fuzzer CLI's exit-2 class), never a plain error the CLI reads as a dead worker (exit 75).
 *
 * The seed is a recorded corpus causal seed whose probe path ends in a malformed percent escape: neither kernel
 * entrypoint confirms it, so the single-mutator fuzz lane skips it (no worker throws), while `worldTables` probes every
 * mutator on every seed on the calling thread and a real mutator throws `URIError` there.
 */
import assert from 'node:assert/strict'
import { after, test } from 'node:test'

import {
  evaluateCausalCapsule,
  evaluateKisSnapshot,
  loadAllCorpusSeeds,
} from '../scripts/lib/clean-twin-corpus-seeds.mts'
import { runFuzzShards } from '../scripts/lib/clean-twin-fuzz-shards.mts'
import type { FuzzFixture } from '../scripts/lib/clean-twin-mutator.mts'
import { pathOnly, roleEx, targetOf } from '../scripts/lib/clean-twin-mutators-r305-a.mts'
import { runPropertyWorlds } from '../scripts/lib/clean-twin-property-fuzzer.mts'
import { rolesOf } from '../scripts/lib/clean-twin-subject.mts'
import { createCleanTwinPool, PoolJobThrew } from '../scripts/lib/clean-twin-worker-pool.mts'

const pool = createCleanTwinPool(2)
after(() => pool.close())
const { causal } = loadAllCorpusSeeds()

/** The first corpus causal seed with a safe-read probe, its probe path suffixed with a malformed escape everywhere. */
function malformedEscapeSeed(): FuzzFixture {
  for (const f of causal) {
    const probe = roleEx(f.subject, rolesOf(f.subject).probe)
    const target = targetOf(probe)
    if (target === null || String(probe?.method).toUpperCase() !== 'GET') continue
    const path = JSON.stringify(pathOnly(target)).slice(1, -1)
    const json = JSON.stringify(f.subject).split(path).join(`${path}%E0%A4%A`)
    return { fixture: `${f.fixture}#malformed-escape`, subject: JSON.parse(json) }
  }
  throw new Error('no corpus causal seed with a safe-read probe')
}
const bad = malformedEscapeSeed()

test('the malformed-escape seed confirms on neither entrypoint, so the fuzz lane skips it without a throw', async () => {
  assert.equal(evaluateCausalCapsule(bad.subject).confirmed, false)
  assert.equal(evaluateKisSnapshot(bad.subject).confirmed, false)
  const r = await runFuzzShards(pool, [bad])
  assert.deepEqual(
    r.skippedBaselines.map(b => b.fixture),
    [bad.fixture],
  )
})

test('clean positive: the property lane over the recorded corpus seeds resolves', async () => {
  const r = await runPropertyWorlds(pool, causal, { worlds: 50, seed: 7 })
  assert.ok(r.applied > 0)
})

test('a mutator throw while building the world tables rejects as PoolJobThrew (deterministic, exit 2)', async () => {
  await assert.rejects(runPropertyWorlds(pool, [...causal, bad], { worlds: 50, seed: 7 }), err => {
    assert.ok(
      err instanceof PoolJobThrew,
      `expected PoolJobThrew (CLI exit 2), got ${(err as Error)?.name}: ${(err as Error)?.message} (CLI exit 75)`,
    )
    return true
  })
})
