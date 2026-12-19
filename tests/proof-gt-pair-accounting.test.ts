/**
 * Proof-GT clean-twin pair accounting (`scripts/lib/proof-gt-pair-accounting.mts`): a confirmed finding is `eligible`
 * (provable at 0 FP) only with >= 1 replayed AND explicitly rejected clean twin; absent / unreplayable / confirming
 * twins each get their own closed disposition; the decoy gate demands `fpP0 === 0 && explicitlyRejectedTwins ===
 * decoysChecked`; the replay pool's dense result check refuses holey arrays; and the real `proof-gt-replay` CLI refuses
 * a `--baseline` report from another schema (v1).
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { spawnAsync } from './helpers/spawn-async.ts'
import {
  classifyPair,
  decoyGate,
  denseReplayResults,
  pairAccounting,
  PROOF_GT_REPORT_SCHEMA,
  type TwinProvenance,
} from '../scripts/lib/proof-gt-pair-accounting.mts'

const ext = (...twinVerdicts: ('confirmed' | 'rejected' | 'unreplayable')[]): TwinProvenance => ({
  kind: 'external_decoy_cassettes',
  matchedTwinIds: twinVerdicts.map((_, i) => `twin-${i}`),
  twinVerdicts,
})

const REPO_ROOT = fileURLToPath(new URL('..', import.meta.url))
const CLI = join(REPO_ROOT, 'scripts', 'proof-gt-replay.mts')

test('classifyPair: a confirmed target with NO clean twin is never eligible', () => {
  assert.deepEqual(classifyPair('confirmed', { kind: 'unpaired_external_required' }), {
    kind: 'twin_absent',
  })
})

test('classifyPair: unreplayable or confirming twins block eligibility; confirming outranks unreplayable', () => {
  assert.deepEqual(classifyPair('confirmed', ext('rejected', 'unreplayable')), {
    kind: 'twin_unreplayable',
    unreplayableTwins: 1,
  })
  assert.deepEqual(classifyPair('confirmed', ext('unreplayable', 'confirmed')), {
    kind: 'twin_confirmed',
    confirmedTwins: 1,
  })
  assert.deepEqual(classifyPair('confirmed', ext('rejected', 'rejected')), {
    kind: 'eligible',
    rejectedTwins: 2,
  })
  assert.deepEqual(classifyPair('rejected', ext('rejected')), {
    kind: 'target_unconfirmed',
    target: 'rejected',
  })
  assert.deepEqual(classifyPair('unreplayable', ext()), {
    kind: 'target_unconfirmed',
    target: 'unreplayable',
  })
})

test('pairAccounting pairs legacy twins (no pairedFindingIds) by app + findingId only', () => {
  const row = (caseId: string, app: string, findingId: string, isDecoy: boolean) => ({
    caseId,
    app,
    findingId,
    pairedFindingIds: [],
    isDecoy,
    kernelOracle: 'access_control',
    verdictKind: isDecoy ? ('rejected' as const) : ('confirmed' as const),
  })
  const { dispositions } = pairAccounting([
    row('c1', 'a', 'f1', false),
    row('c2', 'b', 'f1', true),
    row('c3', 'a', 'f2', false),
    row('c4', 'a', 'f2', true),
  ])
  assert.deepEqual(dispositions, [
    { kind: 'twin_absent' },
    null,
    { kind: 'eligible', rejectedTwins: 1 },
    null,
  ])
})

test('decoyGate: every decoy must be an explicit kernel rejection', () => {
  assert.equal(decoyGate([]).passed, true)
  assert.equal(decoyGate(['rejected', 'rejected']).passed, true)
  assert.deepEqual(decoyGate(['rejected', 'unreplayable']), {
    decoysChecked: 2,
    fpP0: 0,
    explicitlyRejectedTwins: 1,
    passed: false,
  })
  assert.equal(decoyGate(['confirmed']).passed, false)
})

test('denseReplayResults refuses a sparse worker result array and a short one', () => {
  const holey: (number | undefined)[] = []
  holey[0] = 10
  holey[2] = 12
  assert.throws(() => denseReplayResults(holey, 3), /missing result for cassette 1/)
  assert.throws(() => denseReplayResults([10, undefined, 12], 3), /missing result for cassette 1/)
  assert.throws(() => denseReplayResults([10, 11], 3), /2 result slot\(s\) for 3 dispatched/)
  assert.deepEqual(denseReplayResults([10, 11, 12], 3), [10, 11, 12])
})

function scratch(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'proof-gt-pair-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

test('real CLI refuses a v1 --baseline report and accepts a v2 one', async t => {
  const dir = scratch(t)
  const cassettes = join(dir, 'empty.jsonl')
  writeFileSync(cassettes, '')
  const v1 = join(dir, 'v1.json')
  writeFileSync(v1, JSON.stringify({ schema: 'proof_gt_replay_report_v1', cases: [] }))
  const r1 = await spawnAsync(
    t,
    process.execPath,
    [CLI, '--cassettes', cassettes, '--baseline', v1],
    {
      cwd: REPO_ROOT,
      signal: t.signal,
    },
  )
  assert.equal(r1.status, 2, r1.stdout)
  assert.match(r1.stderr, /schema "proof_gt_replay_report_v1" is not proof_gt_replay_report_v2/)

  const v2 = join(dir, 'v2.json')
  writeFileSync(v2, JSON.stringify({ schema: PROOF_GT_REPORT_SCHEMA, cases: [] }))
  const r2 = await spawnAsync(
    t,
    process.execPath,
    [CLI, '--cassettes', cassettes, '--baseline', v2, '--fail-on-fp'],
    { cwd: REPO_ROOT, signal: t.signal },
  )
  assert.equal(r2.status, 0, r2.stderr)
  assert.match(r2.stdout, /gate=pass/)
})
