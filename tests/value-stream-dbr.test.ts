import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'

import { isCoordCallableScript } from '../scripts/lib/coord-callable.mts'
import {
  computeValueStreamDbr,
  decodeFunnelSnapshotInput,
  FunnelInputError,
} from '../scripts/lib/value-stream-funnel.mts'

const REPO = resolve(fileURLToPath(new URL('..', import.meta.url)))
const SCRIPT = join(REPO, 'scripts', 'value-stream-dbr.mts')
const scratch = mkdtempSync(join(tmpdir(), 'value-stream-dbr-'))
after(() => rmSync(scratch, { recursive: true, force: true }))

const item = (id: string, track: string, files: string[], status = 'open', priority = 'p1') => ({
  id,
  track,
  priority,
  status,
  files,
})

/** A funnel whose every stage is healthy except what each test overrides. */
const BASE = {
  fpCount: 0,
  mainRed: false,
  proofGtProvable: 10,
  proofGtTotal: 100,
  recoverableArmRejectShare: 0.15,
  agenticDiscoveredOfProvable: 0.8,
  agenticConfirmedOfDiscovered: 0.9,
  harnessCleanRunRate: 0.95,
  parityActivePassRate: 0.98,
  backlogItems: [] as ReturnType<typeof item>[],
}
const dbrOf = (over: Partial<typeof BASE> & Record<string, unknown>) =>
  computeValueStreamDbr(decodeFunnelSnapshotInput({ ...BASE, ...over }, 'test'))

describe('computeValueStreamDbr drum selection', () => {
  test('any attested FP or a red main hard-overrides to soundness_ci', () => {
    const fp = dbrOf({ fpCount: 1 })
    assert.equal(fp.activeDrum, 'soundness_ci')
    assert.deepEqual(fp.drumReason, { kind: 'override', cause: 'fp_count' })
    assert.equal(fp.stageLeverage[0].stage, 'soundness_ci')
    assert.equal(fp.rope.mergeLaneHint, 'drum_fast_track')
    const red = dbrOf({ mainRed: true })
    assert.equal(red.activeDrum, 'soundness_ci')
    assert.deepEqual(red.drumReason, { kind: 'override', cause: 'main_red' })
  })

  test('the drum pivots to whichever stage is the tightest bottleneck', () => {
    assert.equal(dbrOf({}).activeDrum, 'proof_gt_ceiling')
    const pivot = dbrOf({ proofGtProvable: 55, agenticDiscoveredOfProvable: 0.18 })
    assert.equal(pivot.activeDrum, 'agentic_discovery')
    assert.equal(pivot.drumReason.kind, 'leverage')
    const harness = dbrOf({ proofGtProvable: 55, harnessCleanRunRate: 0.5 })
    assert.equal(harness.activeDrum, 'harness_resilience')
    assert.equal(harness.stageLeverage.length, 6)
    assert.equal(harness.stageLeverage[0].stage, 'harness_resilience')
  })

  test('stage effort weights leverage; unmeasured stages are never ranked', () => {
    const effort = {
      soundness_ci: 1,
      proof_gt_ceiling: 100,
      host_choreography: 1,
      agentic_discovery: 1,
      harness_resilience: 1,
      parity_regression: 1,
    }
    assert.notEqual(dbrOf({ stageEffort: effort }).activeDrum, 'proof_gt_ceiling')
    const blind = computeValueStreamDbr(
      decodeFunnelSnapshotInput({ mainRed: false, backlogItems: [] }, 'blind'),
    )
    assert.equal(blind.activeDrum, 'soundness_ci')
    assert.deepEqual(blind.drumReason, { kind: 'unmeasured_funnel' })
    assert.equal(blind.globalLiveRecall, null)
    assert.throws(
      () => decodeFunnelSnapshotInput({ ...BASE, harnessCleanRunRate: 2 }, 'x'),
      FunnelInputError,
    )
  })
})

describe('buffer and rope', () => {
  test('fewer than 2 ready lease-disjoint drum items starve the buffer', () => {
    const starving = dbrOf({
      backlogItems: [
        item('a', 'recall', ['src/a.ts']),
        item('b', 'recall', ['src/a.ts']), // overlaps a
        item('c', 'proof_gt_ceiling', ['src/x']),
        item('h', 'harness', ['src/h.ts']),
        item('w', 'infra', ['src/x/y.ts'], 'claimed'), // in-flight lease blocks c
      ],
    })
    assert.equal(starving.activeDrum, 'proof_gt_ceiling')
    assert.deepEqual(starving.buffer, { readyItemIds: ['a'], count: 1, status: 'starving' })
    assert.deepEqual(starving.rope.deferredTracks, ['harness'])
    assert.equal(starving.rope.mergeLaneHint, 'normal')
    assert.ok(starving.rope.priorityTracks.includes('recall'))

    const healthy = dbrOf({
      backlogItems: [
        item('a', 'recall', ['src/a.ts']),
        item('d', 'recall', ['src/d.ts']),
        item('e', 'recall', ['src/e.ts'], 'claimed'),
      ],
    })
    assert.equal(healthy.buffer.status, 'healthy')
    assert.equal(healthy.buffer.count, 2)
    assert.equal(healthy.rope.mergeLaneHint, 'drum_fast_track')
  })
})

const run = (args: string[], home: string) =>
  spawnSync(process.execPath, [SCRIPT, ...args], {
    encoding: 'utf8',
    env: { ...process.env, HOME: home, KOVO_STATE_DIR: '', KOVO_GATE_STATE_DIR: '' },
  })

describe('value-stream-dbr CLI (real process)', () => {
  test('is @coord-callable', () => {
    const v = isCoordCallableScript('scripts/value-stream-dbr.mts', REPO)
    assert.equal(v.ok, true)
  })

  test('--input --json and atomic --write-live-md', () => {
    const home = mkdtempSync(join(scratch, 'home-'))
    const input = join(home, 'snap.json')
    writeFileSync(
      input,
      JSON.stringify({ ...BASE, proofGtProvable: 55, agenticDiscoveredOfProvable: 0.18 }),
    )
    const outDir = join(home, 'out')
    const md = join(outDir, 'value-stream.md')
    const r = run(['--input', input, '--json', '--write-live-md', md], home)
    assert.equal(r.status, 0, r.stderr)
    const dbr = JSON.parse(r.stdout)
    assert.equal(dbr.activeDrum, 'agentic_discovery')
    assert.equal(dbr.buffer.status, 'starving')
    const text = readFileSync(md, 'utf8')
    const [first, ...rest] = text.split('\n')
    assert.match(first, /^<pino-facts>drum=agentic_discovery · .*<\/pino-facts>$/)
    assert.ok(!rest.join('\n').includes('pino-facts'))
    assert.ok(text.includes('## Funnel Status'))
    assert.ok(text.includes('| agentic_discovery | 16.2% |'))
    assert.deepEqual(readdirSync(outDir), ['value-stream.md'])
  })

  test('live mode reads ~ sources and degrades cleanly when they are absent', () => {
    const empty = mkdtempSync(join(scratch, 'empty-'))
    const r0 = run(['--json'], empty)
    assert.equal(r0.status, 0, r0.stderr)
    assert.deepEqual(JSON.parse(r0.stdout).drumReason, { kind: 'unmeasured_funnel' })

    const home = mkdtempSync(join(scratch, 'live-'))
    mkdirSync(join(home, 'runs'))
    mkdirSync(join(home, '.cache', 'kovo'), { recursive: true })
    mkdirSync(join(home, '.config', 'kovo'), { recursive: true })
    writeFileSync(
      join(home, 'runs', 'proof-gt-latest.json'),
      JSON.stringify({
        provable0fp: 60,
        totalFindings: 100,
        ceilingPct: 60,
        fpP0: 0,
        appCount: 12,
      }),
    )
    // recall-feedback-flywheel's real board shape: an FP tally, no stage rates (contract: value-stream-dbr-drum-contract)
    const replay = {
      provableConfirmed: 0,
      provableMissed: 0,
      decoyFalsePositives: 2,
      decoyRejected: 0,
      decoyOpen: 0,
    }
    writeFileSync(
      join(home, '.cache', 'kovo', 'flywheel-scoreboard.json'),
      JSON.stringify({
        schema: 'kovo.flywheel-scoreboard/v1',
        fpStatus: 'zero_fp',
        replay,
        buckets: [],
      }),
    )
    const r1 = run(['--json'], home)
    assert.equal(r1.status, 0, r1.stderr)
    assert.deepEqual(JSON.parse(r1.stdout).drumReason, { kind: 'override', cause: 'fp_count' })

    writeFileSync(join(home, '.config', 'kovo', 'main-red.lock'), 'red\n')
    const r2 = run(['--json'], home)
    assert.equal(r2.status, 0, r2.stderr)
    assert.equal(JSON.parse(r2.stdout).activeDrum, 'soundness_ci')

    writeFileSync(join(home, '.cache', 'kovo', 'flywheel-scoreboard.json'), '{not json')
    const bad = run(['--json'], home)
    assert.equal(bad.status, 1)
    assert.match(bad.stderr, /flywheel-scoreboard\.json/)
    assert.equal(run(['--bogus'], home).status, 2)
  })
})
