/**
 * The TP-invariance + mirror-decoy fuzzer over the whole parity corpus, as the gate runs it: the real CLI replays the
 * auto-discovered corpus through the untouched kernel (exit 0, zero new mirror-decoy FP, zero baseline regressions, < 5s)
 * and prints the ranked FN death-map. A file of its own, so that two workers share the load with the other cases of the
 * fuzzer (`tests/kernel-tp-invariance-fuzzer.test.ts`).
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'

import type { FuzzRun } from '../scripts/lib/tp-invariance-engine.mts'
import {
  diffBaseline,
  nextBaseline,
  parseBaseline,
  type TpInvarianceBaseline,
} from '../scripts/lib/tp-invariance-baseline.mts'
import type { TpInvarianceReport } from '../scripts/lib/tp-invariance-report.mts'
import {
  empiricalTransform,
  EMPIRICAL_TRANSFORMS,
} from '../scripts/lib/tp-invariance-transforms-empirical.mts'
import { checkPerfBudget } from './helpers/perf-budget.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CLI = join(ROOT, 'scripts/kernel-tp-invariance-fuzzer.mts')
const BASELINE = join(ROOT, 'scripts/tp-invariance-baseline.json')
const tmp = mkdtempSync(join(tmpdir(), 'tp-invariance-replay-'))
after(() => rmSync(tmp, { recursive: true, force: true }))

/** The benign background-traffic transforms (added exchanges only). */
const NOISE_TAGS = ['T23', 'T24', 'T25', 'T26'] as const

const runCli = (t: TestContext, args: readonly string[]) =>
  spawnAsync(t, process.execPath, [CLI, ...args], { cwd: ROOT, timeout: 30_000 })

test('real process: corpus replay exits 0 with zero new mirror-decoy FP, zero regressions, < 5s, and a death-map', async t => {
  const json = join(tmp, 'report.json')
  const md = join(tmp, 'death-map.md')
  const res = await runCli(t, ['--json', json, '--death-map', md])
  assert.equal(res.status, 0, res.stderr)
  assert.match(
    res.stderr,
    /mirrorDecoyFp=0 regressions=0 healed=0 unbaselined=0 fpIdentityMisses=0 /,
  )
  const report = JSON.parse(readFileSync(json, 'utf8')) as TpInvarianceReport & {
    elapsedMs: number
    cpuMs: number
  }
  assert.equal(report.mirrorDecoyFp, 0, JSON.stringify(report.mirrorDecoyCounterexamples))
  assert.equal(
    report.single.mirrorDecoyFp + report.combo.mirrorDecoyFp + report.stack.mirrorDecoyFp,
    0,
  )
  assert.deepEqual(report.identityMisses, [], 'every fixture replays to its corpus label')
  assert.equal(report.fpIdentityMisses, 0)
  assert.deepEqual(report.baseline.regressions, [])
  // `<5s` compute budget: whole-process CPU time, pool threads included; asserted only in the perf lane.
  checkPerfBudget({
    file: import.meta.filename,
    name: 'tp-invariance-replay-cpu',
    ms: report.cpuMs,
    budgetMs: 5000,
  })
  assert.ok(report.fixtures.tp > 0 && report.fixtures.fp > 0, 'vacuous fixture discovery')
  assert.ok(
    report.single.tpEvaluated > 0 && report.single.fpEvaluated > 0 && report.combo.tpEvaluated > 0,
    'vacuous run',
  )
  assert.equal(report.stacks, 10)
  assert.ok(report.stack.tpEvaluated > 0 && report.stack.fpEvaluated > 0, 'vacuous stack run')
  assert.equal(report.stack.mirrorDecoyFp, 0)
  for (const tr of EMPIRICAL_TRANSFORMS.filter(x => x.id.includes('T01-') || x.id.includes('T16-')))
    assert.ok(
      report.cells.some(c => c.transformKey === tr.id),
      `${tr.id} never ran on the corpus`,
    )
  for (const tag of NOISE_TAGS)
    for (const side of ['tp', 'fp'])
      assert.ok(
        report.cells.some(
          c =>
            c.kind === 'single' && c.side === side && c.transformKey === empiricalTransform(tag).id,
        ),
        `${tag} never ran on a ${side} fixture`,
      )
  const baseline = parseBaseline(JSON.parse(readFileSync(BASELINE, 'utf8')) as unknown)
  assert.match(res.stdout, /# TP-Invariance FN Death-Map/)
  assert.equal(readFileSync(md, 'utf8').trim(), res.stdout.trim())
  // Ratchet against the real run: re-recording a dropped TP cell as surviving must surface as a refused regression.
  const drop = report.cells.find(c => c.side === 'tp' && !c.confirmed)
  if (drop !== undefined) {
    const run: FuzzRun = { ...report, cells: report.cells }
    const forged: TpInvarianceBaseline = {
      ...baseline,
      fn: baseline.fn.filter(k => k !== drop.cell),
      ok: [...baseline.ok, drop.cell],
    }
    const diff = diffBaseline(run, forged)
    assert.deepEqual(
      diff.regressions.map(c => c.cell),
      [drop.cell],
    )
    assert.throws(() => nextBaseline(run, diff), /TP regression/)
  }
})
