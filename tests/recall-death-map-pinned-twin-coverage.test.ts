/**
 * A declared clean twin pinned out of the `clean_twin` cohort stays a REQUIRED control: skipping its scan leaves the
 * 0-FP gate incomplete, and reports written before `pairRole` existed still count its findings as false positives.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { test } from 'node:test'
import { classifyPairMember } from '../scripts/lib/arena-pair-eligibility.mts'
// @ts-expect-error -- plain .mjs script without type declarations
import { deathMapSignals } from '../scripts/next-council-gate.mjs'

const DEATH_MAP = join(import.meta.dirname, '..', 'scripts', 'recall-death-map.mjs')
const COHORTS = ['clean_twin', 'held_out_sealed', 'held_out_cve', 'graduated_eval'] as const

const manifestWithTwin = (cohort: string) => ({
  schema: 'kovo.oss-corpus-manifest/v1',
  heldOutPct: 20,
  repos: {
    'acme/app-a': { cohort: cohort === 'clean_twin' ? 'train' : cohort },
    'acme/app-a-fixed': { cohort, cleanTwinOf: 'acme/app-a' },
  },
})

/** Scans the given labels (no findings) through the real CLI and returns its FP verdict. */
function fpSafety(cohort: string, labels: readonly string[]) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-pinned-twin-'))
  try {
    const manifest = join(dir, 'manifest.json')
    writeFileSync(manifest, JSON.stringify(manifestWithTwin(cohort)))
    const dbArgs = labels.flatMap(label => {
      const path = join(dir, `${label}.sqlite`)
      using db = new DatabaseSync(path)
      db.exec(`CREATE TABLE events (id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT, kind TEXT NOT NULL,
          message TEXT NOT NULL, detail TEXT NOT NULL, created_at INTEGER NOT NULL);
        CREATE TABLE findings (id TEXT PRIMARY KEY, run_id TEXT, finding TEXT NOT NULL, status TEXT NOT NULL);`)
      return ['--sqlite', `${label}=${path}`]
    })
    const run = spawnSync(
      process.execPath,
      [DEATH_MAP, ...dbArgs, '--corpus-manifest', manifest, '--json'],
      { encoding: 'utf8', timeout: 5000 },
    )
    assert.equal(run.status, 0, run.stderr)
    const { status, control_cells, missing_control_cells } = JSON.parse(run.stdout).fp_safety
    return { status, controls: control_cells, missing: missing_control_cells }
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

for (const cohort of COHORTS) {
  test(`an unscanned ${cohort} twin leaves the FP gate incomplete; a clean scan passes it`, () => {
    assert.deepEqual(fpSafety(cohort, ['app-a']), { status: 'incomplete', controls: 0, missing: 1 })
    assert.deepEqual(fpSafety(cohort, ['app-a', 'app-a-fixed']), {
      status: 'pass',
      controls: 1,
      missing: 0,
    })
  })

  test(`an older report without pair roles counts a finding on a ${cohort} twin as a false positive`, () => {
    const targets = [
      { target: 'app-a', confirmed: 1 },
      { target: 'app-a-fixed', confirmed: 1 },
    ]
    assert.equal(deathMapSignals({ targets }, manifestWithTwin(cohort)).cleanTwinFp, 1)
  })

  test(`cleanTwin: true decides the role in the ${cohort} cohort, with or without a pair suffix`, () => {
    for (const target of ['app-a-fixed', 'app-a-clean'])
      assert.equal(classifyPairMember({ target, cohort, cleanTwin: true }), 'clean_twin')
  })
}

test('held-out members stay targets, and contradicting markers stay unknown', () => {
  const target = 'app-a'
  assert.equal(
    classifyPairMember({ target, cohort: 'held_out_sealed', cleanTwin: false }),
    'target',
  )
  assert.equal(classifyPairMember({ target, cohort: 'clean_twin', cleanTwin: false }), 'unknown')
  assert.equal(classifyPairMember({ target, role: 'target', cleanTwin: true }), 'unknown')
  assert.equal(classifyPairMember({ target: 'app-a-clean', cohort: 'train' }), 'unknown')
})
