/**
 * A manifest-declared clean twin (`cleanTwinOf`) stays a negative control in every cohort it can be pinned to.
 * A finding confirmed on it must fail the 0-FP gate, never count as a confirmation on a vulnerable target.
 * Drives the real manifest and death-map CLIs, then the council-gate projection of the resulting report.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { test } from 'node:test'
import { scanStoreDir } from '../scripts/lib/flash-gauntlet/runner.mts'
// @ts-expect-error -- plain .mjs script without type declarations
import { loadManifest } from '../scripts/lib/oss-corpus-manifest.mjs'
// @ts-expect-error -- plain .mjs script without type declarations
import { deathMapSignals } from '../scripts/next-council-gate.mjs'

const SCRIPTS = join(import.meta.dirname, '..', 'scripts')
const assignedAt = '2026-01-01T00:00:00.000Z'

/** Synthetic labels: a pair whose twin confirmed one finding, and an unrelated pair whose twin is clean. */
const REPOS = {
  'acme/app-a': { cohort: 'train', assignedAt },
  'acme/app-a-fixed': { cohort: 'clean_twin', cleanTwinOf: 'acme/app-a', assignedAt },
  'acme/app-b': { cohort: 'train', assignedAt },
  'acme/app-b-fixed': { cohort: 'clean_twin', cleanTwinOf: 'acme/app-b', assignedAt },
}
const CONFIRMED = { 'app-a': 1, 'app-a-fixed': 1, 'app-b': 1, 'app-b-fixed': 0 }

function runScript(script: string, args: readonly string[]): string {
  const r = spawnSync(process.execPath, [join(SCRIPTS, script), ...args], {
    encoding: 'utf8',
    timeout: 5000,
  })
  assert.equal(r.status, 0, r.stderr)
  return r.stdout
}

function writeFindingsDb(path: string, confirmed: number): void {
  using db = new DatabaseSync(path)
  db.exec(`CREATE TABLE events (id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT, kind TEXT NOT NULL,
      message TEXT NOT NULL, detail TEXT NOT NULL, created_at INTEGER NOT NULL);
    CREATE TABLE findings (id TEXT PRIMARY KEY, run_id TEXT, finding TEXT NOT NULL, status TEXT NOT NULL);`)
  const insert = db.prepare('INSERT INTO findings VALUES (?, ?, ?, ?)')
  for (let i = 0; i < confirmed; i++)
    insert.run(`f-${i}`, 'run-1', JSON.stringify({ status: 'confirmed' }), 'confirmed')
}

/** Applies the pins through the manifest CLI, then reads the FP verdict of both report consumers. */
function fpVerdict(pins: readonly (readonly [slug: string, cohort: string])[]) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-held-out-twin-'))
  try {
    const manifest = join(dir, 'manifest.json')
    const seed = { schema: 'kovo.oss-corpus-manifest/v1', heldOutPct: 20, repos: REPOS }
    writeFileSync(manifest, JSON.stringify(seed))
    for (const [slug, cohort] of pins)
      runScript('lib/oss-corpus-manifest.mjs', [
        ...['--manifest', manifest],
        ...['--pin', slug, '--cohort', cohort],
      ])
    const dbArgs = Object.entries(CONFIRMED).flatMap(([label, confirmed]) => {
      const path = join(dir, `${label}.sqlite`)
      writeFindingsDb(path, confirmed)
      return ['--sqlite', `${label}=${path}`]
    })
    const report = JSON.parse(
      runScript('recall-death-map.mjs', [...dbArgs, '--corpus-manifest', manifest, '--json']),
    )
    assert.deepEqual(
      report.targets.map((t: { confirmed: number }) => t.confirmed),
      Object.values(CONFIRMED),
    )
    const signals = deathMapSignals(report, loadManifest(manifest, { required: true }))
    return {
      status: report.fp_safety.status,
      fpCells: report.fp_safety.fp_cells.length,
      controlCells: report.control_cells,
      cleanTwinFp: signals.cleanTwinFp,
    }
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

const VETOED = { status: 'fail', fpCells: 1, controlCells: 2, cleanTwinFp: 1 }

test('a finding on a clean twin in the clean_twin cohort fails the FP gate', () => {
  assert.deepEqual(fpVerdict([]), VETOED)
})

test('a finding on a clean twin still fails the FP gate when only its member is pinned held out', () => {
  assert.deepEqual(fpVerdict([['acme/app-a', 'held_out_cve']]), VETOED)
})

for (const [memberCohort, twinCohort] of [
  ['held_out_cve', 'held_out_sealed'],
  ['graduated_eval', 'graduated_eval'],
] as const)
  test(`a finding on a clean twin pinned ${twinCohort} beside its ${memberCohort} member fails the FP gate`, () => {
    const pins = [
      ['acme/app-a', memberCohort],
      ['acme/app-a-fixed', twinCohort],
    ] as const
    assert.deepEqual(fpVerdict(pins), VETOED)
  })

test('runs stored under out/data keep the name of their folder: app, held-out app and clean copies', t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-stored-runs-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const manifest = join(dir, 'manifest.json')
  const repos = { ...REPOS, 'acme/app-b': { cohort: 'held_out_cve', assignedAt } }
  writeFileSync(
    manifest,
    JSON.stringify({ schema: 'kovo.oss-corpus-manifest/v1', heldOutPct: 20, repos }),
  )
  const runs = join(dir, 'runs')
  const cells = ['app-a', 'app-a-fixed', 'app-b', 'case-clean_twin-burn_sized']
  for (const cell of cells) {
    const path = join(scanStoreDir(join(runs, 'cells', cell)), 'kovo.sqlite')
    mkdirSync(dirname(path), { recursive: true })
    writeFindingsDb(path, cell === 'case-clean_twin-burn_sized' ? 1 : 0)
  }
  const report = JSON.parse(
    runScript('recall-death-map.mjs', [
      ...['--runs-dir', runs],
      ...['--corpus-manifest', manifest, '--json'],
    ]),
  )
  assert.deepEqual(
    report.targets.map((c: { target: string; heldOut: boolean; pairRole: string }) => [
      c.target,
      c.heldOut,
      c.pairRole,
    ]),
    [
      ['app-a', false, 'target'],
      ['app-a-fixed', false, 'clean_twin'],
      ['held-out:3', true, 'target'],
      ['held-out:4-clean', true, 'clean_twin'],
    ],
  )
  assert.deepEqual([report.fp_safety.status, report.control_cells], ['fail', 2])
})
