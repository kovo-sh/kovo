/**
 * A run stamped `scoredBenchmarkEligible: false` (`--report` / `--focus-report` /
 * `--focus-endpoint` intake events) must never surface its confirmations as unassisted recall in the death map.
 * The unstamped control run keeps its confirmed count, and an assisted clean twin still fails the FP safety check.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { deathMapSignals } from '../scripts/next-council-gate.mjs'
import { writeRecallCorpusManifest } from './helpers/recall-corpus-manifest.ts'

const DEATH_MAP = fileURLToPath(new URL('../scripts/recall-death-map.mjs', import.meta.url))

function writeRunDb(dir, stamp) {
  mkdirSync(dir, { recursive: true })
  const path = join(dir, 'kovo.sqlite')
  const db = new DatabaseSync(path)
  db.exec(`CREATE TABLE events (id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT, kind TEXT NOT NULL,
      message TEXT NOT NULL, detail TEXT NOT NULL, created_at INTEGER NOT NULL);
    CREATE TABLE findings (id TEXT PRIMARY KEY, status TEXT NOT NULL, superseded_by_finding_id TEXT,
      triage_status TEXT NOT NULL DEFAULT 'untriaged');
    INSERT INTO findings (id, status) VALUES ('f1', 'confirmed'), ('f2', 'confirmed');`)
  if (stamp)
    db.prepare(
      'INSERT INTO events (run_id, kind, message, detail, created_at) VALUES (?, ?, ?, ?, ?)',
    ).run(
      'run-1',
      stamp.kind,
      'this run is not benchmark-eligible.',
      JSON.stringify(stamp.detail),
      1,
    )
  db.close()
  return path
}

function deathMapReport(root, stamp, cohort = 'train') {
  const dbPath = writeRunDb(join(root, 'app-a'), stamp)
  const manifest = writeRecallCorpusManifest(root, { 'app-a': cohort })
  const ubJson = join(root, 'ub.json')
  const ubCase = { app: 'app-a', expectedConfirmed: true, passed: true, outcome: 'ran' }
  writeFileSync(ubJson, JSON.stringify({ cases: [ubCase, ubCase, ubCase] }))
  const run = spawnSync(
    process.execPath,
    [
      DEATH_MAP,
      ...['--sqlite', `app-a=${dbPath}`, '--ub-json', ubJson],
      ...['--corpus-manifest', manifest, '--json'],
    ],
    { encoding: 'utf8', timeout: 5000 },
  )
  assert.equal(run.status, 0, run.stderr)
  return JSON.parse(run.stdout)
}

const REPORT_STAMP = {
  kind: 'run.external_report_intake',
  detail: {
    sourcePath: '/abs/audit-report.md',
    sharedDoc: 'external-report.md',
    bytes: 10,
    sha256: 'a'.repeat(64),
    scoredBenchmarkEligible: false,
    disposition: 'unverified_hypotheses',
  },
}
const FOCUS_STAMP = {
  kind: 'run.focus_endpoints_intake',
  detail: { focusEndpoints: ['GET /api/items/:id'], scoredBenchmarkEligible: false },
}

const MANIFEST = {
  schema: 'kovo.oss-corpus-manifest/v1',
  repos: { 'app-a': { cohort: 'train' } },
}

describe('recall death map: assisted runs are never scored as unassisted recall', () => {
  for (const [name, stamp] of [
    ['report-assisted (--report)', REPORT_STAMP],
    ['endpoint-focused (--focus-endpoint)', FOCUS_STAMP],
  ]) {
    it(`${name} confirmations are not reported as the target's recall`, () => {
      const root = mkdtempSync(join(tmpdir(), 'death-map-assisted-'))
      try {
        const report = deathMapReport(root, stamp)
        const row = report.targets[0]
        assert.notEqual(
          row.confirmed,
          2,
          'ineligible run confirmations counted as unassisted recall',
        )
        assert.equal(row.confirmed, null)
        assert.equal(row.assistedConfirmed, 2)
        assert.deepEqual(row.triggers, [])
        assert.equal(report.findings_unavailable, 0)
        // Neither credit nor a miss: the council gate must not read the excluded run as 0 found of 3.
        const signals = deathMapSignals(report, MANIFEST)
        assert.equal(signals.recallPct, null)
        assert.deepEqual(signals.ubGaps, [])
      } finally {
        rmSync(root, { recursive: true, force: true })
      }
    })

    it(`${name} clean-twin confirmations still fail FP safety`, () => {
      const root = mkdtempSync(join(tmpdir(), 'death-map-assisted-'))
      try {
        const report = deathMapReport(root, stamp, 'clean_twin')
        assert.equal(report.targets[0].confirmed, 2)
        assert.equal(report.fp_safety.status, 'fail')
        assert.deepEqual(report.fp_safety.fp_cells, ['app-a'])
      } finally {
        rmSync(root, { recursive: true, force: true })
      }
    })
  }

  it('clean control: an unstamped run keeps its confirmed count', () => {
    const root = mkdtempSync(join(tmpdir(), 'death-map-assisted-'))
    try {
      const report = deathMapReport(root, null)
      assert.equal(report.targets[0].confirmed, 2)
      assert.deepEqual(report.targets[0].triggers, ['LOW_CONVERSION'])
      assert.equal(deathMapSignals(report, MANIFEST).recallPct, 66.7)
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  })
})
