/**
 * The death-map upper-bound ceiling credits the same cases as `aggregateUpperBound`: a ran vuln case whose own
 * designated proof passed. A floor probe that confirmed something else never raises the ceiling.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { aggregateUpperBound } from '../scripts/oracle-upper-bound.ts'
import { ubCeilingsByApp } from '../scripts/recall-death-map.mjs'
import { writeRecallCorpusManifest } from './helpers/recall-corpus-manifest.ts'

const DEATH_MAP = fileURLToPath(new URL('../scripts/recall-death-map.mjs', import.meta.url))

const scored = {
  app: 'app-a',
  expectedConfirmed: true,
  confirmed: true,
  passed: true,
  outcome: 'ran',
}
const unscoredFloorProbe = { ...scored, passed: false }
// A case whose expected outcome is a Tier 2 lead, as the runner scores it.
const policyOpen = {
  ...scored,
  expected: 'policy_open',
  expectedConfirmed: false,
  confirmed: false,
}
const ceiling = (...cases) => ubCeilingsByApp({ cases }).get('app-a')

describe('ubCeilingsByApp', () => {
  it('does not credit an unscored case that only a floor probe confirmed', () => {
    assert.equal(ceiling(unscoredFloorProbe), 0)
  })

  it('credits a ran case whose designated proof passed', () => {
    assert.equal(ceiling(scored), 1)
  })

  it('does not credit clean twins, skipped or quarantined cases', () => {
    assert.equal(ceiling({ ...scored, expectedConfirmed: false, confirmed: false }), 0)
    assert.equal(ceiling({ ...scored, expectedConfirmed: false }), 0)
    assert.equal(ceiling({ ...scored, outcome: 'skipped' }), 0)
    assert.equal(ceiling({ ...scored, outcome: 'quarantined' }), 0)
  })

  it('agrees with the aggregateUpperBound numerator on a mixed scorecard', () => {
    const cases = [scored, unscoredFloorProbe]
    assert.equal(ceiling(...cases), 1)
    assert.equal(aggregateUpperBound(cases).verifierCeilingPct, 50)
  })

  it('leaves a passed policy_open lead out of the ceiling and its denominator', () => {
    assert.equal(ceiling(policyOpen), 0)
    assert.equal(ceiling(scored, policyOpen), 1)
    assert.equal(aggregateUpperBound([scored, policyOpen]).verifierCeilingPct, 100)
  })

  it('reports the scored ceiling through the real CLI process', () => {
    const dir = mkdtempSync(join(tmpdir(), 'death-map-ub-'))
    try {
      const dbPath = join(dir, 'kovo.sqlite')
      const db = new DatabaseSync(dbPath)
      db.exec(
        `CREATE TABLE events (id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT, kind TEXT NOT NULL,
          message TEXT NOT NULL, detail TEXT NOT NULL, created_at INTEGER NOT NULL)`,
      )
      db.close()
      const ubJson = join(dir, 'ub.json')
      writeFileSync(ubJson, JSON.stringify({ cases: [scored, unscoredFloorProbe] }))
      const manifest = writeRecallCorpusManifest(dir, { 'app-a': 'train' })
      const args = ['--sqlite', `app-a=${dbPath}`, '--ub-json', ubJson]
      const run = spawnSync(
        process.execPath,
        [DEATH_MAP, ...args, '--corpus-manifest', manifest, '--json'],
        { encoding: 'utf8', timeout: 5000 },
      )
      assert.equal(run.status, 0, run.stderr)
      assert.equal(JSON.parse(run.stdout).targets[0].ubCeiling, 1)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})
