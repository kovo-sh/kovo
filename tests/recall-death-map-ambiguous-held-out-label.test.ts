/**
 * recall-death-map cohort firewall fails closed: with `--corpus-manifest`, a run label that joins more than one
 * manifest slug (ambiguous) or none (unmatched), or that names the clean twin of a held-out repo, is firewalled
 * (no triggers, rejection detail, or RANKED_BOTTLENECK candidacy). Clean-twin positive: a uniquely matched
 * `train` label still fires FUNNEL_CLIFF and ranks. Real `recall-death-map.mjs` process over real temp SQLite DBs.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { fileURLToPath } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(REPO_ROOT, 'scripts', 'recall-death-map.mjs')
const TMP_BASE = process.env.KOVO_TMP_DIR || join(homedir(), '.cache/kovo/tmp')
mkdirSync(TMP_BASE, { recursive: true })
const ROOT = mkdtempSync(join(TMP_BASE, 'rdm-ambig-'))
after(() => rmSync(ROOT, { recursive: true, force: true }))

const RUNS = join(ROOT, 'runs')
/** A zero-confirmed DB with a 12-deep verify rejection wall: a FUNNEL_CLIFF whenever it is not firewalled. */
function makeCliffDb(label: string): void {
  const dir = join(RUNS, label)
  mkdirSync(dir, { recursive: true })
  const db = new DatabaseSync(join(dir, 'kovo.sqlite'))
  db.exec(`
    CREATE TABLE findings (id TEXT, status TEXT);
    CREATE TABLE events (kind TEXT, message TEXT, detail TEXT);
  `)
  const ev = db.prepare('INSERT INTO events VALUES (?, ?, ?)')
  for (let i = 0; i < 12; i++)
    ev.run(
      'v9.option7.verify_result',
      'msg',
      JSON.stringify({ confirmed: false, errorCode: 'status_mismatch' }),
    )
  db.close()
}

const at = new Date(0).toISOString()
const manifestPath = join(ROOT, 'manifest.json')
writeFileSync(
  manifestPath,
  JSON.stringify({
    schema: 'kovo.oss-corpus-manifest/v1',
    heldOutPct: 20,
    repos: {
      'acme/api': { cohort: 'held_out_cve', assignedAt: at, wasHeldOut: true },
      'other/api': { cohort: 'train', assignedAt: at },
      'acme/solo': { cohort: 'train', assignedAt: at },
      'acme/vault': { cohort: 'held_out_sealed', assignedAt: at, wasHeldOut: true },
      'acme/vault-clean': { cohort: 'clean_twin', assignedAt: at, cleanTwinOf: 'acme/vault' },
    },
  }),
)
for (const label of ['api', 'orphan', 'solo', 'vault-clean']) makeCliffDb(label)

const run = (...extra: string[]) =>
  spawnSync(process.execPath, [SCRIPT, '--runs-dir', RUNS, ...extra], { encoding: 'utf8' })

describe('recall-death-map held-out firewall fails closed', () => {
  const r = run('--json', '--corpus-manifest', manifestPath)
  const report = JSON.parse(r.stdout || '{}')
  const by = (t: string) => report.targets.find((x: { target: string }) => x.target === t)

  it('firewalls ambiguous, unmatched, and held-out-twin labels', () => {
    assert.equal(r.status, 0, r.stderr)
    for (const label of ['api', 'orphan', 'vault-clean']) {
      const t = by(label)
      assert.equal(t.heldOut, true, label)
      assert.equal(t.firewalled, true, label)
      assert.deepEqual(
        [t.triggers, t.cliffReasons, t.top3Rejections, t.rejectionHistogram, t.cliffScore],
        [[], [], [], [], 0],
        label,
      )
    }
    assert.equal(by('api').cohort, null, 'an ambiguous label never reports either cohort')
    assert.equal(by('orphan').cohort, null)
  })

  it('keeps the uniquely matched train label live (clean-twin positive)', () => {
    const solo = by('solo')
    assert.equal(solo.cohort, 'train')
    assert.equal(solo.heldOut, false)
    assert.equal(solo.firewalled, undefined)
    assert.ok(solo.triggers.includes('FUNNEL_CLIFF'))
    assert.equal(report.rankedBottleneck?.target, 'solo')
  })

  it('never names a firewalled label in the Markdown trigger lines', () => {
    const md = run('--corpus-manifest', manifestPath)
    assert.equal(md.status, 0, md.stderr)
    assert.match(md.stdout, /RANKED_BOTTLENECK #1: solo/)
    assert.doesNotMatch(md.stdout, /^- (api|orphan|vault-clean):/m)
  })

  it('does not firewall anything when no corpus manifest is supplied', () => {
    const plain = JSON.parse(run('--json').stdout)
    const api = plain.targets.find((x: { target: string }) => x.target === 'api')
    assert.equal(api.heldOut, false)
    assert.ok(api.triggers.includes('FUNNEL_CLIFF'))
  })
})
