/**
 * next-council-gate cohort firewall: every death-map source (`--runs-dir` in-process report and a precomputed
 * `--death-map-json`) is filtered through the ONE fail-closed held-out predicate (`resolveLabelCohort` over the
 * corpus manifest), so held-out targets never become Council candidates or rejection clusters.
 *
 *   - `--runs-dir`: a `held_out_sealed` repo's rejection wall never reaches `reject:<code>` candidates.
 *   - `--death-map-json` built without a manifest: the gate still firewalls the held-out label.
 *   - fail closed: with no manifest at all, every label is held out (no rejection clusters).
 *   - clean-twin positive: `train` labels still cluster and propose `reject:<code>`.
 *
 * Real `next-council-gate.mjs` process over real temp SQLite DBs; nothing touches ~/.config or the pool.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { fileURLToPath } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const GATE = join(REPO_ROOT, 'scripts', 'next-council-gate.mjs')
const DEATH_MAP = join(REPO_ROOT, 'scripts', 'recall-death-map.mjs')
const ROOT = mkdtempSync(join(tmpdir(), 'ncg-held-out-'))
after(() => rmSync(ROOT, { recursive: true, force: true }))
mkdirSync(join(ROOT, 'state'))

const NOW = '2026-12-07T12:00:00.000Z'
const RUNS = join(ROOT, 'runs')
/** A zero-confirmed DB with a 12-deep verify rejection wall: a FUNNEL_CLIFF cluster member when tunable. */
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
for (const label of ['grafana', 'twenty', 'xwiki']) makeCliffDb(label)
const poolPath = join(ROOT, 'pool.json')
const node = { name: 'w1', online: true, interactive: false, headroom: { effectiveFreeRatio: 0.6 } }
writeFileSync(poolPath, JSON.stringify({ nodes: [node] }))

const at = new Date(0).toISOString()
const manifestPath = join(ROOT, 'manifest.json')
writeFileSync(
  manifestPath,
  JSON.stringify({
    schema: 'kovo.oss-corpus-manifest/v1',
    heldOutPct: 20,
    repos: {
      'grafana/grafana': { cohort: 'train', assignedAt: at },
      'twentyhq/twenty': { cohort: 'train', assignedAt: at },
      'xwiki/xwiki': { cohort: 'held_out_sealed', assignedAt: at, wasHeldOut: true },
    },
  }),
)

function gate(extra: string[]) {
  const r = spawnSync(
    process.execPath,
    [
      GATE,
      '--json',
      '--pool-json',
      poolPath,
      '--min-apps',
      '3',
      '--ledger',
      join(ROOT, 'state', 'ledger.json'),
      '--red-lock',
      join(ROOT, 'state', 'main-red.lock'),
      '--priorities',
      join(ROOT, 'state', 'priorities.md'),
      '--now',
      NOW,
      '--non-test-commits-since-sweep',
      '0',
      ...extra,
    ],
    { encoding: 'utf8', env: { ...process.env, KOVO_STATE_DIR: join(ROOT, 'state') } },
  )
  assert.equal(r.status, 0, r.stderr)
  return JSON.parse(r.stdout) as {
    action: string
    candidates: { topic: string; targetApps: string[]; evidence: string[] }[]
  }
}

const rejectCandidate = (out: ReturnType<typeof gate>) =>
  out.candidates.find(c => c.topic === 'reject:status_mismatch')

describe('next-council-gate held-out firewall', () => {
  it('--runs-dir never puts a held_out_sealed repo into Council candidates (train twins still propose)', () => {
    const out = gate(['--runs-dir', RUNS, '--corpus-manifest', manifestPath])
    assert.equal(out.action, 'PROPOSE_NEXT_COUNCIL')
    const c = rejectCandidate(out)
    assert.ok(c, 'clean-twin positive: train labels still propose reject:<code>')
    assert.deepEqual(c.targetApps, ['grafana', 'twenty'])
    assert.deepEqual(c.evidence, ['status_mismatch: 24 rejections across 2 apps'])
    assert.ok(!JSON.stringify(out.candidates).includes('xwiki'))
  })

  it('--death-map-json built without a manifest is still firewalled by the gate', () => {
    const dm = spawnSync(process.execPath, [DEATH_MAP, '--runs-dir', RUNS, '--json'], {
      encoding: 'utf8',
    })
    assert.equal(dm.status, 0, dm.stderr)
    const dmPath = join(ROOT, 'dm.json')
    writeFileSync(dmPath, JSON.stringify({ ...JSON.parse(dm.stdout), generatedAt: NOW }))
    const out = gate(['--death-map-json', dmPath, '--corpus-manifest', manifestPath])
    assert.deepEqual(rejectCandidate(out)?.targetApps, ['grafana', 'twenty'])
    assert.ok(!JSON.stringify(out.candidates).includes('xwiki'))
  })

  it('fails closed: with no corpus manifest every label is held out', () => {
    const out = gate(['--runs-dir', RUNS, '--corpus-manifest', join(ROOT, 'absent.json')])
    assert.equal(rejectCandidate(out), undefined)
    assert.ok(!JSON.stringify(out.candidates).includes('xwiki'))
  })
})
