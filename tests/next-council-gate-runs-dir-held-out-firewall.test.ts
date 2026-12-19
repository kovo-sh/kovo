/**
 * next-council-gate cohort firewall: every death-map source (`--runs-dir` in-process report and a precomputed
 * `--death-map-json`) is filtered through the ONE fail-closed held-out predicate (`resolveLabelCohort` over the
 * corpus manifest), so held-out targets never become Council candidates or rejection clusters.
 *
 *   - `--runs-dir`: a `held_out_sealed` repo's rejection wall never reaches `reject:<code>` candidates.
 *   - `--death-map-json`: the gate independently firewalls a held-out label in an older report.
 *   - fail closed: a missing manifest prevents the in-process report from being built.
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
// The certification fleet is operator config (`KOVO_CANONICAL_APPS`); spawned gate children inherit it.
process.env.KOVO_CANONICAL_APPS = 'formapp,twcrm,docapp,dirapp,chatapp,labelapp,xwapp,graphapp'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const GATE = join(REPO_ROOT, 'scripts', 'next-council-gate.mjs')
const ROOT = mkdtempSync(join(tmpdir(), 'ncg-held-out-'))
after(() => rmSync(ROOT, { recursive: true, force: true }))
mkdirSync(join(ROOT, 'state'))

const NOW = '2026-12-07T12:00:00.000Z'
const RUNS = join(ROOT, 'runs')
/** A zero-confirmed DB with a 12-deep verify rejection wall: a FUNNEL_CLIFF cluster member when tunable. */
function makeDb(label: string, rejectionCount: number): void {
  const dir = join(RUNS, label)
  mkdirSync(dir, { recursive: true })
  const db = new DatabaseSync(join(dir, 'kovo.sqlite'))
  db.exec(`
    CREATE TABLE findings (id TEXT, status TEXT);
    CREATE TABLE events (kind TEXT, message TEXT, detail TEXT);
  `)
  const ev = db.prepare('INSERT INTO events VALUES (?, ?, ?)')
  for (let i = 0; i < rejectionCount; i++)
    ev.run(
      'v9.option7.verify_result',
      'msg',
      JSON.stringify({ confirmed: false, errorCode: 'status_mismatch' }),
    )
  db.close()
}
for (const label of ['graphapp', 'twcrm', 'xwapp']) makeDb(label, 12)
makeDb('formapp', 0)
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
      'formapp/formapp': { cohort: 'train', assignedAt: at },
      'graphapp/graphapp': { cohort: 'train', assignedAt: at },
      'acmehq/twcrm': { cohort: 'train', assignedAt: at },
      'xwapp/xwapp': { cohort: 'held_out_sealed', assignedAt: at, wasHeldOut: true },
    },
  }),
)

function runGate(extra: string[]) {
  return spawnSync(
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
}

function gate(extra: string[]) {
  const r = runGate(extra)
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
    assert.deepEqual(c.targetApps, ['graphapp', 'twcrm'])
    assert.deepEqual(c.evidence, ['status_mismatch: 24 rejections across 2 apps'])
    assert.ok(!JSON.stringify(out).includes('xwapp'))
  })

  it('--death-map-json from older reports is still firewalled by the gate', () => {
    const dmPath = join(ROOT, 'dm.json')
    writeFileSync(
      dmPath,
      JSON.stringify({
        schema: 'kovo.recall-death-map/v1',
        generatedAt: NOW,
        targets: ['graphapp', 'twcrm', 'xwapp'].map(target => ({
          target,
          confirmed: 0,
          top3Rejections: [{ reasonCode: 'status_mismatch', count: 12 }],
        })),
      }),
    )
    const out = gate(['--death-map-json', dmPath, '--corpus-manifest', manifestPath])
    assert.deepEqual(rejectCandidate(out)?.targetApps, ['graphapp', 'twcrm'])
    assert.ok(!JSON.stringify(out.candidates).includes('xwapp'))
  })

  it('fails closed when the in-process report cannot load its corpus manifest', () => {
    const result = runGate(['--runs-dir', RUNS, '--corpus-manifest', join(ROOT, 'absent.json')])
    assert.equal(result.status, 2)
    assert.equal(result.stdout, '')
    assert.match(result.stderr, /cannot read a valid OSS corpus manifest/)
    assert.doesNotMatch(result.stderr, /xwapp/)
  })
})
