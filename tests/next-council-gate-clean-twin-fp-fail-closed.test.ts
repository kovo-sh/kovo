/**
 * next-council-gate clean-twin FP control is fail-closed: the `recall_target_met` YIELD needs an established 0-FP
 * clean-twin control, so the gate must never read a twin as 0 FP when:
 *
 *   - the twin's findings DB was unreadable (`confirmed: null`, death-map `fp_safety.status: 'unavailable'`),
 *     even when the ledger has a prior zero-FP sweep;
 *   - a twin marked by manifest cohort (`cohort: clean_twin`, `pairRole: clean_twin`) without a `-twin`/`-clean`
 *     label suffix confirmed findings (an FP breach) beside a suffixed 0-FP twin.
 *
 * Clean-twin positive: a suffixed twin with `confirmed: 0` and `fp_safety.status: 'pass'` still YIELDs
 * `recall_target_met`.
 *
 * Real `next-council-gate.mjs` process over `--death-map-json`; nothing touches ~/.config or the pool.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
// The certification fleet is operator config (`KOVO_CANONICAL_APPS`); spawned gate children inherit it.
process.env.KOVO_CANONICAL_APPS = 'formapp,twcrm,docapp,dirapp,chatapp,labelapp,xwapp,graphapp'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const GATE = join(REPO_ROOT, 'scripts', 'next-council-gate.mjs')
const ROOT = mkdtempSync(join(tmpdir(), 'ncg-clean-twin-fp-'))
after(() => rmSync(ROOT, { recursive: true, force: true }))
mkdirSync(join(ROOT, 'state'))

const NOW = '2026-12-07T12:00:00.000Z'
const APPS = ['formapp', 'twcrm', 'docapp', 'dirapp']
APPS.push('chatapp', 'labelapp', 'xwapp', 'graphapp')
const poolPath = join(ROOT, 'pool.json')
const node = { name: 'w1', online: true, interactive: false, headroom: { effectiveFreeRatio: 0.6 } }
writeFileSync(poolPath, JSON.stringify({ nodes: [node] }))

const at = new Date(0).toISOString()
const repos: Record<string, unknown> = {}
for (const app of APPS) repos[`${app}/${app}`] = { cohort: 'train', assignedAt: at }
repos['graphapp/graphapp-patched'] = { cohort: 'clean_twin', assignedAt: at }
repos['graphapp/graphapp-twin'] = { cohort: 'clean_twin', assignedAt: at }
const manifestPath = join(ROOT, 'manifest.json')
writeFileSync(
  manifestPath,
  JSON.stringify({ schema: 'kovo.oss-corpus-manifest/v1', heldOutPct: 20, repos }),
)

type Out = {
  action: string
  reason: string
  signals: { cleanTwinFp: number | null; recallPct: number | null }
}
type FpSafety = {
  status: 'pass' | 'fail' | 'unavailable'
  control_cells: number
  missing_control_cells: number
  fp_cells: string[]
  unavailable_cells: string[]
}

let seq = 0
function gate(extraTargets: Record<string, unknown>[], fpSafety: FpSafety, ledgerFp?: number): Out {
  const n = seq++
  const dmPath = join(ROOT, `dm-${n}.json`)
  const ledgerPath = join(ROOT, 'state', `ledger-${n}.json`)
  if (ledgerFp !== undefined) writeFileSync(ledgerPath, JSON.stringify({ cleanTwinFp: ledgerFp }))
  const live = APPS.map(app => ({
    target: app,
    cohort: 'train',
    pairRole: 'target',
    confirmed: 9,
    ubCeiling: 10,
  }))
  const report = {
    schema: 'kovo.recall-death-map/v1',
    generatedAt: NOW,
    targets: [...live, ...extraTargets],
    fp_safety: fpSafety,
  }
  writeFileSync(dmPath, JSON.stringify(report))
  const r = spawnSync(
    process.execPath,
    [
      GATE,
      '--json',
      '--pool-json',
      poolPath,
      '--death-map-json',
      dmPath,
      '--corpus-manifest',
      manifestPath,
      '--ledger',
      ledgerPath,
      '--bl-audit-root',
      join(ROOT, 'state'),
      '--red-lock',
      join(ROOT, 'state', 'main-red.lock'),
      '--priorities',
      join(ROOT, 'state', 'priorities.md'),
      '--now',
      NOW,
      '--non-test-commits-since-sweep',
      '0',
    ],
    { encoding: 'utf8', env: { ...process.env, KOVO_STATE_DIR: join(ROOT, 'state') } },
  )
  assert.equal(r.status, 0, r.stderr)
  return JSON.parse(r.stdout) as Out
}

const twin = (target: string, confirmed: number | null) => ({
  target,
  cohort: 'clean_twin',
  pairRole: 'clean_twin',
  confirmed,
  ubCeiling: 10,
})

describe('next-council-gate clean-twin FP control fails closed', () => {
  it('clean-twin positive: a readable 0-FP twin still yields recall_target_met', () => {
    const out = gate([twin('graphapp-twin', 0)], {
      status: 'pass',
      control_cells: 1,
      missing_control_cells: 0,
      fp_cells: [],
      unavailable_cells: [],
    })
    assert.equal(out.signals.cleanTwinFp, 0)
    assert.equal(out.action, 'YIELD')
    assert.equal(out.reason, 'recall_target_met')
  })

  it('an unreadable twin stays unknown with a prior zero-FP ledger entry', () => {
    const out = gate(
      [twin('graphapp-twin', null)],
      {
        status: 'unavailable',
        control_cells: 1,
        missing_control_cells: 0,
        fp_cells: [],
        unavailable_cells: ['graphapp-twin'],
      },
      0,
    )
    assert.equal(out.signals.cleanTwinFp, null)
    assert.notEqual(out.reason, 'recall_target_met')
  })

  it('an unsuffixed clean twin contributes one FP cell and stays out of fleet recall', () => {
    const out = gate([twin('graphapp-twin', 0), twin('graphapp-patched', 2)], {
      status: 'fail',
      control_cells: 2,
      missing_control_cells: 0,
      fp_cells: ['graphapp-patched'],
      unavailable_cells: [],
    })
    assert.equal(out.signals.cleanTwinFp, 1)
    assert.equal(out.signals.recallPct, 90)
    assert.notEqual(out.reason, 'recall_target_met')
  })
})
