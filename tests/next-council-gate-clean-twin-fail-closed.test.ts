/**
 * next-council-gate clean-twin FP fails closed (QA 14e6205d7 P1-6): `recall_target_met` needs an ESTABLISHED 0 FP.
 *
 *   - an unreadable twin count (`confirmed: null`) or a non-`pass` report `fp_safety` is never read as 0 FP;
 *   - an un-suffixed `cohort: 'clean_twin'` / `pairRole: 'clean_twin'` twin with FP is never dropped beside a
 *     suffixed 0-FP twin (nor counted as recall);
 *   - an unestablished death-map FP is never backfilled from the ledger's 0;
 *   - clean-twin positive: a readable twin with established 0 FP still yields `recall_target_met`.
 *
 * Real `next-council-gate.mjs` process over `--death-map-json`; nothing touches ~/.config or the pool.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const GATE = join(REPO_ROOT, 'scripts', 'next-council-gate.mjs')
// The certification fleet is operator config (`KOVO_CANONICAL_APPS`); spawned gate children inherit it.
process.env.KOVO_CANONICAL_APPS = 'formapp,twcrm,docapp,dirapp,chatapp,labelapp,xwapp,graphapp'
const mod = (await import(pathToFileURL(GATE).href)) as {
  deathMapSignals: (report: unknown, manifest: unknown) => Record<string, unknown>
  CANONICAL_APPS: readonly string[]
}
const ROOT = mkdtempSync(join(tmpdir(), 'ncg-clean-twin-'))
after(() => rmSync(ROOT, { recursive: true, force: true }))
mkdirSync(join(ROOT, 'state'))
// Hermetic bl-audit scan root: the default (`src/server`) regex-scans the live tree on every spawn (~2s CPU each),
// which this suite never asserts on and which timed out under gate concurrency.
const blAuditRoot = join(ROOT, 'bl-audit-root')
mkdirSync(blAuditRoot)

const NOW = '2026-12-07T12:00:00.000Z'
const poolPath = join(ROOT, 'pool.json')
const node = { name: 'w1', online: true, interactive: false, headroom: { effectiveFreeRatio: 0.6 } }
writeFileSync(poolPath, JSON.stringify({ nodes: [node] }))

const at = new Date(0).toISOString()
const manifest = {
  schema: 'kovo.oss-corpus-manifest/v1',
  heldOutPct: 20,
  repos: Object.fromEntries(
    mod.CANONICAL_APPS.map(app => [`${app}/${app}`, { cohort: 'train', assignedAt: at }]),
  ),
}
const manifestPath = join(ROOT, 'manifest.json')
writeFileSync(manifestPath, JSON.stringify(manifest))

/** Every canonical app at 9/10 recall: only the clean-twin FP signal decides `recall_target_met`. */
const fleet = mod.CANONICAL_APPS.map(app => ({ target: app, confirmed: 9, ubCeiling: 10 }))
const PASS = { status: 'pass' }

type Out = { reason: string; signals: { cleanTwinFp: number | null; recallPct: number | null } }

let seq = 0
function gate(report: Record<string, unknown>, ledger: Record<string, unknown> | null = null): Out {
  const n = seq++
  const dmPath = join(ROOT, `dm-${n}.json`)
  writeFileSync(dmPath, JSON.stringify({ generatedAt: NOW, ...report }))
  const ledgerPath = join(ROOT, 'state', `ledger-${n}.json`)
  if (ledger) writeFileSync(ledgerPath, JSON.stringify(ledger))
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
      '--red-lock',
      join(ROOT, 'state', 'main-red.lock'),
      '--priorities',
      join(ROOT, 'state', 'priorities.md'),
      '--now',
      NOW,
      '--non-test-commits-since-sweep',
      '0',
      '--bl-audit-root',
      blAuditRoot,
      '--bl-audit-ledger',
      join(ROOT, 'state', 'bl-audit-ledger.json'),
    ],
    { encoding: 'utf8', env: { ...process.env, KOVO_STATE_DIR: join(ROOT, 'state') } },
  )
  assert.equal(r.status, 0, r.stderr)
  return JSON.parse(r.stdout) as Out
}

describe('next-council-gate clean-twin FP fails closed', () => {
  it('clean-twin positive: a readable twin with established 0 FP yields recall_target_met', () => {
    const out = gate({
      targets: [...fleet, { target: 'graphapp-twin', confirmed: 0 }],
      fp_safety: PASS,
    })
    assert.equal(out.signals.recallPct, 90)
    assert.equal(out.signals.cleanTwinFp, 0)
    assert.equal(out.reason, 'recall_target_met')
  })

  it('an unreadable twin (confirmed: null) is never read as 0 FP', () => {
    const twin = { target: 'graphapp-twin', confirmed: null }
    const out = gate({ targets: [...fleet, twin], fp_safety: PASS })
    assert.equal(out.signals.cleanTwinFp, null)
    assert.notEqual(out.reason, 'recall_target_met')
  })

  it('a non-finite or negative twin count is unestablished', () => {
    for (const confirmed of ['0', -1, true]) {
      const dm = mod.deathMapSignals(
        { targets: [...fleet, { target: 'graphapp-twin', confirmed }] },
        manifest,
      )
      assert.equal(dm.cleanTwinFp, null, String(confirmed))
      assert.equal(dm.cleanTwinFpUnavailable, true)
    }
  })

  for (const fpSafety of [{ status: 'unavailable' }, { status: 'incomplete' }, null, {}]) {
    it(`fp_safety ${JSON.stringify(fpSafety)} fails closed even with readable 0-FP twins`, () => {
      const out = gate({
        targets: [...fleet, { target: 'graphapp-twin', confirmed: 0 }],
        fp_safety: fpSafety,
      })
      assert.equal(out.signals.cleanTwinFp, null)
      assert.notEqual(out.reason, 'recall_target_met')
    })
  }

  it('an unestablished death-map FP is never backfilled from the ledger 0', () => {
    const twin = { target: 'graphapp-twin', confirmed: null }
    const out = gate(
      { targets: [...fleet, twin] },
      { cleanTwinFp: 0, recallPct: 95, lastSweepAt: NOW },
    )
    assert.equal(out.signals.cleanTwinFp, null)
    assert.notEqual(out.reason, 'recall_target_met')
  })

  for (const marker of [{ cohort: 'clean_twin' }, { pairRole: 'clean_twin' }]) {
    it(`an un-suffixed ${JSON.stringify(marker)} twin with FP is never dropped beside a 0-FP twin`, () => {
      const targets = [
        ...fleet,
        { target: 'graphapp-twin', confirmed: 0 },
        { target: 'twcrm-fixture', confirmed: 2, ...marker },
      ]
      const out = gate({ targets, fp_safety: { status: 'fail' } })
      assert.equal(out.signals.cleanTwinFp, 2)
      assert.equal(out.signals.recallPct, 90, 'a clean twin never counts as tunable recall')
      assert.notEqual(out.reason, 'recall_target_met')
      // Without a report fp_safety the explicit twin is still counted, never silently dropped.
      assert.equal(mod.deathMapSignals({ targets }, manifest).cleanTwinFp, 2)
    })
  }

  it('contradicting pair markers (unknown role) fail closed', () => {
    const odd = { target: 'twcrm-clean', cohort: 'train', confirmed: 0 }
    const dm = mod.deathMapSignals(
      { targets: [...fleet, { target: 'graphapp-twin', confirmed: 0 }, odd], fp_safety: PASS },
      manifest,
    )
    assert.equal(dm.cleanTwinFp, null)
    assert.equal(dm.cleanTwinFpUnavailable, true)
  })
})
