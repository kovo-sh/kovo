/**
 * next-council-gate recall firewall: the fleet `recallPct` that drives the `recall:fleet-floor` FUNNEL_CLIFF, the
 * `recall_target_met` YIELD and plateau snapshots is computed over tunable (non-held-out) targets only.
 *
 *   - a held-out target's ground-truth ceiling never drags tunable recall below the floor (no false trigger);
 *   - a strong held-out score never lifts weak tunable recall over the floor (clean-twin positive: the floor fires);
 *   - the manifest predicate wins over a missing `firewalled` flag (fail closed on the cohort, not the flag);
 *   - an uncohorted top-level `recallPct` aggregate is never trusted;
 *   - with no corpus manifest every label is held out, so death-map recall is unknown (null).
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
const ROOT = mkdtempSync(join(tmpdir(), 'ncg-recall-held-out-'))
after(() => rmSync(ROOT, { recursive: true, force: true }))
mkdirSync(join(ROOT, 'state'))
/** Empty bl-audit scan root: the Bitter-Lesson feeder's src/server TS parse is not under test here (~2s per run). */
const BL_AUDIT_ROOT = join(ROOT, 'bl-audit-root')
mkdirSync(BL_AUDIT_ROOT)

const NOW = '2026-12-07T12:00:00.000Z'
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
      'graphapp/graphapp': { cohort: 'train', assignedAt: at },
      'xwapp/xwapp': { cohort: 'held_out_sealed', assignedAt: at, wasHeldOut: true },
    },
  }),
)

type Out = { signals: { recallPct: number | null }; candidates: { topic: string }[] }

let seq = 0
function gate(
  report: Record<string, unknown>,
  manifest = manifestPath,
  ledger: Record<string, unknown> | null = null,
): Out {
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
      '--min-apps',
      '2',
      '--pool-json',
      poolPath,
      '--death-map-json',
      dmPath,
      '--corpus-manifest',
      manifest,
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
      BL_AUDIT_ROOT,
    ],
    { encoding: 'utf8', env: { ...process.env, KOVO_STATE_DIR: join(ROOT, 'state') } },
  )
  assert.equal(r.status, 0, r.stderr)
  return JSON.parse(r.stdout) as Out
}

const hasFloor = (out: Out) => out.candidates.some(c => c.topic === 'recall:fleet-floor')
const tunable = (confirmed: number) => ({ target: 'graphapp', confirmed, ubCeiling: 10 })
const heldOut = (confirmed: number, ceiling: number, firewalled = true) => ({
  target: 'xwapp',
  confirmed,
  groundTruthCeiling: ceiling,
  ...(firewalled ? { firewalled: true } : {}),
})

describe('next-council-gate fleet recall reads only tunable cohorts', () => {
  it('a held-out ground-truth gap never drags tunable recall below the floor', () => {
    const out = gate({ targets: [tunable(8), heldOut(0, 10)] })
    assert.equal(out.signals.recallPct, 80)
    assert.equal(hasFloor(out), false)
  })

  it('a strong held-out score never lifts weak tunable recall (the floor still fires)', () => {
    const out = gate({ targets: [tunable(2), heldOut(30, 30)] })
    assert.equal(out.signals.recallPct, 20)
    assert.equal(hasFloor(out), true)
  })

  it('the manifest cohort firewalls a held-out target even without the firewalled flag', () => {
    const out = gate({ targets: [tunable(8), heldOut(0, 10, false)] })
    assert.equal(out.signals.recallPct, 80)
  })

  it('an uncohorted top-level recallPct aggregate is never trusted', () => {
    const out = gate({ recallPct: 95, targets: [tunable(2), heldOut(30, 30)] })
    assert.equal(out.signals.recallPct, 20)
  })

  it('fails closed: with no corpus manifest death-map recall is unknown', () => {
    const out = gate({ targets: [tunable(8), heldOut(0, 10)] }, join(ROOT, 'absent.json'))
    assert.equal(out.signals.recallPct, null)
    assert.equal(hasFloor(out), false)
  })

  it('fails closed: unknown death-map recall never falls back to the uncohorted ledger recallPct', () => {
    const ledger = { recallPct: 95, lastSweepAt: NOW }
    const out = gate({ targets: [tunable(8), heldOut(0, 10)] }, join(ROOT, 'absent.json'), ledger)
    assert.equal(out.signals.recallPct, null)
    assert.equal(hasFloor(out), false)
  })
})
