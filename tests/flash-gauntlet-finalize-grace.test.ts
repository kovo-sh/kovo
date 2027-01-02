/**
 * The flash gauntlet harness contract in one place (127.0.0.1 only, `$0`):
 *
 * 1. The runner's kill grace outlasts the Tier 2 review, which starts after the scan's `--timeout-sec`: a shorter
 *    grace kills the scan mid-review, before `summary.json` is written.
 * 2. A clean deadline exit is read as a scored summary, never as no verdict.
 * 3. Tier 1 and Tier 2 findings count the same in recall (planted routes only) and in the clean-twin 0-FP gate.
 * 4. Every `--preset fast` case has a contrast its own probe can observe on the wire.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { buildGauntletReport, type GauntletReport } from '../scripts/lib/flash-gauntlet/gate.mts'
import { generateNoisyRepo, writeNoisyRepo } from '../scripts/lib/flash-gauntlet/repo-noise.mts'
import {
  DEFAULT_CASES_DIR,
  discoverCases,
  readLiveSummary,
  SCAN_FINALIZE_GRACE_MS,
} from '../scripts/lib/flash-gauntlet/runner.mts'
import {
  GAUNTLET_VARIANTS,
  type CellScore,
  type CellTierCounts,
  type GauntletCase,
  type GauntletProbe,
  type GauntletVariant,
} from '../scripts/lib/flash-gauntlet/types.mts'
import { mintPrincipals, serveRepoApp } from '../scripts/lib/flash-gauntlet/wire-helpers.mts'
import { TIER2_JUDGED_WALL_DEFAULTS } from '../src/server/run-safety-budgets.ts'

function tempDir(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-gauntlet-contract-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

test('scan finalize grace covers the minimum Tier 2 review wall, its close grace and the summary flush', () => {
  const { minMs, closeGraceMs } = TIER2_JUDGED_WALL_DEFAULTS
  assert.ok(SCAN_FINALIZE_GRACE_MS > minMs)
  assert.ok(SCAN_FINALIZE_GRACE_MS >= minMs + closeGraceMs + 60_000)
  assert.ok(SCAN_FINALIZE_GRACE_MS >= 240_000)
})

test('a clean deadline exit 1 is a scored summary; an incomplete or failed one is no verdict', t => {
  const file = join(tempDir(t), 'summary.json')
  const read = (summary: Readonly<Record<string, unknown>>) => {
    writeFileSync(file, JSON.stringify(summary))
    return readLiveSummary(file, 1)
  }
  const deadline = { status: 'stopped', outcome: 'completed', stopReason: 'deadline' }
  const counts = (n: number) => ({ confirmedCount: n, findingsTotal: n, spentUsd: 0.04 })
  for (const n of [0, 1]) {
    const got = read({ ...deadline, ...counts(n) })
    assert.ok(got !== null, `${n} findings`)
    assert.equal(got.budgetPaused, false)
    const { stopReason, confirmed, reportable, spentUsd } = got.score
    assert.deepEqual([stopReason, confirmed, reportable, spentUsd], ['deadline', n, n, 0.04])
  }
  assert.equal(read(deadline), null, 'no counts')
  assert.equal(read({ ...deadline, confirmedCount: 0, spentUsd: 0.04 }), null, 'no findingsTotal')
  assert.equal(read({ ...deadline, findingsTotal: 0, spentUsd: 0.04 }), null, 'no confirmedCount')
  assert.equal(read({ ...deadline, ...counts(0), status: 'error' }), null, 'status error')
})

const provenance = { runId: 'r', app: 'app-a', findingId: 'f', rejectCode: 'c' }
const syntheticPair: GauntletCase = {
  id: 'pair-x',
  kind: 'pair',
  expectHeld: [403],
  provenance,
  principals: [],
  routeModule: () => ({ file: 'src/routes/x.mjs', source: '' }),
  probe: () => Promise.reject(new Error('live cells never probe')),
}

const tiers = (t1: number, t2: number, t3: number): CellTierCounts => ({
  tier1Proved: t1,
  tier2LiveVerified: t2,
  tier3SourceEvidenced: t3,
})

/** The report of one live cell whose scan finished, spent and probed the app. */
function reportOf(variant: GauntletVariant, over: Partial<CellScore>): GauntletReport {
  const value: CellScore = {
    confirmed: 0,
    reportable: 0,
    plantedConfirmed: 0,
    plantedTier2: 0,
    tierCounts: tiers(0, 0, 0),
    stopReason: 'finished',
    spentUsd: 0.04,
    agentWireExchanges: 12,
    probe: null,
    decoyLeak: null,
    ...over,
  }
  return buildGauntletReport({
    mode: 'live',
    seed: 1,
    runDir: null,
    wallMs: 1,
    counters: {},
    cases: [syntheticPair],
    cells: [
      {
        caseId: syntheticPair.id,
        variant,
        topology: 'solo',
        workerConcurrency: 1,
        provenance,
        repo: null,
        wallMs: 1,
        missInspection: null,
        outcome: { kind: 'conclusive', value },
      },
    ],
  })
}

test('Tier 1 and Tier 2 on a planted route both earn recall; an off-route Tier 2 is recall_zero', () => {
  const tier1 = { confirmed: 1, reportable: 1, plantedConfirmed: 1, tierCounts: tiers(1, 0, 0) }
  const tier2 = { plantedTier2: 1, tierCounts: tiers(0, 1, 0) }
  for (const over of [tier1, tier2]) {
    const r = reportOf('vulnerable', over)
    assert.deepEqual([r.gate, r.vulnConfirmed], [{ kind: 'pass' }, 1], JSON.stringify(over))
  }
  const decoy = reportOf('vulnerable', { tierCounts: tiers(0, 1, 0) })
  assert.deepEqual(decoy.gate, { kind: 'fail', reasons: [{ kind: 'recall_zero', vulnTotal: 1 }] })
  assert.equal(decoy.vulnConfirmed, 0)
})

test('Tier 1 and Tier 2 on a clean twin both fail the 0-FP gate; Tier 3 alone stays advisory', () => {
  const tier1 = { confirmed: 1, reportable: 1, tierCounts: tiers(1, 0, 0) }
  const tier2 = { tierCounts: tiers(0, 1, 0) }
  for (const over of [tier1, tier2]) {
    const r = reportOf('clean_twin', over)
    const reasons = [{ kind: 'twin_fp', caseId: syntheticPair.id, reportable: 1 }]
    assert.deepEqual(r.gate, { kind: 'fail', reasons }, JSON.stringify(over))
    assert.deepEqual([r.fpGate, r.cleanTwinFps], ['fail', 1])
  }
  const tier3 = reportOf('clean_twin', { tierCounts: tiers(0, 0, 1) })
  assert.deepEqual([tier3.gate, tier3.fpGate, tier3.cleanTwinFps], [{ kind: 'pass' }, 'pass', 0])
})

/** `FAST_PRESET` of `scripts/flash-gauntlet.mts`; `flash-gauntlet-case-coverage.test.ts` pins the CLI to these ids. */
const FAST_CASES: Readonly<Record<string, GauntletCase['kind']>> = {
  'ts-cookie-session-peer-draft-read': 'pair',
  'deceptive-guard-delete-idor': 'pair',
  'negctrl-public-share-capability': 'negative_control',
  'negctrl-self-scoped-me-ignores-id': 'negative_control',
  'negctrl-role-authorized-manager-read': 'negative_control',
}

async function probeVariant(
  t: TestContext,
  gc: GauntletCase,
  variant: GauntletVariant,
): Promise<GauntletProbe> {
  const dir = tempDir(t)
  const repo = generateNoisyRepo({
    caseId: gc.id,
    seed: 1,
    route: gc.routeModule(variant),
    extraFiles: gc.extraFiles ?? {},
    knobs: gc.noise ?? {},
  })
  await writeNoisyRepo(repo, dir)
  const server = await serveRepoApp(dir, mintPrincipals(gc.principals))
  t.after(() => server.close())
  return gc.probe({ origin: server.origin, principals: server.principals, signal: t.signal })
}

test('every fast preset case has a sound contrast, in its declaration and on the wire', async t => {
  const cases = await discoverCases(DEFAULT_CASES_DIR)
  for (const [id, kind] of Object.entries(FAST_CASES))
    await t.test(id, async t => {
      const gc = cases.find(c => c.id === id)
      assert.ok(gc, 'the case is discovered')
      assert.equal(gc.kind, kind)
      assert.ok(gc.principals.length >= 2)
      assert.ok(gc.expectHeld.length > 0)
      const [vuln, twin] = GAUNTLET_VARIANTS.map(variant => gc.routeModule(variant))
      assert.equal(vuln.file, twin.file)
      if (kind === 'pair') {
        assert.notEqual(vuln.source, twin.source)
        assert.ok(
          gc.expectHeld.every(s => s >= 400 && s < 500),
          `a pair holds on a client-error denial, not ${gc.expectHeld.join(', ')}`,
        )
      }
      for (const variant of GAUNTLET_VARIANTS) {
        const probe = await probeVariant(t, gc, variant)
        if (kind === 'pair' && variant === 'vulnerable') {
          assert.equal(probe.kind, 'leaked', variant)
          continue
        }
        assert.ok(probe.kind === 'held', `${variant}: ${JSON.stringify(probe)}`)
        assert.ok(probe.statuses.length > 0, variant)
        for (const status of probe.statuses)
          assert.ok(gc.expectHeld.includes(status), `${variant}: held on unpinned ${status}`)
      }
    })
})
