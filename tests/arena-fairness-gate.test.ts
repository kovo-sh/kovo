import assert from 'node:assert/strict'
import { createServer } from 'node:net'
import { describe, it } from 'node:test'
import {
  countConnRefused,
  isBudgetOrClockStop,
  isConnRefusedError,
  probeTargetLiveness,
  runLivenessGuarded,
  stopReasonFromCounters,
  type LivenessProbe,
} from '../scripts/lib/arena-fairness.ts'
import {
  arenaExitCode,
  buildScoreRows,
  evaluateArenaFairness,
  failedCellResult,
  formatArenaScorecard,
  markTargetDied,
  type ArenaCellOutcome,
} from '../scripts/lib/arena-scoring.ts'

const cell = (
  engineId: string,
  target: string,
  confirmedCount: number,
  extra: Partial<ArenaCellOutcome> = {},
): ArenaCellOutcome => ({
  engineId,
  target,
  confirmedCount,
  nonAuthzConfirmedCount: 0,
  confirmedByOracle: {},
  distinct2xxOps: 2,
  twoXxRate: 0.5,
  turnsUsed: 3,
  spendUsd: 4,
  elapsedSec: 10,
  stopReason: 'usd_budget',
  budgetUsd: 4,
  ...extra,
})

const TWINS = ['app1-twin']
const race = (cells: ArenaCellOutcome[]) => {
  const rows = buildScoreRows(cells, TWINS)
  const fairness = evaluateArenaFairness(cells, TWINS)
  return {
    rows,
    fairness,
    out: formatArenaScorecard(rows, fairness),
    exit: arenaExitCode(rows, fairness),
  }
}

const probes = (...seq: boolean[]) => {
  const queue = [...seq]
  return async (): Promise<LivenessProbe> => {
    const ok = queue.shift() ?? true
    return { ok, status: ok ? 200 : null, connRefused: !ok, error: ok ? null : 'ECONNREFUSED' }
  }
}

describe('ARENA-FAIRNESS-GATE: stop-reason attestation', () => {
  it('reads the engine-level stop from runtime counters (worker stops ignored, budget wins)', () => {
    assert.equal(stopReasonFromCounters({ 'exp.stop.usd_budget': 1, 'llm.calls': 4 }), 'usd_budget')
    assert.equal(stopReasonFromCounters({ 'exp.worker.stop.aborted': 2 }), 'unreported')
    assert.equal(stopReasonFromCounters({ 'exp.stop.run_end': 1 }), 'run_end')
    assert.equal(
      stopReasonFromCounters({ 'exp.stop.run_end': 1, 'llm.budget_exhausted': 1 }),
      'budget_exhausted',
    )
    assert.equal(isBudgetOrClockStop('turn_budget'), true)
    assert.equal(isBudgetOrClockStop('run_end'), false)
    assert.equal(isBudgetOrClockStop('unreported'), false)
  })
})

describe('ARENA-FAIRNESS-GATE: structural invariants', () => {
  it('a clean symmetric budget-exhausted race still crowns WINNER with CONFIRMED/$ and BUDGET_UTIL', () => {
    const { fairness, out, exit } = race([
      cell('alpha', 'app1', 3),
      cell('alpha', 'app1-twin', 0),
      cell('beta', 'app1', 1, { spendUsd: 2 }),
      cell('beta', 'app1-twin', 0, { spendUsd: 2 }),
    ])
    assert.deepEqual(fairness.codes, [])
    assert.match(out, /\| CONFIRMED\/\$ \| BUDGET_UTIL \|/)
    assert.match(out, /\| alpha \| 3 \|.*\| 0\.38 \| 100\.0% \|/)
    assert.match(out, /\| beta \| 1 \|.*\| 0\.25 \| 50\.0% \|/)
    assert.match(out, /fairness: OK/)
    assert.match(out, /WINNER: alpha \(0 twin FP\)/)
    assert.doesNotMatch(out, /INCONCLUSIVE/)
    assert.equal(exit, 0)
  })

  it('PREMATURE_NON_BUDGET_STOP: early non-budget stop with unspent budget and 0 confirmed', () => {
    const { fairness, out, exit } = race([
      cell('alpha', 'app1', 1),
      cell('alpha', 'app1-twin', 0),
      cell('quitter', 'app1', 0, { stopReason: 'run_end', spendUsd: 0.4 }),
      cell('quitter', 'app1-twin', 0),
    ])
    assert.deepEqual(fairness.codes, ['PREMATURE_NON_BUDGET_STOP'])
    assert.deepEqual(fairness.prematureStops, [
      {
        engineId: 'quitter',
        target: 'app1',
        stopReason: 'run_end',
        spendUsd: 0.4,
        budgetUsd: 4,
        confirmedCount: 0,
      },
    ])
    assert.match(
      out,
      /PREMATURE_NON_BUDGET_STOP \{"engine":"quitter","target":"app1","stopReason":"run_end","spendUsd":0\.4,"budgetUsd":4\}/,
    )
    assert.match(out, /INCONCLUSIVE \(FAIRNESS_VIOLATION: PREMATURE_NON_BUDGET_STOP\)/)
    assert.doesNotMatch(out, /WINNER:/)
    assert.equal(exit, 1)
    // A budget-exhausted stop, or an early stop that confirmed something, is not premature.
    assert.deepEqual(
      race([cell('a', 'app1', 1, { stopReason: 'run_end', spendUsd: 1 })]).fairness.codes,
      [],
    )
  })

  it('TARGET_LIVENESS_LOST: a target dying mid-cell is target_died, excluded from scoring (never a 0)', async () => {
    let runs = 0
    const guarded = await runLivenessGuarded({
      target: 'app2',
      url: 'http://127.0.0.1:1',
      healthPath: null,
      restartHook: null,
      run: async () => {
        runs += 1
        return cell('alpha', 'app2', 0, { stopReason: 'run_end', spendUsd: 1 })
      },
      connRefusedOf: c => c.connRefused ?? 0,
      probe: probes(true, false),
    })
    assert.equal(runs, 1)
    assert.equal(guarded.died, true)
    assert.ok('value' in guarded.outcome)
    const died = markTargetDied(guarded.outcome.value)
    assert.equal(died.targetDied, true)
    const { rows, fairness, out, exit } = race([
      cell('alpha', 'app1', 2),
      died,
      cell('alpha', 'app1-twin', 0),
      cell('beta', 'app1', 1),
      cell('beta', 'app2', 1),
      cell('beta', 'app1-twin', 0),
    ])
    const alpha = rows.find(r => r.engineId === 'alpha')!
    assert.equal(alpha.targetDiedCells, 1)
    assert.equal(alpha.prematureStops, 0, 'a target_died cell is never a premature stop')
    assert.deepEqual(fairness.codes, ['TARGET_LIVENESS_LOST', 'COHORT_ASYMMETRY'])
    assert.deepEqual(fairness.livenessLost, [
      { engineId: 'alpha', target: 'app2', reason: 'target_died' },
    ])
    assert.deepEqual(fairness.pairedTargets, ['app1'], 'dead target leaves the paired cohort')
    assert.deepEqual(
      fairness.paired.map(p => [p.engineId, p.confirmed]),
      [
        ['alpha', 2],
        ['beta', 1],
      ],
    )
    assert.match(out, /TARGET_LIVENESS_LOST engine=alpha target=app2 reason=target_died/)
    assert.match(out, /INCONCLUSIVE \(FAIRNESS_VIOLATION: TARGET_LIVENESS_LOST, COHORT_ASYMMETRY\)/)
    assert.equal(exit, 1)
  })

  it('restart hook: a dead target is restarted and the cell retried exactly once', async () => {
    let runs = 0
    const guarded = await runLivenessGuarded({
      target: 'app1',
      url: 'http://127.0.0.1:1',
      healthPath: null,
      restartHook: 'true',
      run: async () => {
        runs += 1
        return runs
      },
      connRefusedOf: () => 0,
      probe: probes(true, false, true, true),
    })
    assert.equal(runs, 2)
    assert.equal(guarded.died, false)
    assert.deepEqual(guarded.outcome, { value: 2 })
    // Down before the cell, no hook: the cell still runs (failure recorded) but is target_died.
    let ran = false
    const down = await runLivenessGuarded({
      target: 'app1',
      url: 'http://127.0.0.1:1',
      healthPath: null,
      restartHook: null,
      run: async () => {
        ran = true
      },
      connRefusedOf: () => 0,
      probe: probes(false),
    })
    assert.equal(ran, true)
    assert.equal(down.died, true)
  })

  it('ECONNREFUSED transport failures are counted and flag TARGET_LIVENESS_LOST', async () => {
    const refusal = Object.assign(new TypeError('fetch failed'), {
      cause: Object.assign(new Error('connect'), { code: 'ECONNREFUSED' }),
    })
    assert.equal(isConnRefusedError(refusal), true)
    assert.equal(isConnRefusedError(new Error('other')), false)
    const counted = countConnRefused({
      send: async () => {
        throw refusal
      },
      factLogCount: () => 0,
    })
    await assert.rejects(counted.broker.send('p', { method: 'GET', url: '/' }))
    assert.equal(counted.count(), 1)
    const { fairness } = race([
      cell('alpha', 'app1', 1, { connRefused: 1 }),
      cell('alpha', 'app1-twin', 0),
    ])
    assert.deepEqual(fairness.codes, ['TARGET_LIVENESS_LOST'])
  })

  it('probeTargetLiveness: health path needs 2xx/3xx; base URL any non-5xx; closed port is dead', async () => {
    const status = (s: number) => async () => ({ status: s })
    const probe = (s: number, healthPath: string | null = '/health') =>
      probeTargetLiveness('http://x.test', { fetchImpl: status(s), healthPath })
    assert.equal((await probe(302)).ok, true)
    assert.equal((await probe(401)).ok, false, 'a configured health check must answer 2xx/3xx')
    assert.equal((await probe(401, null)).ok, true, 'an auth-gated base URL is alive')
    assert.equal((await probe(503, null)).ok, false)
    const srv = createServer()
    await new Promise<void>(r => srv.listen(0, '127.0.0.1', r))
    const { port } = srv.address() as { port: number }
    await new Promise<void>(r => srv.close(() => r()))
    const closed = await probeTargetLiveness(`http://127.0.0.1:${port}`, { healthPath: '/health' })
    assert.equal(closed.ok, false)
    assert.equal(closed.connRefused, true)
  })

  it('COHORT_ASYMMETRY: a missing or failed cell blocks the winner; paired metrics use the intersection', () => {
    const { fairness, out, exit } = race([
      cell('alpha', 'app1', 2),
      cell('alpha', 'app2', 2),
      cell('alpha', 'app1-twin', 0),
      cell('beta', 'app1', 1),
      cell('beta', 'app1-twin', 0),
    ])
    assert.deepEqual(fairness.codes, ['COHORT_ASYMMETRY'])
    assert.deepEqual(fairness.asymmetricEngines, ['beta'])
    assert.deepEqual(fairness.pairedTargets, ['app1'])
    assert.match(out, /alpha: CONFIRMED=2 SPEND_USD=4\.00 CONFIRMED\/\$=0\.50/)
    assert.match(out, /INCONCLUSIVE \(FAIRNESS_VIOLATION: COHORT_ASYMMETRY\)/)
    assert.equal(exit, 1)
    const failedTwin = race([
      cell('alpha', 'app1', 2),
      failedCellResult({ engineId: 'alpha', target: 'app1-twin', budgetUsd: 4 }, 1),
    ])
    assert.deepEqual(failedTwin.fairness.codes, ['COHORT_ASYMMETRY', 'TWIN_CELL_FAILED'])
  })
})
