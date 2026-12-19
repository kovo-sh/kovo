import assert from 'node:assert/strict'
import { createServer as createHttpServer } from 'node:http'
import { createServer } from 'node:net'
import { describe, it } from 'node:test'
import {
  countConnRefused,
  isBudgetOrClockStop,
  isConnRefusedError,
  probeTargetLiveness,
  runLivenessGuarded,
  settleGuardedCell,
  stopReasonFromCounters,
  UNREPORTED_STOP_REASON,
  type LivenessProbe,
} from '../scripts/lib/arena-fairness.ts'
import { UNKNOWN_TERMINATION_REASON } from '../src/server/engine/coding-swarm/types.ts'
import {
  arenaExitCode,
  buildScoreRows,
  evaluateArenaFairness,
  failedCellResult,
  formatArenaScorecard,
  markTargetDied,
  type ArenaCellOutcome,
} from '../scripts/lib/arena-scoring.ts'

const TWINS = ['app1-twin']
const cell = (
  engineId: string,
  target: string,
  confirmedCount: number,
  extra: Partial<ArenaCellOutcome> = {},
): ArenaCellOutcome => ({
  engineId,
  target,
  role: TWINS.includes(target) ? 'twin' : 'app',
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

const race = (cells: ArenaCellOutcome[]) => {
  const rows = buildScoreRows(cells)
  const fairness = evaluateArenaFairness(cells)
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
  it('reads the authoritative coding_swarm.stop.<reason> counter (subordinate stops ignored)', () => {
    assert.equal(
      stopReasonFromCounters({ 'coding_swarm.stop.usd_budget': 1, 'llm.calls': 4 }),
      'usd_budget',
    )
    assert.equal(stopReasonFromCounters({ 'coding_swarm.worker.stop.aborted': 2 }), 'unreported')
    assert.equal(stopReasonFromCounters({ 'root.stop.deadline': 1 }), 'unreported')
    assert.equal(stopReasonFromCounters({ 'coding_swarm.stop.run_end': 1 }), 'run_end')
    assert.equal(
      stopReasonFromCounters({ 'root.stop.run_end': 1, 'llm.budget_exhausted': 1 }),
      'budget_exhausted',
    )
    assert.equal(
      stopReasonFromCounters({ 'coding_swarm.stop.run_end': 1, 'llm.budget_exhausted': 1 }),
      'run_end',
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
      /PREMATURE_NON_BUDGET_STOP \{"engine":"quitter","target":"app1","stopReason":"run_end","spendUsd":0\.4,"budgetUsd":4,"confirmedCount":0,"coverageSummary":"absent"\}/,
    )
    assert.match(out, /INCONCLUSIVE \(FAIRNESS_VIOLATION: PREMATURE_NON_BUDGET_STOP\)/)
    assert.doesNotMatch(out, /WINNER:/)
    assert.equal(exit, 1)
    // Without a host coverage summary, an early stop that confirmed something is STILL premature (no escape hatch).
    assert.deepEqual(
      race([cell('a', 'app1', 1, { stopReason: 'run_end', spendUsd: 1 })]).fairness.codes,
      ['PREMATURE_NON_BUDGET_STOP'],
    )
  })

  it('an unattested termination (unknown_termination / unreported) trips PREMATURE_NON_BUDGET_STOP', () => {
    for (const stopReason of [UNKNOWN_TERMINATION_REASON, UNREPORTED_STOP_REASON]) {
      const { fairness, out } = race([cell('a', 'app1', 2, { stopReason, spendUsd: 1 })])
      assert.deepEqual(fairness.codes, ['PREMATURE_NON_BUDGET_STOP'], stopReason)
      assert.match(out, /INCONCLUSIVE \(FAIRNESS_VIOLATION: PREMATURE_NON_BUDGET_STOP\)/)
    }
  })

  it('keeps a signal-stopped cell out of premature-stop and non-AuthZ accounting', () => {
    const interrupted = cell('alpha', 'app2', 0, {
      stopReason: 'signal',
      partialResult: true,
      spendUsd: 0.4,
    })
    const alone = race([interrupted])
    assert.deepEqual(alone.fairness.codes, [])
    assert.equal(alone.rows[0]!.prematureStops, 0)
    assert.equal(alone.rows[0]!.interruptedCells, 1)
    assert.equal(alone.rows[0]!.nonAuthz, null)
    assert.deepEqual(alone.fairness.pairedTargets, [])
    assert.doesNotMatch(alone.out, /PREMATURE_NON_BUDGET_STOP|WINNER:/)
    assert.match(alone.out, /\| alpha \| 0 \| — \|/)
    assert.match(alone.out, /INCONCLUSIVE \(RACE_INTERRUPTED\)/)
    assert.equal(alone.exit, 1)

    const mixed = race([
      cell('alpha', 'app1', 3, { nonAuthzConfirmedCount: 2 }),
      {
        ...interrupted,
        confirmedCount: 1,
        nonAuthzConfirmedCount: 5,
        coverageSummary: { mode: 'white_box', tier0Total: 2, tier0Open: 1, openAtStop: 1 },
      },
      cell('alpha', 'app3', 1, {
        stopReason: 'wall_clock',
        partialResult: true,
        nonAuthzConfirmedCount: 5,
      }),
    ])
    assert.deepEqual(mixed.fairness.codes, [])
    assert.equal(mixed.rows[0]!.confirmed, 5)
    assert.equal(mixed.rows[0]!.nonAuthz, 2)
    assert.deepEqual(mixed.fairness.pairedTargets, ['app1', 'app3'])
  })

  it('TARGET_LIVENESS_LOST: a target dying mid-cell is target_died, excluded from scoring (never a 0)', async () => {
    let runs = 0
    const guarded = await runLivenessGuarded({
      url: 'http://127.0.0.1:1',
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

  it('a target down before the cell still runs it once (failure recorded) but is target_died', async () => {
    let runs = 0
    const down = await runLivenessGuarded({
      url: 'http://127.0.0.1:1',
      run: async () => {
        runs += 1
      },
      connRefusedOf: () => 0,
      probe: probes(false),
    })
    assert.equal(runs, 1, 'never retried: there is no in-race restart')
    assert.equal(down.died, true)
    assert.ok(down.notes.some(n => /TARGET_LIVENESS_LOST pre=down/.test(n)))
  })

  it('a dying target never erases a clean-twin FP: a confirming twin is never re-marked target_died', async () => {
    const guarded = await runLivenessGuarded({
      url: 'http://127.0.0.1:1',
      run: async () => cell('alpha', 'app1-twin', 1, { spendUsd: 2, turnsUsed: 4 }),
      connRefusedOf: (c: ArenaCellOutcome) => c.connRefused ?? 0,
      probe: probes(true, false),
    })
    assert.equal(guarded.died, true)
    const twinCell = settleGuardedCell({
      guarded,
      toCell: o => ('value' in o ? o.value : failedCellResult(cell('alpha', 'app1-twin', 0), 0)),
      markDied: markTargetDied,
    })
    assert.equal(twinCell.targetDied, undefined)
    assert.equal(twinCell.confirmedCount, 1)
    const { rows, out, exit } = race([cell('alpha', 'app1', 2), twinCell])
    assert.equal(rows[0]!.twinFp, 1)
    assert.match(out, /1 VETO/)
    assert.match(out, /veto \(clean-twin FP > 0\): alpha/)
    assert.doesNotMatch(out, /WINNER: alpha/)
    assert.equal(exit, 1)
    // An app cell whose target died is excluded from scoring (target_died), never read as 0 confirmed.
    const app = settleGuardedCell({
      guarded: await runLivenessGuarded({
        url: 'http://127.0.0.1:1',
        run: async () => cell('alpha', 'app1', 3, { spendUsd: 1 }),
        connRefusedOf: (c: ArenaCellOutcome) => c.connRefused ?? 0,
        probe: probes(true, false),
      }),
      toCell: o => ('value' in o ? o.value : failedCellResult(cell('alpha', 'app1', 0), 0)),
      markDied: markTargetDied,
    })
    assert.deepEqual([app.confirmedCount, app.spendUsd, app.targetDied], [3, 1, true])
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

  it('probeTargetLiveness: the base URL is alive on any non-5xx; closed port is dead', async () => {
    const status = (s: number) => async () => ({ status: s })
    const probe = (s: number) => probeTargetLiveness('http://x.test', { fetchImpl: status(s) })
    assert.equal((await probe(302)).ok, true)
    assert.equal((await probe(401)).ok, true, 'an auth-gated base URL is alive')
    assert.equal((await probe(503)).ok, false)
    const srv = createServer()
    await new Promise<void>(r => srv.listen(0, '127.0.0.1', r))
    const { port } = srv.address() as { port: number }
    await new Promise<void>(r => srv.close(() => r()))
    const closed = await probeTargetLiveness(`http://127.0.0.1:${port}`)
    assert.equal(closed.ok, false)
    assert.equal(closed.connRefused, true)
  })

  it('probeTargetLiveness: one transport reset retries on a fresh socket; a target resetting every attempt is dead', async () => {
    const resetting = async (resets: number) => {
      let seen = 0
      const srv = createHttpServer((req, res) => {
        if (seen++ < resets) return void req.socket.destroy()
        res.end('ok')
      })
      await new Promise<void>(r => srv.listen(0, '127.0.0.1', r))
      const { port } = srv.address() as { port: number }
      try {
        return { probe: await probeTargetLiveness(`http://127.0.0.1:${port}`), seen }
      } finally {
        srv.closeAllConnections()
        await new Promise<void>(r => srv.close(() => r()))
      }
    }
    const once = await resetting(1)
    assert.deepEqual(once.probe, { ok: true, status: 200, connRefused: false, error: null })
    const always = await resetting(Number.POSITIVE_INFINITY)
    assert.equal(always.probe.ok, false, 'a target that resets every probe is not alive')
    assert.equal(always.probe.connRefused, false)
    assert.equal(always.seen, 2, 'exactly one retry, never a retry loop')
    assert.match(
      always.probe.error ?? '',
      /^TypeError:\S+$/,
      'the note carries the transport cause code',
    )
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
      failedCellResult({ engineId: 'alpha', target: 'app1-twin', role: 'twin', budgetUsd: 4 }, 1),
    ])
    assert.deepEqual(failedTwin.fairness.codes, ['COHORT_ASYMMETRY', 'TWIN_CELL_FAILED'])
  })
})
