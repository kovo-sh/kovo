/**
 * The recall contracts on the virtual clock: 64 seeds over every fault app and the forking records lab. No clean twin
 * confirms or trips a contract, the vulnerable twin confirms, and a repeat in another process is byte-identical. Then
 * each of six guards is taken out in memory, and exactly its contract trips.
 *
 * @recall-contracts-lane virtual
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { LedgerFaultSpec } from '../scenarios/fault-injection-hook.ts'
import { type CellOutcome, LANES, SWARM } from './recall-contracts.ts'
import { runCells } from './recall-contracts-cli.ts'
import { SEAM_CELLS } from './recall-contracts-seams.ts'
import type { TwinMode } from './sim-loopback-edge.ts'
import { faultTripsOf } from './sim-scan.ts'

const SEEDS = Array.from({ length: 64 }, (_, i) => i + 1)
const SCANS = LANES.virtual.filter(scenario => !SEAM_CELLS.has(scenario))
const HALVES = [SEEDS.slice(0, 32), SEEDS.slice(32)]

const allHeld = (cells: readonly CellOutcome[]): void =>
  assert.deepEqual(
    cells.filter(c => c.failure !== null),
    [],
  )

describe('recall contracts, virtual clock', { concurrency: true }, () => {
  for (const [nth, scenario] of SCANS.entries())
    test(`${scenario}: 64 clean-twin seeds, and a byte-identical repeat`, async t => {
      // Every seed is repeated on one scenario, both builds.
      const seeds = SEEDS.filter(seed => seed % SCANS.length === nth)
      const [first, second, both, again] = await Promise.all([
        ...HALVES.map(half => runCells(t, { scenario, twins: ['hardened'], seeds: half })),
        runCells(t, { scenario, twins: ['vulnerable', 'hardened'], seeds }),
        runCells(t, { scenario, twins: ['vulnerable'], seeds }),
      ])
      const clean = [...first!, ...second!]
      for (const cells of [clean, both!, again!]) allHeld(cells)
      const repeated = [...clean.filter(c => seeds.includes(c.seed)), ...again!]
      const at = (c: CellOutcome): string => `${c.twin} ${c.seed}`
      const byCell = (cells: readonly CellOutcome[]) =>
        cells.toSorted((a, b) => at(a).localeCompare(at(b)))
      assert.deepEqual(byCell(repeated), byCell(both!))
      assert.ok(both!.every(c => c.trace !== null))
      assert.equal(new Set(clean.map(c => c.trace)).size, SEEDS.length, 'every seed is a schedule')
      if (scenario === SWARM)
        assert.ok(
          [...clean, ...both!].every(c => c.checkouts > 0),
          'the pool served every scan',
        )
    })
})

interface Mutant {
  /** The contract that must trip, and nothing else. */
  readonly contract: string
  readonly scenario: string
  readonly twin: TwinMode
  readonly fault: Omit<LedgerFaultSpec, 'id'>
}

const MUTANTS: Readonly<Record<string, Mutant>> = {
  'a stored PRG form loses the name of its credential pair': {
    contract: 'verify.kis.live_replay_parity',
    ...{ scenario: 'prg-kis-replay', twin: 'vulnerable' },
    fault: {
      file: 'src/server/verify/replay/kis-param-pair-seal.ts',
      find: 'const pair = sealedPair(segment, shield)',
      replace: 'const pair: string | null = null',
    },
  },
  'a stopped worker keeps its lead': {
    contract: 'engine.board.lead_claim_conservation',
    ...{ scenario: SWARM, twin: 'hardened' },
    fault: {
      file: 'src/server/engine/coding-swarm/board-lead-lifecycle.ts',
      find: 'this.releaseWorkerClaims(e.workerId, e.seq)',
      replace: "this.releaseWorkerClaims('nobody', e.seq)",
    },
  },
  'a rewritten prompt head is sent as it is': {
    contract: 'engine.kv.frozen_head_sent',
    ...{ scenario: 'kv-head-drift', twin: 'hardened' },
    fault: {
      file: 'src/server/engine/live-turn-kv-prefix.ts',
      find: 'if (headHash !== state.hash) {',
      replace: 'if (false) {',
    },
  },
  'a fork is served at the live origin': {
    contract: 'verify.prove_fork.dial_isolated',
    ...{ scenario: SWARM, twin: 'hardened' },
    fault: {
      file: 'tests/sim/sim-engine-exec.ts',
      find: 'const origin = target.openFork(forkId, s0)',
      replace: 'target.openFork(forkId, s0); const { origin } = target',
    },
  },
  'a settled database-less stack is surveyed again': {
    contract: 'runtime.lab_fork.standing_refusal_non_retry',
    ...{ scenario: 'attach-no-lab-db', twin: 'hardened' },
    fault: {
      file: 'src/server/runtime/lab/lab-fork-adapter-attach.ts',
      find: 'if (stack !== null && this.#databaseless.get(runId) === stack) return noForkableDatabase(stack)',
      replace: '',
    },
  },
  'finish_scan is accepted over running workers': {
    contract: 'engine.swarm.finish_scan_drain_conservation',
    ...{ scenario: SWARM, twin: 'hardened' },
    fault: {
      file: 'src/server/engine/coding-swarm/root-orchestration.ts',
      find: 'const inFlight = spent ? null : this.childrenInFlight()',
      replace: 'const inFlight = null as ChildrenInFlight | null',
    },
  },
}

describe('each guard taken out trips its own contract', { concurrency: true }, () => {
  for (const [name, { contract, scenario, twin, fault }] of Object.entries(MUTANTS))
    test(`${name}: ${contract}`, async t => {
      const cell = { scenario, twins: [twin], seeds: [1] }
      const [intact, broken] = await Promise.all([
        runCells(t, cell),
        runCells(t, { ...cell, fault: { id: contract, ...fault } }),
      ])
      allHeld(intact)
      assert.deepEqual(faultTripsOf(broken[0]!.trips), [contract], broken[0]!.failure ?? 'held')
      assert.notEqual(broken[0]!.failure, null)
    })
})
