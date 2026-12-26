/**
 * The recall contracts on the virtual clock. Their 64 seeds run in the `recall-contracts-virtual-shard-<k>.test.ts`
 * files, pinned complete here. Then each of six guards is taken out in memory, and exactly its contract trips.
 *
 * @recall-contracts-lane virtual
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { LedgerFaultSpec } from '../scenarios/fault-injection-hook.ts'
import { runCell, SWARM } from './recall-contracts.ts'
import { runCells } from './recall-contracts-cli.ts'
import { assertLaneCovered } from './recall-contracts-shards.ts'
import type { TwinMode } from './sim-loopback-edge.ts'
import { faultTripsOf } from './sim-scan.ts'

test('the shard files own every virtual seed', () => assertLaneCovered('virtual'))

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
      find: 'this.releaseWorkerClaims(e.workerId, e.seq, e.cause)',
      replace: "this.releaseWorkerClaims('nobody', e.seq, e.cause)",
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

describe('each guard taken out trips its own contract', () => {
  for (const [name, { contract, scenario, twin, fault }] of Object.entries(MUTANTS))
    test(`${name}: ${contract}`, async t => {
      const intact = await runCell('virtual', { scenario, twin, seed: 1 })
      assert.equal(intact.failure, null)
      const planted = { id: contract, ...fault }
      const [broken] = await runCells(t, { scenario, twins: [twin], seeds: [1], fault: planted })
      assert.deepEqual(faultTripsOf(broken!.trips), [contract], broken!.failure ?? 'held')
      assert.notEqual(broken!.failure, null)
    })
})
