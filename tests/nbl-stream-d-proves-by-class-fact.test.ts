/**
 * The Root reads how many proves the run spent per oracle class on every turn, in its open work: the `proves_run` footer
 * segment drops out of a turn that proved nothing. One tally feeds both, and the line holds no tool call.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  renderProvesByClass,
  type OracleClassSplit,
} from '../src/server/engine/coding-swarm/root-finish-telemetry.ts'
import {
  RootOrchestrator,
  type RootOrchestrationHost,
} from '../src/server/engine/coding-swarm/root-orchestration.ts'
import {
  FRESH_ROLE_PROGRESS,
  roleProgressFacts,
} from '../src/server/engine/coding-swarm/root-session.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import { moneyLeft } from './helpers/main-part-money.ts'
import { emptySurfaceHost } from './helpers/root-surface-host.ts'

/** A real Root whose host holds `proves`, and the texts of its next turns. */
function rootOver(proves: { now: OracleClassSplit }) {
  const none = { policySealed: 0, notApplicable: 0, noRound: 0, hostUnarmed: 0 }
  const host: RootOrchestrationHost = {
    launch: () => assert.fail('no spawn expected'),
    isRunning: () => false,
    stopWorker: () => 'not_running',
    activeChildren: () => 0,
    uncollectedReports: () => 0,
    provesRun: () => proves.now,
    confirmed: () => ({ authz: 0, nonAuthz: 0 }),
    unresolvedTransportErrorProves: () => 0,
    repeatedRejectClasses: () => [],
    proveRejects: () => ({ split: { ...none, kernelOpen: 0, transient: 0 } }),
    forbiddenShare: () => ({ forbidden: 0, sends: 0 }),
    authenticatedPersonaSends: () => [],
    personaExchanges: () => [],
    ...emptySurfaceHost(),
    spendUsd: () => 1,
    mainPartMoney: () => moneyLeft(10, 1),
    elapsedSec: () => 60,
    counter: () => {},
  }
  const orchestrator = new RootOrchestrator({
    cfg: { budgetUsd: 10, deadlineMs: 600_000, concurrencyTopology: { explicitOverride: 2 } },
    ...{ board: new SwarmBoard(), host, rootId: 'root', leadPacket: () => null, now: () => 0 },
    hostMemory: () => ({ memAvailableBytes: 64 * 1024 ** 3, standbyReserveBytes: 0 }),
  })
  const role = { kind: 'root', brief: '', orchestrator } as const
  let shown = FRESH_ROLE_PROGRESS
  return {
    /** The turn's footer, and every line under it. */
    turn(): readonly string[] {
      const { text, state } = roleProgressFacts(role, () => {}, shown, null)
      shown = state
      return text.split('\n')
    },
    finish: () =>
      orchestrator.dispatch({
        id: 'f',
        type: 'function',
        function: {
          name: 'finish_scan',
          arguments: JSON.stringify({ disposition: 'inconclusive', summary: 'done' }),
        },
      }),
  }
}

describe('proves by class in the open work of the Root', () => {
  it('spells both counts, zeros included', () => {
    const cases: readonly (readonly [OracleClassSplit, string])[] = [
      [{ authz: 0, nonAuthz: 0 }, 'proves by class: authz=0, non_authz=0'],
      [{ authz: 4, nonAuthz: 0 }, 'proves by class: authz=4, non_authz=0'],
      [{ authz: 3, nonAuthz: 2 }, 'proves by class: authz=3, non_authz=2'],
    ]
    for (const [split, line] of cases) assert.equal(renderProvesByClass(split), line)
  })

  it('follows the host tally, and stands on a turn that changed nothing', () => {
    const proves = { now: { authz: 0, nonAuthz: 0 } }
    const root = rootOver(proves)
    const tallies = [
      { authz: 0, nonAuthz: 0 },
      { authz: 4, nonAuthz: 0 },
      { authz: 4, nonAuthz: 1 },
    ]
    for (const now of tallies) {
      proves.now = now
      const line = `[host facts] proves by class: authz=${now.authz}, non_authz=${now.nonAuthz}`
      const [changed, ...under] = root.turn()
      assert.match(changed!, / proves_run=/)
      assert.deepEqual(under, [line])
      const [unchanged, ...again] = root.turn()
      assert.doesNotMatch(unchanged!, /proves_run=/, 'the footer states it once')
      assert.deepEqual(again, [line])
    }
  })

  it('never holds finish_scan, whatever the counts', async () => {
    for (const now of [
      { authz: 0, nonAuthz: 0 },
      { authz: 40, nonAuthz: 0 },
      { authz: 3, nonAuthz: 2 },
    ]) {
      const root = rootOver({ now })
      root.turn()
      assert.deepEqual(await root.finish(), {
        kind: 'finished',
        disposition: 'inconclusive',
        summary: 'done',
      })
    }
  })
})
