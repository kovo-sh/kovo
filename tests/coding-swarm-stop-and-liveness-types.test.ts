/**
 * C87 W0-S1: closed coding-swarm run ADTs (`engine/coding-swarm/types.ts`). Every stop reason the engine records is a
 * `SwarmStopReason` literal, the teardown `run_end` trip is never one, and `OriginLivenessState` has exactly two
 * variants (`live` | `lost`). The `@ts-expect-error` pins fail `tsc` if an illegal state ever compiles cleanly.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  ORIGIN_LIVENESS_LOST_STOP_REASON,
  type OriginLivenessLoss,
} from '../src/server/engine/coding-swarm/origin-liveness.ts'
import {
  STOP_REASON_COUNTER_PREFIX,
  stopReasonOf,
  type OperatorBudget,
  type OriginLivenessState,
  type SwarmGateStopReason,
  type SwarmRunScope,
  type SwarmStopReason,
  type WorkerWorkspaceBinding,
} from '../src/server/engine/coding-swarm/types.ts'

function assertNever(x: never): never {
  throw new Error(`unreachable: ${JSON.stringify(x)}`)
}

type StopClass = 'operator_budget' | 'host_stop' | 'failure' | 'body_end'

/** Exhaustive: adding a `SwarmStopReason` variant without classifying it is a `tsc` error. */
function stopClassOf(r: SwarmStopReason): StopClass {
  switch (r) {
    case 'usd_budget':
    case 'deadline':
    case 'turn_budget':
      return 'operator_budget'
    case 'upstream_aborted':
    case 'origin_liveness_lost':
    case 'persona_auth_unhealthy_preflight':
      return 'host_stop'
    case 'worker_failed':
    case 'root_failed':
    case 'engine_error':
      return 'failure'
    case 'floor_complete':
    case 'root_empty_response':
    case 'finished':
      return 'body_end'
    default:
      return assertNever(r)
  }
}

/** Exhaustive over exactly two liveness states (a third variant fails the `default` arm). */
function renderLiveness(s: OriginLivenessState): string {
  switch (s.kind) {
    case 'live':
      return 'live'
    case 'lost':
      return `lost:${s.loss.origin}`
    default:
      return assertNever(s)
  }
}

function budgetDeadlineOf(b: OperatorBudget): number | null {
  switch (b.kind) {
    case 'usd_and_deadline':
      return b.deadlineMs
    case 'usd_only':
      return null
    default:
      return assertNever(b)
  }
}

function workerShellDirOf(w: WorkerWorkspaceBinding): string {
  switch (w.kind) {
    case 'sandbox':
      return w.workspace.scratchDir
    case 'host_scratch':
      return w.scratchDir
    default:
      return assertNever(w)
  }
}

const LOSS: OriginLivenessLoss = {
  origin: 'http://127.0.0.1:1',
  consecutiveOpens: 2,
  status: null,
  reason: 'origin_down',
}

/** Compile-time pins: each `@ts-expect-error` must stay an error or `tsc` fails. */
function compileTimePins(): void {
  // @ts-expect-error -- `run_end` is the teardown trip, never a recorded stop reason.
  const teardown: SwarmStopReason = 'run_end'
  // @ts-expect-error -- unknown stop reasons are not representable.
  const invented: SwarmStopReason = 'max_turns'
  // @ts-expect-error -- `finished` is a body end, never a gate trip.
  const gateFinished: SwarmGateStopReason = 'finished'
  // @ts-expect-error -- there is no third (`suspect`) liveness state.
  const suspect: OriginLivenessState = { kind: 'suspect', loss: LOSS }
  // @ts-expect-error -- a `lost` origin always carries its attested loss.
  const bareLost: OriginLivenessState = { kind: 'lost' }
  // @ts-expect-error -- a deadline-bound budget requires its deadline (no optional `deadlineMs`).
  const noDeadline: OperatorBudget = { kind: 'usd_and_deadline', budgetUsd: 1 }
  // @ts-expect-error -- a usd-only budget carries no deadline.
  const usdOnlyDeadline: OperatorBudget = { kind: 'usd_only', budgetUsd: 1, deadlineMs: 2 }
  // @ts-expect-error -- an ephemeral scratch root has no directory.
  const ephemeralDir: SwarmRunScope['scratch'] = { kind: 'ephemeral', runScratchDir: '/x' }
  // @ts-expect-error -- a host-scratch worker has no sandbox workspace.
  const hostWs: WorkerWorkspaceBinding = { kind: 'host_scratch', workerId: 'w1' }
  void [
    teardown,
    invented,
    gateFinished,
    suspect,
    bareLost,
    noDeadline,
    usdOnlyDeadline,
    ephemeralDir,
    hostWs,
  ]
}

describe('coding-swarm stop + liveness ADTs (C87 W0-S1)', () => {
  it('origin liveness loss stop reason is a SwarmStopReason literal', () => {
    const r: SwarmStopReason = ORIGIN_LIVENESS_LOST_STOP_REASON
    assert.equal(stopClassOf(r), 'host_stop')
  })

  it('classifies every recorded stop reason, and the counter round-trips through stopReasonOf', () => {
    const all: readonly SwarmStopReason[] = [
      'usd_budget',
      'deadline',
      'turn_budget',
      'upstream_aborted',
      'origin_liveness_lost',
      'persona_auth_unhealthy_preflight',
      'worker_failed',
      'root_failed',
      'engine_error',
      'floor_complete',
      'root_empty_response',
      'finished',
    ]
    for (const r of all) {
      assert.ok(stopClassOf(r))
      assert.equal(stopReasonOf({ [`${STOP_REASON_COUNTER_PREFIX}${r}`]: 1 }), r)
    }
  })

  it('origin liveness has exactly the live and lost states', () => {
    assert.equal(renderLiveness({ kind: 'live' }), 'live')
    assert.equal(renderLiveness({ kind: 'lost', loss: LOSS }), 'lost:http://127.0.0.1:1')
  })

  it('operator budget, run scope and worker workspace variants carry only their own fields', () => {
    const scope: SwarmRunScope = {
      runId: 'run-1',
      budget: { kind: 'usd_and_deadline', budgetUsd: 5, deadlineMs: 1_000 },
      scratch: { kind: 'ephemeral' },
    }
    assert.equal(budgetDeadlineOf(scope.budget), 1_000)
    assert.equal(budgetDeadlineOf({ kind: 'usd_only', budgetUsd: 5 }), null)
    assert.equal(workerShellDirOf({ kind: 'host_scratch', workerId: 'w1', scratchDir: '/s' }), '/s')
  })
})
void compileTimePins
