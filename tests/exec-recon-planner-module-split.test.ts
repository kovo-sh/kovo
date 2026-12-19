/**
 * `exec-recon-planner.ts` is a facade over a class chain (state -> phase0 -> facade) plus free-function
 * modules (coordinator chat). These tests pin the public surface (same runtime keys, identical bindings,
 * every public method reachable on an instance) and drive the cross-layer seams once with an in-memory host:
 * the planner holds ONLY Phase-0 `transport_dead` origins (no heuristic 401 / 52x quarantine), and a Phase-0
 * failure surfaces through the lifecycle warning instead of a silent catch.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import * as facade from '../src/server/orchestration/planner/exec-recon-planner.ts'
import * as phase0 from '../src/server/orchestration/planner/exec-recon-planner-phase0.ts'
import * as state from '../src/server/orchestration/planner/exec-recon-planner-state.ts'
import * as safetyPrimitives from '../src/server/safety-primitives.ts'
import type { ExecReconPlannerHost } from '../src/server/orchestration/planner/exec-recon-planner.ts'
import type { Phase0DeadHostRecord } from '../src/server/discovery/providers/phase0/types.ts'
import type { Assignment, Run } from '../src/server/store.ts'

const PUBLIC_METHODS = [
  'clearRunState',
  'needsPhase0BeforeV9',
  'pageAll',
  'prepareRunForV9',
  'runPhase0IfNeeded',
  'startCoordinator',
  'transportDeadOrigins',
] as const

/** Retired heuristic quarantine surface (c87 W1-S3): 401 walls / 52x answers are reachable, never quarantined. */
const RETIRED_QUARANTINE_METHODS = [
  'getQuarantinedOriginRecords',
  'getQuarantinedOriginSet',
  'quarantineOrigins',
  'refreshQuarantinedOriginsFromPhase0',
  'unavailableOriginsForRun',
  // Dead structured step-target binding (c87 W2-S1): no production caller ever registered targets.
  'registerStepTargets',
  'stepMentionedRoutes',
] as const

const TARPIT = 'https://tarpit.example.com'
const REFUSED = 'https://refused.example.com'
const DOWN = 'https://down.example.com'
const WALLED = 'https://walled.example.com'

interface RecordedEvent {
  kind: string
  detail: unknown
}

function makePlanner(storage: Record<string, unknown>, extra: Partial<ExecReconPlannerHost> = {}) {
  const host = {
    storage,
    broker: { isCircuitOpen: () => false },
    active: new Map(),
    coordinator: new Map(),
    ...extra,
  } as unknown as ExecReconPlannerHost
  return { planner: new facade.ExecReconPlanner(host), host }
}

describe('exec-recon-planner facade surface', () => {
  test('exports exactly the pre-split runtime symbols', () => {
    assert.deepEqual(Object.keys(facade).sort(), [
      'ExecReconPlanner',
      'isSensitiveRepoEntry',
      'isSensitiveRepoRelativePath',
      'prioritizePhase0Origins',
      'sortPersonasLowPrivFirst',
    ])
  })

  test('re-exported bindings are the sub-module originals', () => {
    assert.strictEqual(facade.prioritizePhase0Origins, phase0.prioritizePhase0Origins)
    assert.strictEqual(facade.sortPersonasLowPrivFirst, phase0.sortPersonasLowPrivFirst)
    assert.strictEqual(facade.isSensitiveRepoEntry, safetyPrimitives.isSensitiveRepoEntry)
    assert.strictEqual(
      facade.isSensitiveRepoRelativePath,
      safetyPrimitives.isSensitiveRepoRelativePath,
    )
  })

  test('ExecReconPlanner is the most-derived layer and exposes every public method', () => {
    const { planner } = makePlanner({})
    assert.ok(planner instanceof phase0.ExecReconPlannerPhase0)
    assert.ok(planner instanceof state.ExecReconPlannerState)
    assert.strictEqual(
      Object.getPrototypeOf(phase0.ExecReconPlannerPhase0),
      state.ExecReconPlannerState,
    )
    const surface = planner as unknown as Record<string, unknown>
    for (const method of PUBLIC_METHODS) {
      assert.equal(typeof surface[method], 'function', `missing ${method}`)
    }
    for (const method of RETIRED_QUARANTINE_METHODS) {
      assert.equal(surface[method], undefined, `retired ${method} resurfaced`)
    }
  })
})

describe('exec-recon-planner cross-layer seams', () => {
  test('only Phase-0 transport_dead origins are held; 401 / 52x / out-of-scope rows stay live', () => {
    const { planner } = makePlanner({})
    const record = (
      planner as unknown as {
        recordPhase0TransportDead: (
          runId: string,
          dead: readonly Phase0DeadHostRecord[],
          approved: ReadonlySet<string>,
        ) => void
      }
    ).recordPhase0TransportDead.bind(planner)
    const approved = new Set([TARPIT, REFUSED, DOWN, WALLED])
    record(
      'run-t',
      [
        { origin: TARPIT, reason: 'transport_error:TimeoutError', requestsUsed: 3 },
        { origin: REFUSED, reason: 'transport_error:Error', requestsUsed: 3 },
        { origin: DOWN, reason: 'origin_down_http_502', requestsUsed: 3 },
        { origin: WALLED, reason: 'edge_wall_identical_body_http_401', requestsUsed: 3 },
        {
          origin: 'https://out-of-scope.example.com',
          reason: 'transport_error:Error',
          requestsUsed: 3,
        },
      ],
      approved,
    )
    assert.deepEqual(planner.transportDeadOrigins('run-t'), [
      {
        origin: TARPIT,
        source: 'phase0_dead_host',
        cause: 'transport_timeout',
        detail: 'transport_error:TimeoutError',
      },
      {
        origin: REFUSED,
        source: 'phase0_dead_host',
        cause: 'fast_fail',
        detail: 'transport_error:Error',
      },
    ])
    assert.deepEqual(planner.transportDeadOrigins('run-other'), [])
    planner.clearRunState('run-t')
    assert.deepEqual(planner.transportDeadOrigins('run-t'), [])
  })

  test('a Phase-0 failure surfaces as a lifecycle warning; an aborted task rethrows', async () => {
    const events: RecordedEvent[] = []
    const run = {
      id: 'run-p0',
      projectId: 'proj-1',
      phase0CompletedAt: null,
      capabilityTier: 1,
      sourceMode: 'prepared',
      scopeRevision: 1,
      budgetRequests: 0,
    } as unknown as Run
    const storage = {
      run: () => run,
      event: (_runId: string, kind: string, _message: string, detail: unknown) => {
        events.push({ kind, detail })
      },
      project: () => {
        throw new Error('project lookup failed')
      },
    }
    const { planner } = makePlanner(storage, { authorize: () => true })
    const ctx = (controller: AbortController) => ({
      job: { assignment: {} as Assignment, origins: new Set([WALLED]), controller },
      claimed: { id: 'asg-p0' } as Assignment,
      approvedOrigins: new Set([WALLED]),
      approvedAssets: [],
      reposDir: undefined,
      grant: { personas: new Map() } as never,
      secrets: [],
    })
    const live = new AbortController()
    const task = { controller: live, goalRevision: 0, scopeRevision: 1 }
    const outcome = await planner.runPhase0IfNeeded(run, task, ctx(live))
    assert.equal(outcome.freshRun, run)
    const warning = events.find(e => e.kind === 'planner.lifecycle_warning')
    assert.deepEqual(warning?.detail, { hook: 'phase0.recon', error: 'project lookup failed' })

    const aborted = new AbortController()
    aborted.abort()
    await assert.rejects(
      planner.runPhase0IfNeeded(run, { ...task, controller: aborted }, ctx(aborted)),
      /project lookup failed/,
    )
  })

  test('startCoordinator delegates to the coordinator chat module without re-entering a live turn', () => {
    const { planner, host } = makePlanner({})
    const run = { id: 'run-c' } as unknown as Run
    const live = { controller: new AbortController(), goalRevision: 0, scopeRevision: 0 }
    host.coordinator.set(run.id, live)
    planner.startCoordinator(run, [])
    assert.strictEqual(host.coordinator.get(run.id), live)
  })
})
