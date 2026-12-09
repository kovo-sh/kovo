/**
 * `exec-recon-planner.ts` is a facade over a class chain (state -> quarantine -> phase0 -> facade)
 * plus free-function modules (coordinator chat). These tests pin the
 * backward-compatible public surface (same runtime keys, identical bindings, every pre-split method
 * reachable on an instance) and drive the cross-layer seams once with an in-memory host.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import * as facade from '../src/server/orchestration/planner/exec-recon-planner.ts'
import * as phase0 from '../src/server/orchestration/planner/exec-recon-planner-phase0.ts'
import * as quarantine from '../src/server/orchestration/planner/exec-recon-planner-quarantine.ts'
import * as state from '../src/server/orchestration/planner/exec-recon-planner-state.ts'
import * as safetyPrimitives from '../src/server/safety-primitives.ts'
import type { ExecReconPlannerHost } from '../src/server/orchestration/planner/exec-recon-planner.ts'
import type { QuarantinedOriginRecord } from '../src/server/orchestration/assignments/exec-dispatch.ts'
import type { Run } from '../src/server/store.ts'

const PRE_SPLIT_PUBLIC_METHODS = [
  'clearRunState',
  'frontierControllerFor',
  'getQuarantinedOriginRecords',
  'getQuarantinedOriginSet',
  'needsPhase0BeforeV9',
  'pageAll',
  'prepareRunForV9',
  'quarantineOrigins',
  'refreshQuarantinedOriginsFromPhase0',
  'registerStepTargets',
  'runPhase0IfNeeded',
  'startCoordinator',
  'stepMentionedRoutes',
  'unavailableOriginsForRun',
] as const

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
    approvedOriginsSet: () => new Set<string>(),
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
      'normalizeConfirmedRouteTemplate',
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

  test('ExecReconPlanner is the most-derived layer and exposes every pre-split public method', () => {
    const { planner } = makePlanner({})
    assert.ok(planner instanceof phase0.ExecReconPlannerPhase0)
    assert.ok(planner instanceof quarantine.ExecReconPlannerQuarantine)
    assert.ok(planner instanceof state.ExecReconPlannerState)
    const surface = planner as unknown as Record<string, unknown>
    for (const method of PRE_SPLIT_PUBLIC_METHODS) {
      assert.equal(typeof surface[method], 'function', `missing ${method}`)
    }
  })
})

describe('exec-recon-planner cross-layer seams', () => {
  test('step targets registered on the facade live in root state and are evicted by clearRunState', () => {
    const { planner } = makePlanner({})
    planner.registerStepTargets('run-1', 'step-1', [
      {
        origin: 'https://app.example.com',
        method: 'get',
        route: 'GET /api/users/123',
        vulnClass: 'idor',
      },
    ])
    const step = { id: 'step-1', title: 'Check access', hypothesis: 'no route in prose' }
    assert.deepEqual(planner.stepMentionedRoutes(step), ['/api/users/:id'])
    planner.clearRunState('run-1')
    assert.deepEqual(planner.stepMentionedRoutes(step), [])
  })

  test('quarantine layer dedupes per run and routes failures through the facade lifecycle warning', () => {
    const events: RecordedEvent[] = []
    const storage = {
      event: (_runId: string, kind: string, _message: string, detail: unknown) => {
        events.push({ kind, detail })
      },
      upsertCoverageEntry: () => {
        throw new Error('coverage write failed')
      },
      listChainSteps: () => [],
    }
    const { planner } = makePlanner(storage)
    const run = { id: 'run-q', goalRevision: 1 } as unknown as Run
    const record: QuarantinedOriginRecord = {
      origin: 'https://down.example.com',
      reason: 'unreachable',
      detail: 'no response',
      source: 'phase0_dead_host',
    }
    assert.equal(planner.quarantineOrigins(run, [record]).length, 1)
    assert.deepEqual(planner.quarantineOrigins(run, [record]), [])
    const kinds = events.map(e => e.kind)
    assert.deepEqual(kinds, ['planner.lifecycle_warning', 'planner.origin_quarantined'])
    assert.equal(
      (events[0]!.detail as { hook: string }).hook,
      'quarantineOrigins.upsertCoverageEntry',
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
