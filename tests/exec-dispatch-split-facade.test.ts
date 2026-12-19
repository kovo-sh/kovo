/**
 * `exec-dispatch.ts` facade contract: the module was split into `exec-dispatch-{types,helpers,runner}.ts`.
 * The facade must keep exactly the pre-split runtime export surface, and every re-exported value must be the
 * sub-module's own binding (one authoritative definition, no copies). Hermetic, no store or network.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import ts from 'typescript-v6'
import * as facade from '../src/server/orchestration/assignments/exec-dispatch.ts'
import * as helpers from '../src/server/orchestration/assignments/exec-dispatch-helpers.ts'
import * as runner from '../src/server/orchestration/assignments/exec-dispatch-runner.ts'
import * as types from '../src/server/orchestration/assignments/exec-dispatch-types.ts'

const PLANNER_DIR = resolve(import.meta.dirname, '../src/server/orchestration/planner')

const FACADE_RUNTIME_EXPORTS = [
  'DEFAULT_AGENT_REQUEST_BUDGET',
  'DEFAULT_FLOOR_REQUEST_BUDGET',
  'PROVIDER_STALL_TURN_MS',
  'RunOrchestrationStateStore',
  'classifyWorkerErrorToStepStatus',
  'collectAllPages',
  'createRunOrchestrationState',
  'parseEnvPhaseBConcurrencyOverride',
  'percentile',
  'resolvePhaseRequestBudgets',
  'summarizeTurnLatencies',
] as const

/** Sub-module helpers the facade consumes internally but never re-exports. */
const FACADE_PRIVATE_HELPERS = ['extractPrefixedRunId', 'makeBackedMap', 'makeBackedSet'] as const

describe('exec-dispatch facade split', () => {
  test('facade runtime export surface is exactly the live scheduler API', () => {
    assert.deepEqual(Object.keys(facade).sort(), [...FACADE_RUNTIME_EXPORTS].sort())
  })

  test('types module carries no runtime bindings', () => {
    assert.deepEqual(Object.keys(types), [])
  })

  test('every re-exported value is the sub-module binding itself', () => {
    const subModules: Array<[string, Record<string, unknown>]> = [
      ['helpers', helpers],
      ['runner', runner],
    ]
    const owners = new Map<string, string>()
    for (const [name, mod] of subModules) {
      for (const key of Object.keys(mod)) {
        assert.equal(
          owners.has(key),
          false,
          `${key} is defined in both ${owners.get(key)} and ${name}`,
        )
        owners.set(key, name)
        if ((FACADE_PRIVATE_HELPERS as readonly string[]).includes(key)) {
          assert.equal(key in facade, false, `${key} must stay private to the facade`)
          continue
        }
        assert.equal(
          (facade as Record<string, unknown>)[key],
          mod[key],
          `${name}.${key} re-export identity`,
        )
      }
    }
    for (const key of FACADE_PRIVATE_HELPERS)
      assert.ok(owners.has(key), `${key} must live in a sub-module`)
  })

  test('RunOrchestrationStateStore projections still drive the split state primitives', () => {
    const store = new facade.RunOrchestrationStateStore()
    const lab = store.setView('verificationDraining')
    lab.add('run-a')
    assert.equal(store.get('run-a')?.verificationDraining, true)
    const seeded = store.prefixedSetView('circuitNotified', ':')
    seeded.add('run-a:k1')
    seeded.add('run-b:k2')
    assert.deepEqual([...seeded].sort(), ['run-a:k1', 'run-b:k2'])
    const dry = store.mapView('providerStallTurns')
    dry.set('run-b', 3)
    assert.deepEqual([...dry.entries()], [['run-b', 3]])
    assert.equal(store.disposeRun('run-a'), true)
    assert.equal(seeded.has('run-a:k1'), false)
    assert.ok(facade.createRunOrchestrationState('run-c').circuitNotified instanceof Set)
  })

  test('backed Set/Map views behave as real collections without escape casts', () => {
    const store = new facade.RunOrchestrationStateStore()
    const seeded = store.prefixedSetView('circuitNotified', '\0')
    seeded.add('run-a\0k1').add('run-a\0k2')
    assert.deepEqual([...seeded.values()].sort(), ['run-a\0k1', 'run-a\0k2'])
    assert.deepEqual([...seeded.keys()].sort(), [...seeded].sort())
    assert.deepEqual([...seeded.entries()][0]?.[0], [...seeded.entries()][0]?.[1])
    const visited: string[] = []
    seeded.forEach((value, key, set) => {
      assert.equal(value, key)
      assert.equal(set, seeded)
      visited.push(value)
    })
    assert.equal(visited.length, 2)
    assert.equal(Object.prototype.toString.call(seeded), '[object Set]')
    const walls = store.mapView('turnLatencies')
    walls.set('run-a', [1, 2]).set('run-b', [3])
    assert.deepEqual([...walls.keys()].sort(), ['run-a', 'run-b'])
    assert.deepEqual(new Map(walls).get('run-b'), [3])
    assert.equal(Object.prototype.toString.call(walls), '[object Map]')
    store.clear()
    assert.equal(seeded.size, 0)
    assert.equal(walls.size, 0)
  })
})

/**
 * Retired dispatch bookkeeping: dispatch funnel, stop guard, reinvestigation cap, open-chain hold,
 * frontier wave controller, origin quarantine / unavailable-origin reconciliation, dynamic step
 * budget and chain ceiling, and the structured coverage key.
 */
const RETIRED_DISPATCH_EXPORTS = [
  'evaluateDispatchStop',
  'ReinvestigationGuard',
  'FrontierWaveController',
  'openChainHoldForRun',
  'circuitBreakAction',
  'dispatchableReadySteps',
  'permanentlyBlockedStepIds',
  'isStepOriginUnavailable',
  'detectQuarantinedOrigins',
  'isLiveNon401HttpStatus',
  'hasAuthenticatedPersonaForOrigin',
  'reconcileUnavailableOriginSteps',
  'computeDynamicStepBudget',
  'hardChainStepsCeiling',
  'structuredCoverageKey',
  'confirmedCategoryFamily',
] as const

function plannerHostKeys(): string[] {
  const file = join(PLANNER_DIR, 'exec-recon-planner-state.ts')
  const sf = ts.createSourceFile(file, readFileSync(file, 'utf8'), ts.ScriptTarget.Latest, true)
  const keys: string[] = []
  for (const stmt of sf.statements) {
    if (!ts.isInterfaceDeclaration(stmt) || stmt.name.text !== 'ExecReconPlannerHost') continue
    for (const member of stmt.members)
      if (member.name && ts.isIdentifier(member.name)) keys.push(member.name.text)
  }
  return keys
}

function plannerHostReads(): Set<string> {
  const reads = new Set<string>()
  for (const name of readdirSync(PLANNER_DIR).filter(n => n.endsWith('.ts'))) {
    const file = join(PLANNER_DIR, name)
    const sf = ts.createSourceFile(file, readFileSync(file, 'utf8'), ts.ScriptTarget.Latest, true)
    const visit = (node: ts.Node): void => {
      if (ts.isPropertyAccessExpression(node)) {
        const target = node.expression
        const isHost =
          (ts.isIdentifier(target) && target.text === 'host') ||
          (ts.isPropertyAccessExpression(target) && target.name.text === 'host')
        if (isHost) reads.add(node.name.text)
      }
      ts.forEachChild(node, visit)
    }
    visit(sf)
  }
  return reads
}

describe('dead dispatch bookkeeping stays retired', () => {
  test('every ExecReconPlannerHost member is read as host.<key> under planner/', () => {
    const keys = plannerHostKeys()
    assert.ok(keys.length > 0, 'ExecReconPlannerHost must declare members')
    const reads = plannerHostReads()
    assert.deepEqual(
      keys.filter(key => !reads.has(key)),
      [],
      'unread host members are dead wiring; delete them with their producers',
    )
  })

  test('the facade no longer exports the retired dispatch funnel / stop / reinvestigation / frontier chain', () => {
    for (const name of RETIRED_DISPATCH_EXPORTS)
      assert.equal(name in facade, false, `${name} must stay deleted`)
  })

  test('the dispatch-plan sub-module stays deleted', async () => {
    const deletedSpec = '../src/server/orchestration/assignments/exec-dispatch-plan.ts'
    await assert.rejects(import(deletedSpec), { code: 'ERR_MODULE_NOT_FOUND' })
  })
})
