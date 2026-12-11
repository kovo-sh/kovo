/**
 * `exec-dispatch.ts` facade contract: the module was split into `exec-dispatch-{types,plan,helpers,runner}.ts`.
 * The facade must keep exactly the pre-split runtime export surface, and every re-exported value must be the
 * sub-module's own binding (one authoritative definition, no copies). Hermetic, no store or network.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import ts from 'typescript'
import * as facade from '../src/server/orchestration/assignments/exec-dispatch.ts'
import * as helpers from '../src/server/orchestration/assignments/exec-dispatch-helpers.ts'
import * as plan from '../src/server/orchestration/assignments/exec-dispatch-plan.ts'
import * as runner from '../src/server/orchestration/assignments/exec-dispatch-runner.ts'
import * as types from '../src/server/orchestration/assignments/exec-dispatch-types.ts'

const PLANNER_DIR = resolve(import.meta.dirname, '../src/server/orchestration/planner')

const FACADE_RUNTIME_EXPORTS = [
  'DEFAULT_AGENT_REQUEST_BUDGET',
  'DEFAULT_FLOOR_REQUEST_BUDGET',
  'PROVIDER_STALL_TURN_MS',
  'RunOrchestrationStateStore',
  'circuitBreakAction',
  'classifyWorkerErrorToStepStatus',
  'collectAllPages',
  'computeDynamicStepBudget',
  'confirmedCategoryFamily',
  'createRunOrchestrationState',
  'detectQuarantinedOrigins',
  'dispatchableReadySteps',
  'hardChainStepsCeiling',
  'hasAuthenticatedPersonaForOrigin',
  'isLiveNon401HttpStatus',
  'isStepOriginUnavailable',
  'parseEnvPhaseBConcurrencyOverride',
  'percentile',
  'permanentlyBlockedStepIds',
  'reconcileUnavailableOriginSteps',
  'resolvePhaseRequestBudgets',
  'structuredCoverageKey',
  'summarizeTurnLatencies',
] as const

/** Sub-module helpers the facade consumes internally but never re-exports. */
const FACADE_PRIVATE_HELPERS = ['extractPrefixedRunId', 'makeBackedMap', 'makeBackedSet'] as const

describe('exec-dispatch facade split', () => {
  test('facade runtime export surface is unchanged', () => {
    assert.deepEqual(Object.keys(facade).sort(), [...FACADE_RUNTIME_EXPORTS].sort())
  })

  test('types module carries no runtime bindings', () => {
    assert.deepEqual(Object.keys(types), [])
  })

  test('every re-exported value is the sub-module binding itself', () => {
    const subModules: Array<[string, Record<string, unknown>]> = [
      ['plan', plan],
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

  test('persona origin allowlist: malformed schemed entries never grant, exact origins do', () => {
    const personas = [
      { handle: 'p', originAllowlist: ['https://', 'https://app.example.test:8443'] },
    ]
    assert.equal(
      facade.hasAuthenticatedPersonaForOrigin('https://app.example.test:8443', personas),
      true,
    )
    assert.equal(
      facade.hasAuthenticatedPersonaForOrigin('https://app.example.test', personas),
      false,
    )
    assert.equal(
      facade.hasAuthenticatedPersonaForOrigin('https://other.example.test', [
        { originAllowlist: ['https://'] },
      ]),
      false,
    )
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
})

/** Retired dispatch bookkeeping (dispatch funnel, stop guard, reinvestigation cap, open-chain hold, frontier wave controller). */
const RETIRED_DISPATCH_EXPORTS = [
  'evaluateDispatchStop',
  'ReinvestigationGuard',
  'FrontierWaveController',
  'openChainHoldForRun',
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
})
