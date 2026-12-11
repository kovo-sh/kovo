/**
 * Dispatchable-step and circuit-breaker contracts, without network or Docker.
 *
 * Pins the dependency-sanitisation contract: a planner-emitted parent id that does not exist can
 * never be satisfied, so it must not strand a step as permanently `pending`.
 *
 * All fixtures are synthetic: no benchmark/app/route/seed literals.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  circuitBreakAction,
  dispatchableReadySteps,
  permanentlyBlockedStepIds,
} from '../src/server/execution.ts'

interface FakeStep {
  id: string
  seq: number
  status: 'pending' | 'ready' | 'running' | 'complete' | 'canceled' | 'tainted' | 'blocked'
  priority: number
  title: string
  category: string
  hypothesis: string
  skills: string[]
  dependsOnFactIds: string[]
  dependsOnStepIds: string[]
  sourceOrigins: string[]
  trialGroupId?: string | null
  trialIndex?: number
}

const origin = 'https://app.example.invalid'

function planStep(index: number, overrides: Partial<FakeStep> = {}): FakeStep {
  return {
    id: `step-${index}`,
    seq: index,
    status: 'ready',
    priority: 96,
    title: `Investigate class ${index} on the object API`,
    category: 'broken-access-control',
    hypothesis: 'Probe the named route for a cross-persona differential.',
    skills: [],
    dependsOnFactIds: [],
    dependsOnStepIds: [],
    sourceOrigins: [origin],
    trialGroupId: null,
    trialIndex: 0,
    ...overrides,
  }
}

// ============================================================================
// 2. Dependency sanitisation — unknown ids cannot strand a plan
// ============================================================================

test('a pending step citing an unknown parent fact is permanently blocked, not dispatchable', () => {
  const steps = [
    planStep(1, { status: 'pending', dependsOnFactIds: ['fact-known'] }),
    planStep(2, { status: 'pending', dependsOnFactIds: ['fact-missing'] }),
    planStep(3, { status: 'pending', dependsOnStepIds: ['step-missing'] }),
    planStep(4, { status: 'pending', dependsOnStepIds: ['step-5'] }),
    planStep(5, { status: 'complete' }),
    planStep(6, { status: 'pending', dependsOnStepIds: ['step-7'] }),
    planStep(7, { status: 'canceled' }),
  ] as FakeStep[]
  const knownFacts = new Set(['fact-known'])
  assert.deepEqual(permanentlyBlockedStepIds(steps, knownFacts).sort(), ['step-2', 'step-3', 'step-6'])
  const ready = dispatchableReadySteps(steps, knownFacts).map(step => step.id).sort()
  assert.deepEqual(ready, ['step-1', 'step-4'], 'only steps with satisfiable dependencies stay dispatchable')
})

test('a step becomes permanently blocked after its parent is canceled', () => {
  const steps = [
    planStep(1, { status: 'canceled' }),
    planStep(2, { status: 'pending', dependsOnStepIds: ['step-1'] }),
  ] as FakeStep[]
  assert.deepEqual(permanentlyBlockedStepIds(steps), ['step-2'])
  assert.deepEqual(dispatchableReadySteps(steps), [])
})

test('all-ready queue has no dependency loss', () => {
  const steps = [planStep(1), planStep(2), planStep(3)]
  assert.deepEqual(permanentlyBlockedStepIds(steps, new Set()), [])
  assert.equal(dispatchableReadySteps(steps, new Set()).length, 3)
})

// ============================================================================
// 3. Circuit-breaker policy
// ============================================================================

test('route-scoped 5xx cooldown never blocks dispatch or pauses the run', () => {
  assert.equal(circuitBreakAction({
    originWide: false, approvedOrigins: ['a', 'b'], trippedOrigin: 'a',
  }), 'continue')
})

test('origin-wide trip with one approved origin pauses the run (safety invariant kept)', () => {
  assert.equal(circuitBreakAction({
    originWide: true, approvedOrigins: [origin], trippedOrigin: origin,
  }), 'pause_run')
})

test('origin-wide trip with healthy sibling origins blocks only the tripped origin', () => {
  assert.equal(circuitBreakAction({
    originWide: true, approvedOrigins: ['a', 'b'], trippedOrigin: 'a', isOpen: origin => origin === 'b',
  }), 'pause_run', 'both origins open -> pause')
  assert.equal(circuitBreakAction({
    originWide: true, approvedOrigins: ['a', 'b'], trippedOrigin: 'a', isOpen: () => false,
  }), 'block_origin', 'healthy sibling -> isolate, keep running')
})
