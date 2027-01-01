/**
 * The modules behind `loop-timeline-reader.ts`, called directly: `scripts/mutate-fp-guards.mts` maps tests to a module by
 * direct import. The `loop-slice*` suites cover the same rules through `LoopReader` on recorded runs.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { CallDetail } from '../src/server/observability/loop-call-facts.ts'
import type { LoopSpan } from '../src/server/observability/loop-span.ts'
import {
  append,
  callOf,
  confirmedIn,
  cutOffOf,
  factsOf,
  jobOf,
  leadEventsOf,
  leadsMovedAt,
  refOf,
  resultOf,
  rootFirst,
  savedCall,
  unstopped,
  type ReadStep,
  type StoredStep,
} from '../src/server/observability/loop-step-facts.ts'
import type { LoopStepRow, SavedTurn } from '../src/server/observability/loop-timeline-pages.ts'
import type {
  AgentStart,
  EndedRecord,
  LoopStep,
  StartedRecord,
} from '../src/server/observability/loop-timeline.ts'

type Outcome = EndedRecord['outcome']
type Result = Extract<Outcome, { kind: 'succeeded' }>['result']

const CALL: LoopStep = {
  ...{ kind: 'tool_called', toolName: 'bash', toolCallId: 'c1' },
  turn: { file: 'f', sessionId: 'root', seq: 1 } as never,
}
const START: AgentStart = {
  ...{ kind: 'agent_started', role: 'finder', area: 'src', route: null, brief: 'read' },
  ...{ start: { by: 'root', toolCallId: 'c1' }, lead: null, systemPromptId: 's1' },
}
const started = (step: LoopStep): StartedRecord => ({
  ...{ v: 1, stepId: 's', attemptId: 'a', agentId: 'root', turn: 1, step, startedAt: 1_000 },
})
const open = (step: LoopStep): StoredStep => ({ kind: 'open', record: started(step) })
const ended = (step: LoopStep, outcome: Outcome): StoredStep => ({
  kind: 'ended',
  record: { ...started(step), durationMs: 500, outcome, lostWrites: 0 },
})
const succeeded = (step: LoopStep, result: Result) => ended(step, { kind: 'succeeded', result })
const called = (detail: CallDetail) =>
  succeeded(CALL, { kind: 'tool_called', result: null, facts: { detail, relayed: null } })
const MOVE = { kind: 'posted', seq: 3 } as never
const BOARD: CallDetail = { kind: 'leads_board', leads: [MOVE] }
const PROOF: CallDetail = {
  ...{ kind: 'proof', proofId: 'p1', script: null, oracle: 'bola', mode: null, target: null },
  ...{ requests: { kind: 'recorded', round1: [], round2: [] }, leads: [MOVE] },
}

test('only a tool call that ended says what it did, and a failed one keeps its facts', () => {
  const none = { result: null, facts: null }
  const facts = { detail: BOARD, relayed: null }
  assert.deepEqual(callOf(open(CALL)), none)
  assert.deepEqual(callOf(ended(CALL, { kind: 'stopped', reason: 'run_stopped' })), none)
  const error = { message: 'boom' } as never
  assert.deepEqual(callOf(ended(CALL, { kind: 'failed', error, facts })), { result: null, facts })
  assert.deepEqual(callOf(succeeded(START, { kind: 'agent_started' })), none)
  assert.deepEqual(factsOf(called(BOARD)), BOARD)
  const relayed = succeeded(CALL, { kind: 'relayed_tool_called', result: null, facts })
  assert.deepEqual(factsOf(relayed), BOARD)
  assert.equal(factsOf(open(CALL)), null)
  assert.deepEqual(resultOf(succeeded(START, { kind: 'agent_started' })), { kind: 'agent_started' })
  assert.equal(resultOf(open(START)), null)
  assert.equal(resultOf(ended(START, { kind: 'stopped', reason: 'run_stopped' })), null)
})

test('leads move at a start, a stop, a board call and a proof, and a proof moves them at its end', () => {
  const lead = { seq: 7, postedBy: 'root' }
  assert.deepEqual(leadEventsOf(open(START)), [])
  assert.deepEqual(leadEventsOf(open({ ...START, lead })), [{ kind: 'worker_started', seq: 7 }])
  const stop: LoopStep = {
    ...{ kind: 'agent_stopped', cause: { kind: 'stopped_by_root' }, report: '', confirmed: [] },
    unsettled: [{ seq: 8 } as never],
  }
  assert.deepEqual(leadEventsOf(open(stop)), [{ kind: 'left_unsettled', seq: 8 }])
  assert.deepEqual(leadEventsOf(called(BOARD)), [MOVE])
  assert.deepEqual(leadEventsOf(called(PROOF)), [MOVE])
  assert.deepEqual(leadEventsOf(called({ kind: 'shell' })), [])
  assert.deepEqual(
    [open(CALL), called(BOARD), called(PROOF)].map(leadsMovedAt),
    [1_000, 1_000, 1_500],
  )
})

const step = (more: Partial<LoopStepRow>): ReadStep => ({
  stored: open(CALL),
  row: {
    ...{ stepId: 's', kind: 'tool_called', name: 'bash', startedAt: 1_000, result: null },
    ...{ state: { kind: 'succeeded', durationMs: 1 }, ...more },
  },
})
const confirmed = (scored: boolean, ...also: readonly boolean[]) =>
  step({
    result: {
      ...{ kind: 'confirmed', receiptId: 'r1', scored },
      alsoConfirmed: also.map((scored, i) => ({ oracle: 'ssti', receiptId: `also-${i}`, scored })),
    },
  })

test('confirmations are counted once scored, and unknown when a finished call has no result', () => {
  assert.equal(confirmedIn([]), 0)
  assert.equal(confirmedIn([confirmed(true), confirmed(false)]), 1)
  assert.equal(confirmedIn([confirmed(true, true, false), confirmed(false, true)]), 3)
  assert.equal(confirmedIn([confirmed(true), step({})]), null)
  assert.equal(confirmedIn([confirmed(true), step({ state: { kind: 'running' } })]), 1)
  assert.equal(confirmedIn([confirmed(true), step({ kind: 'updates_read' })]), 1)
})

const span = (outcome: LoopSpan['outcome'], end: LoopSpan['end']): LoopSpan => ({
  ...{ kind: 'recorded', startedAt: 1_000, outcome, end },
})

test('what cut an agent off is its last stopped step, and after a failure only the very last step', () => {
  const cut = (reason: 'run_stopped' | 'budget_spent') =>
    step({ state: { kind: 'stopped', durationMs: 1, reason } })
  const end = { kind: 'at', at: 2_000 } as const
  const both = [cut('run_stopped'), cut('budget_spent'), step({})]
  assert.equal(cutOffOf(span('stopped', end), both), 'budget_spent')
  assert.equal(cutOffOf(span('failed', end), both), null)
  assert.equal(cutOffOf(span('failed', end), [step({}), cut('run_stopped')]), 'run_stopped')
  assert.equal(cutOffOf(span('succeeded', end), both), null)
})

test('a sub-worker with no recorded stop runs while the run does, and is lost after it', () => {
  const at = { kind: 'at', at: 2_000 } as const
  const running = { kind: 'running' } as const
  assert.deepEqual(unstopped(span('succeeded', at), true), span('running', running))
  assert.deepEqual(unstopped(span('failed', at), true), span('failed', running))
  const lost = (lastSeenAt: number) => span('failed', { kind: 'unknown', lastSeenAt })
  assert.deepEqual(unstopped(span('succeeded', at), false), lost(2_000))
  assert.deepEqual(unstopped(lost(1_700), false), lost(1_700))
  assert.deepEqual(unstopped(span('running', running), false), lost(1_000))
})

test('a saved call is found by its ID, and a transcript that cannot be read says why', () => {
  const call = { id: 'c1', arguments: '{}', output: 'ok' }
  const value: SavedTurn = { reasoning: '', reply: '', toolCalls: [{ ...call, id: 'c0' }, call] }
  assert.deepEqual(savedCall({ kind: 'saved', value }, 'c1'), { kind: 'saved', value: call })
  assert.deepEqual(savedCall({ kind: 'saved', value }, 'c2'), {
    kind: 'unavailable',
    reason: 'The transcript holds no call with this ID.',
  })
  const gone = { kind: 'unavailable', reason: 'deleted' } as const
  assert.deepEqual(savedCall(gone, 'c1'), gone)
})

test('agents are named by their job and listed Root first', () => {
  const lead = { seq: 12, postedBy: 'root' }
  assert.equal(jobOf({ ...START, lead }), 'finder: src')
  assert.equal(jobOf({ ...START, role: 'prover' }), 'prover: src')
  assert.equal(jobOf({ ...START, role: 'prover', lead }), 'prover: lead #12 src')
  assert.equal(
    jobOf({ ...START, role: 'prover', lead, route: 'GET /a' }),
    'prover: lead #12 GET /a',
  )
  const [w1, w2, root] = ['w1', 'w2', 'root'].map(id => ({ id, name: id, state: 'extra' }))
  assert.deepEqual([w1!, w2!, root!].sort(rootFirst), [root, w1, w2])
  assert.deepEqual(refOf(w1!), { id: 'w1', name: 'w1' })
  const lists = new Map<string, number[]>()
  for (const [key, item] of [['a', 1] as const, ['b', 2] as const, ['a', 3] as const])
    append(lists, key, item)
  assert.deepEqual(
    [...lists],
    [
      ['a', [1, 3]],
      ['b', [2]],
    ],
  )
})
