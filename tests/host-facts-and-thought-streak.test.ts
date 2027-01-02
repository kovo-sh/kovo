/**
 * The honest thinking-only notice (`WorkerTurnShape`):
 *   1. a thinking-only turn is re-asked with the raw `thought_only_streak=N` fact, never the false "Empty response"
 *      notice, and never spends `SWARM_EMPTY_RESPONSE_RETRIES`; any tool call / text reply resets the streak;
 *   2. a true empty turn keeps the glitch notice and settles `exhausted` past the retries;
 *   3. no child static head documents a per-worker activity tail (the tally was retired).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { SWARM_EMPTY_RESPONSE_RETRIES } from '../src/server/core/budgets/run-safety-budgets-swarm.ts'
import {
  buildWorkerSystemPrompt,
  type SwarmSessionKind,
} from '../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'
import { WorkerTurnShape } from '../src/server/engine/coding-swarm/worker-turn-shape.ts'

const thought = { text: '', toolCalls: [], thinking: 'weighing the handler' }
const promptOf = (kind: SwarmSessionKind): string =>
  buildWorkerSystemPrompt(
    {
      allowedOrigins: ['https://app-a.test'],
      personas: [],
      kernel: { listOracles: () => [] },
      telemetry: { recordCounter: () => {} },
    },
    'https://app-a.test/',
    kind,
  )
const empty = { text: '', toolCalls: [] }

describe('WorkerTurnShape: thinking-only turns report thought_only_streak', () => {
  it('re-asks with the raw streak fact and never exhausts the glitch retries', () => {
    const t = new WorkerTurnShape()
    for (let i = 1; i <= SWARM_EMPTY_RESPONSE_RETRIES + 3; i += 1) {
      t.noteTurn(thought)
      const turn = t.textOnlyTurn()
      assert.deepEqual(turn, {
        kind: 'thought_only',
        notice: `[host notice] thought_only_streak=${i}`,
      })
      assert.ok(!turn.notice.includes('Empty response'))
    }
  })

  it('a tool call or text reply resets the streak; a true empty turn keeps the glitch notice', () => {
    const t = new WorkerTurnShape()
    t.noteTurn(thought)
    t.noteTurn(thought)
    t.noteTurn({ text: '', toolCalls: [{}] })
    t.noteTurn(thought)
    assert.deepEqual(t.textOnlyTurn(), {
      kind: 'thought_only',
      notice: '[host notice] thought_only_streak=1',
    })
    t.noteTurn(empty)
    const glitch = t.textOnlyTurn()
    assert.ok(glitch.kind === 'retry' && glitch.notice.startsWith('[host notice] Empty response'))
    t.noteTurn({ text: 'done', toolCalls: [] })
    assert.deepEqual(t.textOnlyTurn(), { kind: 'reply' })
    assert.equal(t.exitSummary(), 'done')
  })

  it('settles exhausted past the empty-glitch retries; an empty exit names itself', () => {
    const t = new WorkerTurnShape()
    for (let i = 0; i < SWARM_EMPTY_RESPONSE_RETRIES; i += 1) {
      t.noteTurn(empty)
      assert.equal(t.textOnlyTurn().kind, 'retry')
    }
    t.noteTurn(empty)
    assert.deepEqual(t.textOnlyTurn(), { kind: 'exhausted' })
    assert.match(t.exitSummary(), /^empty_exit/)
  })
})

describe('child static heads', () => {
  it('carry no per-worker activity-tail legend', () => {
    for (const kind of ['root', 'root_solo', 'child_prover'] as const)
      assert.ok(!promptOf(kind).includes('raw activity facts'), kind)
  })
})
