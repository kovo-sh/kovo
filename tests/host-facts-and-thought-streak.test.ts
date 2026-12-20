/**
 * The canonical host-fact renderer and the honest thinking-only notice:
 *   1. `renderHostFacts` renders one fact list in both styles (`progress_tail`, `assigned`), order preserved;
 *   2. a thinking-only turn is re-asked with the raw `thought_only_streak=N` fact, never the false "Empty response"
 *      notice, and never spends `SWARM_EMPTY_RESPONSE_RETRIES`; any tool call / text reply resets the streak;
 *   3. the worker `[host progress]` tail carries `thought_only_streak` only while the streak is open (lossless elision);
 *   4. both child static heads carry the legend of every worker progress key the tail can render (1:1).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { SWARM_EMPTY_RESPONSE_RETRIES } from '../src/server/core/budgets/run-safety-budgets-swarm.ts'
import {
  renderHostFacts,
  renderWorkerProgressLegend,
} from '../src/server/engine/coding-swarm/host-facts.ts'
import {
  buildWorkerSystemPrompt,
  SESSION_OPENING_TAIL,
  type SwarmSessionKind,
} from '../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'
import { WorkerActivity } from '../src/server/engine/coding-swarm/worker-activity.ts'

const thought = { text: '', toolCalls: [], thinking: 'weighing the handler' }
const promptOf = (kind: SwarmSessionKind): string =>
  buildWorkerSystemPrompt(
    {
      allowedOrigins: ['https://app-a.test'],
      personas: [],
      repo: null,
      kernel: { listOracles: () => [] },
      telemetry: { recordCounter: () => {} },
    },
    'https://app-a.test/',
    kind,
  )
const empty = { text: '', toolCalls: [] }

describe('renderHostFacts', () => {
  const facts = [
    { key: 'a', value: 1 },
    { key: 'b', value: '2/3' },
  ]
  it('renders the progress tail and assigned styles in caller order', () => {
    assert.equal(renderHostFacts(facts, 'progress_tail'), 'a 1 · b 2/3')
    assert.equal(renderHostFacts(facts, 'assigned'), 'a=1 b=2/3')
    assert.equal(renderHostFacts([], 'assigned'), '')
  })
})

describe('WorkerActivity: thinking-only turns report thought_only_streak', () => {
  it('re-asks with the raw streak fact and never exhausts the glitch retries', () => {
    const a = new WorkerActivity()
    for (let i = 1; i <= SWARM_EMPTY_RESPONSE_RETRIES + 3; i += 1) {
      a.noteTurn(thought)
      const turn = a.textOnlyTurn()
      assert.deepEqual(turn, {
        kind: 'retry',
        notice: `[host notice] thought_only_streak=${i} live_probes=0 prove_calls=0`,
      })
      assert.ok(!turn.notice.includes('Empty response'))
    }
  })

  it('a tool call or text reply resets the streak; a true empty turn keeps the glitch notice', () => {
    const a = new WorkerActivity()
    a.noteTurn(thought)
    a.noteTurn(thought)
    assert.match(a.progressFacts(), / · thought_only_streak 2(?: · |$)/)
    a.noteTurn({ text: '', toolCalls: [{}] })
    assert.ok(!a.progressFacts().includes('thought_only_streak'), 'elided once the streak closes')
    a.noteTurn(thought)
    assert.equal(a.textOnlyTurn().kind, 'retry')
    assert.match(a.progressFacts(), /thought_only_streak 1/)
    a.noteTurn(empty)
    const glitch = a.textOnlyTurn()
    assert.equal(glitch.kind, 'retry')
    assert.ok(glitch.kind === 'retry' && glitch.notice.startsWith('[host notice] Empty response'))
    assert.ok(!a.progressFacts().includes('thought_only_streak'))
    a.noteTurn({ text: 'done', toolCalls: [] })
    assert.deepEqual(a.textOnlyTurn(), { kind: 'reply' })
  })
})

describe('worker progress legend', () => {
  it('every key the progress tail renders has a legend row in both child static heads', () => {
    const legend = renderWorkerProgressLegend()
    const a = new WorkerActivity()
    a.noteTurn(thought)
    a.leadsPosted = 1
    const keys = a
      .progressFacts()
      .split(' · ')
      .map(f => f.split(' ', 1)[0]!)
    for (const key of [...keys, 'unproved_signals']) assert.ok(legend.includes(`${key}: `), key)
    // The legend is run-invariant: it rides the KV-shared static head of both child kinds, never a per-worker tail.
    for (const kind of ['child_audit', 'child_verify'] as const)
      assert.ok(promptOf(kind).includes(legend), kind)
    assert.ok(!promptOf('root').includes(legend))
    for (const kind of ['root', 'child_audit', 'child_verify'] as const)
      assert.ok(!SESSION_OPENING_TAIL[kind].includes(legend), kind)
  })
})
