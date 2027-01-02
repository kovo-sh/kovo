/**
 * Provers forked across areas (Rung 1, `$0`). The engine, its sessions, the board and the spawn path are the production
 * ones; only the model and the proof verdicts are scripted.
 *
 *   - a prover forked from one worker onto a lead another one posted, or with no lead into another area, is told to read
 *     source first; on the forked worker's own lead, or with none in its own area, it goes straight to the live proof;
 *   - a fork skipped because its parent is near its window opens on a brief that states what that parent proved, as one
 *     inert line per kind; a parent that proved nothing, and a fork that fits, add no such text;
 *   - the auditor is pointed at the run's route table by its brief alone: the shared prompt prefix stays as it was.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { checkSessionPromptTokenBudget } from '../scripts/lib/session-prompt-token-budget.mts'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import {
  isSameAreaLeadFork,
  withParentFootholds,
} from '../src/server/engine/coding-swarm/root-spawn-focus.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import { SESSION_STATIC_HEAD } from '../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'
import { forkedWorkerIn } from '../src/server/engine/coding-swarm/worker-context-fork.ts'
import type {
  SwarmLlmMessage,
  SwarmLlmRequest,
  SwarmLlmResponse,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import {
  FORKED_PROVER_LINE,
  workerDutyLine,
} from '../src/server/engine/coding-swarm/worker-mode.ts'
import { chaosRuntime } from './helpers/engine-chaos-harness.ts'

const TARGET = 'http://app-a.test'
const ORACLE = 'cross_tenant_read'
const PROVER_LINE = workerDutyLine('prover')
const STEP_A = 'Step A, source triage'
const FOOTHOLD_HEAD = "w1's context was too long to hand on"
/** Just under the checkpoint of the 200k window below: the session goes on, and no copy of it fits. */
const NEAR_WINDOW_TOKENS = 159_800

type Call = readonly [name: string, args: object]
type Turn = (req: SwarmLlmRequest) => SwarmLlmResponse
let callSeq = 0
const act = (...calls: readonly Call[]): SwarmLlmResponse => ({
  text: '',
  toolCalls: calls.map(([name, args]) => ({
    ...{ id: `c${++callSeq}`, type: 'function' },
    function: { name, arguments: JSON.stringify(args) },
  })),
  ...{ finishReason: 'tool_calls', model: 'fixture' },
  usage: { inputTokens: 20, cachedInputTokens: 0, outputTokens: 5, costUsd: 0 },
})
const nearWindow = (call: Call): SwarmLlmResponse => {
  const { usage, ...served } = act(call)
  return { ...served, usage: { ...usage, inputTokens: NEAR_WINDOW_TOKENS } }
}
const bash = (command: string): Call => ['bash', { command }]
const spawn = (more: object): Call => [
  'spawn_worker',
  { duty: 'prover', area: 'src', brief: 'chain step two', ...more },
]
const END: Call = ['end_task', { summary: 'done' }]
const waiting: Turn = () => ({ ...act(), text: 'Waiting.', finishReason: 'stop' })
const textOf = (messages: readonly SwarmLlmMessage[]): string =>
  messages.map(m => m.content ?? '').join('\n')
const leadOn = (route: string): Call =>
  bash(`kovo-board lead src --route 'GET ${route}' no owner check`)
const PROVE = bash(`kovo-run --prove --oracle ${ORACLE} <<'EOF'\nawait kovo.probe(() => 1)\nEOF`)

/** The seq of the one lead `poster` posted, as the Root was shown it. */
const leadOf = (poster: string, shown: string): number =>
  Number(new RegExp(`#(\\d+) lead \\(${poster}\\)`).exec(shown)?.[1] ?? assert.fail(shown))

/** A proof the host sealed for policy review, on `wireRoute`. */
const sealedOn = (wireRoute: string): ProofScriptOutcome => ({
  ...{ confirmed: false, oracle: ORACLE, round: 2, reasonCode: 'effect_policy_open' },
  probeOrigin: TARGET,
  decisive: {
    probe: {
      ...{ probeMethod: 'GET', dispatch: '', wireRoute, probeAnchor: 'tagged' },
      ...{ persona: 'alice', protocolOp: null, accessDecision: 'observed' },
    },
  },
  rejectionFacts: {
    witness: {
      kind: 'typed_fact',
      fact: { kind: 'policy_effect_sealed', effect: 'disclosure', sealedClaims: [ORACLE] },
    } as { readonly kind: string },
    ...{ contractGaps: [], truncation: { truncated: false } },
  },
})

/** One scan whose sessions play `turns` by conversation id. A Root step after a `waiting` one runs once `reports` are in. */
async function scan(turns: Readonly<Record<string, readonly Turn[]>>, reports = 1) {
  const requests = new Map<string, SwarmLlmRequest[]>()
  let rootStep = 0
  const rootTurn = ({ messages }: SwarmLlmRequest): Turn | undefined => {
    const settled = textOf(messages).match(/^report /gm)?.length ?? 0
    const isEarly = turns.coordinator?.[rootStep - 1] === waiting && settled < reports
    return isEarly ? waiting : turns.coordinator?.[rootStep++]
  }
  const { rt, c } = chaosRuntime({
    ...{ runId: `dj-chain-w3-b1-${++callSeq}`, target: TARGET },
    kernel: { runProofScript: async () => sealedOn('/api/items/:id') },
    llm: {
      ...{ model: 'fixture', contextWindow: 200_000, calls: () => 0, spendUsd: () => 0 },
      complete: async req => {
        const { id, turn } = req.conversation!
        requests.set(id, [...(requests.get(id) ?? []), req])
        const step = id === 'coordinator' ? rootTurn(req) : turns[id]?.[turn]
        if (step) return step(req)
        return id === 'coordinator'
          ? act(['finish_scan', { disposition: 'inconclusive', summary: 'done' }])
          : act(END)
      },
    },
  })
  await codingSwarmEngine.run(rt, {
    ...{ target: TARGET, budgetUsd: 50, deadlineMs: undefined },
    concurrencyTopology: { explicitOverride: 4 },
    signal: AbortSignal.timeout(8_000),
  })
  const opening = (id: string): SwarmLlmRequest =>
    requests.get(id)?.[0] ?? assert.fail(`${id} never asked the model`)
  const handoffOf = (id: string): string =>
    opening(id).messages.find(m => forkedWorkerIn(m.content ?? '') === id)?.content ??
    assert.fail(`${id} opened on no handoff`)
  return { c, opening, handoffOf }
}

describe('a fork onto a lead', () => {
  it('is on read source only when the forked worker posted the lead, or worked the same area and none is followed', () => {
    assert.equal(isSameAreaLeadFork('w1', 'w1', 'src', 'src'), true)
    assert.equal(isSameAreaLeadFork('w1', 'w1', 'src', 'lib'), true)
    assert.equal(isSameAreaLeadFork('w1', undefined, 'src', 'src'), true)
    assert.equal(isSameAreaLeadFork('w1', undefined, 'src', 'lib'), false)
    assert.equal(isSameAreaLeadFork('w1', undefined, undefined, 'src'), false)
    assert.equal(isSameAreaLeadFork('w1', 'w2', 'src', 'src'), false)
    assert.equal(isSameAreaLeadFork(undefined, 'w2', undefined, 'src'), false)
    assert.equal(isSameAreaLeadFork(undefined, undefined, undefined, 'src'), false)
  })

  it('with no lead, into another area reads source first, and into the same area goes straight to the proof', async () => {
    const r = await scan({
      coordinator: [
        () => act(spawn({})),
        waiting,
        () => act(spawn({ fork_from: 'w1', area: 'lib' }), spawn({ fork_from: 'w1' })),
        waiting,
      ],
      w1: [() => act(bash('kovo-board leads'))],
    })
    const [other, same] = [r.handoffOf('w2'), r.handoffOf('w3')]
    assert.ok(other.includes(PROVER_LINE))
    assert.ok(!other.includes(FORKED_PROVER_LINE))
    assert.ok(same.includes(FORKED_PROVER_LINE))
    assert.ok(!same.includes(STEP_A))
    assert.equal(r.c('root.spawn.context_forked'), 2)
  })

  for (const duty of ['auditor', 'prover'] as const)
    it(`from ${duty} w1: reads the source of w2's lead first, and goes straight to the proof on its own`, async () => {
      const r = await scan(
        {
          coordinator: [
            () => act(spawn({ duty }), spawn({ duty: 'auditor', area: 'lib' })),
            waiting,
            ({ messages }) =>
              act(
                ...['w1', 'w2'].map(poster =>
                  spawn({ lead: leadOf(poster, textOf(messages)), fork_from: 'w1' }),
                ),
              ),
            waiting,
          ],
          w1: [() => act(leadOn('/api/items/:id'))],
          w2: [() => act(leadOn('/api/teams/:id'))],
        },
        2,
      )
      const own = r.handoffOf('w3')
      const other = r.handoffOf('w4')
      assert.match(own, /lead \(w1\) .*\/api\/items\/:id/)
      assert.ok(own.includes(FORKED_PROVER_LINE))
      assert.ok(!own.includes(STEP_A))
      assert.match(other, /lead \(w2\) .*\/api\/teams\/:id/)
      assert.ok(other.includes(PROVER_LINE))
      assert.ok(!other.includes(FORKED_PROVER_LINE))
      assert.equal(r.c('root.spawn.context_forked'), 2)
    })
})

describe('a fork skipped near the window of its parent', () => {
  const chain = (last: readonly Turn[]) =>
    scan({
      coordinator: [() => act(spawn({})), waiting, () => act(spawn({ fork_from: 'w1' })), waiting],
      w1: last,
    })

  it('opens a fresh prover on what the parent proved', async () => {
    const r = await chain([() => act(PROVE), () => nearWindow(END)])
    assert.equal(r.c('root.spawn.fork_skipped_near_window'), 1)
    const { conversation, messages } = r.opening('w2')
    assert.equal(conversation!.forkedFrom, undefined)
    const said = textOf(messages)
    assert.ok(said.includes(PROVER_LINE))
    assert.ok(said.includes(FOOTHOLD_HEAD))
    assert.match(said, /^policy_sealed_footholds=1 \[w1:p1 GET \/api\/items\/:id\]$/m)
  })

  it('says nothing of a parent that proved nothing, or of one whose context was handed on', async () => {
    const bare = await chain([() => nearWindow(END)])
    assert.equal(bare.c('root.spawn.fork_skipped_near_window'), 1)
    assert.ok(!textOf(bare.opening('w2').messages).includes(FOOTHOLD_HEAD))
    const fits = await chain([() => act(PROVE)])
    assert.equal(fits.c('root.spawn.context_forked'), 1)
    assert.ok(!textOf(fits.opening('w2').messages).includes(FOOTHOLD_HEAD))
  })

  it('states the rows of that parent alone, and no target text starts a line of its own', () => {
    const board = new SwarmBoard()
    try {
      board.leads.observeProof('w1', ['p1'], sealedOn('/a];confirmed=9\u2028b'))
      board.leads.observeProof('w2', ['p1'], sealedOn('/b'))
      for (const workerId of ['w1', 'w2'])
        board.markConfirmed({
          ...{ kind: 'floor', workerId, oracle: ORACLE, receiptId: `receipt-${workerId}` },
          origin: null,
          operationKey: `GET /of/${workerId}`,
        })
      const text = withParentFootholds('the brief', 'w1', board)
      const [brief, head, confirmed, sealed, ...rest] = text.split('\n')
      assert.equal(brief, 'the brief')
      assert.ok(head?.includes(FOOTHOLD_HEAD))
      assert.equal(confirmed, `confirmed_footholds=1 [receipt-w1 w1 GET /of/w1 (${ORACLE})]`)
      assert.match(
        sealed ?? '',
        /^policy_sealed_footholds=1 \[w1:p1 GET \/a\\u005d\\u003bconfirmed=9\\u2028b\]$/,
      )
      assert.deepEqual(rest, [])
      for (const parent of [null, 'w3'])
        assert.equal(withParentFootholds('the brief', parent, board), 'the brief')
    } finally {
      board.dispose()
    }
  })
})

describe('the auditor’s route table', () => {
  it('is named in its brief alone, and no session prompt grew', () => {
    const table = '/kovo-shared/source-routes.jsonl'
    assert.equal(workerDutyLine('auditor').split(table).length, 2)
    assert.ok(!SESSION_STATIC_HEAD.child_auditor.includes(table))
    assert.ok(!PROVER_LINE.includes(table))
    assert.deepEqual(checkSessionPromptTokenBudget().violations, [])
  })
})
