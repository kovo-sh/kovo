/**
 * The area-worker loop through the real engine and board (`<5s`, `$0`; only the LLM is scripted): one worker posts leads,
 * claims and works each in its own session, and gives back what it still held when it stops unsettled.
 */
import assert from 'node:assert/strict'
import { it } from 'node:test'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import type {
  SwarmLlmRequest,
  SwarmLlmResponse,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import { createKvPrefixGuard } from '../src/server/engine/live-turn-kv-prefix.ts'
import { chaosRuntime } from './helpers/engine-chaos-harness.ts'

const TARGET = 'http://app-a.test'

type Call = readonly [name: string, args: object]
const bash = (command: string): Call => ['bash', { command }]
const postLead = (route: string): Call =>
  bash(`kovo-board lead src --route '${route}' --oracle cross_tenant_read owner check skipped`)

let callSeq = 0
const reply = (text: string, calls: readonly Call[] = []): SwarmLlmResponse => ({
  text,
  toolCalls: calls.map(([name, args]) => ({
    id: `call-${++callSeq}`,
    type: 'function',
    function: { name, arguments: JSON.stringify(args) },
  })),
  finishReason: calls.length > 0 ? 'tool_calls' : 'stop',
  model: 'fixture',
  usage: { inputTokens: 100, cachedInputTokens: 0, outputTokens: 10, costUsd: 0 },
})

it('a worker works its own leads in one session and gives them back unsettled', async () => {
  const last = new Map<string, SwarmLlmRequest>()
  const guard = createKvPrefixGuard({ prefixMessages: 2 })
  const worker: readonly (() => SwarmLlmResponse)[] = [
    () => reply('', [postLead('GET /api/bills/:id'), postLead('GET /api/exports/:id')]),
    () => reply('', [bash('kovo-board claim 2'), bash('kovo-board claim 3')]),
    () => reply('', [bash('kovo-board leads')]),
    () => reply('left open'),
  ]
  const root: readonly (() => SwarmLlmResponse)[] = [
    () => reply('', [['spawn_worker', { area: 'src', brief: 'sweep' }]]),
    () => reply('', [['wait_for_workers', {}]]),
    () => reply('', [['wait_for_workers', {}]]),
    () => reply('', [['wait_for_workers', {}]]),
  ]
  const textOf = (id: string): string =>
    (last.get(id)?.messages ?? []).map(m => m.content ?? '').join('\n')
  const { rt, c } = chaosRuntime({
    runId: 'root-verifier-loop',
    target: TARGET,
    llm: {
      ...{ model: 'fixture', contextWindow: 200_000, calls: () => 0, spendUsd: () => 0 },
      complete: async req => {
        const { id, turn } = req.conversation!
        last.set(id, { ...req, messages: [...req.messages] })
        guard.apply(
          id,
          turn,
          req.messages.map(m => ({ ...m, content: m.content ?? '' })),
        )
        const script = /^w\d+$/.test(id) ? worker : root
        const step = script[turn]
        if (step !== undefined) return step()
        return script === root
          ? reply('', [['finish_scan', { disposition: 'inconclusive', summary: 'done' }]])
          : reply('done')
      },
    },
  })
  await codingSwarmEngine.run(rt, {
    target: TARGET,
    budgetUsd: 50,
    concurrencyTopology: { explicitOverride: 4 },
    signal: AbortSignal.timeout(4_000),
    deadlineMs: undefined,
  })

  assert.deepEqual([...last.keys()].sort(), ['coordinator', 'w1'], 'no session starts on a lead')
  for (const route of ['GET /api/bills/:id', 'GET /api/exports/:id'])
    assert.ok(
      textOf('w1')
        .split('\n')
        .some(l => l.startsWith('[claimed by w1] #') && l.includes(route)),
      textOf('w1'),
    )
  assert.equal(c('root.spawn'), 1)
  assert.equal(c('board.lead_claimed'), 2)
  assert.equal(c('board.lead_claim_released'), 2, 'both claims reopen when their holder settles')
  assert.match(textOf('coordinator'), / open_leads=2\b/)
  const kv = guard.telemetry()
  assert.deepEqual([kv.kvPrefixMutations, kv.conversationPrefixInvalidations], [0, 0])
})
