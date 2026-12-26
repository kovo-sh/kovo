/**
 * The two-role loop through the real engine and board (`<5s`, `$0`; only the LLM is scripted): the host starts one
 * Verifier on each lead an Explorer posts, each holds its own lead's claim and gives it back when it stops unsettled.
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

it('every posted lead gets its own Verifier, which gives it back unsettled', async () => {
  const last = new Map<string, SwarmLlmRequest>()
  const guard = createKvPrefixGuard({ prefixMessages: 2 })
  const explorer: readonly (() => SwarmLlmResponse)[] = [
    () => reply('', [postLead('GET /api/bills/:id'), postLead('GET /api/exports/:id')]),
    () => reply('', [bash('kovo-board note read billing')]),
    () => reply('', [bash('kovo-board note nothing new read')]),
    () => reply('', [bash('kovo-board note still nothing new')]),
    () => reply('covered'),
  ]
  const verifier: readonly (() => SwarmLlmResponse)[] = [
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
        const script = id === 'w1' ? explorer : /^w\d+$/.test(id) ? verifier : root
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

  const explorerText = textOf('w1')
  for (const id of ['w2', 'w3']) {
    const held = /\n\[board\] You hold the claim on lead #(\d+)\. It is your one lead/.exec(
      textOf(id),
    )
    assert.ok(held, textOf(id))
    assert.ok(textOf(id).includes(`[claimed by ${id}] #${held[1]} lead`), textOf(id))
  }
  assert.equal(c('root.spawn.prover'), 2)
  assert.equal(c('board.lead_claimed'), 2)
  assert.equal(c('board.lead_claim_released'), 2, 'both claims reopen when their holders settle')
  assert.match(textOf('coordinator'), / queued_provers=0 open_leads=2\b/)
  assert.doesNotMatch(explorerText, /\n\[board\] /)
  const kv = guard.telemetry()
  assert.deepEqual([kv.kvPrefixMutations, kv.conversationPrefixInvalidations], [0, 0])
})
