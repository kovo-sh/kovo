/**
 * The two-role loop through the real engine, board and coverage ledger (`<5s`, `$0`; only the LLM is scripted):
 *   (a) a Verifier holds the claim on its spawn lead, pulls the next open lead itself, and gives both back when it stops;
 *   (b) an Explorer's turns carry the raw unread source directories, append-only, and a Verifier's never do.
 */
import assert from 'node:assert/strict'
import { it } from 'node:test'
import { HostCoverageLedger } from '../src/server/core/coverage/host-coverage-ledger.ts'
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

it('Verifiers pull board leads and give them back; Explorers read the raw unread directories', async () => {
  const coverage = new HostCoverageLedger({
    actors: [{ role: 'member', authenticated: true }],
    oracleFamiliesFor: () => ['cross_tenant_read'],
    whiteBox: true,
  })
  coverage.seedSourceModules(
    ['src/billing/pay.ts', 'src/exports/csv.ts', 'src/web/page.ts'].map(rel => ({
      rel,
      ext: '.ts',
    })),
  )

  const last = new Map<string, SwarmLlmRequest>()
  const guard = createKvPrefixGuard({ prefixMessages: 2 })
  const explorer: readonly (() => SwarmLlmResponse)[] = [
    () => reply('', [postLead('GET /api/bills/:id'), postLead('GET /api/exports/:id')]),
    () => {
      coverage.recordSourceInspection('src/billing/pay.ts')
      return reply('', [bash('kovo-board note read billing')])
    },
    () => reply('', [bash('kovo-board note nothing new read')]),
    () => reply('', [bash('kovo-board note still nothing new')]),
    () => reply('covered'),
  ]
  const verifier: readonly (() => SwarmLlmResponse)[] = [
    () => reply('', [bash('kovo-board leads --open')]),
    () => {
      const open = /\[open\] #(\d+) lead/.exec(textOf('w2'))
      assert.ok(open, 'the second lead is still open')
      return reply('', [bash(`kovo-board claim ${open[1]}`)])
    },
    () => reply('', [bash('kovo-board leads')]),
    () => reply('left open'),
  ]
  const root: readonly (() => SwarmLlmResponse)[] = [
    () => reply('', [['spawn_worker', { area: 'src', brief: 'sweep' }]]),
    () => reply('', [['wait_for_workers', {}]]),
    () => {
      const seq = /"seq": (\d+)|#(\d+) lead \(w1\)/.exec(textOf('coordinator'))
      assert.ok(seq, 'the Root reads the first lead')
      const lead = Number(seq[1] ?? seq[2])
      return reply('', [['spawn_worker', { area: 'src', brief: 'settle it', lead }]])
    },
  ]
  const textOf = (id: string): string =>
    (last.get(id)?.messages ?? []).map(m => m.content ?? '').join('\n')
  const { rt, c } = chaosRuntime({
    runId: 'root-verifier-loop',
    target: TARGET,
    getCoverageSummary: () => coverage.exportSummary(),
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
        const script = id === 'w1' ? explorer : id === 'w2' ? verifier : root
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
  })

  const [explorerText, verifierText] = [textOf('w1'), textOf('w2')]
  assert.match(
    verifierText,
    /\n\[board\] You hold the claim on lead #\d+\. `kovo-board leads --open`/,
  )
  assert.equal(verifierText.match(/\[claimed by w2\] #\d+ lead/g)?.length, 2, verifierText)
  assert.equal(c('board.lead_claimed'), 2)
  assert.equal(c('board.lead_claim_released'), 2, 'both claims reopen when the holder settles')
  assert.match(textOf('coordinator'), / unassigned_leads=2\b/)

  const facts = [...explorerText.matchAll(/ · (unread_dirs=.*)$/gm)].map(m => m[1])
  assert.deepEqual(facts, [
    'unread_dirs=3/3: src/billing/, src/exports/, src/web/',
    'unread_dirs=2/3 (read since: src/billing/)',
  ])
  assert.equal(c('explorer.unread_dirs_injected'), 2)
  assert.doesNotMatch(verifierText, /unread_dirs/)
  assert.doesNotMatch(explorerText, /\n\[board\] /)
  const kv = guard.telemetry()
  assert.deepEqual([kv.kvPrefixMutations, kv.conversationPrefixInvalidations], [0, 0])
})
