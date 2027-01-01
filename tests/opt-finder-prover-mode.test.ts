/**
 * Two provers of a black-box run (Rung 1, `<5s`, `$0`): a scripted LLM drives the real `codingSwarmEngine` (Root session,
 * orchestrator, worker pool, board). One worker sweeps an area while another is spawned on the lead the first posted.
 *
 *   1. both open on byte-identical `messages[0..1]`; the duty line, the lead and the brief ride `messages[2]` only;
 *   2. both are offered the same tools, and a worker's `kovo-run` proof round is admitted in the session that posted;
 *   3. there is no mode: `spawn_worker` offers none and refuses one;
 *   4. raw worker counts reach the Root (footer, wait result, narration notice), of which `active_provers` counts those that settle leads.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { describe, it } from 'node:test'

import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import { SPAWN_WORKER_PI_TOOL } from '../src/server/engine/coding-swarm/coordinator-tool-surface.ts'
import {
  focusedWorkerBrief,
  parseSpawnFocus,
} from '../src/server/engine/coding-swarm/root-spawn-focus.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import type {
  SwarmLlmPort,
  SwarmLlmRequest,
  SwarmLlmResponse,
} from '../src/server/engine/coding-swarm/swarm-llm-types.ts'
import type { MinimalSwarmRuntime } from '../src/server/engine/coding-swarm/worker-loop.ts'
import { workerDutyLine } from '../src/server/engine/coding-swarm/worker-mode.ts'
import { forkWorkerPrefix } from '../src/server/engine/coding-swarm/worker-prefix-fork.ts'
import { createKvPrefixGuard } from '../src/server/engine/live-turn-kv-prefix.ts'
import { inertScanRuntimePorts } from './helpers/inert-scan-runtime-ports.ts'
import {
  noForkBoot,
  noOpenRounds,
  unwiredPremiseQuery,
} from './helpers/kernel-port-test-factory.ts'
import { moneyLeft } from './helpers/main-part-money.ts'
import { endsByTask } from './helpers/ends-by-task.ts'

const PROVER_LINE = workerDutyLine('prover', 'black_box')

const ORIGIN = 'http://127.0.0.1:9'
const ROOT = 'coordinator'
const sha256 = (v: unknown): string => createHash('sha256').update(JSON.stringify(v)).digest('hex')

let seq = 0
function reply(text: string, calls: readonly [string, unknown][] = []): SwarmLlmResponse {
  return {
    text,
    toolCalls: calls.map(([name, args]) => ({
      id: `c${++seq}`,
      type: 'function' as const,
      function: { name, arguments: JSON.stringify(args) },
    })),
    finishReason: calls.length > 0 ? 'tool_calls' : 'stop',
    usage: { inputTokens: 20, cachedInputTokens: 10, outputTokens: 5, costUsd: 0.001 },
    model: 'mock',
  }
}

const gate = () => {
  let open = (): void => {}
  const opened = new Promise<void>(r => (open = r))
  return { open, opened }
}

type Script = (id: string, turn: number, req: SwarmLlmRequest) => Promise<SwarmLlmResponse>

async function runEngine(script: Script) {
  const opening = new Map<string, SwarmLlmRequest>()
  const counters = new Map<string, number>()
  const proofScripts: string[] = []
  let rootText = ''
  let served = 0
  const llm = endsByTask({
    model: 'mock',
    contextWindow: 200_000,
    calls: () => served,
    spendUsd: () => 0,
    async complete(req) {
      const { id, turn } = req.conversation!
      served += 1
      if (!opening.has(id)) opening.set(id, { ...req, messages: [...req.messages] })
      if (id === ROOT) rootText = req.messages.map(m => m.content ?? '').join('\n')
      return script(id, turn, req)
    },
  })
  const rt: MinimalSwarmRuntime = {
    ...inertScanRuntimePorts(),
    runId: 'run-c3-m5',
    allowedOrigins: [ORIGIN],
    llm,
    personas: [{ id: 'alice', authenticated: true, tenant: null, role: null }],
    broker: { send: async () => ({ status: 200, headers: {}, body: '{}' }), factLogCount: () => 0 },
    kernel: {
      drainProofs: noOpenRounds,
      observedForkBootMs: noForkBoot,
      queryRbacPremise: unwiredPremiseQuery,
      postSourceLead: () => {},
      listOracles: () => ['cross_tenant_read'],
      runProofScript: async i => {
        proofScripts.push(i.script)
        return {
          confirmed: false,
          oracle: i.oracle,
          round: 1,
          reasonCode: 'insufficient_evidence',
        }
      },
      runExploreScript: async () => ({
        ok: true,
        exitCode: 0 as const,
        consoleLines: [],
        notes: [],
        exchanges: [],
        browserExchanges: 0,
      }),
    },
    vault: { listTemplates: () => [], listConcreteGets: () => [], roleDenialCount: () => 0 },
    surface: { read: () => null },
    repo: null,
    transcript: { recordTurn: () => {}, flush: async () => {} },
    telemetry: {
      recordEvent: () => undefined,
      recordCounter: (n, d = 1) => void counters.set(n, (counters.get(n) ?? 0) + d),
      spendUsd: () => 0,
      mainPartMoney: () => moneyLeft(50, 0),
      elapsedSec: () => 1,
    },
    runScratchDir: null,
  }
  await codingSwarmEngine.run(rt, {
    target: `${ORIGIN}/`,
    budgetUsd: 50,
    concurrencyTopology: { explicitOverride: 4 },
    deadlineMs: undefined,
    signal: undefined,
  })
  return { opening, counters, proofScripts, rootText }
}

const PROVE = "kovo-run --prove cross_tenant_read <<'EOF'\nawait kovo.probe(() => {})\nEOF"

describe('area workers through the real engine', () => {
  it('a plain spawn and one on a lead: one KV head, one toolset, raw live counts', async () => {
    const posted = gate()
    const bothOpen = gate()
    const finish = gate()
    const { opening, counters, proofScripts, rootText } = await runEngine(async (id, turn) => {
      if (id === 'w1') {
        if (turn === 0)
          return reply('', [
            [
              'bash',
              {
                command: "kovo-board lead src/api --route 'GET /api/items/:id' owner check skipped",
              },
            ],
            ['bash', { command: PROVE.replace('{}', '{ by: "poster" }') }],
          ])
        posted.open()
        await finish.opened
        return reply('swept src/api')
      }
      if (id === 'w2') {
        if (turn === 0) return reply('', [['bash', { command: PROVE }]])
        bothOpen.open()
        await finish.opened
        return reply('open: kernel insufficient_evidence')
      }
      switch (turn) {
        case 0:
          return reply('', [
            ['spawn_worker', { duty: 'prover', area: 'src/api', brief: 'sweep the handlers' }],
          ])
        case 1:
          await posted.opened
          return reply('', [
            ['spawn_worker', { duty: 'prover', area: 'src/api', brief: 'settle it', lead: 2 }],
          ])
        case 2:
          await bothOpen.opened
          finish.open()
          return reply('Waiting for both.')
        default:
          return reply('', [['finish_scan', { disposition: 'inconclusive', summary: 'done' }]])
      }
    })

    const [plain, onLead] = [opening.get('w1')!, opening.get('w2')!]
    assert.equal(sha256(plain.messages.slice(0, 2)), sha256(onLead.messages.slice(0, 2)))
    const guard = createKvPrefixGuard({ prefixMessages: 2 })
    for (const [turn, [id, req]] of [['w1', plain] as const, ['w2', onLead] as const].entries())
      forkWorkerPrefix(guard, 'spawns', turn, id, req.messages)
    assert.equal(guard.telemetry().guardedTurns, 2)
    assert.equal(guard.telemetry().kvPrefixMutations, 0)
    assert.ok(plain.messages[2]!.content?.includes(`${PROVER_LINE}\nsweep`))
    assert.ok(onLead.messages[2]!.content?.includes(`${PROVER_LINE}\n[lead] #2 lead`))
    for (const { messages } of [plain, onLead])
      for (const m of messages.slice(0, 2)) assert.doesNotMatch(m.content ?? '', /^\[prover\]/m)

    assert.deepEqual(plain.tools, onLead.tools)
    assert.deepEqual(
      plain.tools?.map(t => t.function.name),
      ['bash', 'end_task'],
    )
    assert.equal(proofScripts.length, 2, 'the poster proves in its own session, like the follower')

    assert.equal(counters.get('coding_swarm.root.spawn'), 2)
    assert.equal(counters.get('coding_swarm.root.spawn.lead_followup'), 1)
    assert.match(rootText, /spawned w1 area='src\/api'; active_children=1 /)
    assert.match(rootText, /\[host progress\][^\n]* active_children=1 /)
    assert.match(rootText, /\[host progress\][^\n]* active_children=2 [^\n]*idle_worker_slots=1 /)
    assert.doesNotMatch(rootText, /finder|"mode"/)
  })
})

describe('spawn arguments and framing', () => {
  const board = new SwarmBoard(() => assert.fail('no truncation expected'))
  const { seq: lead } = board.postLead('w9', 'src/items', 'owner check skipped', {
    kind: 'model_authored',
  }).event
  const parse = (args: Readonly<Record<string, unknown>>) =>
    parseSpawnFocus({ duty: 'prover', ...args }, board, () => null, 'black_box')

  it('spawns with or without a lead, and refuses any mode', () => {
    for (const args of [{}, { mode: null }, { lead: null }, { lead: 0 }])
      assert.deepEqual(parse(args), {
        duty: 'prover',
        source: 'black_box',
        attempt: null,
        forkFrom: null,
        lead: null,
        packet: null,
      })
    const focus = parse({ lead })
    assert.equal(typeof focus === 'string' ? focus : focus.lead?.seq, lead)
    for (const mode of ['prover', 'finder', 'verify'])
      assert.match(String(parse({ mode, lead })), /there is no mode argument$/)
  })

  it('offers no mode and frames every spawn by the same line', () => {
    const { properties, required } = SPAWN_WORKER_PI_TOOL.parameters as {
      properties: Record<string, unknown>
      required: readonly string[]
    }
    assert.equal('mode' in properties, false)
    assert.deepEqual(required, ['area', 'brief', 'duty'])
    const briefOf = (args: Readonly<Record<string, unknown>>): string => {
      const focus = parse(args)
      return typeof focus === 'string' ? assert.fail(focus) : focusedWorkerBrief(focus, null, 'B')
    }
    assert.match(
      briefOf({}),
      /^\[prover\] .*kovo-board lead <area> --route 'METHOD \/path'.*kovo-run.*kovo\.probe.*\nB$/,
    )
    assert.match(briefOf({ lead }), /^\[prover\] .*\n\[lead\] #\d+ lead .*\nB$/)
  })
})
