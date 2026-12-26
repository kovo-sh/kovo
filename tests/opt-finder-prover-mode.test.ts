/**
 * C3-M5 finder / prover split (Rung 1, `<5s`, `$0`): a scripted LLM drives the real `codingSwarmEngine` (Root session,
 * orchestrator, worker pool, board). A finder posts a lead, `wait_for_workers` delivers it, and the Root puts a prover on
 * it while the finder still runs.
 *
 *   1. both modes open on byte-identical `messages[0..1]`; the framing rides `messages[2]` only;
 *   2. both modes are offered the same tools, and a finder's `kovo-run` proof round is admitted like a prover's;
 *   3. `mode` defaults to `prover` with a lead and `finder` without; an explicit mode wins, an unknown one is refused;
 *   4. the spawn counters and `active_finders` / `active_provers` reach the Root (footer, wait result, narration notice).
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { describe, it } from 'node:test'

import { NO_AUTO_SETTLE } from '../src/server/core/ports/explore-auto-settle.ts'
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
import {
  countWorkerModes,
  renderWorkerModeLine,
  WORKER_MODES,
} from '../src/server/engine/coding-swarm/worker-mode.ts'
import { forkWorkerPrefix } from '../src/server/engine/coding-swarm/worker-prefix-fork.ts'
import { createKvPrefixGuard } from '../src/server/engine/live-turn-kv-prefix.ts'
import { inertScanRuntimePorts } from './helpers/inert-scan-runtime-ports.ts'
import {
  noForkBoot,
  noOpenRounds,
  unwiredPremiseQuery,
} from './helpers/kernel-port-test-factory.ts'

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
  const llm: SwarmLlmPort = {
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
  }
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
        autoSettle: NO_AUTO_SETTLE,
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

const PROVE = "kovo-run --prove cross_tenant_read <<'EOF'\nawait kovo.prove({})\nEOF"

describe('C3-M5: finder and prover sub-workers through the real engine', () => {
  it('a finder lead reaches a prover: one KV head, one toolset, live mode counts', async () => {
    const bothOpen = gate()
    const finish = gate()
    let leadSeq = 0
    const { opening, counters, proofScripts, rootText } = await runEngine(async (id, turn, req) => {
      if (id === 'w1') {
        if (turn === 0)
          return reply('', [
            [
              'bash',
              {
                command: "kovo-board lead src/api --route 'GET /api/items/:id' owner check skipped",
              },
            ],
            ['bash', { command: PROVE.replace('{}', '{ by: "finder" }') }],
          ])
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
          return reply('', [['spawn_worker', { area: 'src/api', brief: 'sweep the handlers' }]])
        case 1:
          return reply('', [['wait_for_workers', {}]])
        case 2: {
          // Shown once: as an `openLeads` row, or as the board update an earlier Root turn already read.
          const text = req.messages.map(m => m.content ?? '').join('\n')
          const lead = /"openLeads": \[\s*\{[^}]*"seq": (\d+)|#(\d+) lead \(w1\)/.exec(text)
          assert.ok(lead, "the Root reads the finder's lead")
          leadSeq = Number(lead[1] ?? lead[2])
          return reply('', [
            ['spawn_worker', { area: 'src/api', brief: 'prove the read', lead: leadSeq }],
          ])
        }
        case 3:
          await bothOpen.opened
          return reply('narrating only')
        case 4:
          return reply('', [['wait_for_workers', { waitSec: 0.01 }]])
        case 5:
          finish.open()
          return reply('', [['wait_for_workers', {}]])
        default:
          return reply('', [['finish_scan', { disposition: 'inconclusive', summary: 'done' }]])
      }
    })

    const [finder, prover] = [opening.get('w1')!, opening.get('w2')!]
    assert.equal(sha256(finder.messages.slice(0, 2)), sha256(prover.messages.slice(0, 2)))
    const guard = createKvPrefixGuard({ prefixMessages: 2 })
    for (const [turn, [id, req]] of [['w1', finder] as const, ['w2', prover] as const].entries())
      forkWorkerPrefix(guard, 'modes', turn, id, req.messages)
    assert.equal(guard.telemetry().guardedTurns, 2)
    assert.equal(guard.telemetry().kvPrefixMutations, 0)
    assert.ok(finder.messages[2]!.content?.includes(`${renderWorkerModeLine('finder')}\nsweep`))
    const proverBrief = prover.messages[2]!.content ?? ''
    assert.ok(proverBrief.includes(`${renderWorkerModeLine('prover')}\n[lead] #${leadSeq} lead`))
    for (const { messages } of [finder, prover])
      for (const m of messages.slice(0, 2))
        assert.doesNotMatch(m.content ?? '', /^\[(finder|prover)\]/m)

    assert.deepEqual(finder.tools, prover.tools)
    assert.deepEqual(
      finder.tools?.map(t => t.function.name),
      ['bash'],
    )
    assert.equal(proofScripts.length, 2, 'the finder proof round is admitted like the prover one')

    assert.equal(counters.get('coding_swarm.root.spawn.finder'), 1)
    assert.equal(counters.get('coding_swarm.root.spawn.prover'), 1)
    assert.equal(counters.get('coding_swarm.root.spawn'), 2)
    assert.match(rootText, /spawned w1 area='src\/api'; mode=finder active_children=1 /)
    // The footer is a per-turn delta: each spawn shows the one mode count it moved.
    assert.match(rootText, /\[host progress\][^\n]* active_children=1 active_finders=1 /)
    assert.match(rootText, /\[host progress\][^\n]* active_children=2 active_provers=1 /)
    assert.match(rootText, /active_workers=2 active_finders=1 active_provers=1 idle_slots=/)
    assert.match(rootText, /"active_finders": 1,\s*"active_provers": 1,/)
    assert.match(rootText, /"mode": "prover"/)
  })
})

describe('C3-M5: mode resolution and framing', () => {
  const board = new SwarmBoard(() => assert.fail('no truncation expected'))
  const { seq: lead } = board.postLead('w9', 'src/items', 'owner check skipped').event
  const modeOf = (args: Readonly<Record<string, unknown>>): string => {
    const focus = parseSpawnFocus(args, board, () => null)
    return typeof focus === 'string' ? focus : focus.mode
  }

  it('defaults by lead, lets an explicit mode win and refuses an unknown one', () => {
    for (const args of [{}, { mode: null }, { lead: null }, { lead: 0 }])
      assert.equal(modeOf(args), 'finder', JSON.stringify(args))
    assert.equal(modeOf({ lead }), 'prover')
    assert.equal(modeOf({ mode: 'prover' }), 'prover')
    assert.equal(modeOf({ mode: 'finder', lead }), 'finder')
    assert.match(modeOf({ mode: 'verify' }), /mode \('finder' \| 'prover'\)$/)
  })

  it('offers mode as an optional enum and frames each mode by its deliverable', () => {
    const { properties, required } = SPAWN_WORKER_PI_TOOL.parameters as {
      properties: Record<string, { enum?: readonly string[] }>
      required: readonly string[]
    }
    assert.deepEqual(properties['mode']?.enum, WORKER_MODES)
    assert.deepEqual(required, ['area', 'brief'])
    const briefOf = (args: Readonly<Record<string, unknown>>): string => {
      const focus = parseSpawnFocus(args, board, () => null)
      return typeof focus === 'string' ? assert.fail(focus) : focusedWorkerBrief(focus, null, 'B')
    }
    assert.match(
      briefOf({}),
      /^\[finder\] .*kovo-board route.*kovo-board lead <area> --at <file:line>.*\nB$/,
    )
    assert.match(
      briefOf({ lead }),
      /^\[prover\] .*kovo-run.*kovo\.prove.*\n\[lead\] #\d+ lead .*\nB$/,
    )
    assert.deepEqual(countWorkerModes(['finder', 'prover', 'finder']), { finder: 2, prover: 1 })
  })
})
