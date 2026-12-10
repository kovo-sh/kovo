/**
 * C47-MWPI W1-S4 Rung-1 gate (< 5s): the fused Universal Root Agent cutover. A deterministic scripted LLM drives the
 * REAL production engine (`codingSwarmEngine`: floor, ONE Root session of the shared worker loop, `RootOrchestrator`,
 * `SwarmWorkerPool`, real board / ledger) over an in-memory host runtime:
 *
 *   - `ex2` regression: a Turn-7 text-only narration does NOT end the Root (`root.narration_only >= 1`), the first
 *     `finish_scan` on `proves_run === 0` gets ONE raw-fact reflection, and a solo topology (`max_children === 0`) still
 *     offers `spawn_worker` (refused with raw host facts); the Root probes directly (`root.direct_kovo_run`) and reads
 *     host facts every turn (`root.host_facts_injected`); the typed disposition is recorded once;
 *   - KV-prefix immutability: every Root request's message list is a byte-identical prefix of the next one, and the
 *     Root tool list is byte-identical on every turn;
 *   - `audit` children produce ZERO kernel explore / broker exchanges (`kovo-run` refused), `verify` children probe
 *     live (`worker.mode_audit` / `worker.mode_verify`), and a Root `message_worker` note reaches its child through the
 *     child's scoped board view (`board.scoped_delivery`).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type {
  KovoEngineConfig,
  ProofScriptInput,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import { ROOT_SESSION_TOOLS } from '../src/server/engine/coding-swarm/root-session.ts'
import { terminalDispositionOf } from '../src/server/engine/coding-swarm/types.ts'
import type {
  MinimalSwarmRuntime,
  SwarmLlmPort,
  SwarmLlmRequest,
  SwarmLlmResponse,
} from '../src/server/engine/coding-swarm/worker-loop.ts'

const ORIGIN = 'http://127.0.0.1:9'
const ROOT = 'coordinator'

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
const bash = (command: string, stdin?: string): [string, unknown] => [
  'bash',
  stdin === undefined ? { command } : { command, stdin },
]

interface Seen {
  readonly id: string
  readonly turn: number
  readonly req: SwarmLlmRequest
  readonly snapshot: readonly string[]
}
type Script = (id: string, turn: number, req: SwarmLlmRequest) => Promise<SwarmLlmResponse>

function scriptedLlm(script: Script) {
  const seen: Seen[] = []
  const port: SwarmLlmPort = {
    model: 'mock',
    contextWindow: 200_000,
    calls: () => seen.length,
    spendUsd: () => 0,
    async complete(req) {
      const { id, turn } = req.conversation!
      seen.push({ id, turn, req, snapshot: req.messages.map(m => JSON.stringify(m)) })
      await new Promise(r => setImmediate(r))
      return script(id, turn, req)
    },
  }
  return { port, seen }
}

function runtime(llm: SwarmLlmPort) {
  const counters = new Map<string, number>()
  const exploreScripts: string[] = []
  let receipts = 0
  const rt: MinimalSwarmRuntime = {
    runId: 'run-c47-w1-s4',
    allowedOrigins: [ORIGIN],
    llm,
    personas: [
      { id: 'alice', authenticated: true, tenant: null, role: null },
      { id: 'bob', authenticated: true, tenant: null, role: null },
    ],
    broker: { send: async () => ({ status: 200, headers: {}, body: '{}' }), factLogCount: () => 0 },
    kernel: {
      prove: async input => ({
        confirmed: false,
        oracle: input.oracle,
        reasonCode: 'insufficient',
      }),
      listOracles: () => ['cross_tenant_read'],
      runProofScript: async (input: ProofScriptInput) => ({
        confirmed: true,
        oracle: input.oracle,
        round: 2,
        receiptId: `rcpt-${++receipts}`,
        receipt: {},
      }),
      runExploreScript: async input => {
        exploreScripts.push(input.script)
        return {
          ok: true,
          exitCode: 0 as const,
          consoleLines: [],
          notes: [],
          exchanges: [
            {
              exchangeId: `x${exploreScripts.length}`,
              persona: 'alice',
              method: 'GET',
              path: '/api/items/2',
              status: 200,
              bytes: 2,
              preview: '{}',
            },
          ],
          browserExchanges: 0,
        }
      },
    },
    vault: {
      listTemplates: () => [{ method: 'GET', pathTemplate: '/api/items/:id', opId: 'getItem' }],
      roleDenialCount: () => 0,
    },
    surface: { read: () => null },
    browser: { navigate: async () => ({ status: 200 }) },
    repo: null,
    transcript: { recordTurn: () => {}, flush: async () => {} },
    telemetry: {
      recordCounter: (n, d = 1) => void counters.set(n, (counters.get(n) ?? 0) + d),
      spendUsd: () => 0,
      elapsedSec: () => 1,
    },
    runScratchDir: null,
  }
  return { rt, counters, exploreScripts }
}

const run = (rt: MinimalSwarmRuntime, cfg: Partial<KovoEngineConfig>) =>
  codingSwarmEngine.run(rt, { target: `${ORIGIN}/`, budgetUsd: 50, ...cfg })

const toolNames = (req: SwarmLlmRequest): string[] => (req.tools ?? []).map(t => t.function.name)
/** Every message appended to `list[i]` since the previous request of the same conversation, joined. */
const appended = (list: readonly Seen[], i: number): string =>
  list[i]!.req.messages.slice(i === 0 ? 0 : list[i - 1]!.req.messages.length)
    .map(m => m.content ?? '')
    .join('\n')

/** Every Root request is a byte-identical prefix of the next one, with the byte-identical tool list. */
function assertRootKvPrefix(seen: readonly Seen[]): void {
  const list = seen.filter(s => s.id === ROOT)
  assert.ok(list.length > 1, 'the Root served more than one turn')
  list.forEach((s, i) => assert.equal(s.turn, i, 'Root turn index'))
  for (let i = 1; i < list.length; i++) {
    const prev = list[i - 1]!.snapshot
    assert.deepEqual(
      list[i]!.snapshot.slice(0, prev.length),
      prev,
      `Root turn ${i}: prefix rewritten`,
    )
    assert.equal(
      JSON.stringify(list[i]!.req.tools),
      JSON.stringify(list[0]!.req.tools),
      `Root turn ${i}: tool list drifted`,
    )
  }
}

describe('C47-MWPI W1-S4: fused Universal Root Agent cutover', () => {
  it('ex2: a Turn-7 narration never ends the Root; the first proves_run=0 finish_scan reflects once', async () => {
    const { port, seen } = scriptedLlm(async (id, turn) => {
      assert.equal(id, ROOT, 'a solo Root run serves the Root conversation only')
      if (turn === 0)
        return reply('', [bash('kovo-run', "await kovo.get('alice', '/api/items/2')")])
      if (turn === 1)
        return reply('', [['spawn_worker', { mode: 'verify', area: 'src/api', brief: 'b' }]])
      if (turn < 6) return reply('', [bash('ls /kovo-scratch')])
      if (turn === 6) return reply('I have reviewed the main surface and will summarize next.')
      return reply('', [['finish_scan', { disposition: 'verified', summary: 'covered' }]])
    })
    const { rt, counters } = runtime(port)
    await run(rt, { concurrencyTopology: { explicitOverride: 1 } })
    const rootTurns = seen.filter(s => s.id === ROOT)
    assert.equal(
      rootTurns.length,
      9,
      'narration at turn 7 + one reflection, then the accepted finish',
    )
    assert.match(appended(rootTurns, 7), /\[host notice\] No tool called \(narration only\)\./)
    assert.ok((counters.get('coding_swarm.root.narration_only') ?? 0) >= 1)
    const reflected = appended(rootTurns, 8)
    assert.match(reflected, /finish_scan not applied yet \(one reflection per run\): proves_run=0/)
    assert.equal(counters.get('coding_swarm.root.finish.reflection'), 1)
    assert.equal(counters.get('coding_swarm.root.finish.verified'), 1)
    assert.equal(terminalDispositionOf(Object.fromEntries(counters)), 'verified')
    // max_children === 0: spawn_worker stays in the schema and is refused with raw host facts.
    assert.ok(toolNames(rootTurns[0]!.req).includes('spawn_worker'))
    assert.deepEqual(
      toolNames(rootTurns[0]!.req),
      ROOT_SESSION_TOOLS.map(t => t.function.name),
    )
    assert.match(
      appended(rootTurns, 2),
      /\[host facts\] spawn_worker refused: active_children=0 max_children=0/,
    )
    assert.equal(counters.get('coding_swarm.root.spawn.refused_full'), 1)
    assert.equal(counters.get('coding_swarm.root.direct_kovo_run'), 1)
    assert.ok((counters.get('coding_swarm.root.host_facts_injected') ?? 0) > 0)
    assert.match(appended(rootTurns, 1), /active_children=0 max_children=0 proves_run=0/)
    assert.equal(counters.get('coding_swarm.peak_concurrency'), 1)
    assert.ok((counters.get('coding_swarm.llm.prefix_cache_hit_turns') ?? 0) >= 9)
    assertRootKvPrefix(seen)
  })

  it('audit children make zero exchanges; verify children probe; Root messages arrive via the scoped board', async () => {
    let releaseW2 = (): void => {}
    const w2Gate = new Promise<void>(r => (releaseW2 = r))
    let w2Opened = (): void => {}
    const w2Served = new Promise<void>(r => (w2Opened = r))
    const { port, seen } = scriptedLlm(async (id, turn, req) => {
      if (id === 'w1') {
        if (turn === 0) return reply('', [bash('kovo-run', 'audit-probe')])
        return reply('audit summary: no egress')
      }
      if (id === 'w2') {
        if (turn === 0) {
          w2Opened() // its opening board snapshot is taken: the Root message must arrive scoped
          return reply('', [bash('kovo-run', 'verify-probe')])
        }
        if (turn === 1) {
          await w2Gate
          return reply('', [bash('ls /kovo-scratch')])
        }
        assert.match(
          req.messages.map(m => m.content ?? '').join('\n'),
          /note \(coordinator -> w2\) focus on item ownership/,
        )
        return reply('verify summary')
      }
      assert.equal(id, ROOT)
      switch (turn) {
        case 0:
          return reply('', [
            ['spawn_worker', { mode: 'audit', area: 'src/api', brief: 'read handlers' }],
          ])
        case 1:
          return reply('', [
            ['spawn_worker', { mode: 'verify', area: 'src/web', brief: 'probe items' }],
          ])
        case 2:
          await w2Served
          return reply('', [
            ['message_worker', { workerId: 'w2', message: 'focus on item ownership' }],
          ])
        case 3:
          releaseW2()
          return reply('', [['wait_for_workers', { waitSec: 0.05 }]])
        default:
          return reply('', [['finish_scan', { disposition: 'inconclusive', summary: 'done' }]])
      }
    })
    const { rt, counters, exploreScripts } = runtime(port)
    await run(rt, { concurrencyTopology: { explicitOverride: 3 } })
    assert.equal(
      exploreScripts.filter(s => s.includes('audit-probe')).length,
      0,
      'audit child: 0 exchanges',
    )
    assert.equal(
      exploreScripts.filter(s => s.includes('verify-probe')).length,
      1,
      'verify child probes live',
    )
    assert.equal(counters.get('coding_swarm.worker.audit_kovo_run_refused'), 1)
    assert.equal(counters.get('coding_swarm.worker.mode_audit'), 1)
    assert.equal(counters.get('coding_swarm.worker.mode_verify'), 1)
    assert.ok((counters.get('coding_swarm.board.scoped_delivery') ?? 0) > 0)
    assert.equal(counters.get('coding_swarm.peak_concurrency'), 3)
    const w1 = seen.filter(s => s.id === 'w1')
    assert.match(appended(w1, 1), /kovo-run: this audit-mode worker has no target egress/)
    assert.deepEqual(toolNames(w1[0]!.req), ['bash'], 'a child is offered exactly [bash]')
    assert.ok(
      seen.some(s => s.id === 'w2' && s.turn === 2),
      'w2 read the Root message in the same session',
    )
    assert.equal(terminalDispositionOf(Object.fromEntries(counters)), 'inconclusive')
    assertRootKvPrefix(seen)
  })
})
