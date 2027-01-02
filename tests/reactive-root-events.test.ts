/**
 * Event-driven Root (< 5s, no network): a scripted LLM drives the REAL production engine, so every case crosses the
 * worker loop, the turn boundary, the Root session, the orchestrator, the worker pool and the worker events. Proves:
 *   - a Root that only replies or re-issues `finish_scan` while workers run parks without a model call;
 *   - a settled worker's report is pushed exactly once per conversation, survives both checkpoint kinds and an
 *     empty-response reset until a turn acted on it, and holds `finish_scan` until then;
 *   - a confirmation, a board note, a lead and a 300 s silence wake a parked Root; a fact does not;
 *   - an abort and a spent budget release the park; a Root without workers never parks;
 *   - there is no wait tool: spawn, sleep, push with the frontier lists, second wave, finish; older records still parse.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it } from 'node:test'

import type { HostRuntime } from '../src/server/core/fx/host-runtime.ts'
import type {
  KovoEngineConfig,
  RuntimeTranscriptTurn,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import type {
  MinimalSwarmRuntime,
  SwarmLlmPort,
  SwarmLlmRequest,
  SwarmLlmResponse,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import { callResultSchema } from '../src/server/observability/loop-call-facts.ts'
import { UNRECORDED_AGENT } from '../src/server/observability/loop-timeline.ts'
import { ProviderFailureError } from '../src/server/runtime/llm/provider-core-errors.ts'
import { MAX_PROVE_ROUND_TIMEOUT_MS } from '../src/server/run-safety-budgets.ts'
import { inertScanRuntimePorts, UNRECORDED_LOOP } from './helpers/inert-scan-runtime-ports.ts'
import { moneyLeft } from './helpers/main-part-money.ts'
import { testKernelPort } from './helpers/kernel-port-test-factory.ts'
import { inlineSandboxExecResult } from './helpers/sandbox-exec-result.ts'
import { virtualHostRuntime } from './helpers/virtual-host-runtime.ts'
import { endsByTask } from './helpers/ends-by-task.ts'
import { sourceRepoPort } from './helpers/source-repo.ts'

const ORIGIN = 'http://127.0.0.1:9'
const ROOT = 'coordinator'
/** Input tokens that tip a 200k window over its checkpoint ratio. */
const NEARLY_FULL = 190_000

type Call = readonly [name: string, args: object]
let callSeq = 0
const reply = (text: string, calls: readonly Call[] = [], inputTokens = 20): SwarmLlmResponse => ({
  text,
  toolCalls: calls.map(([name, args]) => ({
    id: `c${++callSeq}`,
    type: 'function' as const,
    function: { name, arguments: JSON.stringify(args) },
  })),
  finishReason: calls.length > 0 ? 'tool_calls' : 'stop',
  usage: { inputTokens, cachedInputTokens: 0, outputTokens: 5, costUsd: 0 },
  model: 'mock',
})
const bash = (command: string, stdin?: string): Call => [
  'bash',
  stdin === undefined ? { command } : { command, stdin },
]
const spawn = (area: string): Call => [
  'spawn_worker',
  { duty: 'prover', area, brief: `read ${area}` },
]
const FINISH: Call = ['finish_scan', { disposition: 'inconclusive', summary: 'done' }]

/** A promise the test opens. */
function gate() {
  const { promise, resolve } = Promise.withResolvers<void>()
  return { opened: promise, open: () => resolve() }
}

/** Lets everything already runnable settle, file writes included. */
async function settle(): Promise<void> {
  for (let i = 0; i < 5; i += 1) await new Promise(r => setTimeout(r, 5))
}

async function until(what: string, done: () => boolean): Promise<void> {
  for (let i = 0; i < 400; i += 1) {
    if (done()) return
    await new Promise(r => setTimeout(r, 5))
  }
  assert.fail(`never happened: ${what}`)
}

interface Served {
  readonly id: string
  readonly tools: readonly string[]
  readonly messages: readonly string[]
}
/** Answers the `n`-th (0-based) request of one agent, across its checkpoint resets. */
type Script = (n: number, req: SwarmLlmRequest) => SwarmLlmResponse | Promise<SwarmLlmResponse>

interface World {
  readonly root: Script
  readonly workers?: Readonly<Record<string, Script>>
  readonly runtime?: HostRuntime
  readonly cfg?: Partial<KovoEngineConfig>
  readonly spendUsd?: () => number
  /** Runs inside every sandbox command. */
  readonly onShell?: (command: string) => Promise<void>
  readonly runScratchDir?: string
  readonly sourceRead?: string
}

function start(w: World) {
  const served: Served[] = []
  const counters = new Map<string, number>()
  const transcript: RuntimeTranscriptTurn[] = []
  const rootTurnsBegun: number[] = []
  const agentOf = (id: string): string => id.split('.')[0]!
  const llm = endsByTask({
    model: 'mock',
    contextWindow: 200_000,
    calls: () => served.length,
    spendUsd: () => 0,
    async complete(req) {
      const { id } = req.conversation!
      const n = served.filter(s => agentOf(s.id) === agentOf(id)).length
      served.push({
        id,
        messages: req.messages.map(m => JSON.stringify(m)),
        tools: (req.tools ?? []).map(t => t.function.name),
      })
      const script = agentOf(id) === ROOT ? w.root : w.workers?.[id]
      assert.ok(script, `no script for ${id}`)
      const stopped = new Promise<never>((_, reject) => {
        req.signal?.addEventListener('abort', () => reject(req.signal!.reason), { once: true })
      })
      return Promise.race([script(n, req), stopped])
    },
  })
  const rt: MinimalSwarmRuntime = {
    ...inertScanRuntimePorts(),
    ...(w.runtime ? { hostRuntime: w.runtime } : {}),
    runId: 'run-reactive-root',
    allowedOrigins: [ORIGIN],
    llm,
    personas: [{ id: 'alice', authenticated: true, tenant: null, role: null }],
    broker: { send: async () => ({ status: 200, headers: {}, body: '{}' }), factLogCount: () => 0 },
    kernel: testKernelPort({
      listOracles: () => ['cross_tenant_read'],
      postSourceLead: () => {},
      runProofScript: async input => ({
        confirmed: true,
        oracle: input.oracle,
        round: 2,
        receiptId: 'rcpt-1',
        receipt: {},
      }),
    }),
    vault: { listTemplates: () => [], listConcreteGets: () => [], roleDenialCount: () => 0 },
    surface: { read: () => null },
    repo: sourceRepoPort(),
    sandbox: {
      execBash: async ({ command }) => {
        await w.onShell?.(command)
        return inlineSandboxExecResult({ stdout: `ran ${command}` })
      },
    },
    transcript: { recordTurn: t => void transcript.push(t), flush: async () => {} },
    loopTimeline: {
      ...UNRECORDED_LOOP,
      openAgent: ({ kind }) =>
        kind === 'root'
          ? { ...UNRECORDED_AGENT, beginTurn: turn => void rootTurnsBegun.push(turn) }
          : UNRECORDED_AGENT,
    },
    telemetry: {
      recordEvent: () => undefined,
      recordCounter: (n, d = 1) => void counters.set(n, (counters.get(n) ?? 0) + d),
      spendUsd: w.spendUsd ?? (() => 0),
      mainPartMoney: () => moneyLeft(w.cfg?.budgetUsd ?? 50, w.spendUsd?.() ?? 0),
      elapsedSec: () => 1,
    },
    runScratchDir: w.runScratchDir ?? null,
  }
  if (w.sourceRead !== undefined) {
    assert.equal(
      rt.surfaceLedger.recordSourceSpelling({ origin: ORIGIN, method: 'GET', path: w.sourceRead })
        .kind,
      'recorded',
    )
  }
  const result = codingSwarmEngine.run(rt, {
    target: `${ORIGIN}/`,
    budgetUsd: 50,
    deadlineMs: undefined,
    signal: undefined,
    concurrencyTopology: { explicitOverride: 4 },
    ...w.cfg,
  })
  result.catch(() => {}) // awaited by each test; a failure surfaces there
  const c = (name: string): number => counters.get(`coding_swarm.${name}`) ?? 0
  const roots = (): readonly Served[] => served.filter(s => agentOf(s.id) === ROOT)
  const workerSettled = () => until('a worker settled', () => c('worker.settled') > 0)
  /** What root request `i` holds beyond the previous request of its conversation. */
  const added = (i: number): string => {
    const [now, before] = [roots()[i]!, roots()[i - 1]]
    const from = before?.id === now.id ? before.messages.length : 0
    return now.messages.slice(from).join('\n')
  }
  return { result, c, roots, added, transcript, rootTurnsBegun, workerSettled }
}

/** The worker-event pushes a request holds. */
const pushesIn = (s: Served): readonly string[] =>
  s.messages.filter(m => m.includes('[worker events '))

/** Within each conversation, every request extends the previous one byte for byte. */
function assertKvPrefix(roots: readonly Served[]): void {
  roots.forEach((s, i) => {
    const before = roots[i - 1]
    if (before?.id !== s.id) return
    assert.deepEqual(s.messages.slice(0, before.messages.length), before.messages, `turn ${i}`)
  })
}

/** A worker that waits for `go`, then reports `text` (the second reply ends its session). */
const reportsAfter =
  (go: Promise<void>, text: string): Script =>
  async () => {
    await go
    return reply(text)
  }

describe('event-driven Root', () => {
  it('(1) a text-only reply parks with no model call until a worker exits; a fact never wakes it', async () => {
    const [post, exit] = [gate(), gate()]
    const run = start({
      root: n =>
        reply(
          n === 1 ? 'Waiting for w1.' : '',
          n === 0 ? [spawn('src/a')] : n === 1 ? [] : [FINISH],
        ),
      workers: {
        w1: async n => {
          if (n === 0) {
            await post.opened
            return reply('', [bash('kovo-board fact --basis source_only "ids are uuids"')])
          }
          await exit.opened
          return reply('REPORT w1')
        },
      },
    })
    await until('the Root parked', () => run.c('root.parked') === 1)
    post.open()
    await until('the fact was posted', () => run.c('board.fact_posted') === 1)
    await settle()
    assert.equal(run.roots().length, 2, 'parked: no model call')
    assert.deepEqual(run.rootTurnsBegun, [1, 2], 'idle time is not part of any turn')
    exit.open()
    await run.result
    assert.equal(run.roots().length, 3)
    assert.match(run.added(2), /\[worker events e1\] reports=1 running=0/)
    assert.match(run.added(2), /REPORT w1/)
    assert.match(run.added(2), /ids are uuids/, 'the fact arrives with the next turn')
    assert.equal(run.c('root.narration_only'), 0, 'a yield is not idle narration')
    assertKvPrefix(run.roots())
  })

  it('(1b) a lead wakes a parked Root with its board line while its poster keeps running', async () => {
    const [post, exit] = [gate(), gate()]
    const run = start({
      root: n =>
        n === 0 ? reply('', [spawn('src/a')]) : n < 3 ? reply('Waiting.') : reply('', [FINISH]),
      workers: {
        w1: async n => {
          await (n === 0 ? post : exit).opened
          return n === 0
            ? reply('', [bash("kovo-board lead src/a --route 'GET /api/a' owner check skipped")])
            : reply('REPORT w1')
        },
      },
    })
    await until('parked', () => run.c('root.parked') === 1)
    post.open()
    await until('parked again', () => run.c('root.parked') === 2)
    assert.equal(run.roots().length, 3, 'one turn per lead')
    assert.match(run.added(2), /#\d+ lead \(w1\) -> src\/a \[GET \/api\/a\]: owner check skipped/)
    assert.equal(pushesIn(run.roots()[2]!).length, 0, 'w1 still runs')
    exit.open()
    await run.result
    assert.doesNotMatch(run.added(3), /open_lead /, 'a lead read as its board line is not repeated')
    assertKvPrefix(run.roots())
  })

  it('(2) an exit during a model call is not lost and holds that call’s finish_scan', async () => {
    const run = start({
      root: async n => {
        if (n === 0) return reply('', [spawn('src/a')])
        if (n === 1) await run.workerSettled()
        return reply('', [FINISH])
      },
      workers: { w1: () => reply('REPORT w1') },
    })
    await run.result
    assert.equal(run.roots().length, 3)
    assert.match(run.added(2), /not delivered yet \(active_children=0 uncollected_reports=1\)/)
    assert.match(run.added(2), /REPORT w1/)
    assert.equal(run.c('root.parked'), 0, 'an uncollected report never parks')
    assert.equal(run.c('root.finish.inconclusive'), 1)
  })

  it('(3) an exit during bash is pushed once, on the next turn, on a byte-identical prefix', async () => {
    const run = start({
      root: n =>
        reply('', n === 0 ? [spawn('src/a')] : n < 4 ? [bash(`cat src/f${n}.ts`)] : [FINISH]),
      workers: { w1: () => reply('REPORT w1') },
      onShell: async command => {
        if (command.includes('f1.ts')) await run.workerSettled()
      },
    })
    await run.result
    assert.deepEqual(
      run.roots().map(s => pushesIn(s).length),
      [0, 0, 1, 1, 1],
    )
    assert.match(run.added(2), /REPORT w1/)
    assertKvPrefix(run.roots())
  })

  it('(4a) a proactive checkpoint precedes the push, so the fresh conversation holds the report', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'reactive-root-'))
    try {
      const run = start({
        root: async n => {
          if (n === 0) return reply('', [spawn('src/a')])
          if (n > 1) return reply('', [FINISH])
          await run.workerSettled()
          return reply('', [bash('ls')], NEARLY_FULL)
        },
        workers: { w1: () => reply('REPORT w1') },
        runScratchDir: dir,
      })
      await run.result
      const [, , fresh] = run.roots()
      assert.equal(fresh!.id, `${ROOT}.r1`)
      assert.equal(pushesIn(fresh!).length, 1)
      assert.match(pushesIn(fresh!)[0]!, /REPORT w1/)
      const files = readdirSync(dir, { recursive: true, encoding: 'utf8' })
      const archive = files.find(f => f.endsWith(`${ROOT}/sessions/${ROOT}.jsonl`))
      assert.ok(archive, files.join('\n'))
      const lines = readFileSync(join(dir, archive), 'utf8').trimEnd().split('\n')
      const roles = lines.map(l => (JSON.parse(l) as { role: string }).role)
      assert.equal(roles[0], 'system')
      assert.ok(!lines.some(l => l.includes('[worker events ')), 'nothing unread was archived')
      // The durable transcript reads back in order, with the push labelled.
      const turns = run.transcript.filter(t => t.sessionId.endsWith(`:${ROOT}`))
      assert.deepEqual(
        turns.map(t => t.turnIndex),
        turns.map((_, i) => i),
      )
      assert.deepEqual(
        turns.flatMap(t => t.metadata?.workerEvents ?? []),
        ['e1'],
      )
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('(4b) a reactive checkpoint pushes the same unacknowledged batch again', async () => {
    const run = start({
      sourceRead: '/pending',
      root: async n => {
        if (n === 0) return reply('', [spawn('src/a')])
        if (n === 1) {
          await run.workerSettled()
          return reply('', [bash('ls')])
        }
        if (n === 2)
          throw new ProviderFailureError('prompt too long', {
            kind: 'context_overflow',
            status: 400,
          })
        return reply('', n === 3 ? [bash('ls')] : [FINISH])
      },
      workers: { w1: () => reply('REPORT w1') },
    })
    await run.result
    const [, , rejected, fresh, next] = run.roots()
    assert.equal(fresh!.id, `${ROOT}.r1`)
    assert.equal(pushesIn(rejected!).length, 1)
    for (const { messages } of [rejected!, next!])
      assert.ok(messages.some(m => m.includes('[host facts] unsent_source_reads=1 [')))
    assert.deepEqual(pushesIn(fresh!), pushesIn(rejected!), 'byte-identical')
    assert.equal(pushesIn(next!).length, 1, 'acknowledged: never pushed a third time')
    assert.equal(run.c('root.finish.inconclusive'), 1)
  })

  it('(4c) empty responses acknowledge nothing: the session they reset to is given the report', async () => {
    const run = start({
      root: async n => {
        if (n === 0) return reply('', [spawn('src/a')])
        if (n === 1) {
          await run.workerSettled()
          return reply('', [bash('ls')])
        }
        return n < 5 ? reply('') : reply('', [FINISH])
      },
      workers: { w1: () => reply('REPORT w1') },
    })
    await run.result
    assert.deepEqual(
      run.roots().map(s => [s.id, pushesIn(s).length]),
      [
        [ROOT, 0],
        [ROOT, 0],
        [ROOT, 1],
        [ROOT, 1],
        [ROOT, 1],
        [`${ROOT}.r1`, 1],
      ],
    )
  })

  it('(5) a held finish_scan parks when repeated, and never hides a bash result of its turn', async () => {
    const [note, exit] = [gate(), gate()]
    const run = start({
      root: n =>
        reply('', n === 0 ? [spawn('src/a')] : n === 1 ? [bash('cat src/a.ts'), FINISH] : [FINISH]),
      workers: {
        w1: async n => {
          if (n === 0) {
            await note.opened
            return reply('', [
              bash("kovo-board lead src/a --route 'GET /a' 'auth is in middleware'"),
            ])
          }
          await exit.opened
          return reply('REPORT w1')
        },
      },
    })
    await until('the bare finish_scan parked', () => run.c('root.parked') === 1)
    assert.equal(run.roots().length, 3, '[bash, finish_scan] is answered by a turn that reads bash')
    assert.match(run.added(2), /ran cat src\/a\.ts/)
    note.open()
    await until('the repeated finish_scan parked', () => run.c('root.parked') === 2)
    await settle()
    assert.equal(run.roots().length, 4, 'one turn per event, never a spin')
    assert.match(run.added(3), /lead \(w1\) -> src\/a \[GET \/a\]: auth is in middleware/)
    exit.open()
    await run.result
    assert.equal(run.roots().length, 5)
    assert.match(run.added(4), /REPORT w1/)
    assert.equal(run.c('root.finish.refused_children_in_flight'), 3)
    assert.equal(run.c('root.finish.inconclusive'), 1)
    assertKvPrefix(run.roots())
  })

  it('(6) a confirmation wakes a parked Root while its worker keeps running', async () => {
    const [prove, exit] = [gate(), gate()]
    const run = start({
      root: n =>
        n === 0 ? reply('', [spawn('src/a')]) : n < 3 ? reply('Waiting.') : reply('', [FINISH]),
      workers: {
        w1: async n => {
          await (n === 0 ? prove : exit).opened
          return n === 0
            ? reply('', [
                bash('kovo-run --prove cross_tenant_read --op "GET /api/items/{id}"', 'proof'),
              ])
            : reply('REPORT w1')
        },
      },
    })
    await until('parked', () => run.c('root.parked') === 1)
    prove.open()
    await until('parked again', () => run.c('root.parked') === 2)
    assert.equal(run.roots().length, 3)
    assert.match(run.added(2), /confirmed cross_tenant_read .*by w1/)
    assert.equal(pushesIn(run.roots()[2]!).length, 0, 'w1 still runs')
    exit.open()
    await run.result
  })

  it('(7) a silent worker is reported once per 300 s episode, and again only after progress', async () => {
    const runtime = virtualHostRuntime()
    const steps = [gate(), gate(), gate()]
    const run = start({
      runtime,
      root: n =>
        n === 0 ? reply('', [spawn('src/a')]) : n < 4 ? reply('Waiting.') : reply('', [FINISH]),
      workers: {
        w1: async n => {
          await steps[Math.min(n, 2)]!.opened
          return n < 2 ? reply('', [bash('ls')]) : reply('REPORT w1')
        },
      },
    })
    const parked = (n: number) => until(`park ${n}`, () => run.c('root.parked') === n)
    await parked(1)
    await runtime.advance(200_000)
    steps[0]!.open() // progress before the bound: the timer re-arms without a wake
    await settle()
    await runtime.advance(MAX_PROVE_ROUND_TIMEOUT_MS - 1)
    await settle()
    assert.equal(run.roots().length, 2, 'silent for less than the bound')
    await runtime.advance(1)
    await parked(2)
    assert.equal(run.roots().length, 3)
    assert.match(run.added(2), /quiet_worker=w1 silent_sec=300/)
    assert.match(run.added(2), /running .*\\"workerId\\":\\"w1\\"/)
    await runtime.advance(3 * MAX_PROVE_ROUND_TIMEOUT_MS)
    await settle()
    assert.equal(run.roots().length, 3, 'one push per silent episode')
    steps[1]!.open()
    await settle()
    await runtime.advance(MAX_PROVE_ROUND_TIMEOUT_MS)
    await parked(3)
    assert.match(run.added(3), /\[worker events e2\][^]*quiet_worker=w1 silent_sec=300/)
    steps[2]!.open()
    await run.result
    assert.equal(run.c('root.events.quiet_workers'), 2)
    assert.equal(runtime.pendingTimers(), 0)
  })

  it('(8) an abort and a spent budget release the park without another Root call', async () => {
    const waiting: Script = n => (n === 0 ? reply('', [spawn('src/a')]) : reply('Waiting.'))
    const stop = new AbortController()
    const aborted = start({
      root: waiting,
      workers: { w1: reportsAfter(gate().opened, 'never') },
      cfg: { signal: stop.signal },
    })
    await until('parked', () => aborted.c('root.parked') === 1)
    stop.abort()
    await aborted.result
    assert.equal(aborted.roots().length, 2)
    assert.equal(aborted.c('stop_gate.upstream_aborted'), 1)

    let spent = 0
    const go = gate()
    const broke = start({
      root: waiting,
      workers: {
        w1: async () => {
          await go.opened
          spent = 50
          return reply('', [bash('ls')])
        },
      },
      spendUsd: () => spent,
    })
    await until('parked', () => broke.c('root.parked') === 1)
    go.open()
    await broke.result
    assert.equal(
      broke.roots().length,
      2,
      'the worker exits on its refused turn; the Root stops too',
    )
    assert.equal(broke.c('stop_gate.usd_budget'), 1)
  })

  it('(9) a wave, a $0 sleep, a push with the frontier, a second wave and a finish, with no wait tool', async () => {
    const exits = [gate(), gate()]
    const run = start({
      sourceRead: '/pending',
      root: n => {
        if (n === 0) return reply('', [spawn('src/a')])
        if (n === 2) return reply('', [spawn('src/b')])
        return n < 4 ? reply('Waiting.') : reply('', [FINISH])
      },
      workers: {
        w1: reportsAfter(exits[0]!.opened, 'REPORT w1'),
        w2: reportsAfter(exits[1]!.opened, 'REPORT w2'),
      },
    })
    for (const [i, exit] of exits.entries()) {
      await until(`park ${i + 1}`, () => run.c('root.parked') === i + 1)
      exit.open()
    }
    await run.result
    assert.equal(run.roots().length, 5)
    for (const { tools } of run.roots())
      assert.deepEqual(tools, [
        ...['bash', 'spawn_worker', 'message_worker', 'stop_worker', 'finish_scan'],
      ])
    for (const [turn, id] of [
      [2, 'w1'],
      [4, 'w2'],
    ] as const) {
      const push = pushesIn(run.roots()[turn]!).at(-1)!
      const { content } = JSON.parse(push) as { content: string }
      const rows = content.split('\n')
      assert.ok(rows[1]!.startsWith(`report {"workerId":"${id}"`), content)
      assert.deepEqual(
        rows.filter(row => row.startsWith('frontier_')),
        [],
      )
      const { messages } = run.roots()[turn]!
      const stated = messages.filter(m => m.includes('[host facts] unsent_source_reads='))
      assert.equal(stated.length, 1, 'the unsent read is stated once, on a progress line')
      const coverage = rows.at(-1) ?? ''
      assert.match(coverage, /^route_coverage=\S+\/route-coverage\.json$/)
      const progress = run.roots()[turn]!.messages.findLast(m => m.includes('[host progress]'))
      assert.ok(progress?.includes(coverage), progress ?? 'missing host progress')
    }
    assert.equal(run.c('root.finish.inconclusive'), 1)
    assert.equal(run.c('root.finish.refused_children_in_flight'), 0)
    assertKvPrefix(run.roots())
  })

  it('a recorded wait_for_workers result of an older run still parses', () => {
    const row = { kind: 'delivered', reports: 1, openLeads: 2 }
    assert.deepEqual(callResultSchema.parse(row), row)
  })

  it('a Root without workers never parks: its reply is answered at once and the scan stays open', async () => {
    const run = start({ root: n => (n === 0 ? reply('All reviewed.') : reply('', [FINISH])) })
    await run.result
    assert.equal(run.roots().length, 2)
    assert.match(run.added(1), /No tool called \(narration only\)[^]*stays open until finish_scan/)
    assert.equal(pushesIn(run.roots()[1]!).length, 0)
    assert.equal(run.c('root.parked'), 0)
    assert.equal(run.c('root.narration_only'), 1)
  })
})
