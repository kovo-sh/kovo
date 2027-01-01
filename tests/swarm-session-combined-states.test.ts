/**
 * What happens when two things of a running scan meet (`<5s`, `$0`): the real engine, pool and worker loop over a scripted
 * model, kernel and workspace.
 *   - sub-worker: a stop while proof rounds run, two stops, a worker that ends before its stop lands, a stop after that, and a
 *     worker the drain gave up;
 *   - worker reports: one that arrives while another is unread, one pushed and not read yet, one pushed before a checkpoint;
 *   - main session: a yield beside an unread tool result, and a report that arrives while the session wants to end.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import { SWARM_DRAIN_FLUSH_GRACE_MS } from '../src/server/core/budgets/run-safety-budgets-swarm.ts'
import { liveHostRuntime, type HostRuntime } from '../src/server/core/fx/host-runtime.ts'
import type { ProofScriptInput } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import { RefusedWriteFrontier } from '../src/server/engine/coding-swarm/refused-write-lead.ts'
import { SwarmBoard, UNANCHORED_LEAD } from '../src/server/engine/coding-swarm/swarm-board.ts'
import { SwarmWorkerPool } from '../src/server/engine/coding-swarm/swarm-worker-loop.ts'
import {
  dispatchCodingSwarmBuiltin,
  type RelayedToolHandlers,
} from '../src/server/engine/coding-swarm/tool-surface.ts'
import {
  createSwarmRunLedger,
  type MinimalSwarmRuntime,
  type SwarmLlmPort,
  type SwarmLlmRequest,
  type SwarmLlmResponse,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import { chaosRuntime } from './helpers/engine-chaos-harness.ts'
import { UNMETERED_OUTAGE } from './helpers/outage-account.ts'
import { virtualHostRuntime } from './helpers/virtual-host-runtime.ts'
import { nextReports } from './helpers/worker-events.ts'

const TARGET = 'http://app.test'
const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})
const tempDir = (): string => {
  const d = mkdtempSync(join(tmpdir(), 'kovo-combined-'))
  roots.push(d)
  return d
}
/** Waits until `done`, one turn of the event loop at a time. */
const until = async (done: () => boolean): Promise<void> => {
  while (!done()) await new Promise(r => setImmediate(r))
}
const settle = async (): Promise<void> => {
  for (let i = 0; i < 20; i += 1) await new Promise(r => setImmediate(r))
}

type Call = readonly [name: string, args: Record<string, unknown>]
let callSeq = 0
function served(text: string, calls: readonly Call[] = [], inputTokens = 100): SwarmLlmResponse {
  return {
    text,
    toolCalls: calls.map(([name, args]) => ({
      id: `call-${++callSeq}`,
      type: 'function',
      function: { name, arguments: JSON.stringify(args) },
    })),
    finishReason: calls.length > 0 ? 'tool_calls' : 'stop',
    model: 'fixture',
    usage: { inputTokens, cachedInputTokens: 0, outputTokens: 10, costUsd: 0 },
  }
}
const ends = (summary: string) => served('', [['end_task', { summary }]])
const llmOf = (
  complete: (req: SwarmLlmRequest) => SwarmLlmResponse | Promise<SwarmLlmResponse>,
): SwarmLlmPort => ({
  ...{ model: 'fixture', contextWindow: 200_000, calls: () => 0, spendUsd: () => 0 },
  complete: async req => complete(req),
})

/**
 * One prover `w1` in a workspace, whose shell can leave `kovo-run --prove` rounds behind (`prove`). Each round settles when the test
 * says so, whatever its caller's signal does.
 */
function workerInShell(
  o: {
    readonly answer?: Promise<SwarmLlmResponse>
    readonly hostRuntime?: HostRuntime
    readonly deadlineMs?: number
  } = {},
) {
  const answer = o.answer ?? new Promise<SwarmLlmResponse>(() => {})
  const state: { handlers: RelayedToolHandlers | null; asked: boolean; releasing: boolean } = {
    ...{ handlers: null, asked: false, releasing: false },
  }
  const llm = llmOf(() => {
    state.asked = true
    return answer
  })
  const rounds: {
    readonly signal: AbortSignal
    readonly sessionEnd: AbortSignal
    readonly end: () => void
  }[] = []
  const { rt, c } = chaosRuntime({
    ...{ runId: 'combined', target: TARGET, llm },
    kernel: {
      runProofScript: async (input: ProofScriptInput) => {
        const { caller } = input
        assert.ok(caller?.kind === 'swarm_worker')
        const { promise, resolve } = Promise.withResolvers<void>()
        rounds.push({ signal: caller.signal, sessionEnd: caller.sessionEnd, end: resolve })
        await promise
        return { confirmed: false, oracle: input.oracle, round: 2, reasonCode: 'no_differential' }
      },
    },
  })
  const release = Promise.withResolvers<void>()
  const scratchDir = tempDir()
  const shared = join(scratchDir, 'shared')
  mkdirSync(shared)
  const live: MinimalSwarmRuntime = {
    ...rt,
    hostRuntime: o.hostRuntime ?? liveHostRuntime,
    workspaces: {
      kind: 'provisioned',
      leaseModeOf: () => 'sticky_workspace',
      containerOpen: () => true,
      open: async () => ({
        ...{ scratchDir, mountedAt: '/kovo-scratch' },
        shared: { hostDir: shared, mountedAt: '/kovo-shared' },
        sandbox: { execBash: () => Promise.reject(new Error('no shell in this test')) },
        bindBuiltinRelayDispatcher: handlers => {
          state.handlers = handlers
          return () => {}
        },
        release: () => {
          state.releasing = true
          return release.promise
        },
      }),
    },
  }
  const board = new SwarmBoard()
  const run = new AbortController()
  const pool = new SwarmWorkerPool({
    ...{ rt: live, llm, board, ledger: createSwarmRunLedger(), target: `${TARGET}/` },
    ...{ refusedWrites: new RefusedWriteFrontier(), sessionPrefix: 'combined' },
    ...{ signal: run.signal, admitTurn: () => !run.signal.aborted, budgetUsd: 1 },
    deadlineMs: () => o.deadlineMs ?? null,
    ...{ outage: UNMETERED_OUTAGE, contextWindow: 200_000, toolOutputMaxBytes: 64_000 },
    scratchRoot: tempDir(),
    counter: (n, d = 1) => rt.telemetry.recordCounter(`coding_swarm.${n}`, d),
    failRun: err => assert.fail(String(err)),
  })
  board.recordWorkerLifecycle('w1', { phase: 'spawned', area: 'src' })
  pool.launch({
    ...{ workerId: 'w1', area: 'src', brief: 'prove it', lead: UNANCHORED_LEAD, duty: 'prover' },
    start: { toolCallId: 'call_1', lead: null },
    context: { kind: 'fresh' },
  })
  /** The shell starts one more proof round and does not wait for it. */
  const prove = async () => {
    await until(() => state.handlers !== null)
    const argv = ['--prove', 'cross_tenant_read', '--op', 'GET /api/items/{id}']
    const before = rounds.length
    void state.handlers!.serve({ builtin: 'kovo-run', argv, stdin: 'proof script' }, own =>
      dispatchCodingSwarmBuiltin('kovo-run', argv, 'proof script', own, { kind: 'relayed' }),
    )
    await until(() => rounds.length > before)
    return rounds.at(-1)!
  }
  const grace = () =>
    Object.fromEntries(
      [
        ...['stop_deferred_active_settlement', 'stop_grace_round_settled'],
        ...['stop_grace_deadline_expired', 'stop_grace_no_wall_budget'],
      ].flatMap(n => {
        const count = c(`worker.${n}`)
        return count === undefined ? [] : [[n, count]]
      }),
    )
  return { pool, board, run, c, prove, release: release.resolve, state, grace }
}
const stoppedLines = (board: SwarmBoard) =>
  board
    .readDeltaSince(0)
    .events.flatMap(e => (e.kind === 'lifecycle' && e.phase === 'stopped' ? [e.cause] : []))

describe('sub-worker: a stop meets proof rounds', () => {
  it('waits for the last of two rounds, and the first of two stops names the cause', async () => {
    const clock = virtualHostRuntime()
    const f = workerInShell({ hostRuntime: clock })
    const [first, second] = [await f.prove(), await f.prove()]
    assert.equal(f.pool.stop('w1', 'covered'), 'stop_requested')
    assert.equal(f.pool.stop('w1', 'again'), 'already_stopping')
    const third = await f.prove() // a round may still start before the stop lands
    first.end()
    second.end()
    await settle()
    assert.equal(third.signal.aborted, false)
    assert.equal(clock.pendingTimers(), 0, 'without a deadline no timer bounds the wait')
    assert.equal(f.pool.isRunning('w1'), true)
    third.end()
    await settle()
    assert.equal(third.signal.aborted, true)
    assert.match(String(third.signal.reason), /stopped_by_root: covered/)
    assert.equal(f.pool.stop('w1', 'once more'), 'already_stopping')
    assert.deepEqual(f.grace(), {
      ...{ stop_deferred_active_settlement: 1, stop_grace_round_settled: 1 },
    })
  })

  it('at the deadline aborts the round, and the round that ends later changes nothing', async () => {
    const clock = virtualHostRuntime(1_000)
    const f = workerInShell({ hostRuntime: clock, deadlineMs: 6_000 })
    const round = await f.prove()
    f.pool.stop('w1', 'covered')
    await clock.advance(4_999)
    assert.equal(round.signal.aborted, false)
    await clock.advance(1)
    assert.equal(round.signal.aborted, true)
    round.end()
    await settle()
    assert.deepEqual(f.grace(), {
      ...{ stop_deferred_active_settlement: 1, stop_grace_deadline_expired: 1 },
    })
  })

  it('never lands on a worker that ended by itself first: its own end and report stand', async () => {
    const clock = virtualHostRuntime(1_000)
    const answer = Promise.withResolvers<SwarmLlmResponse>()
    const f = workerInShell({ answer: answer.promise, hostRuntime: clock, deadlineMs: 6_000 })
    const round = await f.prove()
    assert.equal(f.pool.stop('w1', 'covered'), 'stop_requested')
    answer.resolve(ends('nothing leaks'))
    await until(() => f.state.releasing)
    assert.equal(clock.pendingTimers(), 0, 'no timer outlives the session')
    assert.equal(f.pool.stop('w1', 'again'), 'already_stopping')
    round.end()
    await clock.advance(10_000)
    assert.equal(round.signal.aborted, false)
    assert.equal(f.pool.isRunning('w1'), true, 'it runs until its workspace is given back')
    f.release()
    const [report] = await nextReports(f.pool, f.run.signal)
    assert.deepEqual([report?.status, report?.summary], ['finished', 'nothing leaks'])
    assert.deepEqual(stoppedLines(f.board), [{ kind: 'session_ended', status: 'finished' }])
    assert.deepEqual(f.grace(), { stop_deferred_active_settlement: 1 })
  })

  it('asked after its session ended is taken once, and leaves its report as it is', async () => {
    const f = workerInShell({ answer: Promise.resolve(ends('nothing leaks')) })
    await until(() => f.state.releasing)
    assert.equal(f.pool.stop('w1', 'covered'), 'stop_requested')
    assert.equal(f.pool.stop('w1', 'again'), 'already_stopping')
    f.release()
    const [report] = await nextReports(f.pool, f.run.signal)
    assert.deepEqual([report?.status, report?.summary], ['finished', 'nothing leaks'])
    assert.equal(f.pool.stop('w1', 'late'), 'not_running')
    assert.equal(f.pool.stop('w9', 'never launched'), 'not_running')
  })
})

describe('sub-worker: the drain gives one up', () => {
  const abandoned = async () => {
    const clock = virtualHostRuntime(1_000)
    const answer = Promise.withResolvers<SwarmLlmResponse>() // the provider ignores the abort
    const f = workerInShell({ answer: answer.promise, hostRuntime: clock })
    await until(() => f.state.asked)
    f.run.abort()
    const drained = f.pool.drain()
    await clock.advance(SWARM_DRAIN_FLUSH_GRACE_MS)
    await drained
    assert.equal(f.c('worker.drain_grace_expired'), 1)
    assert.deepEqual([f.pool.busy, f.pool.isRunning('w1'), f.pool.activeFacts()], [0, false, []])
    assert.equal(f.pool.stop('w1', 'late'), 'not_running')
    await f.pool.drain() // waits no second grace
    return { ...f, answer }
  }

  it('which still settles once while the run is there', async () => {
    const f = await abandoned()
    f.answer.resolve(served('last words'))
    f.release()
    await until(() => f.pool.uncollected > 0)
    const [report] = f.pool.events.peekEvents()!.reports
    assert.deepEqual([report?.status, report?.summary], ['aborted', 'last words'])
    assert.equal(stoppedLines(f.board).length, 1)
  })

  it('which the main session had stopped before, and keeps that cause', async () => {
    const clock = virtualHostRuntime(1_000)
    const answer = Promise.withResolvers<SwarmLlmResponse>()
    const f = workerInShell({ answer: answer.promise, hostRuntime: clock })
    await until(() => f.state.asked)
    f.pool.stop('w1', 'covered')
    answer.resolve(served('last words'))
    await until(() => f.state.releasing) // and the workspace hangs
    f.run.abort()
    const drained = f.pool.drain()
    await clock.advance(SWARM_DRAIN_FLUSH_GRACE_MS)
    await drained
    f.release()
    await until(() => f.pool.uncollected > 0)
    const [report] = f.pool.events.peekEvents()!.reports
    assert.deepEqual(
      [report?.status, report?.summary],
      ['stopped_by_root', 'stopped_by_root (reason: covered)\nlast words'],
    )
  })

  it('and which writes nothing once the run is over', async () => {
    const f = await abandoned()
    f.pool.dispose()
    f.answer.resolve(served('last words'))
    f.release()
    await settle()
    assert.equal(f.pool.uncollected, 0)
    assert.deepEqual(stoppedLines(f.board), [])
    assert.equal(f.c('worker.settled'), undefined)
  })
})

interface RootTurn {
  /** Every message of the request. */
  readonly all: readonly string[]
  /** Its messages since the last answer. */
  readonly fresh: readonly string[]
  /** Lets a worker end, and waits until its report is there. */
  readonly endWorker: (id: string) => Promise<void>
}
/** The real engine: `root[n]` answers the Root's turn `n`, and each worker ends when a Root turn or `outside` says so. */
async function rootRun(
  root: readonly ((turn: RootTurn) => SwarmLlmResponse | Promise<SwarmLlmResponse>)[],
  outside: (
    endWorker: RootTurn['endWorker'],
    c: (name: string) => number | undefined,
  ) => Promise<void> = async () => {},
) {
  const ending = new Map<string, PromiseWithResolvers<void>>()
  const endOf = (id: string) => {
    const gate = ending.get(id) ?? Promise.withResolvers<void>()
    ending.set(id, gate)
    return gate
  }
  let settled = 0
  const endWorker = async (id: string): Promise<void> => {
    settled += 1
    endOf(id).resolve()
    await until(() => c('worker.settled') === settled)
  }
  let n = 0
  const llm = llmOf(async req => {
    if (!req.tools?.some(t => t.function.name === 'spawn_worker')) {
      const id = (req.conversation?.id ?? '').split('.')[0]!
      await endOf(id).promise
      return ends(`${id} is done`)
    }
    const all = req.messages.map(m => m.content ?? '')
    const fresh = all.slice(req.messages.findLastIndex(m => m.role === 'assistant') + 1)
    const turn = root[n++] ?? assert.fail(`the Root asked for turn ${n}`)
    return turn({ all, fresh, endWorker })
  })
  const { rt, c } = chaosRuntime({ runId: `combined-${++callSeq}`, target: TARGET, llm })
  const running = codingSwarmEngine.run(rt, {
    ...{ target: TARGET, budgetUsd: 1, deadlineMs: undefined },
    signal: AbortSignal.timeout(10_000),
  })
  await Promise.all([running, outside(endWorker, c)])
  assert.equal(n, root.length, 'every scripted turn was asked for')
  return { c }
}
const spawn = (area: string): Call => [
  'spawn_worker',
  { area, duty: 'prover', brief: `look at ${area}` },
]
const FINISH: Call = ['finish_scan', { disposition: 'inconclusive', summary: 'done' }]
/** Ids of the workers whose reports a list of messages pushes, one list per push. */
const pushes = (messages: readonly string[]): string[][] =>
  messages
    .filter(m => m.startsWith('[worker events '))
    .map(m => [...m.matchAll(/(w\d) is done/g)].map(([, id]) => id!))

describe('worker reports: pushed, and not read yet', () => {
  it('one push stays one through an empty answer; a report that arrives meanwhile is the next', async () => {
    let held = ''
    const { c } = await rootRun(
      [
        () => served('', [spawn('src/a'), spawn('src/b')]),
        () => served('I wait for them.'),
        async ({ fresh, endWorker }) => {
          assert.deepEqual(pushes(fresh), [['w1']])
          await endWorker('w2')
          return served('')
        },
        ({ all, fresh }) => {
          assert.deepEqual(pushes(fresh), [], 'the conversation holds it already')
          assert.deepEqual(pushes(all), [['w1']], 'and nothing new before a turn read it')
          return served('', [FINISH])
        },
        ({ all, fresh }) => {
          held = fresh[0]!
          assert.deepEqual(pushes(fresh), [['w2']])
          assert.deepEqual(pushes(all), [['w1'], ['w2']])
          return served('', [FINISH])
        },
      ],
      async (endWorker, c) => {
        await until(() => c('root.parked') === 1)
        await endWorker('w1')
      },
    )
    assert.match(held, /finish_scan not applied: .*\(active_children=0 uncollected_reports=1\)/)
    assert.equal(c('root.events.pushed'), 2)
    assert.equal(c('root.parked'), 1, 'a report that waits is never parked on')
    assert.equal(c('root.finish.refused_children_in_flight'), 1)
  })

  it('a fresh conversation is given the unread push again, and only once', async () => {
    const { c } = await rootRun(
      [
        () => served('', [spawn('src/a')]),
        async ({ endWorker }) => {
          await endWorker('w1')
          return served('', [['bash', { command: 'ls' }]])
        },
        ({ fresh }) => {
          assert.deepEqual(pushes(fresh), [['w1']])
          return served('', [], 190_000) // empty, and the conversation is full
        },
        ({ all }) => {
          assert.deepEqual(pushes(all), [['w1']])
          return served('', [['bash', { command: 'ls' }]])
        },
        ({ fresh }) => {
          assert.deepEqual(pushes(fresh), [], 'it was read')
          return served('', [FINISH])
        },
      ],
      async () => {},
    )
    assert.equal(c('root.events.pushed'), 2)
    assert.equal(c('root.finish.inconclusive'), 1)
  })
})

describe('main session: ending and waiting', () => {
  it('a held finish parks only when nothing else is unread in its turn', async () => {
    const { c } = await rootRun(
      [
        () => served('', [spawn('src/a')]),
        // The result after the held finish wakes the session at once; the one before it holds the finish too.
        () => served('', [FINISH, ['bash', { command: 'ls' }]]),
        ({ fresh }) => {
          assert.match(fresh[0]!, /finish_scan not applied/)
          return served('', [['bash', { command: 'ls' }], FINISH])
        },
        ({ fresh, all }) => {
          assert.match(fresh[1]!, /\(active_children=1 uncollected_reports=0\)/)
          assert.deepEqual(pushes(all), [], 'it was not parked until the worker ended')
          return served('', [FINISH])
        },
        ({ fresh }) => {
          assert.deepEqual(pushes(fresh), [['w1']], 'this one parked')
          return served('', [FINISH, spawn('src/b')])
        },
      ],
      async (endWorker, c) => {
        await until(() => c('root.parked') === 1)
        await endWorker('w1')
      },
    )
    assert.equal(c('root.parked'), 1)
    assert.equal(c('root.spawn'), 1, 'nothing of the turn runs after the accepted finish')
    assert.equal(c('stop.finished') ?? 0, 1)
  })

  it('a reply after a checkpoint still waits for the workers; the archived result holds the next finish no more', async () => {
    const { c } = await rootRun(
      [
        () => served('', [spawn('src/a')]),
        () => served('', [['bash', { command: 'ls' }]], 190_000),
        ({ all }) => {
          assert.match(all.join('\n'), /Unread tool results/)
          return served('I wait.')
        },
        ({ fresh }) => {
          assert.deepEqual(pushes(fresh), [['w1']])
          return served('', [FINISH])
        },
      ],
      async (endWorker, c) => {
        await until(() => c('root.parked') === 1)
        await endWorker('w1')
      },
    )
    assert.equal(c('root.finish.held_same_turn_tool_results'), undefined)
    assert.equal(c('root.finish.inconclusive'), 1)
  })
})
