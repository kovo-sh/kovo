/**
 * Run timeline, continuous loop: how the loop ended, and agents that went on in a fresh conversation. Whole runs go
 * through the production bridge, engine, prove host, kernel, relay and Store against a loopback app; only the LLM is
 * scripted, and a real host `bash` stands in for the worker container (<5s).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test, { type TestContext } from 'node:test'
import type {
  AgentChat,
  LoopEndPage,
  LoopStepPage,
  RunTimeline,
} from '../src/actions/run-timeline.ts'
import {
  atomStatus,
  chatBlocks,
  endResultLabel,
  resultLabel,
  timelineRows,
} from '../tools/run-viewer/ui/run-timeline/model.ts'
import {
  runTimelineResponse,
  type RunTimelineQuery,
} from '../src/server/api/routes/run-timeline.ts'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import { loopStopReasonOf } from '../src/server/engine/coding-swarm/loop-end-facts.ts'
import { buildCodingSwarmRuntimeFromSeam } from '../src/server/engine/coding-swarm/seam-runtime-bridge.ts'
import type {
  SwarmLlmRequest,
  SwarmLlmResponse,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import { createWorkerShellPool } from '../src/server/engine/worker-shell-pool.ts'
import { LoopReader } from '../src/server/observability/loop-timeline-reader.ts'
import {
  LOOP_EVENT_KINDS,
  openLoopTimeline,
  type LoopTimeline,
} from '../src/server/observability/loop-timeline.ts'
import type { RunTimelineEvent } from '../src/server/observability/step-record.ts'
import { ProviderFailureError } from '../src/server/runtime/llm/provider-core-errors.ts'
import type { Store } from '../src/server/store.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { hostShell } from './helpers/host-relay-shell.ts'
import { UNRECORDED_LOOP } from './helpers/inert-scan-runtime-ports.ts'
import { codeGraphSettled, withoutCodeGraphState } from './helpers/code-graph-settled.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import { endsByTask } from './helpers/ends-by-task.ts'
import { SOURCE_REPO_DIR } from './helpers/source-repo.ts'

const SECRET = 'planted-session-token-9b77aa10'
const WINDOW = 200_000
const USAGE = { inputTokens: 1200, cachedInputTokens: 800, outputTokens: 40, costUsd: 0.0021 }
/** The model says its context is nearly full: the next turn opens a fresh conversation. */
const FULL = { ...USAGE, inputTokens: WINDOW * 0.9 }

type Call = readonly [id: string, name: string, args: object]
const reply = (text: string, ...calls: readonly Call[]): SwarmLlmResponse => ({
  text,
  toolCalls: calls.map(([id, name, args]) => ({
    ...{ id, type: 'function' as const, function: { name, arguments: JSON.stringify(args) } },
  })),
  finishReason: calls.length ? 'tool_calls' : 'stop',
  usage: USAGE,
  model: 'mock-model',
})
const shell = (id: string, command: string): Call => [id, 'bash', { command }]
const spawn = (id: string, area: string): Call => [
  id,
  'spawn_worker',
  { duty: 'prover', area, brief: 'read it' },
]
const finish = (id: string): Call => [
  id,
  'finish_scan',
  { disposition: 'inconclusive', summary: 'done' },
]

interface Host {
  /** Settles only by throwing, once the agent is stopped. */
  readonly cut: () => Promise<never>
}
type Turn = (host: Host) => SwarmLlmResponse | Promise<SwarmLlmResponse>

interface RunOptions {
  readonly script: Readonly<Record<string, readonly Turn[]>>
  /** Answers each request of the target. */
  readonly answer?: () => Promise<void>
  readonly loopOf?: (recorded: LoopTimeline) => LoopTimeline
  /** The live deadline; none when absent. */
  readonly deadlineMs?: () => number
  readonly onCounter?: (name: string) => void
}

/** One whole run, each agent playing its own turns through every conversation it opens. */
async function runLoop(t: TestContext, o: RunOptions) {
  const { origin: target } = await listenDisposable(t, (req, res) => {
    req.resume()
    req.on('end', async () => {
      await o.answer?.()
      res.writeHead(req.method === 'POST' ? 201 : 200, { 'content-type': 'application/json' })
      res.end(JSON.stringify(req.method === 'POST' ? { id: '1' } : { rows: [] }))
    })
  })
  const cell = await createSeamScanRuntime({
    target,
    personas: { user_a: { headers: { authorization: `Bearer ${SECRET}` }, tenant: 't1' } },
  })
  const scratch = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-ls4-')))
  t.after(async () => {
    await cell.dispose()
    rmSync(scratch, { recursive: true, force: true })
  })
  const { seam, run } = cell.cell
  const runId = run.id
  const store = seam.storage as Store
  const pool = createWorkerShellPool({
    ...{ assignmentId: 'a1', runId, reposDir: SOURCE_REPO_DIR, capacity: 6 },
    onCloseFailed: error => assert.fail(String(error)),
    onSlowStart: () => undefined,
    backend: {
      openSession: async (_assignment, _signal, { scratchDir }) => ({
        shellExec: hostShell(t, scratchDir),
        close: async () => undefined,
      }),
    },
  })
  const declared = (method: string, pathTemplate: string) => ({
    ...{ opKey: `${method} ${pathTemplate}`, method, pathTemplate, line: 1 },
    ...{ sourceFile: 'project-spec/api.json', security: [], paramSlots: [] },
  })
  const bridge = buildCodingSwarmRuntimeFromSeam(
    {
      ...seam,
      transcript: { ...seam.transcript!, sessionId: randomUUID() },
      frontierStore: { kind: 'bound', options: { db: store.client, runId } },
      swarmRuntime: {
        ...{ ...seam.swarmRuntime!, workerShellPool: pool, runScratchDir: scratch },
        runtimeSpecRows: [
          declared('GET', '/api/never/sent'),
          declared('DELETE', `/api/keys/${SECRET}`),
        ] as never,
      },
    },
    { id: runId },
  )
  const played = new Map<string, number>()
  const seen: Record<string, SwarmLlmRequest['messages'][]> = {}
  const llm = endsByTask({
    ...{ model: 'mock-model', contextWindow: WINDOW, calls: () => 0, spendUsd: () => 0 },
    complete: async (request: SwarmLlmRequest) => {
      // Worker prompts name the code graph once it is built; the build must not race them.
      await codeGraphSettled(join(scratch, 'shared'))
      // A fresh conversation is `<agent>.r<n>`.
      const agent = request.conversation!.id.split('.', 1)[0]!
      const at = played.get(agent) ?? 0
      played.set(agent, at + 1)
      ;(seen[agent] ??= []).push(structuredClone(request.messages))
      const turn = o.script[agent]?.[at] ?? assert.fail(`unscripted turn ${at + 1} of ${agent}`)
      const { signal } = request
      const cut = () =>
        new Promise<never>((_, reject) => {
          const fail = () => reject(new Error('the request was aborted'))
          if (signal?.aborted) fail()
          else signal?.addEventListener('abort', fail, { once: true })
        })
      return turn({ cut })
    },
  })
  const { recordCounter } = bridge.runtime.telemetry
  const telemetry = {
    ...bridge.runtime.telemetry,
    elapsedSec: () => 0, // the progress line shows it: a slow host must not make two runs differ
    recordCounter: (name: string, delta?: number) => {
      recordCounter(name, delta)
      o.onCounter?.(name)
    },
  }
  const loopTimeline = (o.loopOf ?? (recorded => recorded))(bridge.runtime.loopTimeline)
  const config = {
    ...{ target: `${target}/`, budgetUsd: 1, signal: undefined, deadlineMs: undefined },
    concurrencyTopology: { explicitOverride: 6 },
  }
  const { deadlineMs } = o
  if (deadlineMs) Object.defineProperty(config, 'deadlineMs', { get: deadlineMs, enumerable: true })
  const runtime = { ...bridge.runtime, llm, telemetry, loopTimeline }
  const failure = await codingSwarmEngine.run(runtime, config).then(
    () => null,
    (error: unknown) => error,
  )
  await bridge.close()
  await pool.close()
  const get = async <T>(query: RunTimelineQuery): Promise<T> => {
    const response = runTimelineResponse(() => store, query)
    assert.equal(response.status, 200, JSON.stringify(query))
    return (await response.json()) as T
  }
  const chat = (agentId: string) =>
    get<AgentChat>({ kind: 'agent', runId, agentId, start: null, end: null })
  const page = <T = LoopStepPage>(stepId: string) => get<T>({ kind: 'step', runId, stepId })
  const timeline = () => get<RunTimeline>({ kind: 'timeline', runId })
  /** Every agent's chat, every step's page, and everything saved, checked for the credential. */
  const holdsNoSecret = async () => {
    const whole = await timeline()
    const { agents, ends } = loopIn(whole)
    const chats = await Promise.all(agents.map(({ id }) => chat(id)))
    const ids = [
      ...ends.flatMap(({ steps }) => steps),
      ...chats.flatMap(({ opening, turns, closing }) =>
        [...opening, ...turns.flatMap(({ steps }) => steps), ...closing].map(({ row }) => row),
      ),
    ].map(({ stepId }) => stepId)
    const pages = await Promise.all(ids.map(id => page<unknown>(id)))
    const texts = join(scratch, 'timeline')
    const saved = {
      events: store.eventsAfter(runId, 0, 10_000),
      ...{ whole, chats, pages },
      relayed: readdirSync(scratch).includes('timeline')
        ? readdirSync(texts).map(name => readFileSync(join(texts, name), 'utf8'))
        : [],
    }
    for (const [where, value] of Object.entries(saved))
      assert.equal(JSON.stringify(value).includes(SECRET), false, where)
  }
  return { store, scratch, runId, seen, failure, chat, page, timeline, holdsNoSecret }
}

const loopIn = ({ phases }: RunTimeline) => {
  const phase = phases.find(row => row.kind === 'loop')
  assert.ok(phase?.kind === 'loop')
  return phase
}
type Detail = NonNullable<LoopEndPage['detail']>

/** The four pages of a run's end, by kind. */
async function endOf(run: Awaited<ReturnType<typeof runLoop>>) {
  const timeline = await run.timeline()
  const { ends, agents } = loopIn(timeline)
  assert.equal(ends.length, 1)
  const [end] = ends
  const pages = await Promise.all(end!.steps.map(({ stepId }) => run.page<LoopEndPage>(stepId)))
  const detail = <K extends Detail['kind']>(kind: K) => {
    const found = pages.find(page => page.detail?.kind === kind)
    assert.ok(found?.detail, kind)
    return { row: found.row, detail: found.detail as Extract<Detail, { kind: K }> }
  }
  const labels = end!.steps.map(step => [
    step.name,
    atomStatus(step).label,
    endResultLabel(step.result),
  ])
  return { timeline, end: end!, agents, pages, detail, labels }
}

/** One request, and none of the arms the oracle compares: the kernel rejects it at once. */
const PROOF = `
  const bp = kovo.mint('booleanPair', { baseValue: '1', style: 'numeric' });
  const url = '/api/filters';
  await kovo.control('baseline', () => kovo.users.anon.fetch(url, { method: 'POST', json: { filter: bp.base } }));`
const PROVE = `kovo-run --oracle query_differential --mode sqli_boolean --op 'POST /api/filters' <<'EOF'
${PROOF}
EOF`

test('a deadline with a proof in flight: four rows in order, each with its page', async t => {
  const proofSent = Promise.withResolvers<void>()
  const tripped = Promise.withResolvers<void>()
  const leadHeld = Promise.withResolvers<void>()
  const opened = Date.now()
  let deadline = opened + 120_000
  const run = await runLoop(t, {
    deadlineMs: () => deadline,
    onCounter: name => name === 'coding_swarm.stop_gate.deadline' && tripped.resolve(),
    answer: async () => {
      proofSent.resolve()
      await tripped.promise // the proof is still running when the deadline passes
    },
    script: {
      coordinator: [
        () => reply('split the work', spawn('s1', 'src/items'), spawn('s2', `src/${SECRET}`)),
        async () => {
          await leadHeld.promise
          return reply('prove it', shell('proof', PROVE))
        },
      ],
      w1: [
        () =>
          reply(
            'a flaw',
            shell(
              'leads',
              `kovo-board lead src/items --route 'GET /items/1' 'no owner check, ${SECRET}'; exit 3`,
            ),
          ),
        () => reply('mine to prove', shell('claim', 'kovo-board claim 3')),
        async () => {
          leadHeld.resolve()
          await proofSent.promise
          deadline = Date.now()
          return reply('one more look', shell('look', 'true')) // its next turn is past the deadline
        },
      ],
      w2: [({ cut }) => cut()],
    },
  })
  assert.equal(run.failure, null)
  const { timeline, end, detail, labels, pages } = await endOf(run)
  assert.deepEqual([timeline.lostWrites, timeline.unreadableRecords], [0, 0])

  await t.test('the rows expand in the table, as those of a Turn-0 step do', () => {
    assert.deepEqual(labels, [
      ['record why it stopped', 'ok', 'deadline'],
      ['stop the remaining agents', 'ok', '2 agents'],
      ['settle open proof attempts', 'ok', '1 rejected'],
      ['save the results', 'ok', '2 untested, 1 open lead'],
    ])
    const closed = timelineRows(timeline.phases, new Set(['continuous_loop']))
    const last = closed.findLast(({ parentId }) => parentId === 'continuous_loop')!
    assert.deepEqual(
      [last.name, last.status.label, last.result, last.action.kind],
      ['End the loop', 'ok', 'deadline', 'toggle'],
    )
    const open = timelineRows(timeline.phases, new Set(['continuous_loop', end.key]))
    const steps = open.filter(({ parentId }) => parentId === end.key)
    assert.equal(steps.length, 4)
    for (const { time, action, level } of steps) {
      assert.ok(time.kind === 'recorded' && time.end.kind === 'at' && time.startedAt >= opened)
      assert.deepEqual([action.kind, level], ['open_step', 3])
    }
    for (const page of pages) assert.deepEqual(page.parent, { key: end.key, name: end.name })
  })

  await t.test('the agents, the proof, the endpoints and the leads it left', () => {
    const { agents } = detail('remaining_agents_stopped').detail
    assert.deepEqual(
      agents.map(({ agentId, work }) => [agentId, work?.role, work?.area]),
      [
        ['w1', 'worker', 'src/items'],
        ['w2', 'worker', agents[1]!.work!.area],
      ],
    )
    assert.equal(agents[1]!.row!.stop, 'deadline_passed')
    const [proof, ...others] = detail('open_proofs_settled').detail.proofs
    assert.equal(others.length, 0)
    assert.match(proof!.agent, /^Root \(/)
    assert.deepEqual([proof!.oracle, proof!.target], ['query_differential', 'POST /api/filters'])
    assert.ok(proof!.verdict.kind === 'rejected')
    const { untested, unsettled } = detail('results_saved').detail
    assert.ok(untested.kind === 'saved')
    assert.equal(untested.value.length, 2)
    assert.match(untested.value.join('\n'), /GET \/api\/never\/sent on http:\/\/127/)
    assert.deepEqual(unsettled, [{ seq: 3, route: 'GET /items/:id' }])
  })

  await t.test('the verdict is the one on the proof’s own card', async () => {
    const cards = (await run.chat('root')).turns.flatMap(({ steps }) => steps)
    const card = cards.find(({ row }) => row.name.startsWith('try to prove a flaw'))!
    const [proof] = detail('open_proofs_settled').detail.proofs
    assert.ok(proof!.verdict.kind === 'rejected')
    assert.equal(resultLabel(card.row.result as never), `rejected: ${proof!.verdict.reasonCode}`)
  })

  await t.test('a shell command keeps the Kovo tool it called as a row of its own', async () => {
    const [turn] = (await run.chat('w1')).turns
    const [block] = chatBlocks(turn!.steps).filter(({ kind }) => kind === 'tools')
    assert.ok(block?.kind === 'tools')
    const [{ call, relayed }] = block.calls as [(typeof block.calls)[number]]
    assert.equal(call.row.result && resultLabel(call.row.result), 'exit 3')
    assert.deepEqual(
      relayed.map(({ row }) => [row.name, row.result?.kind]),
      [['use the leads board', 'finished']],
    )
    const page = await run.page(relayed[0]!.row.stepId)
    assert.ok(page.detail.kind === 'relayed_tool_called')
    assert.equal(page.detail.parent?.stepId, call.row.stepId)
  })

  await run.holdsNoSecret()
  const events = run.store.eventsOfKinds(run.runId, LOOP_EVENT_KINDS)
  const own = events.filter(({ kind }) => kind.startsWith('timeline.loop_end'))
  const bytes = own.reduce((n, { detail: d }) => n + Buffer.byteLength(JSON.stringify(d)), 0)
  assert.equal(own.length, 8)
  t.diagnostic(`End the loop: ${own.length} events, ${bytes} bytes`)
})

test('an agent dies and another is stopped by the Root while a third goes on, then the Root fails', async t => {
  const died = Promise.withResolvers<void>()
  const wentOn = Promise.withResolvers<void>()
  const run = await runLoop(t, {
    script: {
      coordinator: [
        () => reply('split', spawn('s1', 'src/a'), spawn('s2', 'src/b'), spawn('s3', 'src/c')),
        () => reply('enough', ['stop', 'stop_worker', { workerId: 'w2', reason: 'covered' }]),
        async () => {
          await wentOn.promise
          throw new TypeError(`cannot go on with ${SECRET}`)
        },
      ],
      w1: [
        () => {
          setTimeout(died.resolve, 5)
          throw new TypeError(`cannot read ${SECRET}`)
        },
      ],
      w2: [({ cut }) => cut()],
      w3: [
        async () => {
          await died.promise
          return reply('still here', shell('look', 'true'))
        },
        ({ cut }) => (wentOn.resolve(), cut()),
      ],
    },
  })
  assert.ok(run.failure instanceof Error)
  const { agents, detail, end, labels } = await endOf(run)
  const endedAs = (id: string) => {
    const { state, stop } = agents.find(agent => agent.id === id)!
    return [state.kind === 'recorded' && state.outcome, stop]
  }
  assert.deepEqual(endedAs('w1'), ['failed', null])
  assert.deepEqual(endedAs('w2'), ['stopped', 'stopped_by_root'])
  assert.equal((await run.chat('w3')).turnCount, 2, 'the sibling took another turn')

  assert.equal(end.state.outcome, 'failed')
  assert.deepEqual(
    labels.map(([, ...rest]) => rest),
    [
      ['failed', 'error'],
      ['ok', '1 agent'],
      ['ok', 'none open'],
      ['ok', '2 untested, 0 open leads'],
    ],
  )
  const { state } = detail('stop_reason_recorded').row
  assert.ok(state.kind === 'failed')
  assert.match(state.error.message, /TypeError: cannot go on with /)
  assert.deepEqual(
    detail('remaining_agents_stopped').detail.agents.map(({ agentId }) => agentId),
    ['w3'],
  )
  await run.holdsNoSecret()
})

const overflow = () =>
  new ProviderFailureError('prompt too long', { kind: 'context_overflow', status: 400 })
const empty = reply('')
/** The Root restarts for each reason, and a finder whose area holds the credential once. */
const RESTARTS: RunOptions['script'] = {
  coordinator: [
    () => reply('split', spawn('s1', `src/${SECRET}`)),
    () => reply('waiting for w1'),
    () => ({ ...reply('nearly full', shell('one', 'echo one')), usage: FULL }),
    () => reply('fresh', shell('two', 'echo two')),
    () => {
      throw overflow()
    },
    () => reply('fresh again', shell('three', 'echo three')),
    ...[() => empty, () => empty, () => empty],
    () => reply('stop', finish('end')),
  ],
  w1: [
    () => ({ ...reply('nearly full', shell('look', 'true')), usage: FULL }),
    () => reply('nothing here'),
  ],
}

test('a fresh-context restart is a system line at its place in the chat', async t => {
  const run = await runLoop(t, { script: RESTARTS })
  assert.equal(run.failure, null)
  const root = await run.chat('root')
  const shape = root.turns.map(({ steps }) => chatBlocks(steps).map(({ kind }) => kind))
  assert.deepEqual(shape, [
    ['updates', 'model', 'tools'],
    ['updates', 'model'],
    ['updates', 'model', 'tools'],
    ['restart', 'updates', 'model', 'tools'],
    ['updates', 'model', 'restart', 'updates', 'model', 'tools'],
    ['updates', 'model'],
    ['updates', 'model'],
    ['updates', 'model', 'restart'],
    ['updates', 'model', 'tools'],
  ])
  const lines = root.turns.flatMap(({ steps }) =>
    steps.flatMap(({ row, detail }) =>
      detail.kind === 'context_restarted' ? [{ row, detail }] : [],
    ),
  )
  assert.deepEqual(
    lines.map(({ row, detail }) => [row.name, atomStatus(row).label, detail.reason]),
    ['context_overflow', 'context_overflow', 'empty_response_retries'].map(reason => [
      ...['restart with a fresh context', 'ok', reason],
    ]),
  )
  lines.forEach(({ detail }, index) => {
    const n = index + 1
    assert.match(detail.carriedOver!, new RegExp(`Resuming from checkpoint ${n} `))
    assert.match(detail.carriedOver!, new RegExp(`checkpoint ledger: \\S+/checkpoints/r${n}\\.md`))
  })
  const page = await run.page(lines[0]!.row.stepId)
  assert.deepEqual(page.detail, lines[0]!.detail)
  const updates = root.turns[3]!.steps[1]!.detail
  assert.ok(updates.kind === 'updates_read')
  assert.ok(updates.texts.some(text => text.includes(lines[0]!.detail.carriedOver!)))
  const { agents, labels } = await endOf(run)
  assert.equal(agents[0]!.name, 'Root (9 turns)')
  assert.deepEqual(
    labels.map(([, status, result]) => [status, result]),
    [
      ['ok', 'finished'],
      ['ok', 'none left'],
      ['ok', 'none open'],
      ['ok', '2 untested, 0 open leads'],
    ],
  )

  const finder = (await run.chat('w1')).turns.flatMap(({ steps }) => steps)
  const [line] = finder.filter(({ detail }) => detail.kind === 'context_restarted')
  assert.ok(line?.detail.kind === 'context_restarted')
  assert.match(line.detail.carriedOver!, /w1 @ src\//)
  await run.holdsNoSecret()
})

test('every agent is sent byte-identical messages across restarts with recording on, off, and failing', async t => {
  const messagesWith = async (loop?: LoopTimeline) => {
    const { seen, scratch } = await runLoop(t, {
      ...{ script: RESTARTS, loopOf: recorded => loop ?? recorded },
    })
    assert.deepEqual([seen.coordinator?.length, seen.w1?.length], [10, 2])
    const sent = withoutCodeGraphState(seen, join(scratch, 'shared'))
    const text = sent.replaceAll(scratch, 'scratch')
    return text.replaceAll(/127\.0\.0\.1:\d+/g, 'target') // each run has its own port
  }
  const broken = {
    event: () => {
      throw new Error('database is locked')
    },
  }
  const clock = { wallNow: () => 0, monotonicNow: () => 0 }
  const off = await messagesWith(UNRECORDED_LOOP)
  assert.equal(await messagesWith(), off)
  assert.equal(await messagesWith(openLoopTimeline(broken, 'run-1', 'file-1', clock)), off)
})

/** The recorder alone, on a hand-moved clock. */
function recorder() {
  const events: RunTimelineEvent[] = []
  const at = { now: 1_000 }
  const sink = {
    event: (_run: string, kind: string, _message: string, detail: Record<string, unknown>) =>
      void events.push({ kind, detail: structuredClone(detail) }),
  }
  const clock = { wallNow: () => at.now, monotonicNow: () => at.now }
  const session = () => openLoopTimeline(sink, 'run-1', 'file-1', clock)
  return { events, at, session }
}
const scrub = (text: string) => text.replaceAll(SECRET, '[gone]')
const none = () => []
const FINISHED = { reason: 'finished', failure: null, unsettled: none } as const
const endsIn = (events: RunTimelineEvent[], executing: boolean) =>
  new LoopReader(events, executing).phase().ends

test('while it ends its steps run; a host lost in between leaves them unfinished', async () => {
  const { events, at, session } = recorder()
  const { end } = session()
  const proof = Promise.withResolvers<never>()
  const open = { agentId: 'root', oracle: 'bola', target: `GET /${SECRET}`, settled: proof.promise }
  end.began({ scrub, openProofs: () => [open] })
  const statuses = (executing: boolean) =>
    endsIn(events, executing)[0]!.steps.map(({ state }) => state.kind)
  assert.deepEqual(statuses(true), ['running', 'succeeded', 'running'])
  assert.deepEqual(statuses(false), ['did_not_finish', 'succeeded', 'did_not_finish'])
  at.now += 40
  proof.reject(new Error(`gone with ${SECRET}`))
  await new Promise(setImmediate)
  end.stopReason(FINISHED)
  const count = events.length
  end.began({ scrub, openProofs: none })
  end.stopReason({ ...FINISHED, reason: 'error' })
  assert.equal(events.length, count, 'only the first call counts')
  const [{ steps }] = endsIn(events, false) as [ReturnType<typeof endsIn>[number]]
  assert.deepEqual(
    steps.map(({ state, result }) => ['durationMs' in state && state.durationMs, result]),
    [
      [0, { kind: 'stop_reason_recorded', reason: 'finished' }],
      [0, { kind: 'remaining_agents_stopped', agents: 0 }],
      [40, { kind: 'open_proofs_settled', confirmed: 0, rejected: 0, failed: 1 }],
    ],
  )
  assert.equal(JSON.stringify(events).includes(SECRET), false)
})

test('a save that failed says so, and what cannot be read is counted, never thrown', () => {
  const { events, session } = recorder()
  const { end } = session()
  let saves = 0
  const save = () => {
    saves += 1
    return { kind: 'failed', error: new Error(`disk full at ${SECRET}`) } as const
  }
  end.results(save)
  assert.deepEqual([saves, events.length], [1, 0], 'a loop that never ran saves unrecorded')
  end.began({ scrub, openProofs: () => assert.fail('unreadable') })
  end.stopReason({ ...FINISHED, unsettled: () => assert.fail('unreadable') })
  end.results(save)
  const loop = new LoopReader(events, false)
  assert.equal(loop.lostWrites, 2)
  const saved = loop.phase().ends[0]!.steps.at(-1)!
  assert.ok(saved.state.kind === 'failed')
  assert.equal(saved.state.error.message, 'disk full at [gone]')
  assert.deepEqual(saved.result, { kind: 'results_saved', untested: null, unsettled: null })
  assert.equal(saves, 2)
})

test('a resumed run has an end per attempt, and a run without these records has none', () => {
  const { events, at, session } = recorder()
  const { signal } = new AbortController()
  for (let attempt = 1; attempt <= 2; attempt += 1) {
    const loop = session()
    const root = loop.openAgent({ kind: 'root', sessionId: 'root', signal, scrub })
    root.beginTurn(1)
    void root.tool({ id: 'c1', function: { name: 'bash' } }, async () => {})
    at.now += 10
    loop.end.began({ scrub, openProofs: none })
    loop.end.stopReason(FINISHED)
    loop.end.results(() => ({ kind: 'saved', untestedCount: attempt }))
  }
  const ends = endsIn(events, false)
  assert.deepEqual(
    ends.map(({ key, name }) => [key, name]),
    [
      ['end_the_loop', 'End the loop (attempt 1)'],
      ['end_the_loop~2', 'End the loop (attempt 2)'],
    ],
  )
  const loop = new LoopReader(events, false)
  const replaced = ends.map(({ steps }) => {
    const detail = loop.endPage(steps.at(-1)!.stepId, String)?.detail
    return detail?.kind === 'results_saved' && detail.replaced
  })
  assert.deepEqual(replaced, [true, false])
  const older = events.filter(({ kind }) => !kind.startsWith('timeline.loop_end'))
  assert.deepEqual(endsIn(older, false), [])
})

test('every stop reason of the engine has a word on the page', () => {
  assert.deepEqual(
    (['usd_budget', 'turn_budget', 'origin_liveness_lost', 'upstream_aborted'] as const).map(
      loopStopReasonOf,
    ),
    ['budget', 'budget', 'target_unreachable', 'run_stopped'],
  )
  assert.equal(loopStopReasonOf('root_empty_response'), 'empty_replies')
  for (const reason of ['worker_failed', 'root_failed', 'engine_error'] as const)
    assert.equal(loopStopReasonOf(reason), 'error')
})
