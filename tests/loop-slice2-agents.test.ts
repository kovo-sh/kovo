/**
 * Run timeline, continuous loop: area workers beside the Root, recorded by the production bridge, engine and Store.
 * Only the LLM and the worker container are stood in for (no network, <5s).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test, { type TestContext } from 'node:test'
import type { AgentChat, LoopStepPage } from '../src/actions/run-timeline.ts'
import { barOf, timeAxis, timelineRows } from '../tools/run-viewer/ui/run-timeline/model.ts'
import {
  runTimelineResponse,
  type RunTimelineQuery,
} from '../src/server/api/routes/run-timeline.ts'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import { RunStoppedError } from '../src/server/engine/coding-swarm/run-stop-gate.ts'
import { buildCodingSwarmRuntimeFromSeam } from '../src/server/engine/coding-swarm/seam-runtime-bridge.ts'
import { SwarmBoard, UNANCHORED_LEAD } from '../src/server/engine/coding-swarm/swarm-board.ts'
import type {
  SwarmLlmRequest,
  SwarmLlmResponse,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import { startWorkerTimeline } from '../src/server/engine/coding-swarm/worker-timeline.ts'
import { WorkerStopRequest } from '../src/server/engine/coding-swarm/worker-stop-cause.ts'
import { createWorkerShellPool } from '../src/server/engine/worker-shell-pool.ts'
import { LoopReader } from '../src/server/observability/loop-timeline-reader.ts'
import {
  LOOP_EVENT_KINDS,
  openLoopTimeline,
  SYSTEM_PROMPT_EVENT,
  type LoopTimeline,
  type StartedAgent,
} from '../src/server/observability/loop-timeline.ts'
import type { RunTimeline } from '../src/server/observability/run-timeline-tracer.ts'
import type { RunTimelineEvent } from '../src/server/observability/step-record.ts'
import { UNRECORDED_TURN0 } from '../src/server/observability/turn0-timeline.ts'
import type { Store } from '../src/server/store.ts'
import { UNRECORDED_LOOP } from './helpers/inert-scan-runtime-ports.ts'
import { codeGraphSettled, withoutCodeGraphState } from './helpers/code-graph-settled.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import { endsByTask } from './helpers/ends-by-task.ts'
import { SOURCE_REPO_DIR } from './helpers/source-repo.ts'

const ORIGIN = 'http://127.0.0.1:9'
const SECRET = 'planted-session-token-9b77aa10'
const USAGE = { inputTokens: 1200, cachedInputTokens: 800, outputTokens: 40, costUsd: 0.0021 }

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
const spawn = (id: string, area: string, brief: string): Call => [
  id,
  'spawn_worker',
  { duty: 'prover', area, brief },
]
const shell = (id: string, command: string): Call => [id, 'bash', { command }]

/** One model turn; `cut` settles only by throwing, once the agent is stopped. */
type Turn = (host: {
  readonly cut: () => Promise<never>
  readonly stopRun: () => void
}) => SwarmLlmResponse | Promise<SwarmLlmResponse>

/** One run through the production bridge on a real Store, each agent playing its own turns. */
async function runAgents(
  t: TestContext,
  script: Readonly<Record<string, readonly Turn[]>>,
  loopOf: (recorded: LoopTimeline) => LoopTimeline = recorded => recorded,
) {
  const cell = await createSeamScanRuntime({
    target: ORIGIN,
    personas: { user_a: { headers: { authorization: `Bearer ${SECRET}` }, tenant: 't1' } },
  })
  const scratch = mkdtempSync(join(tmpdir(), 'kovo-loop-agents-'))
  t.after(async () => {
    await cell.dispose()
    rmSync(scratch, { recursive: true, force: true })
  })
  const { seam, run } = cell.cell
  const store = seam.storage as Store
  const pool = createWorkerShellPool({
    ...{ assignmentId: 'a1', runId: run.id, reposDir: SOURCE_REPO_DIR, capacity: 6 },
    onCloseFailed: error => assert.fail(String(error)),
    onSlowStart: () => undefined,
    backend: {
      openSession: async () => ({
        shellExec: async () => ({
          ...{ exitCode: 0, signal: null, timedOut: false, durationMs: 1, totalBytes: 1 },
          ...{ stdout: 'ran\n', stderr: '', truncated: false as const },
        }),
        close: async () => undefined,
      }),
    },
  })
  const bridge = buildCodingSwarmRuntimeFromSeam(
    {
      ...seam,
      transcript: { ...seam.transcript!, sessionId: randomUUID() },
      swarmRuntime: { ...seam.swarmRuntime!, workerShellPool: pool, runScratchDir: scratch },
    },
    { id: run.id },
  )
  const stop = new AbortController()
  const played = new Map<string, number>()
  const seen: Record<string, SwarmLlmRequest['messages'][]> = {}
  const llm = endsByTask({
    ...{ model: 'mock-model', contextWindow: 200_000, calls: () => 0, spendUsd: () => 0 },
    complete: async (request: SwarmLlmRequest) => {
      // Worker prompts name the code graph once it is built; the build must not race them.
      await codeGraphSettled(join(scratch, 'shared'))
      const agent = request.conversation!.id
      const at = played.get(agent) ?? 0
      played.set(agent, at + 1)
      ;(seen[agent] ??= []).push(structuredClone(request.messages))
      const turn = script[agent]?.[at] ?? assert.fail(`unscripted turn ${at + 1} of ${agent}`)
      const { signal } = request
      return turn({
        cut: () =>
          new Promise((_, reject) => {
            const fail = () => reject(new Error('the request was aborted'))
            if (signal?.aborted) fail()
            else signal?.addEventListener('abort', fail, { once: true })
          }),
        stopRun: () => stop.abort(new Error('the run was stopped')),
      })
    },
  })
  // The progress line shows whole seconds: a slow host must not make two runs differ.
  const telemetry = { ...bridge.runtime.telemetry, elapsedSec: () => 0 }
  const loopTimeline = loopOf(bridge.runtime.loopTimeline)
  const runtime = { ...bridge.runtime, llm, telemetry, loopTimeline }
  await codingSwarmEngine
    .run(runtime, {
      ...{ target: `${ORIGIN}/`, budgetUsd: 1, signal: stop.signal, deadlineMs: undefined },
      concurrencyTopology: { explicitOverride: 6 },
    })
    .catch(() => {})
  await bridge.close()
  await pool.close()
  const get = async <T>(query: RunTimelineQuery): Promise<T> => {
    const response = runTimelineResponse(() => store, query)
    assert.equal(response.status, 200, JSON.stringify(query))
    return (await response.json()) as T
  }
  const runId = run.id
  const chat = (agentId: string) =>
    get<AgentChat>({ kind: 'agent', runId, agentId, start: null, end: null })
  const page = (stepId: string) => get<LoopStepPage>({ kind: 'step', runId, stepId })
  return {
    store,
    scratch,
    runId,
    seen,
    chat,
    page,
    timeline: () => get<RunTimeline>({ kind: 'timeline', runId }),
  }
}

const loopOf = ({ phases }: RunTimeline) => {
  const phase = phases.find(row => row.kind === 'loop')
  assert.ok(phase?.kind === 'loop')
  return phase
}
/** The one step of a kind among a chat's system lines. */
function lifeOf<K extends AgentChat['opening'][number]['detail']['kind']>(
  chat: AgentChat,
  kind: K,
) {
  const found = [...chat.opening, ...chat.closing].filter(step => step.detail.kind === kind)
  assert.equal(found.length, 1, kind)
  const { row, detail } = found[0]!
  return { row, detail: detail as Extract<typeof detail, { kind: K }> }
}

test('area workers run beside the Root: rows, system lines, links, stop causes, no credential', async t => {
  const leadPosted = Promise.withResolvers<void>()
  const fourthStarted = Promise.withResolvers<void>()
  const firstDone = Promise.withResolvers<void>()
  const secondStopped = Promise.withResolvers<void>()
  const run = await runAgents(t, {
    coordinator: [
      () =>
        reply(
          'split the work',
          spawn('s1', 'src/items', `read the handlers, sign in with ${SECRET}`),
          spawn('s2', 'src/users', 'read the users'),
          spawn('s3', 'src/teams', 'read the teams'),
        ),
      async () => {
        await leadPosted.promise
        return reply('follow it', [
          's4',
          'spawn_worker',
          { duty: 'prover', area: 'src/items', brief: 'settle it', lead: 4 },
        ])
      },
      async () => {
        await firstDone.promise
        return reply('enough', ['stop', 'stop_worker', { workerId: 'w2', reason: 'covered' }])
      },
      async ({ cut, stopRun }) => {
        await secondStopped.promise
        stopRun()
        return cut()
      },
    ],
    w1: [
      () =>
        reply(
          'a flaw',
          shell('lead', "kovo-board lead src/items --route 'GET /items/1' 'no owner check'"),
        ),
      async () => {
        leadPosted.resolve()
        await fourthStarted.promise
        setTimeout(firstDone.resolve, 5)
        return reply(`Read everything with ${SECRET}.`)
      },
    ],
    w2: [({ cut }) => cut().finally(() => setTimeout(secondStopped.resolve, 5))],
    w3: [({ cut }) => cut()],
    w4: [
      () => {
        fourthStarted.resolve()
        throw new TypeError(`cannot read ${SECRET}`)
      },
    ],
  })
  const timeline = await run.timeline()
  assert.deepEqual([timeline.lostWrites, timeline.unreadableRecords], [0, 0])
  const phase = loopOf(timeline)
  const rows = timelineRows(timeline.phases, new Set(['continuous_loop'])).filter(
    ({ id, parentId }) => id === 'continuous_loop' || parentId === 'continuous_loop',
  )
  assert.deepEqual(
    rows.map(({ id, name, status, result }) => [id, name, status.label, result]),
    [
      ['continuous_loop', 'Continuous loop', 'stopped', '1 failed turn'],
      ['root', 'Root (4 turns)', 'stopped', 'run stopped'],
      ['w1', 'w1 worker: src/items', 'ok', 'finished'],
      ['w2', 'w2 worker: src/users', 'stopped', 'stopped by the Root'],
      ['w3', 'w3 worker: src/teams', 'stopped', 'run stopped'],
      ['w4', 'w4 worker: src/items', 'failed', '1 failed turn'],
      ['end_the_loop', 'End the loop', 'ok', 'run stopped'],
    ],
  )
  const agentKeys = ['confirmed', 'died', 'failedTurns', 'finished', 'id', 'name', 'state', 'stop']
  assert.deepEqual(Object.keys(phase.agents[1]!).sort(), agentKeys)
  const starts = phase.agents.map(({ state }) => state.startedAt)
  assert.deepEqual(
    starts,
    starts.toSorted((a, b) => a - b),
  )
  const axis = timeAxis(timeline.phases, 0)!
  const bars = new Map(
    rows.map(({ id, time }) => {
      assert.ok(time.kind === 'recorded')
      const { left, width } = barOf(time, axis, 0)
      return [id, { left, right: left + width }]
    }),
  )
  for (const [a, b] of [
    ['root', 'w1'],
    ['w1', 'w4'],
    ['w2', 'w3'],
  ] as const)
    assert.ok(bars.get(b)!.left < bars.get(a)!.right && bars.get(a)!.left < bars.get(b)!.right)

  const chats = new Map<string, AgentChat>()
  for (const { id } of phase.agents) chats.set(id, await run.chat(id))
  const root = chats.get('root')!
  assert.deepEqual([root.opening, root.closing], [[], []])
  const cards = root.turns[0]!.steps.flatMap(({ detail }) =>
    detail.kind === 'tool_called' ? [detail.startedAgent] : [],
  )
  assert.deepEqual(
    cards.map(card => card?.id),
    ['w1', 'w2', 'w3'],
  )
  const [stopCard] = root.turns[2]!.steps.slice(2)
  assert.ok(stopCard?.detail.kind === 'tool_called' && stopCard.detail.startedAgent === null)

  const pages: LoopStepPage[] = []
  const prompts = new Set<string>()
  for (const id of ['w1', 'w2', 'w3', 'w4']) {
    const chat = chats.get(id)!
    const start = lifeOf(chat, 'agent_started')
    const workspace = lifeOf(chat, 'workspace_opened')
    const stopped = lifeOf(chat, 'agent_stopped')
    assert.deepEqual(chat.opening, [start, workspace])
    assert.deepEqual(chat.closing, [stopped])
    assert.match(workspace.detail.folder ?? '', /\/scratch$/)
    assert.ok(chat.turnCount > 0)
    for (const { row } of [start, workspace, stopped]) pages.push(await run.page(row.stepId))
    const [startPage] = pages.slice(-3)
    assert.deepEqual([startPage!.agent.id, startPage!.turn], [id, null])
    assert.ok(startPage!.systemPrompt?.kind === 'saved')
    prompts.add(startPage!.systemPrompt.file.path)
  }
  const [prompt] = prompts
  assert.equal(prompts.size, 1)
  const sent = String(run.seen.w1![0]![0]!.content)
  assert.equal(
    readFileSync(join(run.scratch, prompt!), 'utf8'),
    sent,
    'the prompt the model was sent',
  )

  const plain = lifeOf(chats.get('w1')!, 'agent_started').detail
  assert.deepEqual([plain.startedBy, plain.role, plain.lead], ['root', 'worker', null])
  assert.match(plain.brief, /read the handlers, sign in with /)
  const onLead = lifeOf(chats.get('w4')!, 'agent_started').detail
  assert.deepEqual([onLead.startedBy, onLead.role], ['root', 'worker'])
  assert.deepEqual(onLead.lead, {
    ...{ seq: 4, route: 'GET /items/:id' },
    postedBy: { workerId: 'w1', agent: { id: 'w1', name: 'w1 worker: src/items' } },
  })
  const finished = lifeOf(chats.get('w1')!, 'agent_stopped')
  assert.match(finished.detail.report, /^Read everything with /)
  assert.deepEqual([finished.detail.confirmed, finished.detail.unsettled], [[], []])
  const died = lifeOf(chats.get('w4')!, 'agent_stopped')
  assert.ok(died.row.state.kind === 'failed')
  assert.match(died.detail.report, /TypeError: cannot read /)
  const unsettled = [{ seq: 4, route: 'GET /items/:id' }]
  assert.deepEqual(died.detail.unsettled, unsettled, 'it held its lead from the spawn on')
  const cutOff = ['w2', 'w3'].map(id => lifeOf(chats.get(id)!, 'agent_stopped').row.state)
  assert.deepEqual(
    cutOff.map(state => state.kind === 'stopped' && state.reason),
    ['stopped_by_root', 'run_stopped'],
  )
  const asked = chats.get('w2')!.turns[0]!.steps[1]!.row.state
  assert.ok(asked.kind === 'stopped' && asked.reason === 'stopped_by_root')

  const events = run.store.eventsOfKinds(run.runId, LOOP_EVENT_KINDS)
  assert.equal(events.filter(({ kind }) => kind === SYSTEM_PROMPT_EVENT).length, 1)
  const texts = {
    events: run.store.eventsAfter(run.runId, 0, 10_000),
    timeline,
    chats: [...chats],
    pages,
  }
  for (const [where, value] of Object.entries(texts))
    assert.equal(JSON.stringify(value).includes(SECRET), false, where)

  const saved = JSON.stringify(run.store.eventsAfter(run.runId, 0, 10_000))
  assert.ok(sent.includes('premise_conflict') && !saved.includes('premise_conflict'))

  const size = (some: typeof events) =>
    `${some.length} events, ${some.reduce((sum, { detail }) => sum + Buffer.byteLength(JSON.stringify(detail)), 0)} bytes`
  for (const id of ['w1', 'w2', 'w3', 'w4']) {
    const own = events.filter(({ detail }) => (detail as { agentId?: string }).agentId === id)
    const life = own.filter(({ detail }) => (detail as { turn: unknown }).turn === null)
    t.diagnostic(`${id}: ${size(own)}; of these start, workspace and stop: ${size(life)}`)
    assert.equal(life.length, 4)
  }
  t.diagnostic(`shared prompt: ${size(events.filter(({ kind }) => kind === SYSTEM_PROMPT_EVENT))}`)
})

const failingSink = {
  event: () => {
    throw new Error('database is locked')
  },
}
const clockOf = (at: { now: number }) => ({ wallNow: () => at.now, monotonicNow: () => at.now })

test('every agent is sent byte-identical messages with recording on, off, and failing to write', async t => {
  const messagesWith = async (loop?: LoopTimeline) => {
    const childDone = Promise.withResolvers<void>()
    const { seen, scratch } = await runAgents(
      t,
      {
        coordinator: [
          () => reply('split', spawn('s1', 'src/items', 'read the handlers')),
          async ({ cut, stopRun }) => {
            await childDone.promise
            stopRun()
            return cut()
          },
        ],
        w1: [
          () => reply('look', shell('c1', 'ls /repos')),
          () => {
            setTimeout(childDone.resolve, 5)
            return reply('done')
          },
        ],
      },
      recorded => loop ?? recorded,
    )
    assert.deepEqual([seen.coordinator?.length, seen.w1?.length], [2, 2])
    return withoutCodeGraphState(seen, join(scratch, 'shared'))
  }
  const failing = openLoopTimeline(failingSink, 'run-1', 'file-1', clockOf({ now: 0 }))
  const off = await messagesWith(UNRECORDED_LOOP)
  assert.equal(await messagesWith(), off)
  assert.equal(await messagesWith(failing), off)
})

/** The recorder alone, on a hand-moved clock. */
function recorder() {
  const events: RunTimelineEvent[] = []
  const at = { now: 1_000 }
  const sink = {
    event: (_run: string, kind: string, _message: string, detail: Record<string, unknown>) =>
      void events.push({ kind, detail: structuredClone(detail) }),
  }
  const session = () => openLoopTimeline(sink, 'run-1', 'file-1', clockOf(at))
  return { events, at, session }
}
const agent = (agentId: string, more: Partial<StartedAgent> = {}): StartedAgent => ({
  ...{ agentId, sessionId: `run-1:${agentId}`, signal: new AbortController().signal },
  ...{ role: 'finder', area: 'src', route: null, brief: 'read', lead: null },
  ...{ start: { by: 'root', toolCallId: 'c1' }, scrub: text => text.replaceAll(SECRET, '[gone]') },
  ...{ cutOffBy: () => 'run_stopped', savePrompt: () => assert.fail('no session opened') },
  ...more,
})
const FINISHED = {
  cause: { kind: 'session_ended', status: 'finished' },
  ...{ report: '', confirmed: [], unsettled: [] },
} as const
const unread = () => assert.fail('no transcript is read')

test('a workspace that does not open is the failed step of an agent without turns', async () => {
  const { events, session } = recorder()
  const life = session().startAgent(agent('w1', { brief: `use ${SECRET}` }))
  const boom = new Error(`mount refused for ${SECRET}`)
  const opening = life.workspace(
    () => Promise.reject(boom),
    () => assert.fail('nothing opened'),
  )
  await assert.rejects(opening, boom)
  life.stopped(() => ({
    ...FINISHED,
    ...{ cause: { kind: 'infra_outage', status: 'isolated_sandbox' }, report: `lost ${SECRET}` },
  }))
  const loop = new LoopReader(events, false)
  const chat = loop.chat('w1')!
  assert.deepEqual([chat.turns, chat.opening.length, chat.closing.length], [[], 2, 1])
  const { state } = chat.opening[1]!.row
  assert.ok(state.kind === 'failed' && state.error.message === 'mount refused for [gone]')
  assert.equal(loop.phase().agents[0]!.state.outcome, 'failed')
  const page = loop.stepPage(chat.opening[0]!.row.stepId, unread)!
  assert.equal(page.systemPrompt?.kind, 'unavailable', 'its session never opened')
  assert.equal(JSON.stringify(events).includes(SECRET), false)
})

test('an agent abandoned at the stop is cut off with its open call, and only its first stop counts', async () => {
  const { events, at, session } = recorder()
  const loop = session()
  const signal = new AbortController().signal
  const life = loop.startAgent(agent('w1', { cutOffBy: () => 'deadline_passed' }))
  const child = loop.openAgent({ kind: 'subworker', sessionId: 'run-1:w1', signal, scrub: String })
  child.beginTurn(1)
  void child.ask(3, () => new Promise<SwarmLlmResponse>(() => {}))
  assert.equal(new LoopReader(events, true).phase().agents[0]!.state.outcome, 'running')
  assert.equal(
    new LoopReader(events, false).phase().agents[0]!.state.outcome,
    'failed',
    'host lost',
  )
  at.now += 50
  life.stopped(() => ({ ...FINISHED, cause: { kind: 'run_stopped', status: 'aborted' } }))
  const count = events.length
  life.stopped(() => FINISHED)
  assert.equal(events.length, count)
  const [row] = new LoopReader(events, true).phase().agents
  assert.deepEqual([row!.state.outcome, row!.stop], ['stopped', 'deadline_passed'])
  assert.deepEqual(row!.state.end, { kind: 'at', at: 1_050 })
})

test('between two steps a live sub-agent is still running', () => {
  const { events, session } = recorder()
  session().startAgent(agent('w1'))
  const [row] = new LoopReader(events, true).phase().agents
  assert.deepEqual([row!.state.outcome, row!.state.end.kind], ['running', 'running'])
})

test('a resumed run starts another w1, and a call ID the Root used twice links to nobody', async () => {
  const { events, at, session } = recorder()
  const signal = new AbortController().signal
  for (const area of ['src/a', 'src/b']) {
    const loop = session()
    const root = loop.openAgent({ kind: 'root', sessionId: 'root', signal, scrub: String })
    const uses = area === 'src/a' ? 1 : 2
    for (let turn = 1; turn <= uses; turn += 1) {
      at.now += 10
      root.beginTurn(turn)
      await root.tool({ id: 'c1', function: { name: 'spawn_worker' } }, async () => {
        if (turn === 1) loop.startAgent(agent('w1', { area })).stopped(() => FINISHED)
      })
    }
  }
  const loop = new LoopReader(events, false)
  assert.deepEqual(
    loop.phase().agents.map(({ id, name }) => [id, name]),
    [
      ['root', 'Root (3 turns)'],
      ['w1', 'w1 finder: src/a (attempt 1)'],
      ['w1~2', 'w1 finder: src/b (attempt 2)'],
    ],
  )
  const saved = () => ({ kind: 'unavailable', reason: 'none' }) as const
  const linked = loop.chat('root')!.turns.map(({ stepIds }) => {
    const { detail } = loop.stepPage(stepIds[0]!, saved)!
    return detail.kind === 'tool_called' ? detail.startedAgent?.id : assert.fail(detail.kind)
  })
  assert.deepEqual(linked, ['w1', undefined, undefined])
})

test('what ended the run is read from its typed abort reason, and its own stop from who asked for it', async () => {
  const byRoot = new WorkerStopRequest('stopped_by_root', 'covered')
  const startedLife = () => {
    const { events, session } = recorder()
    const run = new AbortController()
    const child = new AbortController()
    const board = new SwarmBoard()
    const life = startWorkerTimeline(
      {
        rt: { loopTimeline: session(), timeline: UNRECORDED_TURN0, vaultSecrets: () => [] },
        ...{ board, scratchRoot: '/scratch', signal: run.signal },
      },
      {
        ...{ workerId: 'w1', area: 'src', brief: 'read', lead: UNANCHORED_LEAD },
        duty: 'prover',
        start: { toolCallId: 'c1', lead: null },
        context: { kind: 'fresh' },
      },
      'run-1:w1',
      AbortSignal.any([run.signal, child.signal]),
    )
    return { events, run, child, life }
  }
  const reasonAfter = (reason: unknown, own = byRoot) => {
    const { events, run, child, life } = startedLife()
    if (reason === null) child.abort(own)
    else run.abort(reason)
    const status = 'aborted' as const
    life.stopped(
      reason === null ? { kind: own.kind } : { kind: 'run_stopped', status },
      '',
      life.heldLeads(),
    )
    return new LoopReader(events, false).phase().agents[0]!.stop
  }
  assert.equal(reasonAfter(new RunStoppedError('deadline')), 'deadline_passed')
  assert.equal(reasonAfter(new RunStoppedError('usd_budget')), 'budget_spent')
  assert.equal(reasonAfter(new RunStoppedError('upstream_aborted')), 'run_stopped')
  assert.equal(reasonAfter(new Error('another')), 'run_stopped')
  assert.equal(reasonAfter(null), 'stopped_by_root')
  const bySibling = new WorkerStopRequest('sibling_confirmed', 'proved by w2')
  assert.equal(reasonAfter(null, bySibling), 'sibling_confirmed')
  for (const own of [byRoot, bySibling]) {
    const { events, child, life } = startedLife()
    child.abort(own)
    await assert.rejects(life.openWorkspace(() => Promise.reject(own)))
    await new Promise(resolve => setImmediate(resolve))
    const cut = JSON.stringify({ kind: 'stopped', reason: own.kind })
    assert.ok(JSON.stringify(events).includes(cut), 'the step the stop cut names the same asker')
  }
})
