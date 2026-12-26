/**
 * Run timeline, continuous loop: the Root's turns recorded by the production bridge, engine and Store, and served on
 * demand. Only the LLM and the worker container are stood in for (no network, <5s).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test, { type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import type {
  AgentChat,
  ChatStep,
  ChatTurn,
  LoopSpan,
  LoopStepPage,
  LoopStepRow,
} from '../src/actions/run-timeline.ts'
import {
  openChatFeed,
  unloadedTurns,
  type ChatState,
} from '../tools/run-viewer/ui/run-timeline/chat-feed.ts'
import {
  argumentsPreview,
  atomStatus,
  chatBlocks,
  hasRunningRow,
  keyAction,
  timeAxis,
  timelineRows,
  turnUsage,
} from '../tools/run-viewer/ui/run-timeline/model.ts'
import {
  runTimelineResponse,
  type RunTimelineQuery,
} from '../src/server/api/routes/run-timeline.ts'
import { hostApiResponse } from '../src/server/api/server.ts'
import { SwarmTurnRefusedError } from '../src/server/core/budgets/turn-gate.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import { createSeamTranscript } from '../src/server/engine/coding-swarm/seam-runtime-assembly.ts'
import { buildCodingSwarmRuntimeFromSeam } from '../src/server/engine/coding-swarm/seam-runtime-bridge.ts'
import type {
  SwarmLlmRequest,
  SwarmLlmResponse,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import {
  createV9DurableTranscriptWriter,
  type Option7TurnRecord,
} from '../src/server/engine/live-transcript-writer.ts'
import { createWorkerShellPool } from '../src/server/engine/worker-shell-pool.ts'
import {
  LOOP_EVENT_KINDS,
  openLoopTimeline,
  type LoopTimeline,
} from '../src/server/observability/loop-timeline.ts'
import {
  buildRunTimeline,
  RUN_TIMELINE_EVENT_KINDS,
  type RunTimeline,
  type RunTimelineEvent,
} from '../src/server/observability/run-timeline-tracer.ts'
import { UNRECORDED_TURN0 } from '../src/server/observability/turn0-timeline.ts'
import { createSessionQuery } from '../src/server/session-query/index.ts'
import { parseSessionId } from '../src/server/core/ids/custody-ids.ts'
import type { Store } from '../src/server/store.ts'
import { writeCodeGraphCorpus } from './helpers/code-graph-corpus.ts'
import { bash, runRootOverCorpus } from './helpers/code-graph-root-run.ts'
import { UNRECORDED_LOOP } from './helpers/inert-scan-runtime-ports.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import { createTestExecutionSeam, createTestSeamBridgeState } from './helpers/seam-test-factory.ts'
import { withEnv } from './helpers/with-env.ts'

const ORIGIN = 'http://127.0.0.1:9'
const SECRET = 'planted-session-token-9b77aa10'
const USAGE = { inputTokens: 1200, cachedInputTokens: 800, outputTokens: 40, costUsd: 0.0021 }

type Call = readonly [id: string, name: string, args: object]
const reply = (text: string, ...calls: readonly Call[]): SwarmLlmResponse => ({
  text,
  thinking: `thinking about ${text}`,
  toolCalls: calls.map(([id, name, args]) => ({
    id,
    type: 'function',
    function: { name, arguments: JSON.stringify(args) },
  })),
  finishReason: calls.length ? 'tool_calls' : 'stop',
  usage: USAGE,
  model: 'mock-model',
})
const shell = (id: string, command: string): Call => [id, 'bash', { command }]

/** What the scripted model does in one turn; `say` appends a host message to the Root's conversation. */
type Turn = (host: { say(content: string): void; stop(): void }) => SwarmLlmResponse

/** One Root run through the production bridge on a real Store; each shell command takes its own number of ms. */
async function runRoot(t: TestContext, turns: readonly Turn[]) {
  const cell = await createSeamScanRuntime({
    target: ORIGIN,
    repoDir: null,
    personas: { user_a: { headers: { authorization: `Bearer ${SECRET}` }, tenant: 't1' } },
  })
  const scratch = mkdtempSync(join(tmpdir(), 'kovo-loop-timeline-'))
  t.after(async () => {
    await cell.dispose()
    rmSync(scratch, { recursive: true, force: true })
  })
  const { seam, run } = cell.cell
  const store = seam.storage as Store
  const pool = createWorkerShellPool({
    ...{ assignmentId: 'a1', runId: run.id, reposDir: null, capacity: 2 },
    onCloseFailed: error => assert.fail(String(error)),
    backend: {
      openSession: async () => ({
        shellExec: async ({ command }) => {
          await delay(Number(/wait-(\d+)/.exec(command)?.[1] ?? 0))
          return {
            ...{ exitCode: 0, signal: null, timedOut: false, durationMs: 1, totalBytes: 1 },
            ...{ stdout: `ran ${SECRET}\n`, stderr: '', truncated: false as const },
          }
        },
        close: async () => undefined,
      }),
    },
  })
  // The harness has a bridge of its own on `seam.transcript`; two writers on one file can lose a turn.
  const transcript = { ...seam.transcript!, sessionId: randomUUID() }
  const bridge = buildCodingSwarmRuntimeFromSeam(
    {
      ...seam,
      transcript,
      swarmRuntime: { ...seam.swarmRuntime!, workerShellPool: pool, runScratchDir: scratch },
    },
    { id: run.id },
  )
  const stop = new AbortController()
  let calls = 0
  const llm = {
    ...{ model: 'mock-model', contextWindow: 200_000, calls: () => calls, spendUsd: () => 0 },
    complete: async (request: SwarmLlmRequest) => {
      const turn = turns[calls++] ?? assert.fail(`unscripted turn ${calls}`)
      const sessionId = `${run.id}:${request.conversation!.id}`
      return turn({
        say: content =>
          void bridge.runtime.transcript.recordTurn({
            ...{ sessionId, turnIndex: 9_999, role: 'user', content },
          }),
        stop: () => stop.abort(new Error('the run was stopped')),
      })
    },
  }
  const runtime = { ...bridge.runtime, llm }
  const failure = await codingSwarmEngine
    .run(runtime, {
      target: `${ORIGIN}/`,
      budgetUsd: 1,
      signal: stop.signal,
      deadlineMs: undefined,
    })
    .then(
      () => null,
      (error: unknown) => error,
    )
  const { transcriptDurability } = await bridge.close()
  assert.equal(transcriptDurability.error, null)
  await pool.close()
  const get = async <T>(query: RunTimelineQuery): Promise<T> => {
    const response = runTimelineResponse(() => store, query)
    assert.equal(response.status, 200, JSON.stringify(query))
    return (await response.json()) as T
  }
  return { store, runId: run.id, failure, get, transcript }
}
type Run = Awaited<ReturnType<typeof runRoot>>

/** Opens everything the way the page does: the timeline, the Root's chat, then each step's own page. */
async function openEverything({ runId, get }: Run) {
  const timeline = await get<RunTimeline>({ kind: 'timeline', runId })
  const all = { start: null, end: null }
  const chat = await get<AgentChat>({ kind: 'agent', runId, agentId: 'root', ...all })
  assert.equal(chat.turnCount, chat.turns.length)
  const turns = []
  for (const turn of chat.turns) {
    const pages = []
    for (const { row } of turn.steps)
      pages.push(await get<LoopStepPage>({ kind: 'step', runId, stepId: row.stepId }))
    turns.push({ turn, pages })
  }
  return { timeline, turns }
}

const loopOf = (timeline: RunTimeline) => {
  const phase = timeline.phases.find(row => row.key === 'continuous_loop')
  assert.ok(phase?.kind === 'loop')
  return phase
}

test('each Root turn shows its updates, model call and overlapping tool calls, loaded on demand', async t => {
  using _env = withEnv({ KOVO_DEV_RUN_TIMELINE: '1' })
  const run = await runRoot(t, [
    () =>
      reply('look around', shell('call_slow', 'echo wait-60'), shell('call_fast', 'echo wait-25')),
    ({ stop }) => {
      stop()
      throw new Error('cut off')
    },
  ])
  const { timeline, turns } = await openEverything(run)
  const phase = loopOf(timeline)
  assert.deepEqual([timeline.lostWrites, timeline.unreadableRecords], [0, 0])
  assert.deepEqual(
    phase.agents.map(agent => [agent.id, agent.name]),
    [['root', 'Root (2 turns)']],
  )
  const agentKeys = ['confirmed', 'finished', 'id', 'name', 'state', 'stop']
  assert.deepEqual(Object.keys(phase.agents[0]!).sort(), agentKeys)

  assert.deepEqual(
    turns.map(({ turn }) => [turn.name, ...turn.steps.map(({ row }) => row.name)]),
    [
      [
        'Turn 1',
        'read updates from Kovo',
        'ask the model',
        ...Array(2).fill('run a shell command'),
      ],
      ['Turn 2', 'read updates from Kovo', 'ask the model'],
    ],
  )
  const [first, last] = turns
  assert.ok(first && last)
  const [, ask, slow, fast] = first.pages
  assert.ok(ask?.detail.kind === 'model_asked' && ask.detail.saved.kind === 'saved')
  assert.deepEqual(ask.detail.saved.value, {
    reasoning: 'thinking about look around',
    reply: 'look around',
  })
  assert.deepEqual(ask.detail.served, {
    ...{ model: 'mock-model', finishReason: 'tool_calls', toolCallCount: 2 },
    ...USAGE,
  })
  for (const [page, id, command] of [
    [slow, 'call_slow', 'echo wait-60'],
    [fast, 'call_fast', 'echo wait-25'],
  ] as const) {
    assert.ok(page?.detail.kind === 'tool_called' && page.detail.saved.kind === 'saved')
    assert.equal(page.detail.toolCallId, id)
    assert.ok(page.detail.saved.value.arguments.includes(command))
    assert.match(page.detail.saved.value.output ?? '', /ran /)
  }

  // Both calls ran at once: distinct durations, and each bar starts before the other one ends.
  assert.ok(slow?.row.state.kind === 'succeeded' && fast?.row.state.kind === 'succeeded')
  assert.ok(slow.row.state.durationMs > fast.row.state.durationMs)
  const blocks = chatBlocks(first.turn.steps)
  assert.deepEqual(
    blocks.map(block => (block.kind === 'tools' ? block.calls.length : block.kind)),
    ['updates', 'model', 2],
  )
  assert.deepEqual(turnUsage(first.turn.steps), { tokens: 1240, costUsd: USAGE.costUsd })
  // The chat carries each reply and command; a tool's output is only on the call's own page.
  const chat = JSON.stringify(first.turn)
  assert.ok(chat.includes('thinking about look around') && chat.includes('echo wait-60'))
  assert.equal(chat.includes('ran '), false)

  // Turn 2's model call was cut off by the stop, which is no failure.
  assert.deepEqual(last.turn.steps[1]?.row.state.kind, 'stopped')
  assert.ok(phase.state.kind === 'recorded' && phase.state.outcome === 'stopped')
  const [updates] = last.pages
  assert.ok(updates?.detail.kind === 'updates_read')
  assert.equal(updates.detail.texts.length, 1)
  assert.match(updates.detail.texts[0]!, /^\[host progress\]/)
})

test('a range of turns reads as the whole chat does, and a resumed run keeps counting', async t => {
  using _env = withEnv({ KOVO_DEV_RUN_TIMELINE: '1' })
  const { store, runId } = await runRoot(t, [
    () => reply('one', shell('call_1', 'echo 1')),
    () => {
      throw new Error('stop here')
    },
  ])
  const signal = new AbortController().signal
  const again = openLoopTimeline(store, runId, randomUUID(), liveHostRuntime).openAgent({
    ...{ kind: 'root', sessionId: 'root', signal, scrub: String },
  })
  await delay(2)
  again.beginTurn(1)
  void again.ask(1, () => new Promise<SwarmLlmResponse>(() => {}))
  const chat = async (range: string): Promise<AgentChat> => {
    const url = `http://app-a.example/api/runs/${runId}/timeline/agents/root${range}`
    const { searchParams } = new URL(url)
    const [start, end] = [searchParams.get('start'), searchParams.get('end')]
    return (await runTimelineResponse(() => store, {
      ...{ kind: 'agent', runId, agentId: 'root', start, end },
    }).json()) as AgentChat
  }
  const all = await chat('')
  assert.deepEqual(
    all.turns.map(({ position, name, state }) => [position, name, (state as LoopSpan).outcome]),
    [
      [1, 'Turn 1 (attempt 1)', 'succeeded'],
      [2, 'Turn 2 (attempt 1)', 'failed'],
      [3, 'Turn 1 (attempt 2)', 'running'],
    ],
  )
  for (const [range, from, to] of [
    ['?start=-1', 2, 3],
    ['?start=0&end=2', 0, 2],
    ['?start=1&end=99', 1, 3],
  ] as const)
    assert.deepEqual((await chat(range)).turns, all.turns.slice(from, to), range)
})

test('the records hold no reply or tool output, and a planted credential is saved and served nowhere', async t => {
  using _env = withEnv({ KOVO_DEV_RUN_TIMELINE: '1' })
  const run = await runRoot(t, [
    ({ say }) => {
      say(`Board update: use ${SECRET} for user_a`)
      return reply(`REPLY-MARK ${SECRET}`, shell('call_1', `echo ARG-MARK ${SECRET}`))
    },
    () => {
      throw new Error(`upstream refused ${SECRET}`)
    },
  ])
  assert.ok(run.failure instanceof Error, 'the engine still sees the model error')
  const everything = await openEverything(run)
  const [, second] = everything.turns
  const [updates, ask] = second!.pages
  assert.ok(updates?.detail.kind === 'updates_read')
  assert.equal(updates.detail.texts.length, 2)
  assert.match(updates.detail.texts[0]!, /^Board update: use .+ for user_a$/)
  assert.ok(ask?.row.state.kind === 'failed')
  assert.match(ask.row.state.error.message, /upstream refused/)
  assert.ok(loopOf(everything.timeline).agents[0]?.state.outcome === 'failed')

  const events = JSON.stringify(run.store.eventsOfKinds(run.runId, LOOP_EVENT_KINDS))
  for (const copied of ['REPLY-MARK', 'ARG-MARK', 'ran '])
    assert.ok(!events.includes(copied), copied)
  const session = createSessionQuery(run.store.directory).session(
    parseSessionId(run.transcript.sessionId)!,
  )
  assert.ok(session.kind === 'read')
  const saved = JSON.stringify(session.turns)
  assert.ok(saved.includes('REPLY-MARK') && !saved.includes('Board update'))
  const served = JSON.stringify(everything)
  assert.ok(served.includes('REPLY-MARK') && served.includes('ARG-MARK'))
  const allEvents = JSON.stringify(run.store.eventsAfter(run.runId, 0, 10_000))
  for (const [where, text] of Object.entries({ allEvents, saved, served }))
    assert.equal(text.includes(SECRET), false, where)
})

const memory = () => {
  const events: RunTimelineEvent[] = []
  const state = { broken: false }
  const sink = {
    event: (_run: string, kind: string, _message: string, detail: Record<string, unknown>) => {
      if (state.broken) throw new Error('database is locked')
      events.push({ kind, detail: structuredClone(detail) })
    },
  }
  return { events, state, sink }
}

test('the Root receives byte-identical messages with recording on, off, and failing to write', async t => {
  const repo = writeCodeGraphCorpus()
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  const turns = [
    bash('kovo-board list'),
    bash('ls /kovo-shared'),
    ['finish_scan', { disposition: 'inconclusive', summary: 'done' }],
  ] as const
  const seenWith = async (loop: LoopTimeline) => {
    const { seen } = await runRootOverCorpus(repo, turns, UNRECORDED_TURN0, {}, loop)
    assert.equal(seen.length, 3)
    return JSON.stringify(seen)
  }
  const on = memory()
  const failing = memory()
  failing.state.broken = true
  const recorded = (sink: ReturnType<typeof memory>['sink']) =>
    openLoopTimeline(sink, 'run-1', 'file-1', liveHostRuntime)
  const off = await seenWith(UNRECORDED_LOOP)
  assert.equal(await seenWith(recorded(on.sink)), off)
  assert.equal(await seenWith(recorded(failing.sink)), off)
  const phase = loopOf(buildRunTimeline(on.events, false))
  assert.equal(phase.agents[0]?.name, 'Root (3 turns)')
})

test('saving host messages changes nothing a transcript reader sees', async t => {
  const turnsWith = async (loop: LoopTimeline) => {
    const directory = mkdtempSync(join(tmpdir(), 'kovo-loop-transcript-'))
    t.after(() => rmSync(directory, { recursive: true, force: true }))
    const sessionId = randomUUID()
    const observed: Option7TurnRecord[] = []
    const seam = createTestExecutionSeam({
      transcript: { directory, sessionId, secrets: [] },
      onTurn: (record: Option7TurnRecord) => void observed.push(record),
    })
    const writer = createV9DurableTranscriptWriter({ directory, sessionId })
    const binding = createSeamTranscript(createTestSeamBridgeState('run-1', seam), writer, loop)
    const { port } = binding
    const signal = new AbortController().signal
    loop.openAgent({ kind: 'root', sessionId: 'root', signal, scrub: String })
    const say = (turnIndex: number, role: 'user' | 'assistant' | 'tool', content: string) =>
      port.recordTurn({
        ...{ sessionId: 'root', turnIndex, role, content },
        ...(role === 'assistant'
          ? { metadata: { toolCalls: [{ id: `c${turnIndex}`, name: 'bash', arguments: '{}' }] } }
          : role === 'tool'
            ? { metadata: { toolCallId: `c${turnIndex - 1}` } }
            : {}),
      })
    await say(0, 'user', 'progress 1')
    await say(1, 'assistant', 'first')
    await say(2, 'tool', 'out')
    await say(3, 'user', 'progress 2')
    await say(4, 'assistant', 'second')
    await say(5, 'tool', 'out')
    await binding.close()
    const read = createSessionQuery(directory).session(parseSessionId(sessionId)!)
    assert.ok(read.kind === 'read')
    const { recorded, committed, dropped } = binding.durability()
    return {
      ...{ observed, executed: binding.turnsExecuted(), recorded, committed, dropped },
      ...{ unreadable: read.unreadableRows, orphans: read.orphanToolResults },
      turns: read.turns.map(({ turn, commitSeq, branchTurn, text, toolCalls }) => ({
        ...{ turn, commitSeq, branchTurn, text },
        calls: toolCalls.map(({ id, result }) => [id, result.kind]),
      })),
    }
  }
  const { sink } = memory()
  const on = await turnsWith(openLoopTimeline(sink, 'run-1', 'file-1', liveHostRuntime))
  assert.deepEqual(on, await turnsWith(UNRECORDED_LOOP))
  assert.deepEqual([on.executed, on.committed, on.turns.length], [2, 2, 2])
})

/** The recorder alone, on a hand-moved clock. */
function recorder() {
  const { events, state, sink } = memory()
  let now = 1_000
  const clock = { wallNow: () => now, monotonicNow: () => now }
  const loop = openLoopTimeline(sink, 'run-1', 'file-1', clock)
  const signal = new AbortController().signal
  const open = () => loop.openAgent({ kind: 'root', sessionId: 'root', signal, scrub: String })
  return { ...{ events, state, loop, open }, advance: (ms: number) => void (now += ms) }
}
const settled = () => delay(0)

test('a failed trace write is counted and never reaches the loop', async () => {
  const { events, state, open } = recorder()
  const root = open()
  state.broken = true
  root.beginTurn(1)
  const answer = reply('hello')
  assert.equal(await root.ask(3, async () => answer), answer)
  state.broken = false
  const boom = new Error('boom')
  await assert.rejects(
    root.tool({ id: 'c1', function: { name: 'bash' } }, () => Promise.reject(boom)),
    boom,
  )
  await settled()
  const timeline = buildRunTimeline(events, false)
  assert.equal(timeline.lostWrites, 3, 'the updates record and both records of the model call')
  assert.equal(loopOf(timeline).agents[0]?.state.outcome, 'failed')
})

test('a sub-worker nobody announced is not recorded, and a fresh conversation drops messages the model never read', async () => {
  const { events, loop, open } = recorder()
  const signal = new AbortController().signal
  const child = loop.openAgent({ kind: 'subworker', sessionId: 'w1', signal, scrub: String })
  child.beginTurn(1)
  await child.ask(3, async () => reply('child'))
  assert.equal(events.length, 0)
  const root = open()
  const say = (sessionId: string, role: 'system' | 'user', text: string) =>
    loop.hostMessage({ sessionId, role, text: () => text })
  say('root', 'user', 'never read')
  say('root', 'system', 'system prompt')
  say('w1', 'user', 'for another agent')
  say('root', 'user', 'resume facts')
  await root.ask(3, async () => reply('ok'))
  const [updates] = events
  assert.deepEqual((updates!.detail as { outcome: object }).outcome, {
    kind: 'succeeded',
    result: { kind: 'updates_read', texts: ['resume facts'] },
  })
})

test('a spent budget stops a model call; a live run shows it running; a dead one did not finish', async () => {
  const { events, open, advance } = recorder()
  const root = open()
  root.beginTurn(1)
  void root.ask(3, () => new Promise<SwarmLlmResponse>(() => {}))
  assert.equal(hasRunningRow(buildRunTimeline(events, true).phases), true)
  const dead = loopOf(buildRunTimeline(events, false))
  assert.ok(dead.state.kind === 'recorded')
  assert.deepEqual([dead.state.outcome, dead.state.end.kind], ['failed', 'unknown'])
  advance(10)
  const resumed = open()
  const refused = Object.create(SwarmTurnRefusedError.prototype) as Error
  await assert.rejects(resumed.ask(3, () => Promise.reject(refused)))
  await settled()
  const last = events.at(-1)!.detail as { outcome: object }
  assert.deepEqual(last.outcome, { kind: 'stopped', reason: 'budget_spent' })
})

test('an older run says the loop was not recorded and shows no time, bar or agent', () => {
  const { phases } = buildRunTimeline([], false)
  const rows = timelineRows(phases, new Set(['continuous_loop', 'root']))
  const loop = rows.filter(row => row.id === 'continuous_loop' || row.level > 1)
  assert.deepEqual(
    loop.map(({ name, status, time, action }) => [name, status.label, time.kind, action.kind]),
    [['Continuous loop', 'not recorded for this run', 'none', 'none']],
  )
  assert.equal(timeAxis(phases, 0), null)
})

test('an agent row never expands: Enter opens its chat, and a failed call marks the agent and the phase', async () => {
  const { events, open } = recorder()
  const root = open()
  root.beginTurn(1)
  await root.ask(3, async () => reply('ok'))
  await assert.rejects(
    root.tool({ id: 'c1', function: { name: 'bash' } }, () => Promise.reject(new Error('boom'))),
  )
  await settled()
  const { phases } = buildRunTimeline(events, false)
  const rows = timelineRows(phases, new Set(['continuous_loop', 'root']))
  const loop = rows.filter(row => row.id === 'continuous_loop' || row.level > 1)
  assert.deepEqual(
    loop.map(({ name, status, action }) => [name, status.tone, action.kind]),
    [
      ['Continuous loop', 'has_failure', 'toggle'],
      ['Root (1 turn)', 'has_failure', 'open_chat'],
    ],
  )
  assert.deepEqual(keyAction(rows, 'root', 'Enter'), { kind: 'open_chat', agentId: 'root' })
  assert.equal(keyAction(rows, 'root', 'ArrowRight'), null)
  assert.deepEqual(keyAction(rows, 'root', 'ArrowUp'), { kind: 'focus', id: 'continuous_loop' })
})

const call = (startedAt: number, state: LoopStepRow['state']): ChatStep => ({
  row: {
    stepId: `at-${startedAt}`,
    kind: 'tool_called',
    name: 'bash',
    startedAt,
    state,
    result: null,
  },
  detail: {
    kind: 'tool_called',
    startedAgent: null,
    saved: { kind: 'saved', value: { arguments: '{}' } },
  },
})
const took = (durationMs: number) => ({ kind: 'succeeded', durationMs }) as const

test('a non-zero exit is its own status, neither ok nor failed', () => {
  const exited = (code: number) => atomStatus({ state: took(5), result: { kind: 'exit', code } })
  assert.deepEqual(exited(0), { tone: 'ok', label: 'ok' })
  assert.deepEqual(exited(1), { tone: 'partial', label: 'exit 1' })
  assert.deepEqual(exited(2), { tone: 'partial', label: 'exit 2' })
  const error = { name: 'Error', code: null, message: 'boom' }
  const failed = { kind: 'failed', durationMs: 5, error } as const
  assert.deepEqual(atomStatus({ state: failed }), { tone: 'failed', label: 'failed' })
  assert.deepEqual(atomStatus({ state: failed, result: { kind: 'exit', code: 1 } }), {
    tone: 'failed',
    label: 'failed',
  })
})

test('only calls whose recorded times overlap are grouped', () => {
  const groups = (...steps: ChatStep[]) =>
    chatBlocks(steps).map(block => (block.kind === 'tools' ? block.calls.length : block.kind))
  assert.deepEqual(groups(call(0, took(10)), call(10, took(5)), call(20, took(5))), [1, 1, 1])
  assert.deepEqual(groups(call(0, took(10.7)), call(10, took(5))), [1, 1], 'clock rounding')
  assert.deepEqual(groups(call(0, took(30)), call(5, took(5)), call(20, took(50))), [3])
  assert.deepEqual(groups(call(0, { kind: 'running' }), call(900, { kind: 'running' })), [2])
  const lost = { kind: 'did_not_finish', label: 'did not finish' } as const
  assert.deepEqual(groups(call(0, lost), call(900, took(5))), [1, 1], 'no end was recorded')
})

test('a card previews a lone argument bare, several by name, and invalid JSON as sent', () => {
  assert.equal(argumentsPreview('{"command":"rg -n handler"}'), 'rg -n handler')
  assert.equal(argumentsPreview('{"area":"src","depth":2}'), 'area: src\ndepth: 2')
  assert.equal(argumentsPreview('{"command":'), '{"command":')
})

test('the chat loads in unbroken pieces, says what is missing, and follows a growing run', async () => {
  let count = 50
  let down = false
  const asked: [number, number | null][] = []
  const states: ChatState[] = []
  const turnAt = (position: number): ChatTurn => ({
    ...{ position, name: `Turn ${position}`, steps: [] },
    state: {
      ...{ kind: 'recorded', outcome: 'succeeded', startedAt: position },
      end: { kind: 'at', at: position + 1 },
    },
  })
  const open = (firstTurn: number | null) =>
    openChatFeed({
      firstTurn,
      load: async (start, end) => {
        asked.push([start, end])
        if (down) throw new Error('The server answered 500.')
        const all = Array.from({ length: count }, (_, index) => turnAt(index + 1))
        return {
          ...{ opening: [], closing: [], review: null },
          turnCount: count,
          turns: all.slice(start, end ?? undefined),
        }
      },
      onChange: state => void states.push(state),
    })
  const shown = async () => {
    await settled()
    const state = states.at(-1)
    assert.ok(state?.kind === 'ready')
    const { turns } = state.chat
    turns.forEach((turn, index) => assert.equal(turn.position, turns[0]!.position + index))
    return { ...unloadedTurns(state.chat), loaded: turns.length, problem: state.problem }
  }
  const newest = open(null)
  assert.deepEqual(await shown(), { earlier: 30, later: 0, loaded: 20, problem: null })
  newest.ask('earlier')
  newest.ask('earlier') // a second scroll event while the first piece loads
  assert.deepEqual(await shown(), { earlier: 10, later: 0, loaded: 40, problem: null })
  count = 53
  newest.ask('refresh')
  assert.deepEqual(await shown(), { earlier: 10, later: 0, loaded: 43, problem: null })
  assert.deepEqual(asked.at(-1), [48, null], 'only the end is read again')
  down = true
  newest.ask('earlier')
  assert.deepEqual(await shown(), {
    ...{ earlier: 10, later: 0, loaded: 43 },
    problem: 'The server answered 500.',
  })
  down = false
  newest.ask('earlier')
  assert.deepEqual(await shown(), { earlier: 0, later: 0, loaded: 53, problem: null })

  const shared = open(12)
  assert.deepEqual(await shown(), { earlier: 1, later: 32, loaded: 20, problem: null })
  count = 54
  shared.ask('refresh')
  assert.deepEqual(await shown(), { earlier: 1, later: 33, loaded: 20, problem: null })
  shared.ask('later')
  assert.deepEqual(await shown(), { earlier: 1, later: 13, loaded: 40, problem: null })
  shared.ask('latest')
  assert.deepEqual(await shown(), { earlier: 34, later: 0, loaded: 20, problem: null })
  open(999)
  assert.deepEqual(await shown(), { earlier: 34, later: 0, loaded: 20, problem: null })
})

test('every new endpoint keeps the dev-setting, run-ID and tenant checks', async t => {
  const { store, runId } = await runRoot(t, [
    () => {
      throw new Error('stop here')
    },
  ])
  const chatOf = (agentId: string, start: string | null = null, end: string | null = null) =>
    ({ kind: 'agent', runId, agentId, start, end }) as const
  const queries: RunTimelineQuery[] = [chatOf('root'), chatOf('missing', '-20')]
  {
    using _env = withEnv({ KOVO_DEV_RUN_TIMELINE: undefined })
    const closed = () => assert.fail('the store was opened')
    for (const query of queries) assert.equal(runTimelineResponse(closed, query).status, 404)
    const url = `http://app-a.example/api/runs/${runId}/timeline`
    for (const path of ['', '/agents/root', '/agents/root?start=x', '/x'])
      assert.equal(hostApiResponse(new Request(url + path))?.status, 404, path)
    assert.equal(hostApiResponse(new Request(`${url}/other/x`)), null)
  }
  using _env = withEnv({ KOVO_DEV_RUN_TIMELINE: '1' })
  const foreign = Object.create(store, {
    getRunTenant: {
      value: () => {
        throw new Error('another tenant')
      },
    },
  }) as Store
  const missing = await runTimelineResponse(() => store, {
    ...chatOf('root'),
    runId: randomUUID(),
  }).text()
  for (const query of queries) {
    const refused = runTimelineResponse(() => foreign, query)
    assert.equal(refused.status, 404)
    assert.equal(await refused.text(), missing)
    assert.equal(runTimelineResponse(() => store, { ...query, runId: '../x' }).status, 400)
  }
  const status = (query: RunTimelineQuery) => runTimelineResponse(() => store, query).status
  assert.deepEqual(queries.map(status), [200, 404])
  assert.equal(status(chatOf('root', 'x')), 400)
  const served = runTimelineResponse(() => store, chatOf('root', '5'))
  assert.equal(served.headers.get('cache-control'), 'no-store')
  const { turnCount, turns } = (await served.json()) as AgentChat
  assert.deepEqual([turnCount, turns], [1, []], 'an empty range still says how many turns exist')
  assert.ok(store.eventsOfKinds(runId, RUN_TIMELINE_EVENT_KINDS).length > 0)
})
