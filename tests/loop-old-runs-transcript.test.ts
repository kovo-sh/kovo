/**
 * Run timeline of a run older than the loop's records: every agent's chat comes from the saved transcript alone, and what
 * the transcript does not say reads "not recorded". Real Store and transcript files, no network (<5s).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { registerHooks } from 'node:module'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import test, { type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import ts from 'typescript-v6'
import type { AgentChat, LoopStepPage, RunTimeline } from '../src/actions/run-timeline.ts'
import {
  hasRunningRow,
  stepTimeTexts,
  timeAxis,
  timelineRows,
  turnBlocks,
  turnTimeTexts,
} from '../tools/run-viewer/ui/run-timeline/model.ts'
import { runTimelineResponse } from '../src/server/api/routes/run-timeline.ts'
import { hostApiResponse } from '../src/server/api/server.ts'
import { createProjectPersona } from '../src/server/boundary/custody/vault.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { openLoopTimeline } from '../src/server/observability/loop-timeline.ts'
import { Store } from '../src/server/store.ts'
import { withEnv } from './helpers/with-env.ts'

// Node strips types but does not compile JSX.
registerHooks({
  load(url, context, nextLoad) {
    if (!url.endsWith('.tsx')) return nextLoad(url, context)
    const { outputText } = ts.transpileModule(readFileSync(fileURLToPath(url), 'utf8'), {
      compilerOptions: {
        jsx: ts.JsxEmit.ReactJSX,
        module: ts.ModuleKind.ESNext,
        target: ts.ScriptTarget.ES2022,
      },
    })
    return { format: 'module', source: outputText, shortCircuit: true }
  },
})
const { StepDetailView } = await import('../tools/run-viewer/ui/run-timeline/step-detail.tsx')

const ORIGIN = 'https://app-a.example'
const SECRET = 'plantedcookievalue51c2d8e0'
const SAVED_AT = 1_796_850_555_011

interface Row {
  readonly branch: string
  readonly turn: number
  readonly messages: readonly object[]
  readonly usage?: object
}
const said = (text: string, calls: readonly [id: string, name: string, args: object][] = []) => ({
  role: 'assistant',
  content: [
    { type: 'thinking', thinking: `thinking about ${text}` },
    { type: 'text', text },
    ...calls.map(([id, name, args]) => ({ type: 'toolCall', id, name, arguments: args })),
  ],
})
const result = (toolCallId: string, text: string, more: object = {}) => ({
  ...{ role: 'toolResult', toolCallId, isError: false, content: [{ type: 'text', text }] },
  ...more,
})

function oldRun(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-old-run-'))
  const store = new Store(dir)
  t.after(() => {
    store.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const { id: projectId } = store.createProject({
    ...{ requestId: randomUUID(), name: 'app-a', seeds: [ORIGIN], environment: 'public' },
  })
  const persona = createProjectPersona(store, {
    ...{ projectId, requestId: randomUUID(), handle: 'user_a', roleLabel: 'Member' },
    ...{ originAllowlist: [ORIGIN], canaryMarkers: [], authKind: 'cookie' },
    secret: `sid=${SECRET}`,
  })
  const { id: runId } = store.createRun({
    ...{ requestId: randomUUID(), projectId, goal: 'An older run', sourceMode: 'public' },
    ...{ capabilityTier: 2, approvedPersonaIds: [persona.id], budgetUsd: 5, budgetRequests: 0 },
    ...{ maxRpsPerOrigin: 5, workerConcurrency: 1, workerMaxTurns: 5 },
  })
  const run = store.run(runId)
  /** Another session of the run, holding these rows. */
  const save = (rows: readonly Row[]) => {
    const { sessionId } = store.makeWorker(run, 'investigation', undefined, 'scan', 'scan')
    mkdirSync(join(dir, 'agent-sessions'), { recursive: true })
    const file = join(dir, 'agent-sessions', `${sessionId}.sqlite`)
    using db = new DatabaseSync(file)
    db.exec('CREATE TABLE entries (id TEXT PRIMARY KEY, commit_seq INTEGER, record TEXT)')
    const insert = db.prepare('INSERT INTO entries VALUES (?, ?, ?)')
    rows.forEach(({ branch, turn, messages, usage }, index) => {
      const data = { branchId: `${run.id}:${branch}`, turn, usage }
      const record = { kind: 'v9.option7.turn', model: messages, data }
      insert.run(`e${index}`, index, JSON.stringify(record))
    })
    return file
  }
  const respond = (path: string) => {
    const [, agentId, stepId] = /^\/agents\/([^?]+)|^\/(.+)/.exec(path) ?? []
    const { searchParams } = new URL(path, ORIGIN)
    const range = { start: searchParams.get('start'), end: searchParams.get('end') }
    return runTimelineResponse(
      () => store,
      agentId
        ? { kind: 'agent', runId, agentId, ...range }
        : stepId
          ? { kind: 'step', runId, stepId }
          : { kind: 'timeline', runId },
    )
  }
  const get = async <T>(path: string): Promise<T> => {
    const response = respond(path)
    assert.equal(response.status, 200, path)
    assert.equal(response.headers.get('cache-control'), 'no-store')
    return (await response.json()) as T
  }
  return { store, run, save, respond, get }
}

const USAGE = {
  ...{ model: 'mock-model', durationMs: 3400, inputTokens: 1200, cachedInputTokens: 800 },
  ...{ outputTokens: 40, costUsd: 0.0021 },
}
const ROWS: readonly Row[] = [
  { branch: 'w10', turn: 3, messages: [said('the tenth')] },
  {
    ...{ branch: 'w2', turn: 3 },
    messages: [said(`a prover ${SECRET}`, [['call|w', 'bash', { command: 'id' }]])],
  },
  { branch: 'w2.r1', turn: 5, messages: [said('a prover, restarted')] },
  {
    ...{ branch: 'coordinator', turn: 2 },
    messages: [
      said(`first ${SECRET}`, [
        ['call|1/a', 'bash', { command: `curl -b ${SECRET}` }],
        ['call|1/b', 'spawn_worker', { area: 'src' }],
      ]),
      result('call|1/a', `OUTPUT-MARK ${SECRET}`),
    ],
  },
  {
    ...{ branch: 'coordinator', turn: 4, usage: USAGE },
    messages: [
      { ...said('second', [['call|2', 'bash', { command: 'ls' }]]), timestamp: SAVED_AT },
      result('call|2', 'gone', { isError: true, timestamp: SAVED_AT, durationMs: 250 }),
    ],
  },
  // A fresh-context restart opens another conversation of the same agent.
  { branch: 'coordinator.r1', turn: 2, messages: [said('third')] },
]
const loopOf = ({ phases }: RunTimeline) => {
  const phase = phases.find(row => row.kind === 'loop')
  assert.ok(phase?.kind === 'loop')
  return phase
}

test('a run without loop records lists every agent of its saved transcript, with no made-up time', async t => {
  using _env = withEnv({ KOVO_DEV_RUN_TIMELINE: '1' })
  const { save, get } = oldRun(t)
  const before = await get<RunTimeline>('')
  assert.deepEqual([loopOf(before).state.kind, loopOf(before).agents], ['not_recorded', []])
  save(ROWS)
  const { phases, unreadableRecords } = await get<RunTimeline>('')
  assert.equal(unreadableRecords, 0)
  assert.deepEqual(
    timelineRows(phases, new Set(['continuous_loop']))
      .slice(1, 5)
      .map(({ name, status, time, action }) => [name, status.label, time.kind, action.kind]),
    [
      ['Continuous loop', 'times not recorded', 'none', 'toggle'],
      ['Root (3 turns)', 'times not recorded', 'none', 'open_chat'],
      ['w2 (2 turns)', 'times not recorded', 'none', 'open_chat'],
      ['w10 (1 turn)', 'times not recorded', 'none', 'open_chat'],
    ],
  )
  assert.deepEqual([timeAxis(phases, 0), hasRunningRow(phases)], [null, false])
})

test('its chat has every reply, reasoning and call, and marks what was not recorded', async t => {
  using _env = withEnv({ KOVO_DEV_RUN_TIMELINE: '1' })
  const { save, get, respond } = oldRun(t)
  save(ROWS)
  const chat = await get<AgentChat>('/agents/root')
  assert.deepEqual(
    [chat.turnCount, chat.turns.map(turn => turn.name)],
    [3, ['Turn 1', 'Turn 2', 'Turn 3']],
  )
  for (const [range, from, to] of [
    ['?start=-1', 2, 3],
    ['?start=0&end=2', 0, 2],
    ['?start=1&end=99', 1, 3],
  ] as const) {
    const part = await get<AgentChat>(`/agents/root${range}`)
    assert.deepEqual(part, { ...chat, turns: chat.turns.slice(from, to) }, range)
  }
  assert.equal(respond('/agents/w1').status, 404)
  assert.equal(respond('/agents/w2~2').status, 404)
  assert.equal(respond('/agents/root?start=x').status, 400)

  const [first, second] = chat.turns
  assert.ok(first && second)
  // Neither call says when it ran, so they are not shown as running together.
  assert.deepEqual(
    turnBlocks(first).map(block => (block.kind === 'tools' ? block.calls.length : block.kind)),
    ['updates_not_recorded', 'model', 1, 1],
  )
  const [ask, call, unanswered] = first.steps
  assert.ok(ask?.detail.kind === 'model_asked' && ask.detail.saved.kind === 'saved')
  assert.match(ask.detail.saved.value.reply, /^first /)
  assert.match(ask.detail.saved.value.reasoning, /^thinking about first /)
  assert.ok(call?.detail.kind === 'tool_called' && call.detail.saved.kind === 'saved')
  assert.deepEqual(Object.keys(call.detail.saved.value), ['arguments'], 'output is on its page')
  const missing = ['start not recorded', 'duration not recorded']
  assert.deepEqual(turnTimeTexts(first, 0), missing)
  assert.deepEqual(stepTimeTexts(call.row, 0), missing)
  assert.ok(unanswered?.row.state.kind === 'from_transcript')
  assert.equal(unanswered.row.state.outcome, 'no_result')

  // A saved row's own time is when it was saved, and is called that.
  const [saved, took] = turnTimeTexts(second, 0)
  assert.match(saved, /^saved \d\d:\d\d:\d\d\.011$/)
  assert.equal(took, 'model call 3.4 s')
  const failed = second.steps[1]!.row
  assert.deepEqual(stepTimeTexts(failed, 0), [saved, '250 ms'])
  assert.ok(failed.state.kind === 'from_transcript' && failed.state.outcome === 'returned_error')
  const { detail } = second.steps[0]!
  assert.ok(detail.kind === 'model_asked')
  const { durationMs: _, ...usage } = USAGE
  assert.deepEqual(detail.served, { ...usage, finishReason: null, toolCallCount: 1 })
})

test('each step has a stable page with its arguments and output, and no credential is served', async t => {
  using _env = withEnv({ KOVO_DEV_RUN_TIMELINE: '1' })
  const { save, get, respond, run } = oldRun(t)
  save(ROWS)
  const chat = await get<AgentChat>('/agents/root')
  assert.deepEqual(await get<AgentChat>('/agents/root'), chat, 'the same IDs on every read')
  const steps = chat.turns.flatMap(turn => turn.steps)
  assert.equal(new Set(steps.map(({ row }) => row.stepId)).size, 6)
  const pages: LoopStepPage[] = []
  for (const { row } of steps) {
    assert.match(row.stepId, /^[\w-]+$/)
    const page = await get<LoopStepPage>(`/${row.stepId}`)
    assert.deepEqual(page.row, row)
    pages.push(page)
  }
  const page = pages[1]
  assert.ok(page?.detail.kind === 'tool_called' && page.detail.saved.kind === 'saved')
  assert.equal(page.turn?.name, 'Turn 1')
  assert.equal(page.detail.toolCallId, 'call|1/a')
  assert.match(page.detail.saved.value.arguments, /curl -b /)
  assert.match(page.detail.saved.value.output ?? '', /^OUTPUT-MARK /)
  const html = renderToStaticMarkup(
    createElement(StepDetailView, { page, now: 0, renderFile: () => null }),
  )
  for (const text of ['start not recorded', 'duration not recorded', 'OUTPUT-MARK'])
    assert.ok(html.includes(text), text)
  assert.equal(JSON.stringify([chat, pages]).includes(SECRET), false)
  assert.equal(respond('/saved-missing').status, 404)

  // Off, the setting answers before the run is looked up.
  using _off = withEnv({ KOVO_DEV_RUN_TIMELINE: undefined })
  const url = `http://app-a.example/api/runs/${run.id}/timeline/${page.row.stepId}`
  assert.equal(hostApiResponse(new Request(url))?.status, 404)
})

test('a sub-agent opens its own chat and step pages, across its fresh-context restart', async t => {
  using _env = withEnv({ KOVO_DEV_RUN_TIMELINE: '1' })
  const { save, get } = oldRun(t)
  save(ROWS)
  const chat = await get<AgentChat>('/agents/w2')
  assert.deepEqual(
    [chat.turnCount, chat.turns.map(turn => turn.name), chat.opening, chat.closing],
    [2, ['Turn 1', 'Turn 2'], [], []],
  )
  const [first, second] = chat.turns
  assert.match(JSON.stringify(first), /a prover /)
  assert.match(JSON.stringify(second), /a prover, restarted/)
  assert.deepEqual(turnTimeTexts(first!, 0), ['start not recorded', 'duration not recorded'])
  const page = await get<LoopStepPage>(`/${first!.steps[1]!.row.stepId}`)
  assert.deepEqual([page.agent.id, page.turn?.name], ['w2', 'Turn 1'])
  assert.equal(JSON.stringify([chat, page]).includes(SECRET), false)
})

test('a resumed run lists both of its sub-agents that had the same ID', async t => {
  using _env = withEnv({ KOVO_DEV_RUN_TIMELINE: '1' })
  const { save, get } = oldRun(t)
  const at = (text: string, timestamp: number): Row => ({
    ...{ branch: 'w1', turn: 2, messages: [{ ...said(text), timestamp }] },
  })
  save([at('the later one', SAVED_AT + 1000)])
  save([at('the earlier one', SAVED_AT)])
  assert.deepEqual(
    loopOf(await get<RunTimeline>('')).agents.map(({ id, name }) => [id, name]),
    [
      ['w1', 'w1 (1 turn)'],
      ['w1~2', 'w1, again (1 turn)'],
    ],
  )
  assert.match(JSON.stringify(await get<AgentChat>('/agents/w1')), /the earlier one/)
  assert.match(JSON.stringify(await get<AgentChat>('/agents/w1~2')), /the later one/)
})

test('without the run’s secrets every text is withheld', async t => {
  using _env = withEnv({ KOVO_DEV_RUN_TIMELINE: '1' })
  const { store, save, get } = oldRun(t)
  save(ROWS)
  rmSync(join(store.directory, 'credentials'), { recursive: true })
  const chat = await get<AgentChat>('/agents/root')
  const pages = []
  for (const { row } of chat.turns.flatMap(turn => turn.steps))
    pages.push(await get<LoopStepPage>(`/${row.stepId}`))
  for (const { detail } of pages) {
    assert.ok('saved' in detail && detail.saved.kind === 'unavailable')
    assert.match(detail.saved.reason, /^Withheld: /)
  }
  const served = JSON.stringify([chat, pages])
  for (const text of [SECRET, 'first', 'OUTPUT-MARK', 'spawn_worker', 'mock-model'])
    assert.equal(served.includes(text), false, text)
})

test('several transcripts read oldest first, and one that cannot be read is counted', async t => {
  using _env = withEnv({ KOVO_DEV_RUN_TIMELINE: '1' })
  const { save, get } = oldRun(t)
  const at = (text: string, timestamp: number): Row => ({
    ...{ branch: 'coordinator', turn: 2, messages: [{ ...said(text), timestamp }] },
  })
  save([at('later', SAVED_AT + 1000)])
  save([at('earlier', SAVED_AT)])
  writeFileSync(save([]), 'not a database')
  const timeline = await get<RunTimeline>('')
  assert.equal(timeline.unreadableRecords, 1)
  assert.equal(loopOf(timeline).agents[0]?.name, 'Root (2 turns)')
  const { turns } = await get<AgentChat>('/agents/root')
  assert.match(JSON.stringify(turns[0]), /earlier/)
  assert.match(JSON.stringify(turns[1]), /later/)
})

test('two calls with one ID are not told apart', async t => {
  using _env = withEnv({ KOVO_DEV_RUN_TIMELINE: '1' })
  const { save, get } = oldRun(t)
  const twins = said('twins', [
    ['same', 'bash', { command: 'one' }],
    ['same', 'bash', { command: 'two' }],
  ])
  save([{ branch: 'coordinator', turn: 2, messages: [twins, result('same', 'out')] }])
  const { turns } = await get<AgentChat>('/agents/root')
  const [, one, two] = turns[0]!.steps
  assert.notEqual(one!.row.stepId, two!.row.stepId)
  for (const { detail } of [one!, two!])
    assert.ok(detail.kind === 'tool_called' && detail.saved.kind === 'unavailable')
})

test('a run with loop records keeps using them', async t => {
  using _env = withEnv({ KOVO_DEV_RUN_TIMELINE: '1' })
  const { store, run, save, get } = oldRun(t)
  save(ROWS)
  const root = openLoopTimeline(store, run.id, randomUUID(), liveHostRuntime).openAgent({
    ...{ kind: 'root', sessionId: 'root', signal: new AbortController().signal, scrub: String },
  })
  root.beginTurn(1)
  await root.ask(3, async () => ({
    ...{ model: 'mock-model', finishReason: 'stop', toolCalls: [], usage: USAGE },
  }))
  const { state, agents } = loopOf(await get<RunTimeline>(''))
  assert.deepEqual([state.kind, agents.map(({ name }) => name)], ['recorded', ['Root (1 turn)']])
  const { turnCount, turns } = await get<AgentChat>('/agents/root')
  assert.equal(turnCount, 1)
  assert.equal(turns[0]!.state.kind, 'recorded')
  assert.deepEqual(
    turnBlocks(turns[0]!).map(({ kind }) => kind),
    ['updates', 'model'],
  )
})
