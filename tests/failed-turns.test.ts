/**
 * The failed turns of the run viewer's agents: which rows warn, what each line says and where it opens. Recorded by the real
 * recorder on a hand-moved clock and read back by the real reader (no browser, no network, <5s).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { registerHooks } from 'node:module'
import { setImmediate as settled } from 'node:timers/promises'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import ts from 'typescript-v6'
import { CallFacts, failedWith } from '../src/server/observability/loop-call-facts.ts'
import { openLoopTimeline, type AgentStop } from '../src/server/observability/loop-timeline.ts'
import {
  buildRunTimeline,
  type RunTimelineEvent,
} from '../src/server/observability/run-timeline-tracer.ts'
import { LoopReader } from '../src/server/observability/loop-timeline-reader.ts'
import { openChatFeed, type ChatState } from '../tools/run-viewer/ui/run-timeline/chat-feed.ts'
import { causeOf } from '../tools/run-viewer/ui/run-timeline/failed-turn-reasons.ts'
import { barMarksOf } from '../tools/run-viewer/ui/run-timeline/failed-turn-marks.ts'
import { parseOpen, timelineRows } from '../tools/run-viewer/ui/run-timeline/model.ts'
import type { AgentChat } from '../tools/run-viewer/ui/run-timeline/shown-answers.ts'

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
const { TimelineTable } = await import('../tools/run-viewer/ui/run-timeline/timeline-table.tsx')

const usage = { inputTokens: 9, cachedInputTokens: 0, outputTokens: 1, costUsd: 0.001 }
const answer = { model: 'mock-model', finishReason: 'tool_calls', toolCalls: [], usage }
const { signal } = new AbortController()
const ALL = new Set(['continuous_loop', 'root', 'w1'])

type Fail = readonly [code: string | null, message?: string]
/** One shell command of a turn. `inner`: the `kovo-run` in it fails; `outer`: the command itself does. */
interface Command {
  readonly inner?: Fail
  readonly outer?: Fail
}

function recorder() {
  const events: RunTimelineEvent[] = []
  let now = 1_000
  const clock = { wallNow: () => now, monotonicNow: () => now }
  const sink = {
    event: (_run: string, kind: string, _message: string, detail: Record<string, unknown>) =>
      void events.push({ kind, detail: structuredClone(detail) }),
  }
  const loop = openLoopTimeline(sink, 'run-1', 'file-1', clock)
  const root = loop.openAgent({ kind: 'root', sessionId: 'root', signal, scrub: String })
  type Agent = typeof root
  const fail = (facts: CallFacts, [code, message = 'it broke']: Fail) =>
    facts.settle(() => failedWith('HostError', message, code))
  const turn = async (agent: Agent, position: number, ...commands: readonly Command[]) => {
    agent.beginTurn(position)
    now += 100
    await agent.ask(position, async () => answer)
    for (const [index, { inner, outer }] of commands.entries()) {
      now += 10
      const call = { id: `c${position}-${index}`, function: { name: 'bash' } }
      await agent.tool(call, async facts => {
        facts.describe(() => ({ kind: 'shell' }))
        const relayed = { builtin: 'kovo-run', argv: [], stdin: undefined, save: () => null }
        if (inner)
          await agent.relayed(relayed, async own => {
            fail(own, inner)
            return { exitCode: 1, text: '' }
          })
        if (outer) fail(facts, outer)
        return { exitCode: inner ? 1 : 0, text: '' }
      })
    }
    await settled()
  }
  const worker = () => {
    const life = loop.startAgent({
      ...{ agentId: 'w1', sessionId: 'w1', signal, role: 'worker', area: 'src/items' },
      ...{ route: null, brief: 'read', lead: null, start: { by: 'root', toolCallId: 'c' } },
      ...{ scrub: String, cutOffBy: () => 'run_stopped' },
      savePrompt: () => assert.fail('no prompt is saved'),
    })
    const agent = loop.openAgent({ kind: 'subworker', sessionId: 'w1', signal, scrub: String })
    const stop = (cause: AgentStop['cause']) =>
      life.stopped(() => ({ cause, report: '', confirmed: [], unsettled: [] }))
    return { agent, stop }
  }
  const finish = () =>
    root.tool({ id: 'end', function: { name: 'finish_scan' } }, async facts => {
      facts.settle(() => ({
        kind: 'result',
        result: { kind: 'accepted', disposition: 'complete' },
      }))
      return { exitCode: 0, text: '' }
    })
  const rows = (executing = false, open: ReadonlySet<string> = ALL) =>
    timelineRows(buildRunTimeline(events, executing).phases, open).filter(
      ({ id, level }) => id === 'continuous_loop' || level > 1,
    )
  const row = (id: string, executing = false) => {
    const { status, result } = rows(executing).find(candidate => candidate.id === id)!
    return [status.tone, status.label, result]
  }
  /** The failed-turns lists. */
  const lines = (executing = false) =>
    rows(executing)
      .filter(({ failedTurn }) => failedTurn)
      .map(({ id, result }) => [id, result])
  /** One row's HTML. `open` as the page's URL holds it. */
  const html = (id: string, executing = false, open = 'continuous_loop') => {
    const ignore = () => {}
    const page = renderToStaticMarkup(
      createElement(TimelineTable, {
        ...{ timeline: buildRunTimeline(events, executing), open: parseOpen(open), now },
        ...{ activeId: null, panelRowId: null, panelTurn: null, isStepOpen: false },
        ...{ isPanelOpen: false },
        ...{ stepHref: String, onActivate: ignore, onOpenChange: ignore },
        ...{ onOpenStep: ignore, onOpenChat: ignore },
      }),
    )
    return page.split('<div').find(part => part.includes(`data-row="${id}"`)) ?? ''
  }
  return { events, root, turn, worker, finish, rows, row, lines, html }
}

/** The status button's name and whether its list is open; null when the status is plain text. */
const buttonIn = (row: string) => {
  const [, button] = /<button ([^>]*)>/.exec(row) ?? []
  if (button === undefined) return null
  assert.match(button, /type="button"/)
  const read = (name: string) => new RegExp(`${name}="([^"]*)"`).exec(button)?.[1]
  return [read('aria-label'), read('aria-expanded')]
}
/** The icon paths of a row, in order. */
const iconsIn = (row: string) => [...row.matchAll(/<path d="([^"]*)"/g)].map(([, path]) => path)
const [RIGHT, DOWN, UP] = ['M6 4l4 4-4 4', 'M4 6l4 4 4-4', 'M4 10l4-4 4 4']

const MISUSE: Fail = ['sandbox_api_misuse']
const MISUSED = 'Used Kovo’s proof tools the wrong way (sandbox_api_misuse)'
const FINISHED = { kind: 'session_ended', status: 'finished' } as const

test('1. an agent without a failed turn has no arrow and is ok', async () => {
  const run = recorder()
  const { agent, stop } = run.worker()
  await run.turn(agent, 1, {})
  stop(FINISHED)
  assert.deepEqual(run.row('w1'), ['ok', 'ok', 'finished'])
  const action = run.rows().find(({ id }) => id === 'w1')!.action
  assert.deepEqual(action, { kind: 'open_chat', agentId: 'w1' })
  assert.deepEqual(run.lines(), [])
  const html = run.html('w1')
  assert.match(html, />ok</)
  assert.equal(buttonIn(html), null)
  for (const arrow of [RIGHT, DOWN, UP]) assert.equal(iconsIn(html).includes(arrow), false)
})

test('2. one failed turn warns, and its line is there once the list is open', async () => {
  const run = recorder()
  const { agent, stop } = run.worker()
  await run.turn(agent, 1, {})
  await run.turn(agent, 2, { outer: ['BROKER_DENIED'] })
  stop(FINISHED)
  assert.deepEqual(run.row('w1'), ['has_failure', 'some turns failed', 'finished, 1 failed turn'])
  assert.deepEqual(run.row('continuous_loop').slice(0, 2), ['has_failure', 'some turns failed'])
  assert.deepEqual(run.lines(), [['w1.turn-2', 'Kovo blocked the request (BROKER_DENIED)']])
  const closed = run.rows(false, new Set(['continuous_loop']))
  assert.equal(
    closed.some(({ failedTurn }) => failedTurn),
    false,
  )
  const { action } = closed.find(({ id }) => id === 'w1')!
  assert.deepEqual(action, { kind: 'open_chat', agentId: 'w1', expanded: false })
  assert.deepEqual(buttonIn(run.html('w1')), ['Show 1 failed turn', 'false'])
})

test('3. several failed commands of a turn share a line, each cause once', async () => {
  const run = recorder()
  await run.turn(run.root, 1, { outer: MISUSE }, { outer: ['odd_code'] }, { outer: MISUSE }, {})
  await run.finish()
  const text = `3 commands failed: ${MISUSED}, odd_code (unclassified)`
  assert.deepEqual(run.lines(), [['root.turn-1', text]])
})

test('4. a shell command and the kovo-run in it are one failure, with the inner cause', async () => {
  const run = recorder()
  await run.turn(run.root, 1, { inner: MISUSE, outer: ['shell_code'] })
  await run.turn(run.root, 2, { inner: MISUSE })
  assert.deepEqual(run.lines(), [
    ['root.turn-1', MISUSED],
    ['root.turn-2', MISUSED],
  ])
})

test('5. an agent that died is red, and still lists its failed turns', async () => {
  const run = recorder()
  const { agent, stop } = run.worker()
  await run.turn(agent, 1, { outer: MISUSE })
  stop({ kind: 'worker_error', status: 'unexpected' })
  assert.deepEqual(run.row('w1'), ['failed', 'failed', '1 failed turn'])
  assert.equal(run.lines().length, 1)
})

test('6. a stopped agent stays stopped', async () => {
  const run = recorder()
  const { agent, stop } = run.worker()
  await run.turn(agent, 1, { outer: MISUSE })
  stop({ kind: 'stopped_by_root' })
  assert.deepEqual(run.row('w1'), ['partial', 'stopped', 'stopped by the Root, 1 failed turn'])
  assert.match(run.html('w1'), /<button [^]*>stopped<[^]*<\/button>/)
  assert.deepEqual(buttonIn(run.html('w1')), ['Show 1 failed turn', 'false'])
  assert.equal(run.lines().length, 1)
})

test('7. a running agent stays running; lost with its host, it died', async () => {
  const run = recorder()
  const { agent } = run.worker()
  await run.turn(agent, 1, { outer: MISUSE })
  assert.deepEqual(run.row('w1', true), ['running', 'running', '1 failed turn'])
  assert.match(run.html('w1', true), /<button [^]*>running<[^]*<\/button>/)
  assert.deepEqual(buttonIn(run.html('w1', true)), ['Show 1 failed turn', 'false'])
  assert.equal(run.row('continuous_loop', true)[0], 'running')
  assert.equal(run.lines(true).length, 1)
  assert.equal(run.row('w1')[0], 'failed')
})

test('8. the Root warns when it went on, and is red when a model call ended it', async () => {
  const run = recorder()
  await run.turn(run.root, 1, { outer: MISUSE })
  await run.turn(run.root, 2, {})
  const own = ['has_failure', 'some turns failed']
  assert.deepEqual(run.row('root'), [...own, '1 failed turn'])
  assert.deepEqual(run.row('continuous_loop'), [...own, '1 failed turn'])
  run.root.beginTurn(3)
  await assert.rejects(run.root.ask(3, () => Promise.reject(new Error('gone'))))
  await settled()
  assert.deepEqual(run.row('root'), ['failed', 'failed', '2 failed turns'])
  assert.equal(run.row('continuous_loop')[0], 'failed')
  await run.turn(run.root, 4, {})
  await run.finish()
  assert.deepEqual(run.row('root'), [...own, 'finished, 2 failed turns'])
})

test('the status of an agent has the arrow; a row that holds other rows keeps its own', async () => {
  const run = recorder()
  await run.turn(run.root, 1, { outer: MISUSE })
  await run.turn(run.root, 2, { outer: MISUSE })
  await run.finish()
  const closed = run.html('root')
  assert.deepEqual(buttonIn(closed), ['Show 2 failed turns', 'false'])
  assert.equal(iconsIn(closed).at(-1), DOWN, 'after the words')
  assert.equal(iconsIn(closed).includes(RIGHT), false, 'none before the name')
  const open = run.html('root', false, 'continuous_loop.root')
  assert.deepEqual(buttonIn(open), ['Show 2 failed turns', 'true'])
  assert.equal(iconsIn(open).at(-1), UP)
  const loop = [run.html('continuous_loop', false, 'root'), run.html('continuous_loop')]
  assert.deepEqual(
    loop.map(html => iconsIn(html)[0]),
    [RIGHT, DOWN],
  )
  assert.deepEqual(loop.map(buttonIn), [null, null])
})

test('9. an old record without a code shows the error’s own name', async () => {
  const run = recorder()
  await run.turn(run.root, 1, { outer: [null, 'exit=3\nmore'] })
  assert.deepEqual(run.lines(), [['root.turn-1', 'HostError (unclassified)']])
})

test('10. a line names the turn’s place in the chat, which opens there however far the end is', async () => {
  const run = recorder()
  for (let at = 1; at <= 60; at += 1)
    await run.turn(run.root, at, at === 7 ? { outer: MISUSE } : {})
  const line = run.rows().find(({ failedTurn }) => failedTurn)!
  const place = { part: null, turn: 7 }
  assert.deepEqual(line.action, { kind: 'open_chat_part', agentId: 'root', place })
  assert.ok(line.time.kind === 'recorded')

  const { turns } = new LoopReader(run.events, false).chat('root')!
  assert.equal(line.time.startedAt, turns[6]!.state.startedAt)
  const { promise, resolve } = Promise.withResolvers<ChatState>()
  openChatFeed({
    firstTurn: place.turn,
    load: async (start, end) =>
      ({
        ...{ turnCount: turns.length, opening: [], closing: [], review: null },
        turns: turns
          .map(({ name, state }, index) => ({ name, state, position: index + 1, steps: [] }))
          .slice(start, end ?? undefined),
      }) satisfies AgentChat,
    onChange: resolve,
  })
  const state = await promise
  assert.ok(state.kind === 'ready')
  const loaded = state.chat.turns.map(({ position }) => position)
  assert.ok(loaded.includes(7) && !loaded.includes(60))
})

test('a lost connection took too long only when its message says so', () => {
  const textOf = (code: string, message: string) => causeOf({ stepId: 's', code, message }).text
  assert.equal(textOf('transport_error', 'the round timed out after 30000 ms'), 'Took too long')
  assert.equal(textOf('transport_error', 'fetch failed'), 'The connection failed')
  assert.equal(textOf('sandbox_timeout', ''), 'Took too long')
  assert.deepEqual(causeOf({ stepId: 's', code: 'toString', message: '' }), {
    ...{ text: 'toString', note: 'unclassified' },
  })
})

/** The class of a row's bar, and the title of each mark on it. */
const barIn = (row: string) => ({
  bar: /data-bar="\w+" class="([^"]*)"/.exec(row)?.[1] ?? null,
  marks: [...row.matchAll(/data-failed-turn-mark="" title="([^"]*)" class="([^"]*)"/g)].map(
    ([, title, look]) => {
      assert.match(look!, /\bbg-warn\b/)
      return title
    },
  ),
})

test('an agent that went on has a green bar with a yellow mark at each failed turn', async () => {
  const run = recorder()
  const { agent, stop } = run.worker()
  for (let at = 1; at <= 20; at += 1)
    await run.turn(agent, at, at === 5 || at === 15 ? { outer: ['BROKER_DENIED'] } : {})
  stop(FINISHED)
  await run.finish()
  const titles = ['Turn 5: Kovo blocked the request', 'Turn 15: Kovo blocked the request']
  const worker = barIn(run.html('w1'))
  assert.match(worker.bar!, /\bbg-ok\b/)
  assert.deepEqual(worker.marks, titles)
  for (const id of ['continuous_loop', 'root']) {
    const { bar, marks } = barIn(run.html(id))
    assert.match(bar!, /\bbg-ok\b/, id)
    assert.deepEqual(marks, [], id)
  }
  // The line of a turn has its mark alone, in the same place.
  const open = 'continuous_loop.w1'
  const places = (html: string) =>
    [...html.matchAll(/style="(left:[^"]*)"/g)].map(([, style]) => style)
  const [bar, own, first] = places(run.html('w1', false, open))
  assert.equal(bar, own)
  const line = run.html('w1.turn-5', false, open)
  assert.deepEqual(barIn(line), { bar: null, marks: titles.slice(0, 1) })
  assert.deepEqual(places(line), [own, first])
})

test('the Root has marks too, and a mark says how many commands of its turn failed', async () => {
  const run = recorder()
  await run.turn(run.root, 1, { outer: MISUSE }, { outer: ['BROKER_DENIED'] }, { outer: MISUSE })
  await run.finish()
  const { bar, marks } = barIn(run.html('root'))
  assert.match(bar!, /\bbg-ok\b/)
  const causes = 'Used Kovo’s proof tools the wrong way, Kovo blocked the request'
  assert.deepEqual(marks, [`Turn 1: 3 commands failed: ${causes}`])
})

test('stopped and running bars keep their colours and have marks; a red one has none', async () => {
  const recorded = async (cause: AgentStop['cause'] | null) => {
    const run = recorder()
    const { agent, stop } = run.worker()
    await run.turn(agent, 1, { outer: ['BROKER_DENIED'] })
    if (cause) stop(cause)
    return barIn(run.html('w1', cause === null))
  }
  const marks = ['Turn 1: Kovo blocked the request']
  const stopped = await recorded({ kind: 'stopped_by_root' })
  assert.match(stopped.bar!, /\bbg-fg-subtle(?!\/)/)
  assert.deepEqual(stopped.marks, marks)
  const running = await recorded(null)
  assert.match(running.bar!, /\bbg-accent\b/)
  assert.deepEqual(running.marks, marks)
  const died = await recorded({ kind: 'worker_error', status: 'unexpected' })
  assert.match(died.bar!, /\bbg-danger\b/)
  assert.deepEqual(died.marks, [])
})

test('marks stay inside the bar, and those that would touch are one', () => {
  const axis = { from: 0, to: 1_000 }
  const at = (from: number, to: number) =>
    ({ kind: 'recorded', startedAt: from, end: { kind: 'at', at: to } }) as const
  /** One pixel is one millisecond, unless `trackWidth` says otherwise. */
  const marks = (within: ReturnType<typeof at>, starts: readonly number[], trackWidth = 1_000) =>
    barMarksOf(
      { within, turns: starts.map(start => ({ startedAt: start, title: `at ${start}` })) },
      ...([axis, 0, trackWidth] as const),
    ).map(({ left, width, title }) => [Math.round(left * 10), Math.round(width * 10), title])
  const whole = at(0, 1_000)
  assert.deepEqual(marks(whole, []), [])
  assert.deepEqual(marks(whole, [400]), [[400, 3, 'at 400']])
  assert.deepEqual(marks(whole, [400, 405]), [
    [400, 3, 'at 400'],
    [405, 3, 'at 405'],
  ])
  assert.deepEqual(marks(whole, [400, 403, 406, 500]), [
    [400, 9, 'at 400\nat 403\nat 406'],
    [500, 3, 'at 500'],
  ])
  const narrow = marks(whole, [400, 405, 500], 100)
  assert.deepEqual(
    narrow.map(([, , title]) => title),
    ['at 400\nat 405', 'at 500'],
    'a narrow column joins more',
  )
  // At both ends, and outside the bar: the first and the last three pixels of its hundred.
  assert.deepEqual(marks(at(200, 300), [100, 300, 900]), [
    [0, 30, 'at 100'],
    [970, 30, 'at 300\nat 900'],
  ])
  // A bar at its own minimum width is all mark, also at the very end of the axis.
  for (const thin of [at(500, 500), at(1_000, 1_000)])
    assert.deepEqual(marks(thin, [thin.startedAt]), [[0, 1_000, `at ${thin.startedAt}`]])
})
