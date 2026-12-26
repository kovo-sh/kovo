/**
 * How long the run timeline takes on a SYNTHETIC run of 1,000 turns: the page's first response, the longest chat, and
 * scrolling that chat to its first turn. The figures are printed, never asserted: only what was loaded is checked. The
 * same in a real browser is in `ui/run-timeline.test.ts`.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import type { AgentChat, LoopStepPage, RunTimeline } from '../src/actions/run-timeline.ts'
import {
  openChatFeed,
  unloadedTurns,
  type ChatState,
} from '../tools/run-viewer/ui/run-timeline/chat-feed.ts'
import { chatBlocks, timelineRows } from '../tools/run-viewer/ui/run-timeline/model.ts'
import {
  runTimelineResponse,
  type RunTimelineQuery,
} from '../src/server/api/routes/run-timeline.ts'
import { Store } from '../src/server/store.ts'
import { recordSyntheticLoop } from './helpers/synthetic-loop-run.ts'
import { withEnv } from './helpers/with-env.ts'

const TURNS = 1_000
const ms = (value: number) => `${value.toFixed(1)} ms`
const kb = (bytes: number) => `${(bytes / 1024).toFixed(1)} KiB`

test('SYNTHETIC run of 1,000 turns: page load, longest chat, scrolling to its first turn', async t => {
  using _env = withEnv({ KOVO_DEV_RUN_TIMELINE: '1' })
  const dir = mkdtempSync(join(tmpdir(), 'kovo-scale-'))
  const store = new Store(dir)
  t.after(() => {
    store.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const { id: projectId } = store.createProject({
    ...{ requestId: randomUUID(), name: 'app-a', environment: 'public' },
    seeds: ['https://app-a.example'],
  })
  const { id: runId } = store.createRun({
    ...{ requestId: randomUUID(), projectId, goal: 'A synthetic run', sourceMode: 'public' },
    ...{ capabilityTier: 2, approvedPersonaIds: [], budgetUsd: 5, budgetRequests: 0 },
    ...{ maxRpsPerOrigin: 5, workerConcurrency: 1, workerMaxTurns: 5 },
  })
  const cost = await recordSyntheticLoop(store, runId, TURNS)
  t.diagnostic(
    `SYNTHETIC, recording ${TURNS} turns: ${cost.events} events, ${kb(cost.bytes)}, ${ms(cost.writeMs)} writing`,
  )

  const request = async <T>(query: RunTimelineQuery) => {
    const from = performance.now()
    const response = runTimelineResponse(() => store, query)
    const text = await response.text()
    const took = performance.now() - from
    assert.equal(response.status, 200)
    return { data: JSON.parse(text) as T, took, bytes: Buffer.byteLength(text) }
  }

  const first = await request<RunTimeline>({ kind: 'timeline', runId })
  const again = await request<RunTimeline>({ kind: 'timeline', runId })
  t.diagnostic(
    `SYNTHETIC, page load: ${ms(first.took)}, again ${ms(again.took)}, ${kb(first.bytes)}`,
  )
  const rows = timelineRows(first.data.phases, new Set(['continuous_loop']))
  assert.ok(rows.some(({ name }) => name === `Root (${TURNS} turns)`))
  assert.ok(rows.some(({ name }) => name === 'End the loop'))
  assert.equal(JSON.stringify(first.data).includes('The reply of turn'), false, 'no turn yet')

  const loads: { readonly took: number; readonly bytes: number }[] = []
  const states: ChatState[] = []
  let changed = Promise.withResolvers<void>()
  const feed = openChatFeed({
    firstTurn: null,
    load: async (start, end) => {
      const range = { start: String(start), end: end === null ? null : String(end) }
      const page = await request<AgentChat>({ kind: 'agent', runId, agentId: 'root', ...range })
      loads.push(page)
      return page.data
    },
    onChange: state => {
      states.push(state)
      changed.resolve()
      changed = Promise.withResolvers<void>()
    },
  })
  const loaded = () => {
    const state = states.at(-1)
    assert.ok(state?.kind === 'ready' && state.problem === null)
    return state.chat
  }
  await changed.promise
  assert.equal(loaded().turns.at(-1)?.position, TURNS)
  const { earlier } = unloadedTurns(loaded())
  assert.equal(earlier, TURNS - loaded().turns.length, 'it says how many turns are not loaded')
  while (unloadedTurns(loaded()).earlier > 0) {
    const next = changed.promise
    feed.ask('earlier')
    await next
  }
  const { turns, turnCount } = loaded()
  assert.equal(turnCount, TURNS)
  assert.deepEqual(
    turns.map(({ position }) => position),
    Array.from({ length: TURNS }, (_, index) => index + 1),
  )
  const restarts = turns.flatMap(({ steps }) =>
    chatBlocks(steps).filter(({ kind }) => kind === 'restart'),
  )
  assert.equal(restarts.length, TURNS / 250)

  const [opened, ...scrolled] = loads
  const times = scrolled.map(({ took }) => took).sort((a, b) => a - b)
  const total = times.reduce((sum, took) => sum + took, 0)
  t.diagnostic(`SYNTHETIC, open the longest chat: ${ms(opened!.took)}, ${kb(opened!.bytes)}`)
  t.diagnostic(
    `SYNTHETIC, scroll to its first turn: ${scrolled.length} loads, median ${ms(times[times.length >> 1]!)}, ` +
      `slowest ${ms(times.at(-1)!)}, total ${ms(total)}, ${kb(scrolled.reduce((sum, { bytes }) => sum + bytes, 0))}`,
  )

  const call = turns[499]!.steps.find(({ row }) => row.kind === 'tool_called')!
  const page = await request<LoopStepPage>({ kind: 'step', runId, stepId: call.row.stepId })
  assert.ok(page.data.detail.kind === 'tool_called' && page.data.detail.saved.kind === 'saved')
  t.diagnostic(`SYNTHETIC, open one tool call: ${ms(page.took)}, ${kb(page.bytes)}`)
})
