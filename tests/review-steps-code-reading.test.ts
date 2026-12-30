/**
 * What a reviewer's turns did, as rows under its first and second review: told by the folders its commands read, in the
 * transcript the review saved. Hermetic: the real recorders, transcript writer, API and reviewer shell; no LLM, no Docker.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { registerHooks } from 'node:module'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test, { type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import ts from 'typescript-v6'
import type { AgentChat, RunTimeline } from '../src/actions/run-timeline.ts'
import { reviewTurnKindOf } from '../src/server/api/routes/run-timeline-turn-kinds.ts'
import { runTimelineResponse } from '../src/server/api/routes/run-timeline.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { createWorkerShellPool } from '../src/server/engine/worker-shell-pool.ts'
import type { ReviewTurnKind } from '../src/server/observability/post-loop-review-pieces.ts'
import { buildPostLoopPhase } from '../src/server/observability/post-loop-timeline.ts'
import type { RunTimelineEvent } from '../src/server/observability/step-record.ts'
import { createAttorneyShell } from '../src/server/orchestration/judged-attorney-shell.ts'
import { Store } from '../src/server/store.ts'
import {
  barPartsOf,
  durationOf,
  keyAction,
  parseOpen,
  serializeOpen,
  splitOf,
  timelineRows,
  timeText,
  type TimelineRow,
} from '../tools/run-viewer/ui/run-timeline/model.ts'
import { reviewStepsOf } from '../tools/run-viewer/ui/run-timeline/post-loop-rows.ts'
import { turnRowNote } from '../tools/run-viewer/ui/run-timeline/review-turn-rows.ts'
import { hostBashSession } from './helpers/host-bash-session.ts'
import {
  LINES,
  openReviewRun,
  reviewed,
  saveTurns,
  type SavedCall,
} from './helpers/review-steps-run.ts'
import { stubWorkerBackend } from './helpers/worker-backend-stub.ts'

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

const T0 = 1_800_000_000_000
const FLAW = { kind: 'settled', result: { kind: 'flaw_seen_live' } } as const
const GROUPS = ['post_loop_review', 'review_leads']
const SEEN = '/kovo-shared/prior-exchanges'
const VERDICT = { tool: 'submit_verdict', arguments: { label: 'EXPLICIT_RESTRICTION_VIOLATED' } }

const tempDir = (t: TestContext): string => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-review-reading-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

// --- What one turn read ----------------------------------------------------------------------------------------------

const kindOf = (...calls: SavedCall[]): ReviewTurnKind =>
  reviewTurnKindOf(
    calls.map(call =>
      typeof call === 'string'
        ? { name: 'bash', arguments: { command: call } }
        : { name: call.tool, arguments: call.arguments },
    ),
  )

const COMMANDS: readonly (readonly [ReviewTurnKind, ...string[]])[] = [
  [
    'reading_code',
    'cat /repos/src/keys.ts',
    'rg -n "rotate" /repos | head -20',
    'cd /repos/src && rg -n rotate',
    'cd /repos && ls; echo ---; cat package.json',
    '(cd /repos/src; ls)',
    'python3 -c "print(open(\'/repos/src/keys.ts\').read())"',
    "python3 - <<'EOF'\nprint(open('/repos/src/keys.ts').read())\nEOF",
    'some-new-reader --deep /repos/src',
    'kovo-graph callers rotateKey',
    // What it searches for is no folder it reads, and neither is a file it writes.
    'rg -n "/api/keys/rotate" -g "*.ts"',
    'rg -n rotate 2>/dev/null',
    'rg -n rotate > /tmp/hits; head -5 /tmp/hits',
  ],
  [
    'reading_requests',
    `cat ${SEEN}/one.json`,
    `jq '.items[0] | keys' ${SEEN}/one.json | head -5`,
    `cd ${SEEN} && jq . one.json`,
    'cd /kovo-shared && cat prior-exchanges/one.json',
    `cd /repos && jq . ${SEEN}/one.json`,
    `cat ${SEEN}/one.json; echo ---; cat ${SEEN}/two.json`,
    `python3 - <<'EOF'\nprint(open('${SEEN}/one.json').read())\nEOF`,
  ],
  [
    'reading_code_and_requests',
    `cat /repos/src/keys.ts ${SEEN}/one.json`,
    `cat src/keys.ts; cat ${SEEN}/one.json`,
    `cd ${SEEN} && jq . one.json; cd /repos/src && rg -n rotate`,
  ],
  [
    'other',
    'cat /tmp/output-1.txt',
    'cat /kovo-shared/kovo.d.ts',
    'cd /tmp && ls',
    'cd /tmp && cat src/keys.ts',
    'cat /kovo-shared/prior-exchanges-old/x',
    'cat "/repos/src/keys.ts', // bash cannot run it
  ],
]

test('the folder a command reads decides what its turn did, whatever the command is called', () => {
  for (const [kind, ...commands] of COMMANDS)
    for (const command of commands) assert.equal(kindOf(command), kind, command)
})

test('a turn is all of its calls: both folders, a verdict, or none', () => {
  assert.equal(kindOf(), 'thinking')
  assert.equal(kindOf('cat src/keys.ts', `cat ${SEEN}/one.json`), 'reading_code_and_requests')
  assert.equal(kindOf('cat src/keys.ts', 'cat /tmp/output-1.txt'), 'reading_code')
  assert.equal(kindOf(VERDICT), 'verdict')
  assert.equal(kindOf('cat src/keys.ts', VERDICT), 'verdict')
  assert.equal(kindOf({ tool: 'bash', arguments: { malformedArguments: '{' } }), 'other')
})

test('a command without `cd` really starts in /repos in the reviewer’s shell', async t => {
  const repo = tempDir(t)
  writeFileSync(join(repo, 'keys.ts'), 'export const rotate = 1\n')
  const requests: object[] = []
  const pool = createWorkerShellPool({
    backend: stubWorkerBackend({
      openSession: async (_id, _signal, options) => {
        assert.ok(options)
        const { session } = hostBashSession(t, options)
        const run = session.shellExec.bind(session)
        session.shellExec = (request, signal) => (requests.push(request), run(request, signal))
        return session
      },
    }),
    ...{ assignmentId: 'w-review', runId: 'run-a', reposDir: repo, capacity: 1 },
    onCloseFailed: error => assert.fail(String(error)),
    onSlowStart: () => undefined,
  })
  const { signal } = new AbortController()
  const shell = createAttorneyShell({
    ...{ pool, runtime: liveHostRuntime, signal, bump: () => {}, seedGraph: async () => {} },
    onWipeFailed: failure => assert.fail(JSON.stringify(failure)),
  })
  t.after(() => shell.close())
  const bash = await shell.open([])
  assert.equal(await bash('cat keys.ts', signal), 'export const rotate = 1\n')
  assert.ok(requests.length > 0)
  for (const request of requests) assert.ok(!('cwd' in request), 'the shell names no folder')
})

// --- The rows --------------------------------------------------------------------------------------------------------

/** One run in memory. A turn is saved as what `kinds` says of it, in the order the turns were recorded. */
function run() {
  const events: RunTimelineEvent[] = []
  const recording = openReviewRun(
    { event: (_run, kind, _message, detail) => void events.push({ kind, detail }) },
    'run-a',
    T0,
  )
  const close = recording.openClose()
  const kinds = new Map<string, ReviewTurnKind>()
  const turn = (
    kind: ReviewTurnKind,
    packet: Parameters<typeof close.turn>[0],
    from: number,
    to: number,
    error: Error | null = null,
  ) => void kinds.set(JSON.stringify(close.turn(packet, from, to, error)), kind)
  const phases = (executing = false) => [
    buildPostLoopPhase(
      events,
      String,
      executing,
      at => kinds.get(JSON.stringify(at)) ?? 'not_recorded',
    ).phase,
  ]
  return { ...recording, ...close, turn, phases }
}
type Phases = RunTimeline['phases']

const allRows = (phases: Phases): TimelineRow[] => {
  let open = new Set(GROUPS)
  for (;;) {
    const rows = timelineRows(phases, open)
    const more = rows.filter(({ id, level }) => level >= 3 && !open.has(id))
    if (!more.length) return rows
    open = new Set([...open, ...more.map(({ id }) => id)])
  }
}
const named = (rows: readonly TimelineRow[], name: string) => {
  const row = rows.find(candidate => candidate.name === name)
  assert.ok(row, name)
  return row
}
const under = (rows: readonly TimelineRow[], parent: TimelineRow) =>
  rows.filter(({ parentId }) => parentId === parent.id)
const piecesOf = ({ time }: TimelineRow) => {
  assert.ok('pieces' in time)
  return time.pieces.map(({ startedAt, endedAt }) => [startedAt - T0, endedAt - T0])
}
/** Each row under `parent` as `[name, how long]`. The rows of a review always last as long as the review. */
function tookUnder(rows: readonly TimelineRow[], parent: TimelineRow, now = T0) {
  const took = under(rows, parent).map(row => [row.name, durationOf(row.time, now)] as const)
  const sum = took.reduce((total, [, ms]) => total + ms!, 0)
  assert.equal(sum, durationOf(parent.time, now), 'the rows add up to the review')
  return took.map(([name, ms]) => [name, ms])
}

/** What the chat of the only lead's review says above its turns. */
const noteAt = (phases: Phases, turn: number | null) =>
  turnRowNote(reviewStepsOf(phases, named(allRows(phases), 'POST /a').id), turn)

test('every kind of turn has its row, and turns of a kind in a row are one piece of its bar', () => {
  const all = run()
  const { review, packet, plan, turn, verdict } = all
  plan(reviewed('a'))
  const a = packet('a')
  review.opened(a)
  turn('reading_code', a, 0, 1_000)
  turn('reading_code', a, 1_000, 2_500)
  turn('reading_requests', a, 2_500, 3_000)
  turn('reading_code', a, 3_000, 4_000)
  turn('thinking', a, 4_000, 4_100)
  turn('reading_code_and_requests', a, 4_100, 5_000)
  turn('other', a, 5_000, 5_300)
  turn('not_recorded', a, 5_300, 5_400, new Error('no answer'))
  turn('verdict', a, 5_400, 6_000)
  verdict(a)
  review.settled(a, FLAW)
  const rows = allRows(all.phases())
  const first = named(rows, 'First review')
  assert.deepEqual(tookUnder(rows, first), [
    ['Reading code', 3_500],
    ['Reading recorded requests', 500],
    ['Thinking only', 100],
    ['Reading code and requests', 900],
    ['Other', 300],
    ['Not recorded', 100],
    ['Giving the verdict', 600],
  ])
  const reading = named(rows, 'Reading code')
  assert.deepEqual(piecesOf(reading), [
    [0, 2_500],
    [3_000, 4_000],
  ])
  assert.equal(reading.level, 5)
  assert.equal(reading.result, '3 turns')
  assert.equal(named(rows, 'Giving the verdict').result, '1 turn')
  // The chat beside the table says the rest, for the row that counts the turn in view.
  assert.deepEqual(noteAt(all.phases(), 4), {
    ...{ title: 'Reading code · 3 turns', text: 'Includes the model’s thinking.' },
  })
  assert.equal(noteAt(all.phases(), 3)?.title, 'Reading recorded requests · 1 turn')
  assert.equal(noteAt(all.phases(), null)?.title, 'Giving the verdict · 1 turn', 'the newest')
  assert.equal(noteAt(all.phases(), 99), null)
  assert.equal(named(rows, 'Not recorded').status.label, 'failed')
  assert.ok(reading.time.kind === 'recorded')
  assert.deepEqual(barPartsOf(reading.time, T0), [
    { kind: 'work', left: 0, width: 62.5 },
    { kind: 'work', left: 75, width: 25 },
  ])
  // A click opens the chat at the first turn of the kind.
  const opens = under(rows, first).map(({ action }) =>
    action.kind === 'open_chat_part' ? [action.place.part, action.place.turn] : null,
  )
  assert.deepEqual(
    opens,
    [1, 3, 5, 6, 7, 8, 9].map(place => [null, place]),
  )
})

test('time between turns is a row only when it can be seen, and always counts', () => {
  const both = [100, 5].map(gap => {
    const all = run()
    const { review, packet, plan, turn, verdict } = all
    plan(reviewed('a'))
    const a = packet('a')
    review.opened(a)
    turn('reading_code', a, gap, 1_000)
    turn('reading_code', a, 1_000 + gap, 2_000)
    turn('verdict', a, 2_000 + gap, 3_000)
    verdict(a)
    review.settled(a, FLAW)
    const phases = all.phases()
    const rows = allRows(phases)
    return { phases, rows, took: tookUnder(rows, named(rows, 'First review')) }
  })
  const [seen, thin] = [both[0]!, both[1]!]
  assert.deepEqual(seen.took, [
    ['Getting ready', 100],
    ['Reading code', 1_800],
    ['Running commands', 200],
    ['Giving the verdict', 900],
  ])
  const reading = named(seen.rows, 'Reading code')
  assert.deepEqual(piecesOf(reading), [[100, 2_000]])
  assert.equal(reading.result, '2 turns')
  assert.equal(
    noteAt(seen.phases, 1)?.text,
    'Includes the model’s thinking. The commands took 200 ms.',
  )
  assert.equal(named(seen.rows, 'Running commands').result, null)
  // 5 ms before a turn is under a hundredth of the review; its commands are still told apart.
  assert.deepEqual(thin.took, [
    ['Reading code', 2_005],
    ['Giving the verdict', 995],
  ])
  assert.deepEqual(piecesOf(named(thin.rows, 'Reading code')), [[0, 2_005]])
  assert.equal(named(thin.rows, 'Reading code').result, '2 turns')
  assert.equal(
    noteAt(thin.phases, 1)?.text,
    'Includes the model’s thinking. The commands took 10 ms.',
  )
})

test('a fact check inside a review is not called running commands', () => {
  const all = run()
  const { review, packet, plan, turn, verdict } = all
  plan(reviewed('a'))
  const a = packet('a')
  review.opened(a)
  turn('verdict', a, 0, 1_000)
  verdict(a)
  const check = review.factChecking(a, [LINES])
  all.at(3_000)
  check.ended({ kind: 'contradicted', detail: 'line 2 guards it' })
  turn('verdict', a, 3_000.4, 4_000.7)
  verdict(a)
  review.settled(a, FLAW)
  const rows = allRows(all.phases())
  assert.deepEqual(tookUnder(rows, named(rows, 'First review')), [
    ['Giving the verdict', 2_001],
    ['Waiting for the fact check', 2_000],
  ])
  assert.equal(named(rows, 'Waiting for the fact check').status.tone, 'waiting')
})

test('a review under way says so until its turn is recorded', () => {
  const all = run()
  const { review, packet, plan, turn } = all
  plan(reviewed('a'))
  const a = packet('a')
  review.opened(a)
  const atStart = allRows(all.phases(true))
  assert.equal(under(atStart, named(atStart, 'First review')).length, 0)
  turn('reading_code', a, 0, 1_000)
  const rows = allRows(all.phases(true))
  assert.deepEqual(tookUnder(rows, named(rows, 'First review'), T0 + 4_000), [
    ['Reading code', 1_000],
    ['Current turn', 3_000],
  ])
  assert.equal(named(rows, 'Current turn').status.label, 'running')
})

test('a review cut off in a turn keeps the sum', () => {
  const all = run()
  const { review, packet, plan, turn } = all
  plan(reviewed('a'))
  const a = packet('a')
  review.opened(a)
  turn('reading_code', a, 0, 1_000)
  all.at(1_500)
  review.settled(a, { kind: 'aborted', reason: null })
  turn('not_recorded', a, 1_000, 2_000, new Error('stopped'))
  const rows = allRows(all.phases())
  assert.deepEqual(tookUnder(rows, named(rows, 'First review')), [
    ['Reading code', 1_000],
    ['Not recorded', 500],
  ])
})

// --- From the saved transcript to the page ---------------------------------------------------------------------------

/** One lead reviewed twice, its conversations saved for real, read through the API. */
async function savedRun(t: TestContext) {
  const dataDir = tempDir(t)
  const store = new Store(dataDir)
  t.after(() => store.close())
  const { id: projectId } = store.createProject({
    ...{ requestId: randomUUID(), name: 'app-a', seeds: ['https://app-a.example'] },
    environment: 'public',
  })
  const { id: runId } = store.createRun({
    ...{ requestId: randomUUID(), projectId, goal: 'Check app-a', sourceMode: 'public' },
    ...{ capabilityTier: 2, approvedPersonaIds: [], budgetUsd: 1, budgetRequests: 0 },
    ...{ maxRpsPerOrigin: 5, workerConcurrency: 1, workerMaxTurns: 5 },
  })
  const { at, openClose } = openReviewRun(store, runId, T0)
  const { review, packet, plan, turn, verdict } = openClose()
  const [first, second] = [packet('a'), { leadId: 'a', packetSha256: 'sha-a-again' }]
  plan(reviewed('a'))
  review.opened(first)
  const saved = [
    { at: turn(first, 0, 200_000), calls: ['rg -n rotate', 'cat src/keys.ts'] },
    { at: turn(first, 200_000, 260_000), calls: [`jq . ${SEEN}/one.json`] },
    { at: turn(first, 260_000, 300_000), calls: [VERDICT] },
  ]
  verdict(first)
  at(420_000)
  review.reopened(first, { ...second, caseFile: 'The second case.' })
  saved.push(
    { at: turn(second, 420_000, 480_000), calls: [`cat ${SEEN}/two.json`] },
    { at: turn(second, 480_000, 600_000), calls: ['cat /repos/src/guard.ts'] },
  )
  turn(second, 600_000, 660_000) // its transcript was never written
  verdict(second)
  review.settled(first, FLAW)
  await saveTurns(dataDir, runId, saved)
  const get = async <T>(agentId: string | null): Promise<T> => {
    const response = runTimelineResponse(
      () => store,
      agentId === null
        ? { kind: 'timeline', runId }
        : { kind: 'agent', runId, agentId, start: null, end: null },
    )
    assert.equal(response.status, 200)
    return (await response.json()) as T
  }
  return { get }
}

test('the saved conversations become rows, and each opens the chat at its first turn', async t => {
  const { get } = await savedRun(t)
  const { phases } = await get<RunTimeline>(null)
  const rows = allRows(phases)
  assert.deepEqual(tookUnder(rows, named(rows, 'First review')), [
    ['Reading code', 200_000],
    ['Reading recorded requests', 60_000],
    ['Giving the verdict', 40_000],
  ])
  const second = named(rows, 'Second review')
  assert.deepEqual(tookUnder(rows, second), [
    ['Reading recorded requests', 60_000],
    ['Reading code', 120_000],
    ['Not recorded', 60_000],
  ])
  const lead = named(rows, 'POST /a')
  const chat = await get<AgentChat>(lead.id)
  const reading = under(rows, second).find(({ name }) => name === 'Reading code')!
  assert.ok(reading.action.kind === 'open_chat_part')
  assert.equal(reading.action.agentId, lead.id)
  const { turn } = reading.action.place
  assert.equal(turn, 5)
  const opened = chat.turns.find(({ position }) => position === turn)
  assert.match(JSON.stringify(opened), /src\/guard\.ts/)

  const [closed] = timelineRows(phases, new Set(GROUPS)).filter(({ level }) => level === 3)
  assert.equal(timeText(closed!, T0), '9 min work (5 min reading code), 2 min waiting')
  assert.ok('waits' in lead.time)
  assert.equal(splitOf(lead.time, T0).workMs, 540_000)
})

test('a closed review that never waited leaves the waiting out', () => {
  const all = run()
  const { review, packet, plan, turn, verdict } = all
  plan(reviewed('a'))
  const a = packet('a')
  review.opened(a)
  turn('reading_code', a, 0, 3_000)
  turn('verdict', a, 3_000, 4_000)
  verdict(a)
  review.settled(a, FLAW)
  const rows = timelineRows(all.phases(), new Set(GROUPS))
  assert.equal(timeText(named(rows, 'POST /a'), T0), '4.0 s work (3.0 s reading code)')
})

test('the keyboard and the address reach the rows, and the table draws their pieces', async t => {
  const { get } = await savedRun(t)
  const { phases } = await get<RunTimeline>(null)
  const rows = allRows(phases)
  const first = named(rows, 'First review')
  const open = new Set([...GROUPS, named(rows, 'POST /a').id])
  const closed = timelineRows(phases, open)
  assert.deepEqual(keyAction(closed, first.id, 'ArrowRight'), {
    ...{ kind: 'set_open', id: first.id, open: true },
  })
  assert.equal(keyAction(closed, first.id, 'Enter')?.kind, 'open_chat_part')
  open.add(first.id)
  assert.deepEqual(parseOpen(serializeOpen(open)), open)
  const [reading] = under(rows, first)
  assert.deepEqual(keyAction(rows, reading!.id, 'ArrowLeft'), { kind: 'focus', id: first.id })
  assert.equal(keyAction(rows, reading!.id, 'Enter')?.kind, 'open_chat_part')
  assert.equal(new Set(rows.map(({ id }) => id)).size, rows.length)
  const html = renderToStaticMarkup(
    createElement(TimelineTable, {
      ...{ timeline: { phases }, open, now: T0, activeId: null },
      ...{
        panelRowId: null,
        panelTurn: null,
        isStepOpen: false,
        isPanelOpen: false,
        stepHref: String,
        onActivate: () => {},
      },
      ...{ onOpenChange: () => {}, onOpenStep: () => {}, onOpenChat: () => {} },
    }),
  )
  assert.equal(html.match(/aria-level="5"/g)?.length, 3)
  assert.match(html, /Reading recorded requests/)
})
