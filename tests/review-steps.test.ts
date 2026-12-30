/** What a lead's review spent its time on: sub-steps read from the real recorders' events, and the rows they become. */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { registerHooks } from 'node:module'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import ts from 'typescript-v6'
import { buildPostLoopPhase } from '../src/server/observability/post-loop-timeline.ts'
import { buildReviewPage } from '../src/server/observability/post-loop-review-page.ts'
import type { RunTimelineEvent } from '../src/server/observability/step-record.ts'
import {
  durationOf,
  expandedOf,
  keyAction,
  parseOpen,
  serializeOpen,
  splitOf,
  timelineRows,
  timeText,
  type TimelineRow,
} from '../tools/run-viewer/ui/run-timeline/model.ts'
import { LINES, openReviewRun, reviewed } from './helpers/review-steps-run.ts'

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
const CLEARED = { kind: 'settled', result: { kind: 'no_violation' } } as const
const GROUPS = ['post_loop_review', 'review_leads', 'review_leads~2']

/** One run, recorded in memory. Times are milliseconds after its start. */
function run() {
  const events: RunTimelineEvent[] = []
  const recording = openReviewRun(
    { event: (_run, kind, _message, detail) => void events.push({ kind, detail }) },
    'run-a',
    T0,
  )
  const phasesOf = (executing = false) => [buildPostLoopPhase(events, String, executing).phase]
  /** Every row with every review open. */
  const rows = (executing = false): TimelineRow[] => {
    const phases = phasesOf(executing)
    const leads = timelineRows(phases, new Set(GROUPS)).filter(({ level }) => level === 3)
    return timelineRows(phases, new Set([...GROUPS, ...leads.map(({ id }) => id)]))
  }
  return { ...recording, events, phasesOf, rows }
}
type Run = ReturnType<typeof run>

const leadOf = (rows: readonly TimelineRow[], leadId = 'a') =>
  rows.find(({ level, name }) => level === 3 && name === `POST /${leadId}`)!
const under = (rows: readonly TimelineRow[], lead: TimelineRow) =>
  rows.filter(({ parentId }) => parentId === lead.id)

/** Each sub-step as `[name, status, start, end]`. */
function stepsOf(run: Run, { leadId = 'a', executing = false } = {}) {
  const rows = run.rows(executing)
  return under(rows, leadOf(rows, leadId)).map(({ name, status, time }) => {
    assert.ok(time.kind === 'recorded')
    const { end } = time
    const until =
      end.kind === 'at'
        ? end.at - T0
        : end.kind === 'running'
          ? 'now'
          : `seen ${end.lastSeenAt - T0}`
    return [name, status.label, time.startedAt - T0, until]
  })
}

/** Case 10: work and waiting add up to the review's whole time, and the work is what the work rows cover together. */
function checkTotals(run: Run, now = T0, executing = false): void {
  const rows = run.rows(executing)
  for (const lead of rows.filter(({ level }) => level === 3)) {
    const { time } = lead
    if (time.kind !== 'recorded' || !('waits' in time)) continue
    const split = splitOf(time, now)
    assert.equal(split.workMs + split.waitingMs, split.totalMs)
    if (time.end.kind !== 'unknown') assert.equal(split.totalMs, durationOf(time, now))
    const covered = new Set<number>()
    for (const { status, time: own } of under(rows, lead)) {
      if (status.tone === 'waiting' || own.kind !== 'recorded') continue
      const { end } = own
      const to = end.kind === 'at' ? end.at : end.kind === 'running' ? now : end.lastSeenAt
      for (let ms = own.startedAt; ms < to; ms += 1) covered.add(ms)
    }
    assert.equal(split.workMs, covered.size)
    const width = split.parts.reduce((sum, part) => sum + part.width, 0)
    if (split.totalMs) assert.ok(Math.abs(width - 100) < 1e-6)
  }
}

/** A review, its fact check, a wait, and a second review, settled at 10 s. The loop ends at `loopEnd`. */
function reviewedTwice(loopEnd: number): Run {
  const all = run()
  const { review, packet, plan, turn, verdict } = all.openClose()
  const [first, second] = [packet('a'), { leadId: 'a', packetSha256: 'sha-a-again' }]
  review.opened(first)
  turn(first, 100, 1_000)
  turn(first, 1_200, 2_000)
  verdict(first)
  const check = review.factChecking(first, [LINES])
  all.at(3_000)
  check.ended({ kind: 'consistent' })
  all.endLoop(loopEnd)
  plan(reviewed('a'))
  all.at(6_000)
  review.reopened(first, { ...second, caseFile: 'The second case.' })
  turn(second, 6_100, 7_000)
  turn(second, 7_000, 8_000)
  verdict(second)
  all.at(10_000)
  review.settled(first, FLAW)
  return all
}

test('1. one review only: its time is plain, and a gap too thin to see still counts', () => {
  const all = run()
  const { review, packet, plan, turn, verdict } = all.openClose()
  plan(reviewed('a'), reviewed('b'))
  const [a, b] = [packet('a'), packet('b')]
  review.opened(a)
  turn(a, 0, 4_000)
  verdict(a)
  review.settled(a, CLEARED)
  all.at(0)
  review.opened(b)
  turn(b, 0, 4_000)
  verdict(b)
  all.at(4_010)
  review.settled(b, CLEARED)
  assert.deepEqual(stepsOf(all), [['First review', 'ok', 0, 4_000]])
  assert.deepEqual(stepsOf(all, { leadId: 'b' }), [['First review', 'ok', 0, 4_000]])
  const rows = timelineRows(all.phasesOf(), new Set(GROUPS))
  assert.equal(timeText(leadOf(rows), T0), '4.0 s')
  assert.equal(timeText(leadOf(rows, 'b'), T0), '4.0 s', 'a wait under a second is left out')
  checkTotals(all)
})

test('2. a second review: the settled record never counts as the first one', () => {
  const all = reviewedTwice(4_500)
  assert.deepEqual(stepsOf(all), [
    ['First review', 'ok', 0, 2_000],
    ['Fact check', 'ok', 2_000, 3_000],
    ['Waiting for the loop to end', '', 3_000, 4_500],
    ['Waiting for the second review', '', 4_500, 6_100],
    ['Second review', 'ok', 6_100, 8_000],
    ['Waiting for the final result', '', 8_000, 10_000],
  ])
  const closed = leadOf(timelineRows(all.phasesOf(), new Set(GROUPS)))
  assert.equal(timeText(closed, T0), '4.9 s work, 5.1 s waiting')
  assert.equal(timeText(leadOf(all.rows()), T0), '10.0 s')
  checkTotals(all)
})

test('a closed review names its waiting from one second on', () => {
  const closedAfter = (waitedMs: number, kind: 'not_recorded' | 'reading_code') => {
    const all = run()
    const { review, packet, plan, turn, verdict } = all.openClose()
    plan(reviewed('a'))
    const a = packet('a')
    review.opened(a)
    turn(a, 0, 4_000)
    verdict(a)
    all.at(4_000 + waitedMs)
    review.settled(a, CLEARED)
    const phase = buildPostLoopPhase(all.events, String, false, () => kind).phase
    return timeText(leadOf(timelineRows([phase], new Set(GROUPS))), T0)
  }
  assert.equal(closedAfter(348, 'not_recorded'), '4.3 s')
  assert.equal(closedAfter(999, 'not_recorded'), '5.0 s')
  assert.equal(closedAfter(1_000, 'not_recorded'), '4.0 s work, 1.0 s waiting')
  assert.equal(closedAfter(999, 'reading_code'), '4.0 s work (4.0 s reading code)')
  assert.equal(closedAfter(1_000, 'reading_code'), '4.0 s work (4.0 s reading code), 1.0 s waiting')
})

test('each review shows the verdict it gave itself, whatever the case settled on', () => {
  const all = run()
  const { review, packet, plan, turn, verdict } = all.openClose()
  plan(reviewed('a'))
  const [first, second] = [packet('a'), { leadId: 'a', packetSha256: 'sha-a-again' }]
  const results = (executing = false) => {
    const rows = all.rows(executing)
    return under(rows, leadOf(rows))
      .filter(({ status }) => status.tone !== 'waiting')
      .map(({ name, result }) => [name, result])
  }
  review.opened(first)
  turn(first, 0, 1_000)
  assert.deepEqual(results(true), [['First review', null]], 'no verdict yet')
  verdict(first, 'INTENTIONALLY_OPEN_OR_UNSPECIFIED')
  all.at(2_000)
  review.reopened(first, { ...second, caseFile: 'The second case.' })
  turn(second, 2_000, 3_000)
  verdict(second, 'INSUFFICIENT_EVIDENCE')
  turn(second, 3_000, 4_000)
  assert.deepEqual(results(true).at(-1), ['Second review', null], 'at work on another verdict')
  verdict(second)
  const check = review.factChecking(second, [LINES])
  all.at(5_000)
  check.ended({ kind: 'consistent' })
  review.settled(first, FLAW)
  assert.deepEqual(results(), [
    ['First review', 'no violation'],
    ['Second review', 'violation'],
    ['Fact check', null],
  ])
})

test('a review that gave no verdict, or one with an unknown label, does not make one up', () => {
  const resultWith = (...labels: string[]) => {
    const all = run()
    const { review, packet, plan, turn, verdict } = all.openClose()
    plan(reviewed('a'))
    const a = packet('a')
    review.opened(a)
    turn(a, 0, 1_000)
    for (const label of labels) verdict(a, label)
    review.settled(a, CLEARED)
    const rows = all.rows()
    return under(rows, leadOf(rows))[0]!.result
  }
  assert.equal(resultWith(), null)
  assert.equal(resultWith('INSUFFICIENT_EVIDENCE'), 'not enough evidence')
  assert.equal(resultWith('A_NEWER_LABEL'), 'another verdict')
})

test('2b. a case asked again under the same packet keeps its two reviews apart, also in the chat', () => {
  const all = run()
  const { review, packet, plan, turn, verdict } = all.openClose()
  const a = packet('a')
  review.opened(a)
  turn(a, 0, 1_000)
  plan(reviewed('a'))
  all.at(2_000)
  review.reopened(a, { ...a, caseFile: 'The same case.' })
  turn(a, 2_000, 3_000)
  verdict(a)
  review.settled(a, CLEARED)
  assert.deepEqual(stepsOf(all), [
    ['First review', 'ok', 0, 1_000],
    ['Waiting for the second review', '', 1_000, 2_000],
    ['Second review', 'ok', 2_000, 3_000],
  ])
  const page = buildReviewPage(all.events, leadOf(all.rows()).id, String, null)
  assert.deepEqual([page?.turns.length, page?.second?.firstTurnCount], [2, 1])
  checkTotals(all)
})

test('3. a review that starts after the loop waits for no loop', () => {
  const all = run()
  all.endLoop(500)
  const { review, packet, plan, turn, verdict } = all.openClose()
  plan(reviewed('a'))
  const a = packet('a')
  all.at(1_000)
  review.opened(a)
  turn(a, 1_000, 2_000)
  verdict(a)
  all.at(3_000)
  review.settled(a, CLEARED)
  assert.deepEqual(stepsOf(all), [
    ['First review', 'ok', 1_000, 2_000],
    ['Waiting for the final result', '', 2_000, 3_000],
  ])
  checkTotals(all)
})

test('4. the current sub-step of a review under way is running', () => {
  const all = run()
  const { review, packet, plan, turn, verdict } = all.openClose()
  plan(reviewed('a'))
  const a = packet('a')
  const live = () => {
    checkTotals(all, T0 + 9_000, true)
    return stepsOf(all, { executing: true })
  }
  review.opened(a)
  assert.deepEqual(live(), [['First review', 'running', 0, 'now']])
  turn(a, 0, 1_000)
  assert.deepEqual(live(), [['First review', 'running', 0, 'now']])
  verdict(a)
  const check = review.factChecking(a, [LINES])
  assert.deepEqual(live(), [
    ['First review', 'ok', 0, 1_000],
    ['Fact check', 'running', 1_000, 'now'],
  ])
  all.at(2_000)
  check.ended({ kind: 'consistent' })
  assert.deepEqual(live().at(-1), ['Waiting', '', 2_000, 'now'], 'what comes next is not known yet')
  const lead = leadOf(timelineRows(all.phasesOf(true), new Set(GROUPS)))
  assert.equal(timeText(lead, T0 + 5_000), '2.0 s work, 3.0 s waiting')
  all.at(4_000)
  review.reopened(a, { leadId: 'a', packetSha256: 'sha-again', caseFile: 'Again.' })
  assert.deepEqual(live().slice(2), [
    ['Waiting for the second review', '', 2_000, 4_000],
    ['Second review', 'running', 4_000, 'now'],
  ])
})

test('5. a failed review shows the sub-steps it reached', () => {
  const all = run()
  const { review, packet, plan, turn, verdict } = all.openClose()
  plan(reviewed('a'), reviewed('b'))
  const [a, b] = [packet('a'), packet('b')]
  review.opened(a)
  turn(a, 0, 1_000)
  turn(a, 1_000, 2_000, new Error('no answer'))
  review.settled(a, { kind: 'not_paid', error: new Error('no money') })
  all.at(0)
  review.opened(b)
  turn(b, 0, 1_000)
  verdict(b)
  const check = review.factChecking(b, [LINES])
  all.at(2_000)
  check.failed(new Error('no answer'))
  review.settled(b, { kind: 'not_paid', error: new Error('no money') })
  assert.deepEqual(stepsOf(all), [['First review', 'failed', 0, 2_000]])
  assert.deepEqual(stepsOf(all, { leadId: 'b' }), [
    ['First review', 'ok', 0, 1_000],
    ['Fact check', 'failed', 1_000, 2_000],
  ])
  checkTotals(all)
})

test('6. an interrupted review shows the sub-steps it reached, and claims no more', () => {
  const all = run()
  const { review, packet, plan, turn, verdict } = all.openClose()
  plan(reviewed('a'), reviewed('b'), reviewed('c'))
  const [a, b, c] = [packet('a'), packet('b'), packet('c')]
  review.opened(a)
  turn(a, 0, 1_000)
  all.at(3_000)
  review.settled(a, { kind: 'aborted', reason: null })
  all.at(0)
  review.opened(b)
  turn(b, 0, 1_000)
  verdict(b)
  review.factChecking(b, [LINES])
  all.at(3_000)
  review.settled(b, { kind: 'aborted', reason: null })
  all.at(0)
  review.opened(c)
  turn(c, 0, 1_000)
  assert.deepEqual(stepsOf(all), [
    ['First review', 'did not finish', 0, 1_000],
    ['Waiting', '', 1_000, 3_000],
  ])
  assert.deepEqual(stepsOf(all, { leadId: 'b' }), [
    ['First review', 'ok', 0, 1_000],
    ['Fact check', 'did not finish', 1_000, 3_000],
  ])
  // Nothing settled the last one: the run died under it.
  assert.deepEqual(stepsOf(all, { leadId: 'c' }), [['First review', 'did not finish', 0, 1_000]])
  const lead = leadOf(timelineRows(all.phasesOf(), new Set(GROUPS)), 'c')
  assert.equal(timeText(lead, T0), '—')
  checkTotals(all)
})

test('7. several fact checks are a sub-step each, and overlapping work counts once', () => {
  const all = run()
  const { review, packet, plan, turn, verdict } = all.openClose()
  plan(reviewed('a'))
  const a = packet('a')
  review.opened(a)
  turn(a, 0, 1_000)
  verdict(a)
  const early = review.factChecking(a, [LINES])
  all.at(2_000)
  early.ended({ kind: 'contradicted', detail: 'line 2 guards it' })
  turn(a, 2_000, 3_000)
  verdict(a)
  const late = review.factChecking(a, [LINES])
  all.at(4_000)
  late.ended({ kind: 'consistent' })
  review.settled(a, FLAW)
  assert.deepEqual(stepsOf(all), [
    ['First review', 'ok', 0, 3_000],
    ['Fact check', 'ok', 1_000, 2_000],
    ['Fact check', 'ok', 3_000, 4_000],
  ])
  const rows = all.rows()
  assert.equal(timeText({ ...leadOf(rows), action: { kind: 'none' } }, T0), '4.0 s')
  assert.equal(new Set(rows.map(({ id }) => id)).size, rows.length)
  const turns = under(rows, leadOf(rows)).map(({ action }) =>
    action.kind === 'open_chat_part' ? action.place.turn : null,
  )
  assert.deepEqual(turns, [1, 1, 2], 'each check opens at the turn that asked for it')
  checkTotals(all)
})

test('8. a resumed run: each pass waits for the loop of its own attempt', () => {
  const all = run()
  const pass = (from: number, loopEnd: number) => {
    const { review, packet, plan, turn, verdict } = all.openClose()
    const a = packet('a')
    all.at(from)
    review.opened(a)
    turn(a, from, from + 1_000)
    verdict(a)
    all.endLoop(loopEnd)
    plan(reviewed('a'))
    all.at(from + 4_000)
    review.settled(a, CLEARED)
    review.ended(null)
  }
  pass(0, 2_000)
  pass(10_000, 13_000)
  const rows = all.rows()
  const waits = rows
    .filter(({ level, status }) => level === 4 && status.tone === 'waiting')
    .map(({ name, time }) => [name, time.kind === 'recorded' && time.startedAt - T0])
  assert.deepEqual(waits, [
    ['Waiting for the loop to end', 1_000],
    ['Waiting for the final result', 2_000],
    ['Waiting for the loop to end', 11_000],
    ['Waiting for the final result', 13_000],
  ])
  checkTotals(all)
})

test('9. an old run, a skipped lead and a merged one have no arrow, and look as they did', () => {
  const all = run()
  const { review, packet, plan } = all.openClose()
  const { decision: _, ...lead } = reviewed('b')
  plan(
    reviewed('a'),
    { ...lead, decision: { kind: 'skipped', reason: 'already_acquitted', detail: null } },
    { ...lead, leadId: 'c', operation: 'POST /c', decision: { kind: 'merged', into: 'a' } },
  )
  review.opened(packet('a'))
  all.at(2_000)
  review.settled(packet('a'), CLEARED)
  const rows = all.rows()
  assert.deepEqual(
    rows.filter(({ level }) => level >= 3).map(row => [row.name, expandedOf(row)]),
    [
      ['POST /a', null],
      ['POST /b', null],
      ['POST /c', null],
    ],
  )
  const a = leadOf(rows)
  assert.deepEqual(a.action, { kind: 'open_chat', agentId: a.id })
  assert.deepEqual(a.time, {
    ...{ kind: 'recorded', startedAt: T0, end: { kind: 'at', at: T0 + 2_000 } },
  })
  assert.equal(timeText(a, T0), '2.0 s')
  assert.equal(keyAction(rows, a.id, 'ArrowRight'), null)
})

test('10. fractions of a millisecond never break the sum', () => {
  const all = run()
  const { review, packet, plan, turn, verdict } = all.openClose()
  plan(reviewed('a'))
  const a = packet('a')
  all.at(0)
  review.opened(a)
  turn(a, 0.4, 1_000.7)
  verdict(a)
  all.at(1_100.3)
  const check = review.factChecking(a, [LINES])
  all.at(1_900.9)
  check.ended({ kind: 'consistent' })
  all.at(2_500.1)
  review.settled(a, FLAW)
  checkTotals(all)
})

test('the keyboard opens and closes the sub-steps, Enter opens the chat, and a wait does nothing', () => {
  const all = reviewedTwice(4_500)
  const closed = timelineRows(all.phasesOf(), new Set(GROUPS))
  const { id } = leadOf(closed)
  assert.deepEqual(keyAction(closed, id, 'ArrowRight'), { kind: 'set_open', id, open: true })
  const enter = keyAction(closed, id, 'Enter')
  assert.ok(enter?.kind === 'open_chat' && enter.agentId === id)
  const rows = all.rows()
  assert.deepEqual(keyAction(rows, id, 'ArrowLeft'), { kind: 'set_open', id, open: false })
  const steps = under(rows, leadOf(rows))
  assert.deepEqual(keyAction(rows, id, 'ArrowRight'), { kind: 'focus', id: steps[0]!.id })
  assert.deepEqual(
    steps.map(step => keyAction(rows, step.id, 'Enter')?.kind ?? null),
    ['open_chat_part', 'open_chat_part', null, null, 'open_chat_part', null],
  )
  assert.deepEqual(keyAction(rows, steps[2]!.id, 'ArrowLeft'), { kind: 'focus', id })
})

test('the open reviews survive the URL, beside the rows older links name', () => {
  const { id } = leadOf(reviewedTwice(4_500).rows())
  assert.ok(id.includes('.'))
  const open = new Set([...GROUPS, id])
  assert.deepEqual(parseOpen(serializeOpen(open)), open)
  assert.equal(serializeOpen(new Set(['turn0', 'review_leads~2'])), 'review_leads~2.turn0')
})

test('the table draws waits pale and without a status, and the closed bar in two parts', () => {
  const all = reviewedTwice(4_500)
  const html = (open: ReadonlySet<string>) =>
    renderToStaticMarkup(
      createElement(TimelineTable, {
        ...{ timeline: { phases: all.phasesOf() }, open, now: T0, activeId: null },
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
  const { id } = leadOf(all.rows())
  const rowHtml = (page: string, row: string) => {
    const from = page.indexOf(`data-row="${row}"`)
    const next = page.indexOf('data-row=', from + 1)
    return page.slice(from, next < 0 ? undefined : next)
  }
  const lead = rowHtml(html(new Set(GROUPS)), id)
  assert.match(lead, /4\.9 s work, 5\.1 s waiting/)
  assert.deepEqual(
    [...lead.matchAll(/data-bar-part="(\w+)"/g)].map(([, kind]) => kind),
    ['work', 'waiting', 'waiting', 'work', 'waiting'],
  )
  assert.match(lead, /data-arrow/)
  const wait = rowHtml(html(new Set([...GROUPS, id])), `${id}.waiting-1`)
  assert.match(wait, /Waiting for the loop to end/)
  assert.match(wait, /data-bar="at" class="[^"]*bg-fg-subtle\/35/)
  assert.doesNotMatch(wait, /<svg|text-danger|cursor-pointer/)
})
