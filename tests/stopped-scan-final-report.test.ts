/**
 * A stopped scan ends with a report written after everything its close settled (<5s, no Docker, no model). The real store,
 * `stop` command, `closeRunSession` and end of `kovo scan` (`finishCliScan`); only the reviewer is scripted.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdirSync, readdirSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { finishCliScan } from '../scripts/lib/cli-scan-finish.ts'
import { RESULTS_EVENT } from '../src/server/observability/post-loop-results.ts'
import { TIER2_JUDGED_EVENT } from '../src/server/orchestration/run-session-judged.ts'
import { closeScan, stripped, type Argue, type RunStatus } from './helpers/close-scan.ts'
import { filesIn, scanOf } from './helpers/hung-browser-scan.ts'
import { storeScratchDir } from './helpers/store-scratch-root.ts'
import { CONVICTS } from './helpers/post-loop-close.ts'

const REVIEW_USD = 0.25
type Action = 'pause' | 'resume' | 'stop'

async function scan(t: TestContext) {
  const s = await closeScan(t)
  s.seal(stripped())
  const act = (action: Action): void =>
    void s.storage.command({ requestId: randomUUID(), runId: s.runId, action })
  /** The newest first. */
  const reports = () => s.storage.runDetail(s.runId).reports
  const spent = () => s.storage.run(s.runId).spentUsd
  /** The reviewer's answer, and its price on the run. */
  const charged: Argue = async () => {
    s.storage.client
      .prepare(
        'UPDATE runs SET spent_usd = spent_usd + ?, judging_usd = judging_usd + ? WHERE id = ?',
      )
      .run(REVIEW_USD, REVIEW_USD, s.runId)
    return CONVICTS
  }
  /** What the closes recorded of their reports. */
  const recorded = () =>
    s.storage
      .eventsOfKinds(s.runId, [RESULTS_EVENT])
      .map(e => (e.detail as { body: { kind: string; outcome: Record<string, unknown> } }).body)
      .filter(body => body.kind === 'report_written')
      .map(body => [body.outcome['kind'], body.outcome['reportId']])
  return { ...s, act, reports, spent, charged, recorded }
}

for (const runStatus of [null, 'complete', 'failed'] satisfies RunStatus[])
  test(`a deadline stop ends with the report its review finished for (status ${runStatus})`, async t => {
    const s = await scan(t)
    const session = s.open('passed')
    s.act('stop')
    const stoppedRow = s.storage.run(s.runId)
    assert.equal(s.reports().length, 1)
    const { argued } = await s.close(session, runStatus, s.charged)
    assert.equal(argued.length, 1)

    const [final, early, ...others] = s.reports()
    assert.ok(final && early, 'the close writes the report again')
    assert.equal(others.length, 0)
    assert.equal(early.body.coverageSummary, undefined)
    assert.ok(final.body.coverageSummary, 'it has the coverage summary')
    assert.deepEqual(
      [early.body.metrics?.judgingUsd, final.body.metrics?.judgingUsd],
      [0, REVIEW_USD],
    )
    assert.equal(final.body.metrics?.spentUsd, s.spent())
    assert.deepEqual([early.version, final.version, final.partial], [1, 2, true])
    assert.deepEqual(s.recorded(), [['written', final.id]])
    const row = s.storage.run(s.runId)
    assert.deepEqual(
      [row.status, row.sessionEpoch, row.phase],
      ['stopped', stoppedRow.sessionEpoch, stoppedRow.phase],
    )
  })

for (const runStatus of [null, 'complete'] satisfies RunStatus[])
  test(`a stop before the deadline ends with a report after its leads (status ${runStatus})`, async t => {
    const s = await scan(t)
    const session = s.open('ahead')
    s.act('stop')
    const { argued } = await s.close(session, runStatus)
    assert.deepEqual([argued.length, s.leads().length], [0, 1])
    assert.equal(s.reports().length, 2)
    assert.ok(s.reports()[0]?.body.coverageSummary)
    assert.equal(s.reports()[0]?.partial, true)
    const kinds = s.storage.eventsAfter(s.runId, 0).map(e => e.kind)
    assert.ok(kinds.lastIndexOf('report.partial') > kinds.indexOf('v9.lead.settled'))
  })

test('a stop that comes while the review runs is followed by one more report', async t => {
  const s = await scan(t)
  await s.close(s.open('passed'), 'complete', async (brief, signal) => {
    s.act('stop')
    return s.charged(brief, signal)
  })
  assert.equal(s.storage.run(s.runId).status, 'stopped')
  assert.deepEqual(
    s.reports().map(r => r.body.metrics?.judgingUsd),
    [REVIEW_USD, 0],
  )
})

test('a session that lost its run, or whose run is paused, writes no report', async t => {
  for (const runStatus of [null, 'complete'] satisfies RunStatus[])
    for (const [actions, count] of [
      [['pause'], 0],
      [['pause', 'resume'], 0],
      [['pause', 'resume', 'stop'], 1], // the report of the stop itself
    ] satisfies [Action[], number][]) {
      const s = await scan(t)
      const session = s.open('passed')
      actions.forEach(s.act)
      await s.close(session, runStatus)
      assert.equal(s.reports().length, count, `${actions.join()} with ${runStatus}`)
      assert.deepEqual(s.recorded(), [])
    }
})

test('a run that ends by itself has one report', async t => {
  const s = await scan(t)
  await s.close(s.open(), 'complete', s.charged)
  assert.equal(s.reports().length, 1)
  assert.equal(s.reports()[0]?.body.metrics?.judgingUsd, REVIEW_USD)
})

test('a final report that cannot be saved is a failed step, and the early one stays', async t => {
  const s = await scan(t)
  const session = s.open('ahead')
  s.act('stop')
  s.storage.client.exec(
    "CREATE TRIGGER refuse BEFORE INSERT ON reports BEGIN SELECT RAISE(ABORT, 'refused'); END",
  )
  await assert.rejects(s.close(session, 'complete'), /settle_run_status/)
  assert.equal(s.reports().length, 1)
  const outcomes = s.storage
    .eventsOfKinds(s.runId, [RESULTS_EVENT])
    .map(e => (e.detail as { body: { kind: string; outcome: { kind: string } } }).body)
    .map(({ kind, outcome }) => [kind, outcome.kind])
  // No status was set, so none was rolled back.
  assert.deepEqual(outcomes, [
    ['status_set', 'already_left_running'],
    ['report_written', 'failed'],
  ])
})

test('the output folder of a stopped scan keeps the files of its last report alone', async t => {
  const s = await scan(t)
  const dir = storeScratchDir('kovo-final-report-')
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const outDir = join(dir, 'out')
  mkdirSync(outDir, { recursive: true })
  const session = s.open('passed')
  s.act('stop')
  t.mock.method(console, 'log', () => {})
  let early: string[] = []
  await finishCliScan({
    ...scanOf({ store: s.storage, runId: s.runId, outDir }),
    stopEngine: async () => {
      early = readdirSync(outDir).sort()
      await s.close(session, null, s.charged)
    },
  })
  const nameOf = (version: number, type: string) =>
    `kovo-report-${s.runId.slice(0, 8)}-v${version}.${type}`
  const filesOf = (version: number) =>
    [nameOf(version, 'md'), nameOf(version, 'sarif.json'), 'leads.json', 'summary.json'].sort()
  assert.deepEqual(early, filesOf(1), 'exported before the teardown')
  assert.deepEqual(readdirSync(outDir).sort(), filesOf(2))
  assert.equal(filesIn(outDir).summary['spentUsd'], s.spent())
  const kinds = s.storage.eventsAfter(s.runId, 0).map(e => e.kind)
  assert.ok(kinds.lastIndexOf('report.partial') > kinds.indexOf(TIER2_JUDGED_EVENT.settled))
})
