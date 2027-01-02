/**
 * Run timeline, post-loop review, step 5 "Write the results" (<10s, no Docker, no LLM): the real `closeRunSession` over
 * the real `Store` records the run's final status and its report, the scan's own export writer records its files, and
 * the phase rolls up all five steps. `solo-root-2role-parity.test.ts` checks the export records of a real scan process.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, statSync } from 'node:fs'
import { homedir, tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { openCliExportFiles } from '../scripts/lib/cli-export-files.ts'
import { runTimelineResponse } from '../src/server/api/routes/run-timeline.ts'
import {
  RESULTS_EVENT,
  type PostLoopResultDetail,
  type PostLoopResultPage,
} from '../src/server/observability/post-loop-results.ts'
import {
  buildPostLoopPhase,
  buildPostLoopStepPage,
  POST_LOOP_EVENT_KINDS,
  PostLoopStepAttempt,
} from '../src/server/observability/post-loop-timeline.ts'
import { ACQUITS, REVOKE, closeScan, onPath, stripped } from './helpers/close-scan.ts'
import { close, CONVICTS, scripted, served, type Scan } from './helpers/post-loop-close.ts'
import { placeRun } from './helpers/place-run.ts'

const SECRET = 'plantedcookievalue51c2d8e0'
type Kind = PostLoopResultDetail['kind']

async function phaseOf(s: Scan) {
  await new Promise(setImmediate) // a synchronous close records its fork teardown just after it
  const { timeline, events } = await served(s)
  const phase = timeline.phases.find(row => row.kind === 'post_loop')
  assert.ok(phase?.kind === 'post_loop')
  const outcome = phase.state.kind === 'recorded' ? phase.state.outcome : phase.state.kind
  const { results } = phase
  const step = results.state.kind === 'recorded' ? results.state.outcome : results.state.kind
  return { timeline, events, phase, outcome, results, step }
}

/** The page of one row, through the API. */
async function pageOf(s: Scan, stepId: string): Promise<PostLoopResultPage> {
  const response = runTimelineResponse(() => s.storage, { kind: 'step', runId: s.runId, stepId })
  assert.equal(response.status, 200)
  return (await response.json()) as PostLoopResultPage
}

async function detailOf<K extends Kind>(s: Scan, kind: K) {
  const { results } = await phaseOf(s)
  const row = results.steps.findLast(candidate => candidate.kind === kind)
  assert.ok(row, kind)
  const { detail, parent } = await pageOf(s, row.stepId)
  assert.equal(parent.name, 'Write the results')
  assert.ok(detail.kind === kind)
  return detail as Extract<PostLoopResultDetail, { kind: K }>
}

const refuse = (s: Scan, table: string, message: string, when = '1'): void =>
  s.storage.client.exec(
    `CREATE TRIGGER refuse_${table} BEFORE INSERT ON ${table} WHEN ${when} BEGIN SELECT RAISE(ABORT, '${message}'); END`,
  )

function outputDir(t: TestContext, parent = tmpdir()): string {
  const dir = mkdtempSync(join(parent, 'kovo-post-step5-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

const convicts = scripted(async () => CONVICTS)

test('a finished close records its status and report, and the phase succeeds over all five steps', async t => {
  const s = await closeScan(t)
  s.seal(stripped())
  await close(s, convicts)
  const { phase, outcome, results, step, timeline } = await phaseOf(s)
  assert.deepEqual([outcome, step, timeline.lostWrites], ['succeeded', 'succeeded', 0])
  assert.deepEqual(
    results.steps.map(row => [row.name, row.state.kind]),
    [
      ["set the run's final status", 'succeeded'],
      ['write the report', 'succeeded'],
    ],
  )
  assert.ok(phase.state.kind === 'recorded' && results.state.kind === 'recorded')
  assert.ok(phase.state.startedAt <= results.state.startedAt)
  assert.ok(phase.state.endedAt >= results.state.endedAt, 'the phase spans its last step')
  assert.equal(results.steps[0]!.attemptId, phase.passes[0]!.attemptId)

  const status = await detailOf(s, 'status_set')
  assert.deepEqual(status.outcome, { kind: 'settled', status: 'complete' })
  assert.deepEqual(
    [status.reason, status.terminationReason, status.stepsFailed],
    ['done', null, []],
  )
  const [saved] = s.storage.runDetail(s.runId).reports
  const report = await detailOf(s, 'report_written')
  assert.deepEqual(report.outcome, {
    ...{ kind: 'written', reportId: saved?.id },
    contents: { kind: 'counted', findingCount: 0, reviewedLeadCount: 1 },
  })
  assert.equal(report.partial, true)
  assert.ok(report.startedAt > 0 && report.durationMs >= 0)
})

test('a report that cannot be saved is a failed step, and says the status went with it', async t => {
  const s = await closeScan(t, {
    personas: [{ handle: 'member_a', roleLabel: 'Member', authKind: 'cookie', secret: SECRET }],
  })
  s.seal(stripped())
  refuse(s, 'reports', `refused ${SECRET}`)
  await close(s, convicts)
  const { outcome, step, results, events, timeline } = await phaseOf(s)
  assert.deepEqual([outcome, step], ['failed', 'failed'])
  assert.deepEqual(
    results.steps.map(row => row.state.kind),
    ['failed', 'failed'],
  )
  const status = await detailOf(s, 'status_set')
  const report = await detailOf(s, 'report_written')
  assert.equal(status.outcome.kind, 'rolled_back')
  assert.equal(s.storage.run(s.runId).status, 'running', 'the record matches the run row')
  assert.ok(report.outcome.kind === 'failed')
  assert.match(report.outcome.error.message, /reports/)
  assert.equal(JSON.stringify([events, timeline, status, report]).includes(SECRET), false)
})

test('one failed review marks the phase, not the results, when another lead succeeded', async t => {
  const s = await closeScan(t)
  s.seal(stripped())
  s.seal(onPath(stripped(), REVOKE))
  let asked = 0
  await close(
    s,
    scripted(async () => {
      asked += 1
      if (asked === 1) throw new Error('sandbox would not open')
      return ACQUITS
    }),
  )
  const { phase, outcome, step } = await phaseOf(s)
  const [pass] = phase.passes
  assert.deepEqual(pass?.leads.map(lead => lead.result.kind).sort(), [
    'failed_host',
    'no_violation',
  ])
  assert.equal(pass?.review.kind, 'failed')
  assert.deepEqual([outcome, step], ['failed', 'succeeded'])
})

test('a closing step without a row of its own still marks the phase', async t => {
  const s = await closeScan(t)
  refuse(s, 'events', 'refused', `NEW.kind = 'broker.origin_breaker_counters'`)
  await close(s, convicts)
  assert.deepEqual((await detailOf(s, 'status_set')).stepsFailed, ['breaker_counters_event'])
  const { outcome, step } = await phaseOf(s)
  assert.deepEqual([outcome, step], ['failed', 'succeeded'])
})

test('a resumed run shows each close apart, and a stopped one writes its last report but claims no success', async t => {
  const s = await closeScan(t)
  s.seal(stripped())
  await close(s, convicts, { runStatus: 'budget_paused' })
  const session = s.open()
  placeRun(s.storage, s.runId, { status: 'stopped' })
  await close(s, () => assert.fail('a stopped run is not reviewed'), { session })
  const { phase, outcome, results, step } = await phaseOf(s)
  const [first, second] = phase.passes.map(pass => pass.attemptId)
  assert.deepEqual(
    results.steps.map(row => [row.attemptId, row.kind, row.state.kind]),
    [
      [first, 'status_set', 'succeeded'],
      [first, 'report_written', 'succeeded'],
      [second, 'status_set', 'not_run'],
      [second, 'report_written', 'succeeded'],
    ],
  )
  const last = results.steps.at(-2)!.state
  assert.equal(last.kind === 'not_run' && last.why, 'the run was already stopped')
  // The step left every record it had to; the phase has no review to show.
  assert.deepEqual([outcome, step], ['partially_recorded', 'succeeded'])
})

test('an older run says it was not recorded, also when only its last step is missing', async t => {
  const s = await closeScan(t)
  const older = await phaseOf(s)
  assert.deepEqual(
    [older.outcome, older.step, older.results.steps],
    [...['not_recorded', 'not_recorded', []]],
  )
  await close(s, convicts)
  const { events } = await phaseOf(s)
  const before = events.filter(event => event.kind !== RESULTS_EVENT)
  const { phase } = buildPostLoopPhase(before, String)
  assert.equal(phase.results.state.kind, 'not_recorded')
  assert.ok(phase.state.kind === 'recorded' && phase.state.outcome === 'partially_recorded')
  assert.equal(buildPostLoopStepPage(before, 'no-such-step', String), null)
})

test('each exported file keeps its name, size and time, and belongs to the close before it', async t => {
  const s = await closeScan(t)
  await close(s, convicts)
  const dir = outputDir(t)
  const run = s.storage.run(s.runId)
  const files = openCliExportFiles(s.storage, run, { outputDir: dir, sarifPath: undefined })
  const names = {
    ...{ markdown: 'report.md', sarif: 'report.sarif.json' },
    ...{ leads: 'leads.json', summary: 'summary.json' },
  }
  const artifacts = Object.keys(names) as (keyof typeof names)[]
  for (const artifact of artifacts) {
    assert.equal(
      (await phaseOf(s)).step,
      artifact === 'markdown' ? 'succeeded' : 'partially_recorded',
    )
    const path = join(dir, names[artifact])
    const written = files.write(artifact, () => ({ path, content: `é ${artifact}`, extra: 7 }))
    assert.equal(written.extra, 7)
    assert.equal(readFileSync(path, 'utf8'), `é ${artifact}`)
    assert.equal(statSync(path).mode & 0o777, 0o600)
    const { outcome } = await detailOf(s, 'file_exported')
    const file = { filename: names[artifact], bytes: statSync(path).size }
    assert.deepEqual(outcome, { kind: 'written', file })
  }
  const { outcome, step, results, phase, events } = await phaseOf(s)
  assert.deepEqual([outcome, step, results.steps.length], ['succeeded', 'succeeded', 6])
  assert.deepEqual(
    new Set(results.steps.map(row => row.attemptId)),
    new Set([phase.passes[0]!.attemptId]),
  )
  assert.equal(JSON.stringify(events).includes(dir), false, 'no directory is recorded')

  files.noReport()
  const skipped = (await phaseOf(s)).results.steps.at(-1)!.state
  assert.equal(skipped.kind === 'not_run' && skipped.why, 'the run has no report')
})

test('a failed export reaches the scan unchanged, and its record names no home path or credential', async t => {
  const s = await closeScan(t, {
    personas: [{ handle: 'member_a', roleLabel: 'Member', authKind: 'cookie', secret: SECRET }],
  })
  await close(s, convicts)
  const dir = outputDir(t)
  const sarifPath = join(dir, 'chosen', 'taken.sarif')
  mkdirSync(sarifPath, { recursive: true })
  const files = openCliExportFiles(s.storage, s.storage.run(s.runId), { outputDir: dir, sarifPath })
  assert.throws(() => files.write('sarif', () => ({ path: sarifPath, content: '{}' })), {
    code: 'EISDIR',
  })
  const { outcome } = await detailOf(s, 'file_exported')
  assert.ok(outcome.kind === 'failed')
  assert.deepEqual(outcome.file, { filename: 'taken.sarif', bytes: 2 })
  assert.match(outcome.error.message, /EISDIR/)

  const broken = new Error(`could not render ${homedir()}/app-a with ${SECRET}`)
  const render = () => {
    throw broken
  }
  assert.throws(
    () => files.write('leads', render),
    error => error === broken,
  )
  const second = (await detailOf(s, 'file_exported')).outcome
  assert.ok(second.kind === 'failed' && second.file === null)
  assert.match(second.error.message, /^could not render \$HOME\/app-a with /)
  const { step, outcome: phase, events } = await phaseOf(s)
  assert.deepEqual([step, phase], ['failed', 'failed'])
  for (const hidden of [dir, homedir(), SECRET])
    assert.equal(JSON.stringify(events).includes(hidden), false)
})

test('a lost trace write changes neither the close nor an export', async t => {
  const s = await closeScan(t)
  refuse(s, 'events', 'refused', `NEW.kind = '${RESULTS_EVENT}'`)
  await close(s, convicts)
  assert.equal(s.storage.run(s.runId).status, 'complete')
  assert.equal(s.storage.runDetail(s.runId).reports.length, 1)
  const dir = outputDir(t)
  const paths = { outputDir: dir, sarifPath: undefined }
  const files = openCliExportFiles(s.storage, s.storage.run(s.runId), paths)
  files.write('leads', () => ({ path: join(dir, 'leads.json'), content: '{}' }))
  assert.equal(readFileSync(join(dir, 'leads.json'), 'utf8'), '{}')
  s.storage.client.exec('DROP TRIGGER refuse_events')
  files.write('summary', () => ({ path: join(dir, 'summary.json'), content: '{}' }))
  const { timeline, outcome } = await phaseOf(s)
  // The close's two, told by its fork teardown's record, and the export's one, told by the next export.
  assert.deepEqual([timeline.lostWrites, outcome], [3, 'partially_recorded'])
  assert.ok(POST_LOOP_EVENT_KINDS.includes(RESULTS_EVENT))
})

test('a locked store is not tried again for the record of the step it refused', () => {
  let writes = 0
  const sink = { event: () => void (writes += 1) }
  const clock = { wallNow: () => 1_000, monotonicNow: () => 0 }
  const results = new PostLoopStepAttempt(sink, 'run-1', clock, String).results()
  const locked = Object.assign(new Error('database is locked'), { errcode: 5 })
  const facts = { reason: 'done', terminationReason: null, stepsFailed: [] }
  const contentsOf = () => assert.fail('no report was saved')
  assert.throws(
    () =>
      results.settling(facts, { coverageSummaryFault: null, contentsOf }, write => {
        const settled = { kind: 'settled', status: 'complete' } as const
        write(settled, false, () => {
          throw locked
        })
        return settled
      }),
    error => error === locked,
  )
  assert.equal(writes, 0)
})
