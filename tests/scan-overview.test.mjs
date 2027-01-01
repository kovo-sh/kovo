// The overview of a scan: the block an agent copies into its chat (`data.overview`) and a terminal redraws. The events of a run in a
// real store, read by the server's own code (`src/server/app/rpc/run-progress.ts`), then drawn by the CLI; and the commands that
// carry it, over a stand-in server. No network, no Docker.
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import {
  scanBlock,
  scanLines,
  scanOverview,
  shownScans,
} from '../packages/cli/src/scan-overview.mjs'
import {
  applyOutcome,
  initialSetupState,
  saveSetupState,
} from '../packages/cli/src/setup-state.mjs'
import { CHAT_MARKS, PLAIN_MARKS } from '../packages/cli/src/terminal-progress.mjs'
import { decodePayload, encodePayload, SERVER_FNS, serverFnId } from '../packages/cli/src/wire.mjs'
import { runLabStandstill } from '../src/server/app/rpc/run-lab-copies.ts'
import { readRunProgress } from '../src/server/app/rpc/run-progress.ts'
import { LAB_STANDS_STILL, LAB_STOOD_STILL } from '../src/server/runtime/lab/lab-copy-standstill.ts'
import { harness } from './helpers/cli-setup-harness.ts'
import { placeRun } from './helpers/place-run.ts'
import { openPrimedStore } from './helpers/store-template.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const T0 = Date.parse('2026-12-30T10:00:00.000Z')
const [SECOND, MINUTE] = [1_000, 60_000]
const FINDING = {
  ...{ title: 'A secret title', origin: 'http://secret.test', status: 'confirmed' },
  projection: { disposition: 'confirmed', effectiveSeverity: 'high', excludedReason: null },
}

function tempHome(t) {
  const home = mkdtempSync(join(tmpdir(), 'kovo-scan-overview-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  return home
}

/** A run whose events are only those that `record` writes, at the times it gives. */
async function recordedRun(t) {
  const home = tempHome(t)
  const store = openPrimedStore(join(home, 'store'))
  t.after(() => store.close())
  const { run } = await setupApprovedRun(store, { budgetUsd: 25, budgetRequests: 5_000 })
  store.client.prepare('DELETE FROM events WHERE run_id = ?').run(run.id)
  const record = (ms, kind, detail = {}) => {
    store.event(run.id, kind, kind, detail)
    store.flushNow()
    const last = 'id = (SELECT max(id) FROM events WHERE run_id = ?)'
    store.client.prepare(`UPDATE events SET created_at = ? WHERE ${last}`).run(T0 + ms, run.id)
  }
  const openSession = ms => {
    const { id } = store.makeWorker(run, 'investigation', run.candidates[0], 'main', 'main')
    store.client.prepare('UPDATE assignments SET created_at = ? WHERE id = ?').run(T0 + ms, id)
  }
  /** `runData` as the CLI gets it, at a time. */
  const dataAt = (ms, row, more = {}) => {
    if (row !== undefined) placeRun(store, run.id, row)
    const { assignments, run: stored } = store.runDetail(run.id)
    const { phase, progress } = readRunProgress(store, stored, assignments, T0 + ms)
    return { run: { ...stored, phase }, progress, approvals: [], findings: [], ...more }
  }
  const lines = (data, columns = Infinity, marks = CHAT_MARKS) =>
    scanLines(scanOverview(home, data), { columns, marks }).slice(2)
  const standstill = () => ({ labStandstill: runLabStandstill(store, run.id) })
  return { home, id: run.id, record, openSession, dataAt, lines, standstill }
}
const RUNNING = { status: 'running', phase: 'investigation' }

/** Up to the main part at work. */
function begun({ record, openSession }) {
  record(0, 'discovery.consented')
  record(4 * SECOND, 'discovery.complete')
  record(5 * SECOND, 'scope.approved')
  record(6 * SECOND, 'run.wall_clock_budget', { maxDurationMs: 25 * MINUTE })
  openSession(65 * SECOND)
}

test('a scan in each of its parts: the time each took, and the limit of the one at work', async t => {
  const scan = await recordedRun(t)
  const { record, dataAt, lines, home, id } = scan
  record(0, 'discovery.consented')
  const first = lines(dataAt(2 * SECOND, { status: 'running', phase: 'discovery' }))
  assert.equal(first[0], ' > Discovery               2 s so far')

  record(4 * SECOND, 'discovery.complete')
  const review = dataAt(9 * SECOND, { status: 'waiting', phase: 'review' })
  assert.deepEqual(lines(review).slice(0, 2), [
    ' ✓ Discovery               4 s',
    ' > Mapping and testing     waits for you',
  ])

  record(10 * SECOND, 'scope.approved')
  record(11 * SECOND, 'run.wall_clock_budget', { maxDurationMs: 25 * MINUTE })
  const mapping = lines(dataAt(20 * SECOND, { status: 'running', phase: 'threat_model' }))
  assert.equal(mapping[1], ' > Mapping and testing     10 s so far', 'its limit counts later')

  scan.openSession(70 * SECOND)
  const spent = { ...RUNNING, spentUsd: 10.123, spentRequests: 1_234 }
  const main = dataAt(12 * MINUTE + 15 * SECOND, spent, { findings: [FINDING] })
  assert.equal(main.run.phase, 'investigation')
  assert.deepEqual(scanLines(scanOverview(home, main), { columns: Infinity, marks: CHAT_MARKS }), [
    `Kovo scan ${id.slice(0, 8)}  at work`,
    '',
    ' ✓ Discovery               4 s',
    ' > Mapping and testing     12 min 5 s so far, at most 26 min 0 s',
    '   Judging what it found',
    '   Report',
    '   Money spent             [####------] $10.12 of at most $25.00',
    '   Requests sent           1,234 of at most 5,000',
    '   Findings verified       1',
  ])
  // Time that a model provider wasted is given back.
  record(13 * MINUTE, 'v9.option7.provider_stall_credit', { totalCreditedMs: 2 * MINUTE })
  assert.match(lines(dataAt(14 * MINUTE, RUNNING))[1], /at most 28 min 0 s$/)

  record(20 * MINUTE, 'v9.option7.completed')
  // The stored phase still says `investigation` while the findings are judged.
  const closing = dataAt(20 * MINUTE + 5 * SECOND, RUNNING)
  assert.equal(closing.run.phase, 'verification')
  assert.equal(lines(closing)[2], ' > Judging what it found   5 s so far')

  const deadlineMs = T0 + 29 * MINUTE
  record(20 * MINUTE + 10 * SECOND, 'policy.tier2_judged.started', { deadlineMs, leads: 4 })
  record(22 * MINUTE, 'policy.tier2_judged.lead_judged', { leadId: 'a' })
  record(23 * MINUTE, 'policy.tier2_judged.lead_abstained', { leadId: 'b' })
  const judging = dataAt(24 * MINUTE, RUNNING, { reviewedLeads: { judged: 1 } })
  assert.deepEqual(lines(judging).slice(1), [
    ' ✓ Mapping and testing     19 min 50 s',
    ' > Judging what it found   4 min 0 s so far, at most 9 min 0 s',
    '   Report',
    '   Money spent             [####------] $10.12 of at most $25.00',
    '   Requests sent           1,234 of at most 5,000',
    '   Findings verified       0',
    '   Seen live and judged    1',
    '   Waiting for judgement   2',
  ])

  record(27 * MINUTE, 'policy.tier2_judged.settled')
  assert.equal(
    lines(dataAt(27 * MINUTE + SECOND, RUNNING))[3],
    ' > Report                  1 s so far',
  )
  record(27 * MINUTE + 3 * SECOND, 'report.complete')
  const over = lines(dataAt(90 * MINUTE, { status: 'complete', phase: 'complete' }))
  assert.deepEqual(over.slice(1, 4), [
    ' ✓ Mapping and testing     19 min 50 s',
    ' ✓ Judging what it found   7 min 0 s',
    ' ✓ Report                  3 s',
  ])
  assert.doesNotMatch(over.join('\n'), /Waiting for judgement/)
})

test('a scan at its budget waits for the user, and goes on with the time it had', async t => {
  const scan = await recordedRun(t)
  const { record, dataAt, lines, home } = scan
  begun(scan)
  // The session closes without a review: the main part is what is not finished.
  record(10 * MINUTE + 5 * SECOND, 'v9.option7.completed')
  record(10 * MINUTE + 6 * SECOND, 'run.budget_paused')
  record(10 * MINUTE + 6 * SECOND, 'report.partial')
  const paused = dataAt(60 * MINUTE, { ...RUNNING, status: 'budget_paused', spentUsd: 25.4 })
  assert.equal(scanOverview(home, paused).standing.kind, 'person')
  assert.deepEqual(lines(paused).slice(1, 5), [
    ' > Mapping and testing     waits for you (after 10 min 0 s)',
    '   Judging what it found',
    '   Report',
    '   Money spent             [##########] $25.40 of at most $25.00',
  ])

  record(70 * MINUTE, 'budget.raised', { resumed: true })
  scan.openSession(71 * MINUTE)
  const again = lines(dataAt(72 * MINUTE, { ...RUNNING, budgetUsd: 50 }))
  assert.equal(again[1], ' > Mapping and testing     12 min 0 s so far, at most 36 min 0 s')

  // Kovo's server went away: nothing recorded the pause, so nobody knows how long the part was at work.
  const lost = lines(dataAt(80 * MINUTE, { status: 'paused' }))
  assert.equal(lost[1], ' > Mapping and testing     waits for you')
  record(90 * MINUTE, 'run.resumed')
  assert.equal(lines(dataAt(91 * MINUTE, RUNNING))[1], ' > Mapping and testing     at work')
})

test('a scan that failed or was stopped, and one with nothing to judge and no limit on its requests', async t => {
  const failed = await recordedRun(t)
  begun(failed)
  failed.record(3 * MINUTE + 5 * SECOND, 'v9.option7.failed')
  failed.record(3 * MINUTE + 5 * SECOND, 'policy.tier2_judged.skipped')
  failed.record(3 * MINUTE + 6 * SECOND, 'report.partial')
  const at = failed.dataAt(9 * MINUTE, { ...RUNNING, status: 'failed' })
  assert.match(scanBlock(failed.home, [at], { kind: 'plain' })[0], / failed$/)
  assert.deepEqual(failed.lines(at, Infinity, PLAIN_MARKS).slice(1, 4), [
    ' x  Mapping and testing     failed after 3 min 0 s',
    ' ok Judging what it found   skipped',
    ' ok Report                  1 s',
  ])

  const stopped = await recordedRun(t)
  begun(stopped)
  stopped.record(65 * SECOND, 'report.partial')
  const row = { ...RUNNING, status: 'stopped', budgetRequests: 0, spentRequests: 9 }
  const lines = stopped.lines(stopped.dataAt(9 * MINUTE, row))
  assert.equal(lines[1], ' ✗ Mapping and testing     stopped after 1 min 0 s')
  assert.equal(lines[3], ' ✓ Report')
  assert.doesNotMatch(lines.join('\n'), /Requests/)
})

test('a scan that lost its private copies says so in one sentence, and an agent shows it again', async t => {
  const scan = await recordedRun(t)
  begun(scan)
  const at = 2 * MINUTE
  const reason =
    'Kovo could not make a private copy of the lab: The helper ran out of its memory (512 MB)'
  const used = scan.dataAt(at, RUNNING, { labCopies: { kind: 'used', copies: 3, refusals: [] } })
  const lost = scan.dataAt(at, RUNNING, {
    labCopies: { kind: 'lost', copies: 3, reason, refusals: [] },
  })
  assert.ok(!scan.lines(used).some(line => line.includes('private cop')))
  const said = scan.lines(lost)
  assert.ok(said.every(line => line.length <= 72))
  assert.equal(
    said.slice(said.indexOf('') + 1).join(' '),
    `Tests ran in 3 private copies of the lab, and later ones on the lab itself. ${reason}.`,
  )
  assert.equal(shownScans(scan.home, [used]).overviewChanged, true)
  assert.equal(shownScans(scan.home, [used]).overviewChanged, false)
  assert.equal(shownScans(scan.home, [lost]).overviewChanged, true)
  assert.equal(shownScans(scan.home, [lost]).overviewChanged, false)
})

test('a scan says that the lab stands still while it does, and an agent shows it then', async t => {
  const scan = await recordedRun(t)
  begun(scan)
  const look = (row = RUNNING) => scan.dataAt(2 * MINUTE, row, scan.standstill())
  const says = data => scan.lines(data).join(' ').includes('stands still until that is done.')
  const shown = [shownScans(scan.home, [look()]).overviewChanged, says(look())]
  assert.deepEqual(shown, [true, false])

  scan.record(90 * SECOND, LAB_STANDS_STILL)
  const still = scan.lines(look())
  assert.equal(
    still.slice(still.indexOf('') + 1).join(' '),
    "Kovo copies the lab's data; the app in the lab stands still until that is done.",
  )
  assert.equal(shownScans(scan.home, [look()]).overviewChanged, true)
  // A run that ended stays ended, so another one is stopped while its lab stands still.
  const ended = await recordedRun(t)
  begun(ended)
  ended.record(90 * SECOND, LAB_STANDS_STILL)
  const endedAs = row => says(ended.dataAt(2 * MINUTE, row, ended.standstill()))
  assert.equal(endedAs(RUNNING), true)
  assert.equal(endedAs({ ...RUNNING, status: 'stopped' }), false)

  scan.record(100 * SECOND, LAB_STOOD_STILL, { stoodMs: 10_000 })
  assert.equal(says(look()), false)
  assert.deepEqual(scan.standstill().labStandstill, { kind: 'over', ms: 10_000 })
  assert.equal(shownScans(scan.home, [look()]).overviewChanged, false)

  // The server went away in the middle of the next one.
  scan.record(110 * SECOND, LAB_STANDS_STILL)
  scan.record(115 * SECOND, 'run.resumed')
  assert.equal(says(look()), false)
  assert.deepEqual(scan.standstill().labStandstill, { kind: 'not_known' })
})

test('what an older server does not say is left out', t => {
  const run = { id: 'abcdefgh-1', status: 'running', phase: 'investigation' }
  const said = data => scanBlock(tempHome(t), [data], { kind: 'plain' })
  const findings = [{ title: 'no projection' }]
  assert.deepEqual(said({ run: { ...run, spentUsd: 3 }, findings }), [
    'Kovo scan abcdefgh  at work',
    '',
    '    Money spent   $3.00',
  ])
  assert.deepEqual(said({ run, findings }), ['Kovo scan abcdefgh  at work'])
})

test('no line is wider than a chat or than the terminal', async t => {
  const scan = await recordedRun(t)
  begun(scan)
  const row = {
    ...RUNNING,
    spentUsd: 432.1,
    budgetUsd: 500,
    budgetRequests: 9e6,
    spentRequests: 8e6,
  }
  const data = scan.dataAt(22 * MINUTE + 59 * SECOND, row, { findings: [FINDING] })
  for (const marks of [CHAT_MARKS, PLAIN_MARKS])
    for (const columns of [16, 24, 40, 61, 73, 80, 200, Infinity])
      for (const line of scan.lines(data, columns, marks))
        assert.ok(line.length <= 72 && line.length < columns, `${columns}: ${line}`)
})

test('an agent shows it at the start, when a part ended, at the first finding, a question and the end', async t => {
  const scan = await recordedRun(t)
  const { record, dataAt, home } = scan
  const isNew = (ms, row, more) => {
    const { overview, overviewChanged } = shownScans(home, [dataAt(ms, row, more)])
    assert.doesNotMatch(overview, /secret/i)
    return overviewChanged
  }
  begun(scan)
  assert.equal(isNew(MINUTE, RUNNING), true)
  assert.equal(isNew(9 * MINUTE, { spentUsd: 9 }), false, 'time and money alone are nothing new')
  assert.equal(isNew(9 * MINUTE, undefined, { findings: [FINDING] }), true)
  assert.equal(isNew(9 * MINUTE, undefined, { findings: [FINDING, FINDING] }), false)
  const approval = id => ({
    findings: [FINDING],
    approvals: [{ id, status: 'pending', rationale: 'secret' }],
  })
  assert.equal(isNew(9 * MINUTE, undefined, approval('a')), true)
  assert.equal(isNew(9 * MINUTE, undefined, approval('a')), false)
  assert.equal(isNew(9 * MINUTE, undefined, approval('b')), true)
  assert.equal(
    isNew(9 * MINUTE, undefined, { findings: [FINDING] }),
    false,
    'the user has answered',
  )
  record(10 * MINUTE, 'v9.option7.completed')
  assert.equal(isNew(11 * MINUTE, undefined, { findings: [FINDING] }), true)
  assert.equal(isNew(12 * MINUTE, { status: 'stopped' }, { findings: [FINDING] }), true)
  assert.equal(isNew(12 * MINUTE, undefined, { findings: [FINDING] }), false)
  assert.deepEqual(shownScans(home, []), {})
})

// ---- The commands that carry it

const RUN = '22222222-2222-4222-8222-222222222222'
const PARTS = {
  ...{
    discovery: { kind: 'ended', tookMs: 4_000 },
    judging: { kind: 'ahead' },
    report: { kind: 'ahead' },
  },
  main: { kind: 'at_work', tookMs: 60_000, limitMs: 1_500_000 },
}
const runOf = (status, main = PARTS.main) => ({
  run: { id: RUN, status, phase: 'investigation', budgetUsd: 25, spentUsd: 3 },
  ...{
    progress: { parts: { ...PARTS, main }, toJudge: null },
    approvals: [],
    findings: [],
    reports: [],
  },
})

/** A finished setup, and Kovo's server with one run. */
function withScan(t) {
  const h = harness(t)
  let state = initialSetupState(Date.now())
  for (const step of ['preflight', 'runtime', 'start', 'model_key', 'app', 'lab_boot', 'ready']) {
    const app = step === 'app' ? { app: { kind: 'url', url: 'http://localhost' } } : {}
    state = applyOutcome(state, step, { kind: 'done', details: {}, ...app }, Date.now(), 1)
  }
  mkdirSync(h.home, { recursive: true })
  saveSetupState(h.home, state)
  const names = new Map(Object.keys(SERVER_FNS).map(name => [serverFnId(name), name]))
  const world = { data: runOf('running') }
  const answers = {
    workspaceData: () => ({ openRuns: [{ id: RUN, status: world.data.run.status }] }),
    runData: () => world.data,
    exportSarifAction: () => ({ filename: 'a.sarif', content: '{"version":"2.1.0","runs":[]}' }),
    listVerificationLeadsAction: () => ({
      judgedAssessments: [],
      tierCounts: { tier3SourceEvidenced: 0 },
    }),
    findingReproductionsAction: () => [],
  }
  const request = async (url, { method, body }) => {
    const { pathname, searchParams } = new URL(url)
    decodePayload(JSON.parse(method === 'GET' ? searchParams.get('payload') : body))
    const result = answers[names.get(pathname.split('/').at(-1))]()
    const text = JSON.stringify(encodePayload({ result }).t)
    return { status: 200, headers: { 'content-type': 'application/json' }, text }
  }
  const screen = { kind: 'console', columns: () => 80, rows: () => 30, marks: PLAIN_MARKS }
  const cli = (args, more = {}) =>
    h.cli(args, { env: { KOVO_TOKEN: 'a'.repeat(64) }, request, pollMs: 1, ...more })
  return { h, world, cli, screen }
}
const AT_WORK = /^ > {2}Mapping and testing +1 min 0 s so far, at most 25 min 0 s$/m

test('`kovo status` and `kovo runs inspect` show the scan at work, an agent and a person', async t => {
  const { world, cli } = withScan(t)
  const status = await cli(['status', '--json'])
  assert.equal(status.data.complete, true, status.stdout)
  assert.match(
    status.data.overview,
    /^Kovo scan 22222222 {2}at work\n\n ✓ Discovery +4 s\n > Mapping/,
  )
  assert.equal(status.data.overviewChanged, true)
  const inspect = await cli(['runs', 'inspect', RUN, '--json'])
  assert.equal(inspect.data.overview, status.data.overview)
  assert.equal(inspect.data.overviewChanged, false)
  for (const args of [['status'], ['runs', 'inspect', RUN]]) {
    const out = await cli(args)
    assert.match(out.stdout, /^Kovo scan 22222222 {2}at work\n\n ok Discovery/, args.join(' '))
    assert.match(out.stdout, AT_WORK)
  }
  world.data = runOf('budget_paused', { kind: 'halted', tookMs: 5_000 })
  assert.equal((await cli(['status', '--json'])).data.overview, undefined, 'no scan is at work')
})

test('`kovo wait` and `kovo status --watch` redraw it on a terminal until the scan is over', async t => {
  const { h, world, cli, screen } = withScan(t)
  for (const [args, ports, end] of [
    [['wait', RUN], { screen }, 'stderr'],
    [['wait'], { screen }, 'stderr'],
    [['status', '--watch'], { watchScreen: screen }, 'stdout'],
  ]) {
    world.data = runOf('running')
    let looks = 0
    const out = await cli(args, {
      setup: ports,
      sleep: async () => {
        assert.ok((looks += 1) < 20, 'it never ends')
        if (looks === 2) world.data = runOf('complete', { kind: 'ended', tookMs: 90_000 })
      },
    })
    const frames = out[end]
      .split('\x1b[J')
      .map(frame => frame.replace(/\x1b\[[\d?]*[A-Za-z]|\r/g, ''))
    assert.equal(out.code, 0, out.stderr)
    assert.match(frames[0], AT_WORK, args.join(' '))
    assert.match(out[end], /scan 22222222 {2}complete[^]* ok Mapping and testing +1 min 30 s/)
    assert.doesNotMatch(out[end], /investigation\/running/)
    assert.ok(out[end].lastIndexOf('\x1b[?25h') > out[end].lastIndexOf('\x1b[?25l'), 'the cursor')
  }
  assert.match(
    (await h.cli(['status', '--watch'], { setup: { watchScreen: screen } })).stdout,
    /7 of 7 steps done/,
  )
})

test('`kovo status --watch` ends at a scan of the dashboard whose scope nobody has approved', async t => {
  const { world, cli, screen } = withScan(t)
  world.data = runOf('running')
  let looks = 0
  const out = await cli(['status', '--watch'], {
    setup: { watchScreen: screen },
    sleep: async () => {
      assert.ok((looks += 1) < 5, 'it never ends')
      const { run, ...more } = runOf('waiting', { kind: 'ahead' })
      world.data = { ...more, run: { ...run, phase: 'review' } }
    },
  })
  assert.equal(out.code, 0, out.stderr)
  assert.match(out.stdout, /scan 22222222 {2}waits for you/)
  assert.ok(
    out.stdout.includes(`The scan ${RUN} waits for you. \`kovo wait ${RUN}\` says what to do.`),
    out.stdout,
  )
  assert.match((await cli(['wait', RUN])).stderr, /approve in the dashboard what it may scan/)
})
