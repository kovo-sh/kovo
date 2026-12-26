/**
 * Run timeline, post-loop review, step 1 "Choose the leads to review" (<5s, no network, no LLM): the real
 * `closeRunSession` over the real `Store` and sealed attempts records what it covered, decided, saved and collected, and
 * the timeline API serves it.
 */
import assert from 'node:assert/strict'
import { test, type TestContext } from 'node:test'
import { timelineRows } from '../src/components/run-timeline/model.ts'
import {
  runTimelineResponse,
  type RunTimeline,
  type TimelineStepPage,
} from '../src/server/api/routes/run-timeline.ts'
import { bindSwarmLeadPersistence } from '../src/server/engine/live-adapters.ts'
import { createSeamTrace } from '../src/server/core/ports/run-graph.ts'
import {
  POST_LOOP_EVENT_KINDS,
  PostLoopStepAttempt,
} from '../src/server/observability/post-loop-timeline.ts'
import { TEXT_WITHHELD } from '../src/server/observability/step-record.ts'
import { closeRunSession } from '../src/server/orchestration/run-session-close.ts'
import { settleRunSessionLeads } from '../src/server/orchestration/run-session-leads.ts'
import {
  closeScan,
  onPath,
  probedBy,
  provenPublic,
  REVOKE,
  stripped,
} from './helpers/close-scan.ts'
import { evidenceOf } from './helpers/lead-witness.ts'
import { ORIGIN } from './helpers/review-lead-premise-fixture.ts'
import { withEnv } from './helpers/with-env.ts'

const SECRET = 'plantedcookievalue51c2d8e0'
const UNKNOWN_CODE = 'code_from_a_newer_build'
const [STEP_EVENT] = POST_LOOP_EVENT_KINDS

type Scan = Awaited<ReturnType<typeof closeScan>>
type PostLoopPage = Extract<TimelineStepPage, { phase: 'post_loop_review' }>
type Kind = PostLoopPage['row']['kind']

const scanWithSecret = (t: TestContext) =>
  closeScan(t, {
    personas: [{ handle: 'member_a', roleLabel: 'Member', authKind: 'cookie', secret: SECRET }],
  })

/** Closes the run for real, with no review behind it. */
const close = (s: Scan, session = s.open()) =>
  closeRunSession(
    session,
    {
      ...{ workerStatus: 'complete', workerOutcome: 'done', turnsUsed: 1 },
      ...{ partialReport: true, runStatus: 'complete', threatModel: null, sweep: null },
    },
    () => undefined,
    null,
    () => null,
  )

async function get<T>(s: Scan, stepId?: string): Promise<T> {
  using _env = withEnv({ KOVO_DEV_RUN_TIMELINE: '1' })
  const { runId } = s
  const response = runTimelineResponse(
    () => s.storage,
    stepId ? { kind: 'step', runId, stepId } : { kind: 'timeline', runId },
  )
  assert.equal(response.status, 200)
  assert.equal(response.headers.get('cache-control'), 'no-store')
  return (await response.json()) as T
}

/** The timeline and every step page of the post-loop review, through the API. */
async function served(s: Scan) {
  const timeline = await get<RunTimeline>(s)
  const phase = timeline.phases.find(row => row.kind === 'post_loop')
  assert.ok(phase?.kind === 'post_loop')
  const [step] = phase.steps
  assert.ok(step)
  const pages: PostLoopPage[] = []
  for (const { stepId } of step.steps) pages.push(await get<PostLoopPage>(s, stepId))
  /** The last close's page of one kind. */
  const page = <K extends Kind>(kind: K) => {
    const found = pages.findLast(candidate => candidate.row.kind === kind)
    assert.ok(found, kind)
    const { detail } = found
    assert.ok(detail === null || detail.kind === kind)
    return { ...found, detail: detail as Extract<PostLoopPage['detail'], { kind: K }> | null }
  }
  return { timeline, phase, step, pages, page }
}

/** The store's own SQLite refuses inserts into `table`. */
const refuseInsert = (s: Scan, table: string, message: string, when = '1'): void =>
  s.storage.client.exec(
    `CREATE TRIGGER refuse_${table} BEFORE INSERT ON ${table} WHEN ${when} BEGIN SELECT RAISE(ABORT, '${message}'); END`,
  )

const postBoardLead = (s: Scan, text: string): void =>
  bindSwarmLeadPersistence(
    s.storage,
    s.storage.run(s.runId),
    [],
  )({
    ...{ source: 'board_lead', workerId: 'w1', mode: 'root', area: 'src/keys', targetArea: null },
    ...{ boardSeq: 1, attachedFrom: null, oracle: 'intra_tenant_rbac', text },
    ...{ route: `POST ${REVOKE}`, origin: null, routePath: REVOKE },
  })

test('one close records its four steps, and the API serves each page', async t => {
  const s = await scanWithSecret(t)
  s.seal(stripped())
  postBoardLead(s, 'No role check.')
  await close(s)
  const { timeline, phase, step, pages } = await served(s)
  assert.deepEqual([timeline.lostWrites, timeline.unreadableRecords], [0, 0])
  assert.deepEqual(
    step.steps.map(row => [row.kind, row.name, row.state.kind]),
    [
      ['coverage_recorded', 'record what the run covered', 'succeeded'],
      ['attempts_checked', 'check every rejected proof attempt', 'succeeded'],
      ['leads_saved', 'save the leads', 'succeeded'],
      ['board_leads_collected', 'collect the leads agents posted', 'succeeded'],
    ],
  )
  assert.ok(step.state.kind === 'recorded' && step.state.outcome === 'succeeded')
  assert.ok(
    phase.state.kind === 'recorded' && phase.state.outcome === 'partially_recorded',
    'the review itself has no records yet, so the phase claims no success',
  )
  for (const page of pages) {
    assert.deepEqual([page.runId, page.parent.name], [s.runId, 'Choose the leads to review'])
    assert.ok(page.row.startedAt > 0)
  }
  assert.equal(s.storage.eventsOfKinds(s.runId, POST_LOOP_EVENT_KINDS).length, 4)

  const { runId } = s
  const stepId = pages[0]!.row.stepId
  {
    using _off = withEnv({ KOVO_DEV_RUN_TIMELINE: '' })
    const closed = () => assert.fail('the store is never opened')
    assert.equal(runTimelineResponse(closed, { kind: 'step', runId, stepId }).status, 404)
    assert.equal(runTimelineResponse(closed, { kind: 'timeline', runId }).status, 404)
  }

  await close(s)
  const again = await served(s)
  assert.equal(new Set(again.step.steps.map(row => row.attemptId)).size, 2, 'a second close')
})

test('coverage shows every target, the quarantined one, and a failed save', async t => {
  const s = await closeScan(t)
  const session = s.open()
  const breaker = session.graph.originBudgetBreaker
  breaker.recordSuccess(ORIGIN, 5)
  for (let i = 0; i < breaker.maxConsecutiveTimeouts; i += 1)
    breaker.recordTimeout('http://127.0.0.1:4499', 'no answer')
  await close(s, session)
  const { detail } = (await served(s)).page('coverage_recorded')
  assert.ok(detail)
  assert.equal(detail.saved, true)
  assert.deepEqual(
    detail.targets.map(target => [target.origin, target.responses, target.quarantined]),
    [
      [ORIGIN, 1, false],
      ['http://127.0.0.1:4499', 0, true],
    ],
  )
  assert.equal(detail.targets[1]!.timeouts, breaker.maxConsecutiveTimeouts)

  const broken = s.open()
  broken.graph.originBudgetBreaker.recordSuccess(ORIGIN, 5)
  refuseInsert(s, 'facts', 'refused')
  await close(s, broken)
  const failed = (await served(s)).page('coverage_recorded')
  assert.ok(failed.row.state.kind === 'failed')
  assert.match(failed.row.state.error.message, /insert into "facts"/)
  assert.deepEqual([failed.detail?.saved, failed.detail?.targets.length], [false, 1])
  const steps = s.storage
    .eventsAfter(s.runId, 0)
    .filter(event => event.kind === 'seam.close.step_failed')
    .map(event => event.detail['step'])
  assert.deepEqual(steps, ['record_origin_coverage'], 'the close reports its own failure as before')
})

test('every rejected attempt has its decision, and the drops equal the run’s totals', async t => {
  const s = await closeScan(t)
  const kept = s.seal(stripped())
  const alternate = s.seal(probedBy(stripped(), 'viewer_a'))
  const duplicate = s.seal(stripped())
  const unknown = s.seal({ ...onPath(stripped(), REVOKE), reasonCode: UNKNOWN_CODE })
  const { selection } = evidenceOf(s, s.runId).sealed()
  assert.equal(selection.leads.length, 1)
  assert.equal(selection.leads[0]!.kisSnapshotId, kept)
  await close(s)
  const { detail } = (await served(s)).page('attempts_checked')
  assert.ok(detail?.decisions.kind === 'decided')
  const { attempts } = detail.decisions
  assert.equal(detail.evaluated, 4)
  assert.deepEqual(
    attempts.map(attempt => [
      attempt.kisSnapshotId,
      attempt.disposition,
      ...(attempt.disposition === 'dropped' ? [attempt.dropReason, attempt.unregisteredCode] : []),
    ]),
    [
      [kept, 'kept'],
      [alternate, 'alternate'],
      [duplicate, 'dropped', 'duplicate_operation', null],
      [unknown, 'dropped', 'reject_code_unregistered', UNKNOWN_CODE],
    ],
  )
  const [first] = attempts
  assert.deepEqual(
    [first?.origin, first?.operationKey, first?.oracle, first?.probeExchangeId],
    [
      ORIGIN,
      selection.leads[0]!.operationKey,
      selection.leads[0]!.oracle,
      selection.leads[0]!.probeExchangeId,
    ],
  )
  const drops = Object.fromEntries(
    [
      ...Map.groupBy(
        attempts.flatMap(a => (a.disposition === 'dropped' ? [a.dropReason] : [])),
        reason => reason,
      ),
    ].map(([reason, rows]) => [reason, rows.length]),
  )
  const settled = s.storage
    .eventsAfter(s.runId, 0)
    .find(event => event.kind === 'v9.lead.settled')?.detail
  assert.deepEqual(drops, settled?.['dropReasons'])
  assert.deepEqual(settled?.['unregisteredRejectCodes'], { [UNKNOWN_CODE]: 1 })
})

test('saving shows leads added, then the one newer evidence withdrew', async t => {
  const s = await closeScan(t)
  const snapshot = s.seal(stripped())
  await close(s)
  const first = (await served(s)).page('leads_saved').detail?.result
  assert.ok(first?.kind === 'saved' && first.changes.kind === 'compared')
  assert.deepEqual(
    [first.openCount, first.changes.added.map(lead => lead.kisSnapshotId), first.changes.withdrawn],
    [1, [snapshot], []],
  )
  await close(s)
  const same = (await served(s)).page('leads_saved').detail?.result
  assert.ok(same?.kind === 'saved' && same.changes.kind === 'compared')
  assert.deepEqual([same.openCount, same.changes.added, same.changes.withdrawn], [1, [], []])

  s.seal(provenPublic(stripped()))
  await close(s)
  const last = (await served(s)).page('leads_saved').detail?.result
  assert.ok(last?.kind === 'saved' && last.changes.kind === 'compared')
  assert.deepEqual([last.openCount, last.changes.added], [0, []])
  assert.deepEqual(last.changes.withdrawn, first.changes.added)
})

test('each settlement fault is a failed step that says what happened', async t => {
  const unreadable = await closeScan(t)
  const garbled = unreadable.seal(stripped())
  unreadable.storage.client
    .prepare('UPDATE kernel_input_snapshots SET snapshot_json = ? WHERE id = ?')
    .run('{not json', garbled)
  await close(unreadable)
  const one = await served(unreadable)
  assert.deepEqual(one.page('attempts_checked').detail?.decisions, {
    ...{ kind: 'unreadable', unreadableSnapshots: 1 },
  })
  assert.deepEqual(one.page('leads_saved').detail?.result, {
    ...{ kind: 'selection_unreadable', unreadableSnapshots: 1 },
  })
  assert.equal(one.page('leads_saved').row.state.kind, 'failed')

  const refused = await closeScan(t)
  refused.seal(stripped())
  refuseInsert(refused, 'verification_leads', 'refused')
  await close(refused)
  const two = (await served(refused)).page('leads_saved')
  assert.deepEqual(two.detail?.result, { kind: 'persist_failed', admitted: 1 })
  assert.equal(two.row.state.kind, 'failed')

  const faulted = await closeScan(t)
  faulted.storage.client.exec('ALTER TABLE kernel_input_snapshots RENAME TO moved_away')
  await close(faulted)
  const three = await served(faulted)
  assert.equal(three.page('attempts_checked').row.state.kind, 'failed')
  const saved = three.page('leads_saved')
  assert.deepEqual(saved.detail?.result, { kind: 'settle_faulted' })
  assert.ok(saved.row.state.kind === 'failed')
  assert.match(saved.row.state.error.message, /kernel_input_snapshots/)
  assert.equal(three.step.state.kind === 'recorded' && three.step.state.outcome, 'failed')
})

test('board leads keep who posted them and their text, without a planted credential', async t => {
  const s = await scanWithSecret(t)
  postBoardLead(s, `No role check. Seen with ${SECRET} on app-a.`)
  assert.ok(
    s.storage.listBoardLeads(s.runId)[0]!.text.includes(SECRET),
    'the board row holds it, so only the recorder can remove it',
  )
  await close(s)
  const { timeline, pages, page } = await served(s)
  const [lead, ...rest] = page('board_leads_collected').detail?.leads ?? []
  assert.ok(lead)
  assert.equal(rest.length, 0)
  const { text, ...named } = lead
  assert.deepEqual(named, {
    ...{ postedBy: 'w1 (root)', area: 'src/keys', origin: null },
    ...{ route: `POST ${REVOKE}`, oracle: 'intra_tenant_rbac' },
  })
  assert.match(text, /^No role check\. Seen with .+ on app-a\.$/)
  const events = s.storage.eventsOfKinds(s.runId, POST_LOOP_EVENT_KINDS)
  assert.equal(JSON.stringify([events, timeline, pages]).includes(SECRET), false)
})

test('the API redacts a record that was saved with a credential in it', async t => {
  const s = await scanWithSecret(t)
  const clock = { wallNow: () => 1_000, monotonicNow: () => 0 }
  const unscrubbed = new PostLoopStepAttempt(s.storage, s.runId, clock, text => text)
  const failing = () => {
    throw new Error(`refused ${SECRET}`)
  }
  assert.throws(() => unscrubbed.coverage(failing, () => []), /refused/)
  const { timeline, pages } = await served(s)
  assert.equal(pages.length, 1)
  assert.equal(JSON.stringify([timeline, pages]).includes(SECRET), false)
})

test('text that cannot be redacted is withheld, and the record still reads', () => {
  const details: Record<string, unknown>[] = []
  const sink = {
    event: (_run: string, _kind: string, _message: string, detail: Record<string, unknown>) =>
      void details.push(detail),
  }
  const clock = { wallNow: () => 1_000, monotonicNow: () => 0 }
  const attempt = new PostLoopStepAttempt(sink, 'run-1', clock, () => {
    throw new Error('no keyring')
  })
  const lead = {
    ...{ id: 'm1', area: 'src', origin: null, route: null, routePath: REVOKE, oracle: null },
    text: SECRET,
  }
  attempt.boardLeads(() => ({ leads: [lead], posts: [] }))
  assert.deepEqual(details[0]?.['outcome'], {
    kind: 'succeeded',
    detail: {
      kind: 'board_leads_collected',
      leads: [
        {
          ...{ postedBy: null, area: TEXT_WITHHELD, origin: null, route: TEXT_WITHHELD },
          ...{ oracle: null, text: TEXT_WITHHELD },
        },
      ],
    },
  })
})

test('a lost trace write is counted and changes nothing about the close', async t => {
  const s = await closeScan(t)
  s.seal(stripped())
  // The store refuses the first two records: those of the coverage and of the attempts.
  const refusedKinds = `json_extract(NEW.detail, '$.kind') IN ('coverage_recorded', 'attempts_checked')`
  refuseInsert(s, 'events', 'refused', `NEW.kind = '${STEP_EVENT}' AND ${refusedKinds}`)
  await close(s)
  const { timeline, step } = await served(s)
  assert.equal(timeline.lostWrites, 2)
  assert.deepEqual(
    step.steps.map(row => row.kind),
    ['leads_saved', 'board_leads_collected'],
  )
  assert.equal(step.state.kind === 'recorded' && step.state.outcome, 'partially_recorded')
  assert.equal(s.storage.run(s.runId).status, 'complete')
  assert.equal(s.leads().length, 1)

  const graph = { storage: s.storage, trace: createSeamTrace() }
  const clock = { wallNow: () => 1_000, monotonicNow: () => 0 }
  const broken = new PostLoopStepAttempt(
    {
      event: () => {
        throw new Error('database is locked')
      },
    },
    ...([s.runId, clock, String] as const),
  )
  const plain = settleRunSessionLeads(graph, { id: s.runId }, evidenceOf(graph, s.runId))
  const traced = settleRunSessionLeads(graph, { id: s.runId }, evidenceOf(graph, s.runId), broken)
  assert.deepEqual(traced, plain)
})

test('an older run says it was not recorded, in the API and on the page', async t => {
  const s = await closeScan(t)
  const { timeline, phase, step } = await served(s)
  const state = { kind: 'not_recorded', label: 'not recorded for this run' }
  assert.deepEqual([phase.state, step.state, step.steps], [state, state, []])
  const rows = timelineRows(timeline.phases, new Set(['post_loop_review', 'choose_leads']))
  assert.deepEqual(
    rows.slice(-2).map(row => [row.name, row.status.label, row.time.kind]),
    [
      ['Post-loop review', 'not recorded for this run', 'none'],
      ['Choose the leads to review', 'not recorded for this run', 'none'],
    ],
  )
})
