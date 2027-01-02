/**
 * Run timeline, post-loop review on the page (<20s, no Docker, no real LLM): its five steps, one row per lead with its
 * Result, the reviewer's side chat, and the rejected attempts in plain words. Most runs are closed for real by
 * `closeRunSession` and read back through the API; a result no scripted close can reach goes through the real recorder.
 */
import { acquitsByPolicy, commitPolicyText, DISCLAIMED } from './helpers/disclaimer-review.ts'
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { registerHooks } from 'node:module'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  createMemoryHistory,
  createRootRoute,
  createRouter,
  RouterContextProvider,
} from '@tanstack/react-router'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import ts from 'typescript-v6'
import type {
  AgentChat,
  DropReason,
  LoopStepPage,
  RunTimeline,
  TimelineStepPage,
} from '../src/actions/run-timeline.ts'
import { runTimelineResponse } from '../src/server/api/routes/run-timeline.ts'
import { SwarmTurnRefusedError } from '../src/server/core/budgets/turn-gate.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { createV9DurableTranscriptWriter } from '../src/server/engine/live-transcript-writer.ts'
import { openLoopTimeline } from '../src/server/observability/loop-timeline.ts'
import type { PlannedLead, SettledReview } from '../src/server/observability/post-loop-review.ts'
import { PostLoopStepAttempt } from '../src/server/observability/post-loop-timeline.ts'
import { reviewFailureOf, withRefusalCause } from '../src/server/orchestration/review-failure.ts'
import {
  attemptGroups,
  dropSentence,
  EVERY,
  groupOf,
  rejectSentence,
} from '../tools/run-viewer/ui/run-timeline/attempt-reasons.ts'
import {
  chatTitleOf,
  hasRunningRow,
  timelineRows,
  turnBlocks,
} from '../tools/run-viewer/ui/run-timeline/model.ts'
import { leadResult, leadStatus } from '../tools/run-viewer/ui/run-timeline/post-loop-rows.ts'
import { ACQUITS, REVOKE, closeScan, onPath, stripped } from './helpers/close-scan.ts'
import {
  cite,
  close,
  CONVICTS,
  liveBinder,
  modelServer,
  scripted,
  SHELL,
  verdict,
  type Scan,
  type Session,
} from './helpers/post-loop-close.ts'
import { placeRun } from './helpers/place-run.ts'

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
const { ReviewClosing, ReviewOpening, SentBackCard } =
  await import('../tools/run-viewer/ui/run-timeline/review-chat.tsx')

const SECRET = 'plantedcookievalue51c2d8e0'
const OPEN = new Set([
  ...['post_loop_review', 'choose_leads', 'disconnect', 'prepare', 'review_leads', 'write_results'],
  ...['disconnect~2', 'prepare~2', 'review_leads~2', 'write_results~2'],
])

async function get<T>(
  s: Pick<Scan, 'storage' | 'runId'>,
  ask: { readonly stepId: string } | { readonly agentId: string } | null = null,
): Promise<T> {
  const { runId, storage } = s
  const response = runTimelineResponse(
    () => storage,
    ask === null
      ? { kind: 'timeline', runId }
      : 'stepId' in ask
        ? { kind: 'step', runId, stepId: ask.stepId }
        : { kind: 'agent', runId, agentId: ask.agentId, start: null, end: null },
  )
  assert.equal(response.status, 200, JSON.stringify(ask))
  return (await response.json()) as T
}

const rowsOf = (phases: RunTimeline['phases']) => {
  const rows = timelineRows(phases, OPEN)
  return rows.slice(rows.findIndex(row => row.id === 'post_loop_review'))
}
const says = (phases: RunTimeline['phases'], level: 1 | 2 | 3 = 2) =>
  rowsOf(phases)
    .filter(row => row.level === level)
    .map(({ name, status, result }) => [name, status.label, result])
const leadsIn = (phases: RunTimeline['phases'], group = 'review_leads') =>
  rowsOf(phases).filter(row => row.parentId === group)

/** The details link to other steps and agents through the viewer's router. */
const router = createRouter({ routeTree: createRootRoute(), history: createMemoryHistory() })
const page = async (s: Scan, stepId: string) => {
  const data = await get<TimelineStepPage | LoopStepPage>(s, { stepId })
  const html = renderToStaticMarkup(
    createElement(RouterContextProvider, {
      router,
      children: createElement(StepDetailView, { page: data, now: 0, renderFile: () => null }),
    }),
  )
  return { data, html, text: html.replace(/<[^>]*>/g, '') }
}

const links = {
  ...{ stepHref: (id: string) => `/step/${id}`, onOpenStep: () => {} },
  ...{ agentHref: (id: string) => `/agent/${id}`, onOpenAgent: () => {} },
}
/** What the side chat shows around and inside a reviewer's turns. */
function chatHtml({ review, turns, turnCount }: AgentChat): string {
  assert.ok(review)
  const cards = turns
    .flatMap(turnBlocks)
    .flatMap(block =>
      block.kind === 'sent_back' ? [createElement(SentBackCard, { detail: block.detail })] : [],
    )
  return [
    createElement(ReviewOpening, { review, turnCount }),
    ...cards,
    createElement(ReviewClosing, { review, ...links }),
  ]
    .map(element => renderToStaticMarkup(element))
    .join('')
}
const reviewIdOf = (phases: RunTimeline['phases']): string => {
  const [lead] = leadsIn(phases)
  assert.ok(lead?.action.kind === 'open_chat')
  return lead.action.agentId
}

const submits = (args: unknown, text = '') => ({
  ...{ text, calls: [{ name: 'submit_verdict', arguments: args as Record<string, unknown> }] },
})
assert.ok(CONVICTS.kind === 'submitted' && ACQUITS.kind === 'submitted')
const CONVICTING = CONVICTS.args as Record<string, unknown>
/** A conviction whose handler line does not exist: the host drops it. */
const UNCITED = verdict({
  ...(CONVICTS as { args: object }).args,
  citations: [cite(40, 'unguarded_path'), cite(2, 'restriction')],
})

test('a finished close shows its five steps, and every recorded one opens a page', async t => {
  const s = await closeScan(t)
  s.seal(stripped())
  await close(
    s,
    scripted(async () => CONVICTS),
  )
  const { phases } = await get<RunTimeline>(s)
  assert.deepEqual(says(phases, 1), [['Tier 2 policy reviewer', 'ok', '1 advisory flaw']])
  assert.deepEqual(says(phases), [
    ['Choose the leads to review', 'ok', null],
    ['Disconnect from the target', 'ok', null],
    ['Prepare the review', 'ok', '1 lead'],
    ['Review the leads', 'ok', '1 advisory flaw'],
    ['Write the results', 'ok', null],
  ])
  const pages = new Map<string, string>()
  for (const { name, action } of rowsOf(phases))
    if (action.kind === 'open_step') pages.set(name, (await page(s, action.stepId)).text)
  assert.equal(pages.size, 4 + 4 + 4 + 2, 'no code graph was built, so it has no page')
  assert.match(pages.get('freeze the source code')!, /Commit[0-9a-f]{40}/)
  assert.match(pages.get('set up the reviewers')!, /Modelscripted.*Budget left\$/)
  assert.match(pages.get('decide what each lead gets')!, /reviewed, with recorded traffic/)
  assert.match(pages.get('write the case files')!, /Case file 1 of 1/)
  assert.match(pages.get("set the run's final status")!, /Run statuscomplete/)
  assert.match(pages.get('write the report')!, /Reviewed leads \(advisory\)1/)
  assert.equal(
    says(phases, 3).find(([name]) => name === "build the reviewers' code graph")![1],
    'not run',
  )
})

test('each settled lead says what came of it', async t => {
  const resultOf = async (argue: Parameters<typeof scripted>[0]) => {
    const s = await closeScan(t)
    s.seal(stripped())
    await close(s, scripted(argue))
    const { phases } = await get<RunTimeline>(s)
    const [lead] = leadsIn(phases)
    return [lead?.status.label, lead?.result]
  }
  assert.deepEqual(await resultOf(async () => CONVICTS), ['ok', 'flaw, seen live'])
  assert.deepEqual(await resultOf(async () => ACQUITS), ['ok', 'no violation'])
  const unsure = verdict({ label: 'INSUFFICIENT_EVIDENCE' })
  assert.deepEqual(await resultOf(async () => unsure), ['ok', 'not enough evidence'])
  const dropped = await resultOf(async () => UNCITED)
  assert.deepEqual(dropped, ['ok', 'verdict dropped: span unverified'])
})

const plannedLead = (leadId: string, decision: PlannedLead['decision']): PlannedLead => ({
  ...{ leadId, source: 'stored_lead', operation: `POST /${leadId}`, origin: null, vulnClass: null },
  decision,
})
/** One review pass through the real recorder. */
function recorded(s: Scan) {
  const attempt = new PostLoopStepAttempt(s.storage, s.runId, liveHostRuntime, String)
  const review = attempt.review(reviewFailureOf)
  const packets = (ids: readonly string[]) =>
    ids.map(leadId => ({ leadId, packetSha256: `sha-${leadId}` }))
  return {
    review,
    plan: (ids: readonly string[], more: readonly PlannedLead[] = []) =>
      review.planning(
        () => packets(ids),
        cases => ({
          leads: [
            ...cases.map(({ leadId, packetSha256 }) =>
              plannedLead(leadId, { kind: 'reviewed', review: 'source_only', packetSha256 }),
            ),
            ...more,
          ],
          cases: cases.map(packet => ({ ...packet, system: 'Review.', caseFile: 'A case.' })),
        }),
      ),
  }
}

test('failed, cut off and skipped leads are rows, and one failure marks the step and the phase', async t => {
  const s = await closeScan(t)
  const { review, plan } = recorded(s)
  const skipped = plannedLead('d', { kind: 'skipped', reason: 'already_acquitted', detail: null })
  const [a, b, c] = plan(
    ['a', 'b', 'c'],
    [skipped, plannedLead('e', { kind: 'merged', into: 'c' })],
  )
  for (const packet of [a!, b!, c!]) review.opened(packet)
  const refused = new SwarmTurnRefusedError('the run refused another LLM turn')
  review.threw(a!, withRefusalCause(refused, 'budget_exhausted'))
  review.settled(a!, { kind: 'faulted' })
  review.settled(b!, { kind: 'aborted', reason: new Error('the operator stopped the run') })
  review.settled(c!, { kind: 'settled', result: { kind: 'flaw_source_only' } })
  review.ended(null)
  const { phases } = await get<RunTimeline>(s)
  assert.deepEqual(
    leadsIn(phases).map(row => [
      ...[row.name, row.status.label, row.status.tone, row.result, row.action.kind],
    ]),
    [
      ['POST /a', 'failed', 'failed', 'budget spent', 'open_chat'],
      ['POST /b', 'failed', 'failed', 'run stopped', 'open_chat'],
      ['POST /c', 'ok', 'ok', 'flaw, source only', 'open_chat'],
      ['POST /d', 'not run', 'none', 'Cleared earlier on the same evidence', 'none'],
      ['POST /e', 'not run', 'none', 'skipped: same question as POST /c', 'none'],
    ],
  )
  const step = says(phases).find(([name]) => name === 'Review the leads')
  assert.deepEqual(step, [
    ...['Review the leads', 'some steps failed', '1 advisory flaw, 2 failed, 2 skipped'],
  ])
  assert.equal(says(phases, 1)[0]![1], 'some steps failed')
  const containers = rowsOf(phases).filter(({ name }) =>
    ['Tier 2 policy reviewer', 'Review the leads'].includes(name),
  )
  assert.deepEqual(
    containers.map(({ name, status }) => [name, status.tone]),
    [
      ['Tier 2 policy reviewer', 'has_failure'],
      ['Review the leads', 'has_failure'],
    ],
  )
})

test('the time limit reads "time ran out", and every other result has its own words', async t => {
  const s = await closeScan(t)
  s.seal(stripped())
  await close(
    s,
    scripted(() => new Promise(() => {})),
    { wallMs: 50 },
  )
  const { phases } = await get<RunTimeline>(s)
  assert.deepEqual(says(phases, 1)[0]!.slice(0, 2), ['Tier 2 policy reviewer', 'some steps failed'])
  assert.deepEqual(
    leadsIn(phases).map(row => [row.status.label, row.result]),
    [['failed', 'time ran out']],
  )
  const error = { name: 'Error', code: null, message: 'x' }
  const unusable: SettledReview = { kind: 'failed_unusable_reply', reason: 'r', detail: null }
  assert.deepEqual(
    [
      unusable,
      { kind: 'failed_model', error } as const,
      { kind: 'failed_request_size', error } as const,
      { kind: 'failed_host', error } as const,
    ].map(result => [leadStatus(result).label, leadResult(result, String)]),
    [
      ['failed', 'unusable reply'],
      ['failed', 'model error'],
      ['failed', 'request over size limit'],
      ['failed', 'host error'],
    ],
  )
})

test('without readable source code the whole review is not run, and says why', async t => {
  const s = await closeScan(t)
  s.seal(stripped())
  const session: Session = Object.create(s.open(), { repoDir: { value: '/gone/checkout' } })
  await close(s, () => assert.fail('no reviewer is bound'), { session })
  const { phases } = await get<RunTimeline>(s)
  const why = 'skipped: repo unpinned'
  assert.deepEqual(says(phases).slice(2, 4), [
    ['Prepare the review', 'some steps failed', why],
    ['Review the leads', 'not run', why],
  ])
  const [pinned, ...after] = leadsIn(phases, 'prepare').map(row => row.status.label)
  assert.equal(pinned, 'failed')
  assert.ok(after.length > 0)
  assert.deepEqual(new Set(after), new Set(['not run']))
})

test('a resumed run shows each pass apart, and what a stopped one never reached', async t => {
  const s = await closeScan(t)
  s.seal(stripped())
  await close(
    s,
    scripted(async () => {
      s.pause()
      return ACQUITS
    }),
  )
  const session = s.open()
  placeRun(s.storage, s.runId, { status: 'stopped' })
  await close(s, () => assert.fail('a stopped run is not reviewed'), { session })
  await new Promise(setImmediate) // this close was synchronous; its fork teardown ends just after it
  const { phases } = await get<RunTimeline>(s)
  const steps = says(phases)
  assert.equal(steps.length, 10)
  assert.deepEqual(steps[3], ['Review the leads (pass 1)', 'ok', '1 cleared'])
  assert.deepEqual(
    steps.slice(7).map(step => step.slice(0, 2)),
    [
      ['Prepare the review (pass 2)', 'not reached'],
      ['Review the leads (pass 2)', 'not reached'],
      ['Write the results (pass 2)', 'partly recorded'],
    ],
  )
  const ids = rowsOf(phases).map(row => row.id)
  assert.equal(new Set(ids).size, ids.length)
  assert.equal(leadsIn(phases, 'review_leads').length, 1)
  assert.equal(leadsIn(phases, 'review_leads~2').length, 0)
})

test('a review under way is running, not failed, until the run stops', async t => {
  const s = await closeScan(t)
  placeRun(s.storage, s.runId, { status: 'running' })
  const { review, plan } = recorded(s)
  const [a] = plan(['a', 'b'])
  review.opened(a!)
  const live = (await get<RunTimeline>(s)).phases
  assert.deepEqual(
    leadsIn(live).map(row => row.status.label),
    ['running', 'not reached'],
  )
  assert.equal(says(live).find(([name]) => name === 'Review the leads')![1], 'running')
  assert.equal(says(live, 1)[0]![1], 'running')
  assert.equal(hasRunningRow(live), true)
  placeRun(s.storage, s.runId, { status: 'stopped' })
  const stopped = (await get<RunTimeline>(s)).phases
  assert.equal(leadsIn(stopped)[0]!.status.label, 'did not finish')
  assert.equal(says(stopped, 1)[0]![1], 'some steps failed')
  assert.equal(hasRunningRow(stopped), false)
})

test('the side chat shows the case file, turns, a corrected verdict and the origin', async t => {
  const model = await modelServer(t, [
    { text: `Let me read it. ${SECRET}`, calls: [SHELL] },
    submits({}),
    submits({ ...CONVICTING, violationCase: `Nothing checks the role. ${SECRET}` }),
  ])
  const s = await closeScan(t, {
    personas: [{ handle: 'member_a', roleLabel: 'Member', authKind: 'cookie', secret: SECRET }],
  })
  const attempt = s.seal(onPath(stripped(), REVOKE))
  await close(
    s,
    liveBinder(model.profile, () => `const key = '${SECRET}'`),
  )
  const timeline = await get<RunTimeline>(s)
  const agentId = reviewIdOf(timeline.phases)
  assert.equal(chatTitleOf(timeline.phases, agentId), `review: POST ${REVOKE}`)
  const chat = await get<AgentChat>(s, { agentId })
  assert.equal(chat.turnCount, 3)
  assert.deepEqual(
    chat.turns.map(turn => turnBlocks(turn).map(({ kind }) => kind)).map(kinds => kinds.at(-1)),
    ['tools', 'sent_back', 'tools'],
  )
  const [reply] = chat.turns[0]!.steps.filter(({ detail }) => detail.kind === 'model_asked')
  assert.ok(reply?.detail.kind === 'model_asked' && reply.detail.saved.kind === 'saved')
  assert.match(reply.detail.saved.value.reply, /^Let me read it\./)

  const shell = chat.turns[0]!.steps.at(-1)!.row
  const call = await page(s, shell.stepId)
  assert.match(call.text, /cat \/repos\/src\/keys\.js[^]*const key = /)
  assert.ok('agent' in call.data && call.data.agent.id === agentId)

  const html = chatHtml(chat)
  const text = html.replace(/<[^>]*>/g, '')
  assert.ok(text.includes(REVOKE), 'the case file')
  for (const expected of [
    ...['Verdict sent back for correction', 'Kovo did not prove it in the loop'],
    ...['Nothing checks the role.', 'src/keys.js:1', 'src/keys.js:2', 'The best defence'],
    ...['For the team only', 'The reviewer never saw this.'],
    attempt,
  ])
    assert.ok(text.includes(expected), expected)
  assert.equal(JSON.stringify([timeline, chat, call.data, html, call.html]).includes(SECRET), false)
})

test('the origin of a rejected attempt links to the attempts page', async t => {
  const s = await closeScan(t)
  const attempt = s.seal(stripped())
  await close(
    s,
    scripted(async () => ACQUITS),
  )
  const { phases } = await get<RunTimeline>(s)
  const chat = await get<AgentChat>(s, { agentId: reviewIdOf(phases) })
  const attemptsRow = rowsOf(phases).find(row => row.name === 'check every rejected proof attempt')
  const html = chatHtml(chat)
  assert.ok(html.includes(`href="/step/${attemptsRow!.id}"`))
  assert.ok(html.includes(attempt))
  assert.match(html, /The reviewer’s conversation: not recorded/, 'a scripted reviewer saved none')
})

test('an older review without these records says "not recorded"', async t => {
  const s = await closeScan(t)
  commitPolicyText(s)
  s.seal(onPath(stripped(), REVOKE))
  // Only an acquittal on policy text has a fact check.
  await close(
    s,
    scripted(async () => acquitsByPolicy(), { verify: async () => DISCLAIMED }),
  )
  s.storage.client.exec(
    `DELETE FROM events WHERE json_extract(detail, '$.body.kind') IN ('lead_origins', 'verdict_given',
     'verdict_sent_back', 'fact_check_opened', 'fact_check_asked', 'fact_check_answered', 'fact_check_ended',
     'case_files_written', 'review_turn')`,
  )
  const { phases } = await get<RunTimeline>(s)
  const text = chatHtml(await get<AgentChat>(s, { agentId: reviewIdOf(phases) }))
  for (const missing of [
    ...['Case file', 'The reviewer’s conversation', 'Verdicts sent back for correction'],
    ...['The verdict', 'The fact check', 'Where the lead came from'],
  ])
    assert.ok(text.includes(`${missing}: not recorded`), missing)

  // Before the review was recorded at all, only the first step is known.
  s.storage.client.exec(
    `DELETE FROM events WHERE kind IN ('timeline.post_loop_review', 'timeline.post_loop_results')`,
  )
  const older = says((await get<RunTimeline>(s)).phases)
  assert.deepEqual(
    older.map(([, status]) => status),
    ['ok', ...Array.from({ length: 4 }, () => 'not recorded for this run')],
  )
})

// --- The rejected attempts, in plain words ------------------------------------------------------------------------

const DROPS = {
  ...{ probe_operation_unbound: 1, probe_not_live_2xx: 1, probe_anonymous_on_access_control: 1 },
  ...{
    reject_class_not_admissible: 1,
    reject_code_unregistered: 1,
    operation_already_confirmed: 1,
  },
  ...{ operation_kernel_refuted: 1, operation_anon_2xx: 1, duplicate_operation: 1 },
} satisfies Record<DropReason, 1>

test('every drop reason has its own sentence, enforced when it compiles', () => {
  const sentences = Object.keys(DROPS).map(dropSentence)
  assert.equal(new Set(sentences).size, Object.keys(DROPS).length)
  assert.equal(sentences.includes(null), false)
  assert.equal(dropSentence('a_newer_reason'), null)
  assert.equal(dropSentence('toString'), null)
  assert.equal(rejectSentence(undefined), null)
  const source = readFileSync(
    new URL('../tools/run-viewer/ui/run-timeline/attempt-reasons.ts', import.meta.url),
    'utf8',
  )
  assert.match(source, /DROP_SENTENCES: Record<DropReason, string> =/)
})

test('the attempts page puts words before codes, names the agent, and groups by drop reason', async t => {
  const s = await closeScan(t)
  const loop = openLoopTimeline(s.storage, s.runId, randomUUID(), liveHostRuntime)
  const root = loop.openAgent({
    ...{ kind: 'root', sessionId: 'root', signal: new AbortController().signal, scrub: String },
  })
  root.beginTurn(1)
  await root.tool({ id: 'c1', function: { name: 'bash' } }, async facts => {
    facts.describe(() => ({
      ...{ kind: 'probe', roundId: 'r1', script: null, consoleLines: 0 },
      requests: [
        { exchangeId: 'x1', persona: 'user_a', method: 'GET', path: '/items/1', status: 403 },
      ],
    }))
    return { exitCode: 0, text: '' }
  })
  const attempt = (id: string, reasonCode: string, probeExchangeId: string | null) => ({
    ...{ kisSnapshotId: id, oracle: 'tenancy', reasonCode, probeExchangeId },
    ...{ origin: 'https://app-a.example', operationKey: 'GET /items/{id}' },
  })
  const drop = (dropReason: DropReason, unregisteredCode: string | null = null) => ({
    ...{ disposition: 'dropped' as const, dropReason, unregisteredCode },
  })
  const decisions = [
    { ...attempt('s1', 'missing_state_readback', 'x1'), ...drop('probe_not_live_2xx') },
    { ...attempt('s2', 'newer_code', 'x2'), ...drop('reject_code_unregistered', 'newer_code') },
    { ...attempt('s3', 'missing_state_readback', null), ...drop('probe_not_live_2xx') },
    { ...attempt('s4', 'missing_state_readback', null), disposition: 'kept' as const },
  ]
  new PostLoopStepAttempt(s.storage, s.runId, liveHostRuntime, String).attempts(() => ({
    ...{ evaluated: 4, unreadable: 0, selection: { decisions } },
  }))
  const { phases } = await get<RunTimeline>(s)
  const row = rowsOf(phases).find(({ name }) => name === 'check every rejected proof attempt')
  const { html } = await page(s, row!.id)
  const cellsOf = (tag: 'th' | 'td') =>
    [...html.matchAll(new RegExp(`<${tag}[^>]*>(.*?)</${tag}>`, 'g'))].map(([, cell]) =>
      cell!.replace(/<[^>]*>/g, ''),
    )
  const head = cellsOf('th')
  assert.deepEqual(head, [
    ...['Decision', 'Prompt', 'Drop reason', 'Reject code', 'Agent', 'Operation'],
    ...['Oracle', 'Loop request', 'Snapshot'],
  ])
  const cells = cellsOf('td')
  const [first, second] = [cells.slice(0, 9), cells.slice(9, 18)]
  assert.equal(first[2], 'The test request never got a successful answer probe_not_live_2xx')
  assert.match(html, /successful answer <small[^>]*>/)
  assert.match(first[3]!, /^[A-Z][a-z ]+.* missing_state_readback$/)
  assert.deepEqual([first[4], first[8]], ['Root (1 turn)', 's1'])
  assert.equal(second[3], 'newer_code', 'a code no registry knows stands alone')
  assert.equal(second[4], 'not recorded')

  const groups = attemptGroups(decisions)
  assert.deepEqual(
    groups.map(({ key, count }) => [key, count]),
    [
      [EVERY, 4],
      ['kept', 1],
      ['dropped:probe_not_live_2xx', 2],
      ['dropped:reject_code_unregistered', 1],
    ],
  )
  assert.deepEqual(
    decisions.filter(one => groupOf(one) === groups[2]!.key).map(one => one.kisSnapshotId),
    ['s1', 's3'],
  )
  assert.ok(html.includes('Dropped: The test request never got a successful answer (2)'))
})

// --- Sub-agents of a run that recorded its Root alone -------------------------------------------------------------

test('sub-agents only the transcript knows stay visible beside a recorded Root', async t => {
  const s = await closeScan(t)
  const file = randomUUID()
  const branch = (agent: string) => `${s.runId}:${agent}`
  const loop = openLoopTimeline(s.storage, s.runId, file, liveHostRuntime)
  const root = loop.openAgent({
    ...{ kind: 'root', sessionId: branch('coordinator') },
    ...{ signal: new AbortController().signal, scrub: String },
  })
  root.beginTurn(1)
  await root.ask(1, async () => ({
    ...{ model: 'mock-model', finishReason: 'stop', toolCalls: [] },
    usage: { inputTokens: 1, cachedInputTokens: 0, outputTokens: 1, costUsd: 0 },
  }))
  const transcript = createV9DurableTranscriptWriter({
    ...{ directory: s.storage.directory, sessionId: file },
  })
  for (const agent of ['coordinator', 'w1', 'w2'])
    transcript.recordTurn({
      ...{ assetId: agent, branchId: branch(agent), turn: 1, turnsExecuted: 1, entries: [] },
      text: `said by ${agent}`,
    })
  await transcript.close()

  const { phases } = await get<RunTimeline>(s)
  const phase = phases.find(row => row.kind === 'loop')
  assert.ok(phase?.kind === 'loop')
  assert.equal(phase.state.kind, 'recorded')
  assert.deepEqual(
    phase.agents.map(({ id, name, state }) => [id, name, state.kind]),
    [
      ['root', 'Root (1 turn)', 'recorded'],
      ['w1', 'w1 (1 turn)', 'from_transcript'],
      ['w2', 'w2 (1 turn)', 'from_transcript'],
    ],
  )
  const chat = await get<AgentChat>(s, { agentId: 'w2' })
  assert.match(JSON.stringify(chat.turns), /said by w2/)
  assert.equal(chat.review, null)
  const { stepId } = chat.turns[0]!.steps[0]!.row
  const { agent } = await get<LoopStepPage>(s, { stepId })
  assert.equal(agent.id, 'w2')
})
