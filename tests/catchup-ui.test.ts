/**
 * The run viewer on what newer and older runs record (<20s, no Docker, no real LLM): plain words for skipped leads, a second
 * review of one case, a goal that names the scan's permission level, the viewer's own commit, and records it cannot read.
 * Records go through the real recorders and are read back through the API.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { registerHooks } from 'node:module'
import {
  statedVerdictOf,
  type VerdictConfidence,
} from '../src/server/verify/policy-corroboration/reviewer-reply.ts'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test, { type TestContext } from 'node:test'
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
  RunTimeline,
  SkipReason,
  TimelineStepPage,
} from '../src/actions/run-timeline.ts'
import { runTimelineResponse } from '../src/server/api/routes/run-timeline.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { openLoopTimeline } from '../src/server/observability/loop-timeline.ts'
import type { PlannedLead, SettledReview } from '../src/server/observability/post-loop-review.ts'
import { PostLoopStepAttempt } from '../src/server/observability/post-loop-timeline.ts'
import { reviewFailureOf } from '../src/server/orchestration/review-failure.ts'
import { RunViewer } from '../tools/run-viewer/server/app.ts'
import { BUILD_STAMP, builtCommit, stampOf } from '../tools/run-viewer/server/build-stamp.ts'
import type { RunsList } from '../tools/run-viewer/shared.ts'
import { chatRows } from '../tools/run-viewer/ui/run-timeline/chat-feed.ts'
import { timelineRows } from '../tools/run-viewer/ui/run-timeline/model.ts'
import { leadResult, leadStatus } from '../tools/run-viewer/ui/run-timeline/post-loop-rows.ts'
import { skipSentence } from '../tools/run-viewer/ui/run-timeline/skip-reasons.ts'
import { runTitleOf } from '../tools/run-viewer/ui/run-title.ts'
import { closeScan } from './helpers/close-scan.ts'
import type { Scan } from './helpers/post-loop-close.ts'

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
const { ReviewClosing, SecondReviewOpening } =
  await import('../tools/run-viewer/ui/run-timeline/review-chat.tsx')
const { MissingRecords } = await import('../tools/run-viewer/ui/run-timeline/missing-records.tsx')
const { ViewerCommit } = await import('../tools/run-viewer/ui/runs-page.tsx')

const textOf = (html: string): string => html.replace(/<[^>]*>/g, '').replaceAll('&#x27;', "'")

async function get<T>(
  { runId, storage }: Scan,
  ask: { readonly stepId: string } | { readonly agentId: string } | null = null,
  [start, end]: readonly [string | null, string | null] = [null, null],
): Promise<T> {
  const response = runTimelineResponse(
    () => storage,
    ask === null
      ? { kind: 'timeline', runId }
      : 'stepId' in ask
        ? { kind: 'step', runId, stepId: ask.stepId }
        : { kind: 'agent', runId, agentId: ask.agentId, start, end },
  )
  assert.equal(response.status, 200)
  return (await response.json()) as T
}

const OPEN = new Set(['post_loop_review', 'prepare', 'review_leads', 'continuous_loop'])
const rowsUnder = ({ phases }: RunTimeline, parent: string) =>
  timelineRows(phases, OPEN).filter(({ parentId }) => parentId === parent)

const recorderOf = (s: Scan) =>
  new PostLoopStepAttempt(s.storage, s.runId, liveHostRuntime, String).review(reviewFailureOf)
const planned = (leadId: string, decision: PlannedLead['decision']): PlannedLead => ({
  ...{ leadId, source: 'stored_lead', operation: `POST /${leadId}`, origin: null, vulnClass: null },
  decision,
})

// --- Skipped leads --------------------------------------------------------------------------------------------------

const SENTENCES: Record<SkipReason, string> = {
  unwitnessed_source_only: 'No effect seen on the live app',
  state_pollution: 'The run itself changed the access or data being tested',
  intervening_state_pollution: 'The run itself changed the access or data being tested',
  already_acquitted: 'Cleared earlier on the same evidence',
  already_judged: 'Reported earlier on the same evidence',
  highest_ranked_actor_only: 'Only the highest-ranked user could do this',
  probe_unrecorded: 'The test request was not recorded',
  probe_not_served: 'The test request never got a successful answer',
  anonymous_public_object: 'Anyone can read this without signing in',
  own_object_disclosed: 'The user only saw their own data',
  wire_read_lacks_counterparty_data: "The answer held nobody else's data",
  db_sensor_confirmed_noop: 'The database shows that nothing changed',
  snapshot_unresolved: 'The recorded evidence could not be read in full',
}

test('every skip reason reads as a sentence with its code beside it, and an unknown one as its bare code', async t => {
  const s = await closeScan(t)
  const review = recorderOf(s)
  const unknown = 'a_newer_reason'
  const reasons = [...Object.keys(SENTENCES), unknown]
  review.planning(
    () => null,
    () => ({
      leads: reasons.map(reason =>
        planned(reason, { kind: 'skipped', reason, detail: `behind ${reason}` }),
      ),
      cases: [],
    }),
  )
  review.ended(null)

  const timeline = await get<RunTimeline>(s)
  assert.deepEqual(
    rowsUnder(timeline, 'review_leads').map(({ status, result }) => [status.label, result]),
    [...Object.values(SENTENCES), unknown].map(text => ['not run', text]),
  )
  const plan = rowsUnder(timeline, 'prepare').find(
    ({ name }) => name === 'decide what each lead gets',
  )
  assert.ok(plan?.action.kind === 'open_step')
  const page = await get<TimelineStepPage>(s, { stepId: plan.action.stepId })
  const router = createRouter({
    ...{ routeTree: createRootRoute(), history: createMemoryHistory() },
  })
  const html = renderToStaticMarkup(
    createElement(RouterContextProvider, {
      router,
      children: createElement(StepDetailView, { page, now: 0, renderFile: () => null }),
    }),
  )
  const text = textOf(html)
  for (const [reason, sentence] of Object.entries(SENTENCES))
    assert.ok(text.includes(`skipped: ${sentence} ${reason}behind ${reason}`), reason)
  assert.equal(html.match(/<small data-code/g)?.length, Object.keys(SENTENCES).length)
  assert.ok(text.includes(`skipped: ${unknown}behind ${unknown}`))
  assert.equal(skipSentence('toString'), null)
})

test('a missing sentence does not compile', () => {
  const file = '../tools/run-viewer/ui/run-timeline/skip-reasons.ts'
  const source = readFileSync(new URL(file, import.meta.url), 'utf8')
  assert.match(source, /SKIP_SENTENCES: Record<SkipReason, string> =/)
})

// --- What older runs recorded ---------------------------------------------------------------------------------------

test('an older run keeps its finder, its prover and its "flaw, source only"', async t => {
  const s = await closeScan(t)
  const loop = openLoopTimeline(s.storage, s.runId, randomUUID(), liveHostRuntime)
  const { signal } = new AbortController()
  loop.openAgent({ kind: 'root', sessionId: 'root', signal, scrub: String }).beginTurn(1)
  const start = (agentId: string, role: 'finder' | 'prover') =>
    loop.startAgent({
      ...{ agentId, sessionId: agentId, signal, scrub: String, area: 'src/items', role },
      ...{ route: 'GET /items/:id', brief: 'Read it.', cutOffBy: () => 'run_stopped' as const },
      start: role === 'finder' ? { by: 'root', toolCallId: 'c1' } : { by: 'kovo' },
      lead: role === 'finder' ? null : { seq: 12, postedBy: 'w1' },
      savePrompt: () => assert.fail('no session opened'),
    })
  start('w1', 'finder')
  start('w2', 'prover')
  const { review } = settledCase(s, { kind: 'flaw_source_only' })
  review.ended(null)

  const timeline = await get<RunTimeline>(s)
  assert.equal(timeline.unreadableRecords, 0)
  const names = JSON.stringify(timeline.phases.filter(({ kind }) => kind === 'loop'))
  assert.match(names, /finder: src\/items/)
  assert.match(names, /prover: lead #12 GET \/items\/:id/)
  assert.deepEqual(
    rowsUnder(timeline, 'review_leads').map(({ status, result }) => [status.label, result]),
    [['ok', 'flaw, source only']],
  )
})

// --- Second reviews -------------------------------------------------------------------------------------------------

const ACQUITTAL = 'open'
const CONVICTION = 'high'
const DIVIDER = 'Second review: the first did not read every line its sibling reviews cited'
const FIRST = { leadId: 'a', packetSha256: 'sha-first' }
const SECOND = { leadId: 'a', packetSha256: 'sha-second' }

type Recorder = ReturnType<typeof recorderOf>
interface Reopened {
  /** Turns of the second review. */
  readonly turns: number
  /** The level of the verdict it gave, if any. */
  readonly label: VerdictConfidence | null
}

function settledCase(
  s: Scan,
  result: SettledReview | null,
  reopened: Reopened | null = null,
): { readonly review: Recorder; readonly reviewId: () => Promise<string> } {
  const review = recorderOf(s)
  review.planning(
    () => null,
    () => ({
      leads: [
        planned('a', { kind: 'reviewed', review: 'sealed_effect', packetSha256: 'sha-first' }),
      ],
      cases: [{ ...FIRST, system: 'Review.', caseFile: 'THE FIRST CASE FILE' }],
    }),
  )
  review.leadOrigins(() => [])
  review.opened(FIRST)
  const turn = (packet: typeof FIRST, index: number) =>
    review.turn({
      ...{ ...packet, startedAt: Date.now(), durationMs: 1, hostMessages: [] },
      transcript: { file: randomUUID(), branch: packet.packetSha256, index },
      outcome: {
        ...{ kind: 'served', model: 'mock-model', finishReason: 'stop', toolCallCount: 0 },
        ...{ inputTokens: 1, cachedInputTokens: 0, outputTokens: 1, costUsd: 0 },
      },
    })
  const verdict = (packet: typeof FIRST, confidence: VerdictConfidence, reasoning: string) =>
    review.verdictGiven(packet, () => ({
      ...statedVerdictOf(confidence),
      reasoning,
      citations: [],
    }))
  turn(FIRST, 0)
  turn(FIRST, 1)
  verdict(FIRST, ACQUITTAL, 'THE FIRST ARGUMENT')
  if (reopened) {
    review.reopened(FIRST, { ...SECOND, caseFile: 'THE SECOND CASE FILE' })
    for (let index = 0; index < reopened.turns; index += 1) turn(SECOND, index)
    if (reopened.label !== null) verdict(SECOND, reopened.label, 'THE SECOND ARGUMENT')
  }
  if (result) review.settled(FIRST, { kind: 'settled', result })
  const reviewId = async () => {
    const [lead] = rowsUnder(await get<RunTimeline>(s), 'review_leads')
    assert.ok(lead?.action.kind === 'open_chat')
    return lead.action.agentId
  }
  return { review, reviewId }
}

const links = {
  ...{ stepHref: (id: string) => `/step/${id}`, onOpenStep: () => {} },
  ...{ agentHref: (id: string) => `/agent/${id}`, onOpenAgent: () => {} },
}
const closingOf = ({ review }: AgentChat): string => {
  assert.ok(review)
  return textOf(renderToStaticMarkup(createElement(ReviewClosing, { review, ...links })))
}
/** The chat's rows in order: a turn's position, or the second review's opening. */
const orderOf = (chat: AgentChat) =>
  chatRows(chat).map(row => (row.kind === 'turn' ? row.turn.position : 'second'))

test('a second review shows its divider and case file before its turns, and gave the result', async t => {
  const s = await closeScan(t)
  const { reviewId } = settledCase(s, { kind: 'flaw_seen_live' }, { turns: 2, label: CONVICTION })
  const agentId = await reviewId()
  const chat = await get<AgentChat>(s, { agentId })
  assert.deepEqual(orderOf(chat), [1, 2, 'second', 3, 4])
  assert.ok(chat.review?.second)
  const { second } = chat.review
  const opening = textOf(renderToStaticMarkup(createElement(SecondReviewOpening, { second })))
  assert.ok(opening.indexOf(DIVIDER) === 0)
  assert.ok(opening.indexOf('THE SECOND CASE FILE') > 0)
  const closing = closingOf(chat)
  assert.match(closing, /This result is from the second review\./)
  assert.match(closing, /THE SECOND ARGUMENT/)

  // Loaded in pieces, the opening comes once, with the turn it stands before.
  const piece = async (start: number, end: number) =>
    orderOf(await get<AgentChat>(s, { agentId }, [String(start), String(end)]))
  assert.deepEqual(await piece(0, 2), [1, 2])
  assert.deepEqual(await piece(2, 4), ['second', 3, 4])
  assert.deepEqual(await piece(3, 4), [4])
})

test('the page says which review a cleared case rests on, and shows that one’s verdict', async t => {
  const cases = [
    [ACQUITTAL, /This result is from the second review\./, /THE SECOND ARGUMENT/],
    // Its check failed after it had answered, or it never answered: the first acquittal stands.
    [CONVICTION, /This result is from the first review: the second gave no/, /THE FIRST ARGUMENT/],
    [null, /This result is from the first review: the second gave no/, /THE FIRST ARGUMENT/],
  ] as const
  for (const [label, decided, argument] of cases) {
    const s = await closeScan(t)
    const { reviewId } = settledCase(s, { kind: 'no_violation' }, { turns: 1, label })
    const closing = closingOf(await get<AgentChat>(s, { agentId: await reviewId() }))
    assert.match(closing, decided)
    assert.match(closing, argument)
  }
})

test('a second review without turns or an end still has its opening, and one review has none', async t => {
  const s = await closeScan(t)
  const cut = settledCase(s, null, { turns: 0, label: null })
  const chat = await get<AgentChat>(s, { agentId: await cut.reviewId() })
  assert.deepEqual(orderOf(chat), [1, 2, 'second'])
  assert.match(closingOf(chat), /Neither review has given a final result\./)

  const other = await closeScan(t)
  const once = settledCase(other, { kind: 'no_violation' })
  const single = await get<AgentChat>(other, { agentId: await once.reviewId() })
  assert.equal(single.review?.second, null)
  assert.deepEqual(orderOf(single), [1, 2])
  assert.doesNotMatch(closingOf(single), /first review|second review/i)
})

test('a lead skipped after it was planned shows the sentence and the code on its own page', async t => {
  const s = await closeScan(t)
  const skipped = { kind: 'skipped', reason: 'probe_not_served', detail: null } as const
  const { reviewId } = settledCase(s, skipped)
  const closing = closingOf(await get<AgentChat>(s, { agentId: await reviewId() }))
  assert.ok(closing.includes(`${SENTENCES.probe_not_served} probe_not_served`))
  assert.equal(leadStatus(skipped).label, 'not run')
  assert.equal(leadResult({ ...skipped, reason: 'odd_reason' }, String), 'odd_reason')
})

// --- Run titles -----------------------------------------------------------------------------------------------------

test('a goal that names the permission level is titled by its app and target', () => {
  const titleOf = (name: string, app: string | null = 'app-a') => runTitleOf({ name, app })
  const goal = 'Tier 3 defensive security assessment'
  const url = 'https://app-a.example.test'
  const expected = { title: `app-a · ${url}`, permissionLevel: 3 }
  for (const rest of [
    '',
    ' .',
    '.',
    ' with mounted repos: app-a.',
    ' . PR-diff mode (main...HEAD)',
  ])
    assert.deepEqual(titleOf(`Perform a ${goal} of ${url}${rest}`), expected, rest)
  assert.deepEqual(titleOf(`${goal} of ${url}`), expected)
  assert.deepEqual(titleOf(`Perform a ${goal} of ${url}, https://b.example.test .`), {
    ...{ title: `app-a · ${url}, https://b.example.test`, permissionLevel: 3 },
  })
  assert.deepEqual(titleOf(`Perform a Tier 1 defensive security assessment of ${url} .`, null), {
    ...{ title: url, permissionLevel: 1 },
  })
  assert.deepEqual(
    titleOf(`Perform a ${goal} over mounted source repositories with mounted repos: x.`),
    {
      ...{ title: 'app-a · mounted source repositories', permissionLevel: 3 },
    },
  )
  assert.deepEqual(titleOf('Check the Tier 3 plan of app-a'), {
    ...{ title: 'Check the Tier 3 plan of app-a', permissionLevel: null },
  })
})

// --- The viewer's own commit, and records it cannot read ------------------------------------------------------------

function tempDir(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-vis2-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

test('the server reports the commit of the pages it serves, and the list shows it', async t => {
  const pagesDir = tempDir(t)
  writeFileSync(join(pagesDir, 'index.html'), '<!doctype html>')
  assert.equal(builtCommit(pagesDir), null)
  writeFileSync(join(pagesDir, BUILD_STAMP), stampOf('0123abcdef'))
  const token = 'test-token-0123456789-0123456789-abcdef'
  const viewer = new RunViewer({
    ...{ roots: [tempDir(t)], auth: { kind: 'token', token }, pagesDir, workRoot: tempDir(t) },
  })
  const server = await viewer.listen(0, '127.0.0.1')
  t.after(() => {
    server.closeAllConnections()
    server.close()
  })
  const { port } = server.address() as AddressInfo
  const response = await fetch(`http://127.0.0.1:${port}/api/runs`, {
    headers: { authorization: `Bearer ${token}` },
  })
  const { viewerCommit } = (await response.json()) as RunsList
  assert.equal(viewerCommit, '0123abcdef')
  const shown = (commit: string | null) =>
    textOf(renderToStaticMarkup(createElement(ViewerCommit, { commit })))
  assert.equal(shown(viewerCommit), 'Viewer commit: 0123abcdef')
  assert.equal(shown(null), 'Viewer commit: not recorded')
})

test('a record the viewer cannot read says that the viewer may be older than the run', async t => {
  const s = await closeScan(t)
  recorderOf(s).ended(null)
  s.storage.client.exec(
    `UPDATE events SET detail = json_set(detail, '$.body.kind', 'a_newer_record')
     WHERE kind = 'timeline.post_loop_review'`,
  )
  const { unreadableRecords } = await get<RunTimeline>(s)
  assert.equal(unreadableRecords, 1)
  const notice = (counts: Parameters<typeof MissingRecords>[0]) =>
    textOf(renderToStaticMarkup(createElement(MissingRecords, counts)))
  assert.equal(
    notice({ lostWrites: 0, unreadableRecords }),
    '1 timeline record could not be read, so rows may be missing. This viewer may be older than the run.',
  )
  assert.equal(
    notice({ lostWrites: 2, unreadableRecords: 0 }),
    '2 timeline records could not be saved, so rows may be missing.',
  )
  assert.equal(notice({ lostWrites: 0, unreadableRecords: 0 }), '')
})
