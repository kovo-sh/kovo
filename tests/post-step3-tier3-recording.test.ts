/**
 * Run timeline, post-loop review: a live review and the second model's fact check (<10s, no Docker, no
 * real LLM). The real `closeRunSession` over the real `Store`, git intake and review pass; the reviewer and the fact
 * checker are scripted, or the real live binder against a loopback model server.
 */
import {
  acquitsByPolicy,
  commitPolicyText,
  DISCLAIMED,
  DISCLAIMS,
  outcomesOf,
  POLICY_BOUNDARY,
  TEXT_HELD,
} from './helpers/disclaimer-review.ts'
import assert from 'node:assert/strict'
import { readdirSync, readFileSync, statSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import { runTimelineResponse } from '../src/server/api/routes/run-timeline.ts'
import { SwarmTurnRefusedError } from '../src/server/core/budgets/turn-gate.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { UNRECORDED_REVIEW } from '../src/server/observability/post-loop-review.ts'
import type { PostLoopReviewPage } from '../src/server/observability/post-loop-review-page.ts'
import { PostLoopStepAttempt } from '../src/server/observability/post-loop-timeline.ts'
import { reviewFailureOf, withRefusalCause } from '../src/server/orchestration/review-failure.ts'
import { bindLiveAttorney } from '../src/server/orchestration/run-session-judged.ts'
import { redact } from '../src/server/redact.ts'
import {
  runTier2JudgedPass,
  type AttorneyPort,
} from '../src/server/verify/policy-corroboration/attorney-runner.ts'
import { LEXICAL_SPAN_LIVENESS } from '../src/server/verify/policy-corroboration/lexical-liveness.ts'
import { pinRepoIntake } from '../src/server/verify/policy-corroboration/span-attestor.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'
import { livePhase2Signal } from './helpers/branded-seams.ts'
import { closeScan, onPath, REVOKE, stripped } from './helpers/close-scan.ts'
import {
  backendOf,
  close,
  CONVICTS,
  liveBinder,
  modelServer,
  scripted,
  served,
  type Scan,
} from './helpers/post-loop-close.ts'
import { NO_SOURCE_FACTS, WIRE_ONLY } from './helpers/review-offer.ts'

const SECRET = 'plantedcookievalue51c2d8e0'
const NOT_RECORDED = { kind: 'not_recorded', label: 'not recorded for this run' }
const NEW_KINDS = `json_extract(detail, '$.body.kind') IN ('lead_origins', 'verdict_given', 'verdict_sent_back',
  'fact_check_opened', 'fact_check_asked', 'fact_check_answered', 'fact_check_ended')`

assert.ok(CONVICTS.kind === 'submitted')
const CONVICTING = CONVICTS.args as Record<string, unknown>
const ACQUITTING = acquitsByPolicy().args as Record<string, unknown>
const submits = (args: Record<string, unknown>, text = '') => ({
  ...{ text, calls: [{ name: 'submit_verdict', arguments: args }] },
})
const reports = (report: Record<string, unknown> = DISCLAIMS, text = '') => ({
  ...{ text, calls: [{ name: 'report_span_check', arguments: report }] },
})

/** The review page behind the first lead of the last close, through the API. */
async function reviewed(s: Scan) {
  const { last, events, timeline } = await served(s)
  const [row] = last.leads
  assert.ok(row?.reviewId)
  const query = { kind: 'step', runId: s.runId, stepId: row.reviewId } as const
  const response = runTimelineResponse(() => s.storage, query)
  assert.equal(response.status, 200)
  const page = (await response.json()) as PostLoopReviewPage
  assert.deepEqual(page.row, row)
  return { row, page, last, events, timeline }
}

const recordedFactCheck = ({ factCheck }: PostLoopReviewPage) => {
  assert.ok(factCheck?.kind === 'recorded')
  return factCheck
}

test('a review keeps its corrected verdict, its fact check and its origin', async t => {
  const model = await modelServer(t, [
    submits({}),
    submits(ACQUITTING, 'The policy text allows it.'),
    { text: 'I forgot the report.', calls: [] },
    reports(),
  ])
  const s = await closeScan(t)
  commitPolicyText(s)
  const attempt = s.seal(onPath(stripped(), REVOKE))
  await close(s, liveBinder(model.profile))
  const { row, page, last } = await reviewed(s)
  assert.deepEqual(row.result, { kind: 'no_violation' }, JSON.stringify(page))
  assert.deepEqual(last.review, { kind: 'succeeded' })
  assert.ok(row.startedAt! > 0 && row.durationMs! >= 0)

  assert.ok('caseFile' in page.opening && page.opening.caseFile.includes(REVOKE))
  assert.equal(page.turns.length, 2)
  assert.ok(Array.isArray(page.sentBack))
  const [back, ...more] = page.sentBack
  assert.equal(more.length, 0)
  assert.deepEqual(back.transcript, row.turns[0], 'it names the turn that submitted it')
  assert.ok(back.callId.length > 0)
  const answered = model.bodies[1]!
  assert.ok(answered.includes(JSON.stringify(back.reason).slice(1, -1)), 'the text the model got')
  assert.ok(page.verdict && 'label' in page.verdict)
  assert.equal(page.verdict.label, 'INTENTIONALLY_OPEN_OR_UNSPECIFIED')
  assert.equal(page.verdict.violationCase, ACQUITTING['violationCase'])
  assert.deepEqual(
    page.verdict.citations.map(({ startLine, role, check }) => [startLine, role, check]),
    [
      [1, 'unguarded_path', { kind: 'verified' }],
      [3, 'policy_text', { kind: 'verified' }],
    ],
  )

  const check = recordedFactCheck(page)
  assert.deepEqual(check.outcome, DISCLAIMED)
  assert.ok(check.startedAt > 0 && check.durationMs! >= 0)
  assert.equal(check.citations.length, 2)
  assert.equal(model.bodies.length, 4)
  assert.equal(check.prompts.length, 2, 'the re-ask is recorded as it was sent')
  const [prompt, reminded] = check.prompts
  assert.equal(reminded!.system, prompt!.system)
  assert.ok(reminded!.user.startsWith(`${prompt!.user}\n\nREPLY FORMAT: `), 'the same claims')
  for (const [i, { system, user }] of check.prompts.entries())
    for (const text of [system, user])
      assert.ok(model.bodies[2 + i]!.includes(JSON.stringify(text).slice(1, -1)))
  assert.deepEqual(
    check.answers.map(({ answer }) =>
      answer.kind === 'served' ? [answer.text, answer.toolCalls.map(call => call.name)] : answer,
    ),
    [
      ['I forgot the report.', []],
      ['', ['report_span_check']],
    ],
  )

  const { origin } = row.teamOnly
  assert.ok('from' in origin)
  assert.deepEqual(origin.from, { kind: 'rejected_attempts', kisSnapshotIds: [attempt] })
  for (const body of model.bodies) assert.equal(body.includes(attempt), false)
})

test('a rejected attempt is named for the team, and no model message carries it', async t => {
  const model = await modelServer(t, [submits(CONVICTING)])
  const s = await closeScan(t)
  // The whole round is recorded, so every fact of the capsule names an exchange of the run.
  const sealed = stripped()
  const ids = s.record(
    sealed.facts.map(({ actorPersona, status, method, path, requestBody, responseBody }) => ({
      ...{ who: actorPersona ?? null, status, method, path, response: responseBody ?? '' },
      ...(requestBody === undefined ? {} : { request: JSON.stringify(requestBody) }),
    })),
  )
  const recorded = sealed.facts.reduce(
    (json, fact, i) => json.replaceAll(JSON.stringify(fact.exchangeId), JSON.stringify(ids[i])),
    JSON.stringify(sealed),
  )
  const snapshot = JSON.parse(recorded) as typeof sealed
  s.storage.client
    .prepare('UPDATE broker_exchanges SET worker_id = ? WHERE id = ?')
    .run('worker-seven', snapshot.claims.probe)
  const attempt = s.seal(snapshot)
  await close(s, liveBinder(model.profile))
  const { row, page } = await reviewed(s)
  assert.deepEqual(row.result, { kind: 'flaw_seen_live' })
  assert.deepEqual(row.teamOnly.origin, {
    agent: 'worker-seven',
    from: { kind: 'rejected_attempts', kisSnapshotIds: [attempt] },
  })
  assert.equal(page.factCheck, null, 'a conviction asks no second model')
  assert.equal(model.bodies.length, 1)
  for (const body of model.bodies)
    for (const secret of ['worker-seven', attempt]) assert.equal(body.includes(secret), false)
})

test('an acquittal the fact check refuses keeps the exact reason, without a planted credential', async t => {
  const model = await modelServer(t, [
    submits({ ...ACQUITTING, violationCase: `No check. Seen with ${SECRET}.` }),
    reports(
      {
        verdict: 'contradicted',
        contradictions: [
          {
            claim: `no guard for ${SECRET}`,
            ...{ opposingQuote: POLICY_BOUNDARY, line: 'SECURITY.md:3' },
          },
        ],
      },
      `See ${SECRET}`,
    ),
    submits({ ...ACQUITTING, violationCase: `No check. Seen with ${SECRET}.` }),
  ])
  const s = await closeScan(t, {
    personas: [{ handle: 'member_a', roleLabel: 'Member', authKind: 'cookie', secret: SECRET }],
  })
  commitPolicyText(s)
  s.seal(onPath(stripped(), REVOKE))
  await close(s, liveBinder(model.profile))
  const { row, page, events, timeline } = await reviewed(s)
  assert.deepEqual(row.result, { kind: 'not_enough_evidence' }, JSON.stringify(row.result))
  assert.equal(row.advisoryFlaw, null)
  const { outcome } = recordedFactCheck(page)
  assert.ok(outcome.kind === 'contradicted')
  assert.match(
    outcome.detail,
    /^no guard for .+ -> SECURITY\.md:3: Key rotation by any signed-in member is intentional$/,
  )
  assert.equal(outcome.detail.includes(SECRET), false)
  assert.ok(page.verdict && 'violationCase' in page.verdict)
  assert.match(page.verdict.violationCase, /^No check\. Seen with /)

  assert.match(recordedFactCheck(page).prompts[0]!.user, /No check\. Seen with /)
  assert.equal(JSON.stringify([events, timeline, page]).includes(SECRET), false)
  const dir = join(s.storage.directory, 'agent-sessions')
  for (const name of readdirSync(dir, { recursive: true, encoding: 'utf8' })) {
    const path = join(dir, name)
    if (statSync(path).isFile()) assert.equal(readFileSync(path).includes(SECRET), false, path)
  }
})

test('a fact check cut off by the budget or the time limit says so', async t => {
  const prompt = { system: 'Check the claims.', user: 'CLAIMS' }
  const cutOff = async (run: () => Promise<never>, wallMs?: number) => {
    const s = await closeScan(t)
    commitPolicyText(s)
    s.seal(onPath(stripped(), REVOKE))
    const spanClaims: AttorneyPort['spanClaims'] = {
      verify: (_input, _signal, watch) => watch(prompt, run),
    }
    const limits = wallMs === undefined ? {} : { wallMs }
    await close(
      s,
      scripted(async () => acquitsByPolicy(), spanClaims),
      limits,
    )
    assert.equal(s.storage.listPolicyCorroboratedAssessmentsForRun(s.runId).length, 0)
    const { row, page, last } = await reviewed(s)
    assert.equal(last.review.kind, 'failed')
    assert.ok(page.verdict && 'label' in page.verdict, 'the verdict it was checking')
    return { row, check: recordedFactCheck(page) }
  }
  const refused = new SwarmTurnRefusedError('the run refused another LLM turn')
  const spent = await cutOff(async () => {
    throw withRefusalCause(refused, 'budget_exhausted')
  })
  assert.equal(spent.row.result.kind, 'failed_budget')
  assert.ok(spent.check.outcome.kind === 'failed')
  assert.equal(spent.check.outcome.error.message, refused.message)
  assert.deepEqual(
    spent.check.answers.map(({ answer }) => answer.kind),
    ['failed'],
  )

  const late = await cutOff(() => new Promise<never>(() => {}), 100)
  assert.deepEqual(late.row.result, { kind: 'failed_timeout' })
  assert.deepEqual(late.check.outcome, { kind: 'did_not_finish' })
  assert.deepEqual([late.check.prompts, late.check.answers], [[prompt], []])
})

const disclaimed: AttorneyPort['spanClaims'] = { verify: async () => DISCLAIMED }

test('a run without these records reads as not recorded', async t => {
  const s = await closeScan(t)
  commitPolicyText(s)
  s.seal(onPath(stripped(), REVOKE))
  await close(
    s,
    scripted(async () => acquitsByPolicy(), disclaimed),
  )
  s.storage.client.exec(`DELETE FROM events WHERE ${NEW_KINDS}`)
  const { row, page } = await reviewed(s)
  assert.deepEqual(row.result, { kind: 'no_violation' })
  assert.deepEqual(row.factCheck, DISCLAIMED, 'an older run kept the finding alone')
  assert.deepEqual(row.teamOnly.origin, NOT_RECORDED)
  assert.deepEqual(
    [page.sentBack, page.verdict, page.factCheck],
    [NOT_RECORDED, NOT_RECORDED, NOT_RECORDED],
  )
})

test('lost trace writes are counted and change nothing about the review', async t => {
  const s = await closeScan(t)
  commitPolicyText(s)
  s.seal(onPath(stripped(), REVOKE))
  s.storage.client.exec(
    `CREATE TRIGGER refuse BEFORE INSERT ON events WHEN ${NEW_KINDS.replace('(detail', '(NEW.detail')}
     BEGIN SELECT RAISE(ABORT, 'refused'); END`,
  )
  await close(
    s,
    scripted(async () => acquitsByPolicy(), disclaimed),
  )
  const { timeline, row } = await reviewed(s)
  assert.equal(
    timeline.lostWrites,
    4,
    'the origins, the verdict, and the start and end of its check',
  )
  assert.deepEqual(row.result, { kind: 'no_violation' })
  assert.deepEqual(outcomesOf(s), TEXT_HELD)
  assert.equal(s.storage.run(s.runId).status, 'complete')
})

test('every message to a reviewer and the fact checker is byte-identical with recording on and off', async t => {
  const model = await modelServer(t, [
    submits({}),
    submits(ACQUITTING),
    { text: '', calls: [] },
    reports(),
  ])
  const s = await closeScan(t)
  commitPolicyText(s)
  const snapshot = onPath(stripped(), REVOKE)
  s.seal(snapshot)
  await s.close(s.open(), 'budget_paused')
  assert.equal(s.leads().length, 1)
  const session = s.open()
  const pin = await pinRepoIntake(
    session.repoDir!,
    session.intakeSnapshotParent,
    livePhase2Signal(),
  )
  assert.ok(pin.kind === 'pinned')
  const { repo } = pin
  const passWith = async (timeline: typeof UNRECORDED_REVIEW) => {
    const from = model.bodies.length
    const signal = livePhase2Signal()
    const binding = bindLiveAttorney({
      session: Object.create(session, {
        graph: {
          value: Object.create(session.graph, {
            backend: { value: backendOf(() => '') },
            profiles: { value: [model.profile] },
          }),
        },
      }),
      ...{ config: { kind: 'run_pool' }, repo, leadCount: 1, signal, timeline },
      ...{ deadlineMs: Date.now() + 600_000, maxWallMs: 600_000 },
      expireWallIfDue: () => undefined,
    })
    assert.ok(binding.kind === 'bound')
    const summary = await runTier2JudgedPass({
      ...{ timeline, repo, leads: s.leads(), effects: WIRE_ONLY, attorney: binding.port },
      source: NO_SOURCE_FACTS,
      settledChoices: new Map(),
      ...{ snapshotOf: () => snapshot, authority: NO_RUN_AUTHORITY, observedDenialsOf: () => [] },
      ...{ record: () => undefined, onAbstain: () => undefined, secrets: [], lanes: 1 },
      onProviderStrain: () => () => undefined,
      ...{ liveness: LEXICAL_SPAN_LIVENESS, random: { kind: 'seeded', seed: 7 }, signal },
    })
    await binding.close()
    assert.deepEqual(summary.outcomes, TEXT_HELD)
    return { bodies: model.bodies.slice(from), summary }
  }
  const off = await passWith(UNRECORDED_REVIEW)
  assert.equal(off.bodies.length, 4)
  const attempt = new PostLoopStepAttempt(s.storage, s.runId, liveHostRuntime, text => redact(text))
  assert.deepEqual(await passWith(attempt.review(reviewFailureOf)), off)
})
