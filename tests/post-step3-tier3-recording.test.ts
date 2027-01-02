/**
 * Run timeline, post-loop review: a live review (<10s, no Docker, no real LLM). The real `closeRunSession` over the real `Store`, git intake and review pass; the reviewer is scripted, or the
 * real live binder against a loopback model server.
 */
import { outcomesOf } from './helpers/disclaimer-review.ts'
import assert from 'node:assert/strict'
import { readdirSync, readFileSync, statSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import { runTimelineResponse } from '../src/server/api/routes/run-timeline.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { UNRECORDED_REVIEW } from '../src/server/observability/post-loop-review.ts'
import type { PostLoopReviewPage } from '../src/server/observability/post-loop-review-page.ts'
import { PostLoopStepAttempt } from '../src/server/observability/post-loop-timeline.ts'
import { reviewFailureOf } from '../src/server/orchestration/review-failure.ts'
import { bindLiveAttorney } from '../src/server/orchestration/run-session-judged.ts'
import { redact } from '../src/server/redact.ts'
import { runTier2JudgedPass } from '../src/server/verify/policy-corroboration/attorney-runner.ts'
import { LEXICAL_SPAN_LIVENESS } from '../src/server/verify/policy-corroboration/lexical-liveness.ts'
import { pinRepoIntake } from '../src/server/verify/policy-corroboration/span-attestor.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'
import { livePhase2Signal } from './helpers/branded-seams.ts'
import { ACQUITS, closeScan, onPath, REVOKE, stripped } from './helpers/close-scan.ts'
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
const ACQUITTED = { 'abstain.label_intentionally_open': 1 }
const NOT_RECORDED = { kind: 'not_recorded', label: 'not recorded for this run' }
const NEW_KINDS = `json_extract(detail, '$.body.kind') IN ('lead_origins', 'verdict_given', 'verdict_sent_back',
  'fact_check_opened', 'fact_check_asked', 'fact_check_answered', 'fact_check_ended')`

assert.ok(CONVICTS.kind === 'submitted')
const CONVICTING = CONVICTS.args as Record<string, unknown>
assert.ok(ACQUITS.kind === 'submitted')
const ACQUITTING = ACQUITS.args as Record<string, unknown>
const submits = (args: Record<string, unknown>, text = '') => ({
  ...{ text, calls: [{ name: 'submit_verdict', arguments: args }] },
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

test('a review keeps its corrected verdict and its origin', async t => {
  const model = await modelServer(t, [
    submits({}),
    submits(ACQUITTING, 'Any member may rotate it.'),
  ])
  const s = await closeScan(t)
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
  assert.ok(page.verdict && 'verdict' in page.verdict)
  assert.equal(page.verdict.verdict, 'intentionally_open')
  assert.equal(page.verdict.reasoning, ACQUITTING['reasoning'])
  assert.deepEqual(
    page.verdict.citations.map(({ startLine, check }) => [startLine, check]),
    [[1, { kind: 'verified' }]],
  )
  assert.equal(page.factCheck, null, 'no verdict asks a second model')
  assert.equal(model.bodies.length, 2)

  const { origin } = row.teamOnly
  assert.ok('from' in origin)
  assert.deepEqual(origin.from, { kind: 'rejected_attempts', kisSnapshotIds: [attempt] })
  for (const body of model.bodies) assert.equal(body.includes(attempt), false)
})

/** What `worker_id` holds after the assignment of its row, and who the team's page then names. */
const SENDERS = [
  { sentBy: 'an agent', after: '::w:w3', agent: 'w3' },
  { sentBy: 'the run session', after: '', agent: 'Root' },
]
for (const { sentBy, after, agent } of SENDERS)
  test(`a rejected attempt of ${sentBy} is named for the team, and no model message carries it`, async t => {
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
    const stored = s.storage.client
      .prepare(
        'UPDATE broker_exchanges SET worker_id = assignment_id || ? WHERE id = ? RETURNING worker_id',
      )
      .get(after, snapshot.claims.probe)
    const attempt = s.seal(snapshot)
    await close(s, liveBinder(model.profile))
    const { row, page } = await reviewed(s)
    assert.deepEqual(row.result, { kind: 'flaw_seen_live' })
    assert.deepEqual(row.teamOnly.origin, {
      agent,
      from: { kind: 'rejected_attempts', kisSnapshotIds: [attempt] },
    })
    assert.equal(page.factCheck, null, 'a conviction asks no second model')
    assert.equal(model.bodies.length, 1)
    for (const body of model.bodies) {
      for (const secret of [String(stored?.['worker_id']), attempt])
        assert.equal(body.includes(secret), false)
      assert.doesNotMatch(body, /\bw3\b/)
    }
  })

test('a verdict is recorded without a planted credential', async t => {
  const model = await modelServer(t, [
    submits({ ...ACQUITTING, reasoning: `No check. Seen with ${SECRET}.` }, `See ${SECRET}`),
  ])
  const s = await closeScan(t, {
    personas: [{ handle: 'member_a', roleLabel: 'Member', authKind: 'cookie', secret: SECRET }],
  })
  s.seal(onPath(stripped(), REVOKE))
  await close(s, liveBinder(model.profile))
  const { row, page, events, timeline } = await reviewed(s)
  assert.deepEqual(row.result, { kind: 'no_violation' }, JSON.stringify(row.result))
  assert.ok(page.verdict && 'reasoning' in page.verdict)
  assert.match(page.verdict.reasoning, /^No check\. Seen with /)
  assert.equal(JSON.stringify([events, timeline, page]).includes(SECRET), false)
  const dir = join(s.storage.directory, 'agent-sessions')
  for (const name of readdirSync(dir, { recursive: true, encoding: 'utf8' })) {
    const path = join(dir, name)
    if (statSync(path).isFile()) assert.equal(readFileSync(path).includes(SECRET), false, path)
  }
})

test('a run without these records reads as not recorded', async t => {
  const s = await closeScan(t)
  s.seal(onPath(stripped(), REVOKE))
  await close(
    s,
    scripted(async () => ACQUITS),
  )
  s.storage.client.exec(`DELETE FROM events WHERE ${NEW_KINDS}`)
  const { row, page } = await reviewed(s)
  assert.deepEqual(row.result, { kind: 'no_violation' })
  assert.deepEqual(row.teamOnly.origin, NOT_RECORDED)
  assert.deepEqual([page.sentBack, page.verdict], [NOT_RECORDED, NOT_RECORDED])
})

test('lost trace writes are counted and change nothing about the review', async t => {
  const s = await closeScan(t)
  s.seal(onPath(stripped(), REVOKE))
  s.storage.client.exec(
    `CREATE TRIGGER refuse BEFORE INSERT ON events WHEN ${NEW_KINDS.replace('(detail', '(NEW.detail')}
     BEGIN SELECT RAISE(ABORT, 'refused'); END`,
  )
  await close(
    s,
    scripted(async () => ACQUITS),
  )
  const { timeline, row } = await reviewed(s)
  assert.equal(timeline.lostWrites, 2, 'the origins and the verdict')
  assert.deepEqual(row.result, { kind: 'no_violation' })
  assert.deepEqual(outcomesOf(s), ACQUITTED)
  assert.equal(s.storage.run(s.runId).status, 'complete')
})

test('every message to a reviewer is byte-identical with recording on and off', async t => {
  const model = await modelServer(t, [submits({}), submits(ACQUITTING)])
  const s = await closeScan(t)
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
    assert.deepEqual(summary.outcomes, ACQUITTED)
    return { bodies: model.bodies.slice(from), summary }
  }
  const off = await passWith(UNRECORDED_REVIEW)
  assert.equal(off.bodies.length, 2)
  const attempt = new PostLoopStepAttempt(s.storage, s.runId, liveHostRuntime, text => redact(text))
  assert.deepEqual(await passWith(attempt.review(reviewFailureOf)), off)
})
