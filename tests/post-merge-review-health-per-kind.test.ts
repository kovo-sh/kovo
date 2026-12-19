/**
 * Reviewer health is tracked per reviewer kind (QA 12c462955): a rule-review (8-Rule diff) verdict never clears a live
 * model-reviewer (R3-05 kernel) auth outage, only a model verdict recovers it, and a rule-review auth failure never
 * marks the model reviewer out. Drives the real 8-Rule post-merge review child with a stand-in reviewer.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import {
  HEALTH_FILE,
  readReviewerHealth,
  recordReviewerAuthOutage,
  recordReviewerHealthy,
  reviewerHealthPath,
} from '../scripts/lib/post-merge-review-health.mts'
import { runPostMergeReview } from '../scripts/lib/post-merge-review.mts'

const LOGIN_PROMPT = 'Not logged in · Please run /login'
const NOW = '2026-12-16T00:00:00.000Z'

function setup(t: TestContext) {
  const state = mkdtempSync(join(tmpdir(), 'kovo-health-kind-'))
  t.after(() => rmSync(state, { recursive: true, force: true }))
  const lines: string[] = []
  const say = (l: string) => void lines.push(l)
  const range = (head: string) => ({
    repo: state,
    baseSha: 'a'.repeat(40),
    headSha: head.repeat(40),
    branches: [],
    stateDir: state,
    queueFile: join(state, 'q.json'),
  })
  return { state, lines, say, range }
}

test('model outage + rule verdict: the model reviewer stays out', async t => {
  const { state, lines, say, range } = setup(t)
  const out = { kind: 'model', reviewId: 'kernel-a', error: LOGIN_PROMPT, now: NOW } as const
  assert.equal(recordReviewerAuthOutage(state, out, say), 'opened')
  assert.equal(
    recordReviewerHealthy(state, { kind: 'rule', reviewId: 'r1', now: NOW }, say),
    'healthy',
  )
  await runPostMergeReview(range('c'), {
    review: async () => ({ verdict: 'PASS', findings: [] }),
    say,
  })
  const model = readReviewerHealth(state, 'model')
  assert.equal(model.status, 'auth_outage', lines.join('\n'))
  assert.equal(model.status === 'auth_outage' ? model.reviewId : '', 'kernel-a')
  assert.equal(readReviewerHealth(state, 'rule').status, 'ok')
  assert.ok(!lines.some(l => l.startsWith('REVIEWER_AUTH_RECOVERED ')), lines.join('\n'))
  assert.match(lines.join('\n'), /^REVIEWER_AUTH_OUTAGE review=kernel-a kind=model /m)
})

test('model outage + model verdict: recovered once, with the kind on the log line', t => {
  const { state, lines, say } = setup(t)
  recordReviewerAuthOutage(
    state,
    { kind: 'model', reviewId: 'kernel-a', error: LOGIN_PROMPT, now: NOW },
    say,
  )
  const healthy = { kind: 'model', reviewId: 'kernel-b', now: NOW } as const
  assert.equal(recordReviewerHealthy(state, healthy, say), 'recovered')
  assert.equal(recordReviewerHealthy(state, healthy, say), 'healthy')
  assert.equal(readReviewerHealth(state, 'model').status, 'ok')
  assert.deepEqual(
    lines.filter(l => l.startsWith('REVIEWER_AUTH_RECOVERED ')).map(l => l.split(' at=')[0]),
    ['REVIEWER_AUTH_RECOVERED review=kernel-b kind=model'],
  )
  assert.equal(
    JSON.parse(readFileSync(reviewerHealthPath(state, 'model'), 'utf8')).reviewer,
    'model',
  )
})

test('a rule-review auth failure does not mark the model reviewer out', async t => {
  const { state, lines, say, range } = setup(t)
  await runPostMergeReview(range('b'), {
    review: async () => ({ verdict: 'DEGRADED_ASYNC', reason: LOGIN_PROMPT, authMissing: true }),
    say,
  })
  assert.equal(readReviewerHealth(state, 'rule').status, 'auth_outage', lines.join('\n'))
  assert.equal(readReviewerHealth(state, 'model').status, 'ok', lines.join('\n'))
  assert.match(lines.join('\n'), /^REVIEWER_AUTH_OUTAGE review=\S+ kind=rule /m)
})

test('a legacy kind-less outage in the model file stays an outage; a foreign-kind document fails closed', t => {
  const { state, say } = setup(t)
  const legacy = {
    schema: 'kovo.post-merge-review-health.v1',
    status: 'auth_outage',
    error: 'x',
    since: NOW,
  }
  writeFileSync(join(state, HEALTH_FILE), JSON.stringify(legacy))
  assert.equal(readReviewerHealth(state, 'model').status, 'auth_outage')
  assert.equal(
    recordReviewerHealthy(state, { kind: 'rule', reviewId: 'r', now: NOW }, say),
    'healthy',
  )
  assert.equal(readReviewerHealth(state, 'model').status, 'auth_outage')
  const foreign = {
    schema: 'kovo.post-merge-review-health.v1',
    reviewer: 'rule',
    status: 'ok',
    recoveredAt: NOW,
  }
  writeFileSync(join(state, HEALTH_FILE), JSON.stringify(foreign))
  assert.equal(readReviewerHealth(state, 'model').status, 'auth_outage')
})
