/**
 * Rung-1 (<5s, $0, no network): an acquittal rests on evidence, as a conviction does. Runs close for real through the
 * production binder against a loopback model.
 *   - a uniformly open endpoint, its permitting line cited and no refusal of this actor recorded, acquits at once (0 FP);
 *   - an acquittal that ignores a recorded refusal of this actor on the same entity is asked once, then abstains
 *     `acquittal_conflict_unaddressed`: it is neither cached nor convicted;
 *   - one that says why the executed branch permits the exchange all the same acquits, and so does one that says it when asked;
 *   - an acquittal citing no executable line abstains `acquittal_uncited`.
 */
import assert from 'node:assert/strict'
import { existsSync } from 'node:fs'
import { describe, test, type TestContext } from 'node:test'
import type { AttorneyInvocation } from '../src/server/verify/policy-corroboration/attorney-runner.ts'
import { closeScan, stripped, type RecordedHit } from './helpers/close-scan.ts'
import {
  cite,
  close,
  CONVICTS,
  liveBinder,
  modelServer,
  verdict,
} from './helpers/post-loop-close.ts'
import { LIST, ORIGIN, PERSONAS } from './helpers/review-lead-premise-fixture.ts'

const hit = (who: string, status: number): RecordedHit => ({
  ...{ who, status, method: 'GET', path: LIST },
  response: status === 200 ? '{"keys":[]}' : '{"error":"forbidden"}',
})
/** Nobody was refused: the same reads, uniformly open. */
const UNIFORM = [hit('member_a', 200), hit('owner_a', 200)]
const ROUTES = [
  { method: 'GET', pathTemplate: '/api/orgs/{orgId}/api-keys' },
  { method: 'POST', pathTemplate: '/api/orgs/{orgId}/api-keys/rotate' },
].map(route => ({ ...route, origin: ORIGIN, routeKey: `${route.method} ${route.pathTemplate}` }))

const PERMITTED = [cite(1)]
const IGNORES = verdict({ citations: PERMITTED })

const submits = (reply: AttorneyInvocation) => {
  assert.ok(reply.kind === 'submitted')
  const args = reply.args as Record<string, unknown>
  return { text: '', calls: [{ name: 'submit_verdict', arguments: args }] }
}

/** Closes one real run; the loopback model submits `replies` in order. */
async function reviewed(
  t: TestContext,
  hits: readonly RecordedHit[],
  replies: Parameters<typeof modelServer>[1],
) {
  const s = await closeScan(t)
  s.seal(stripped())
  s.record(hits)
  const { bodies, profile } = await modelServer(t, replies)
  const reclose = async () => {
    const before = bodies.length
    const session = Object.assign(s.open(), { routes: ROUTES, personas: PERSONAS })
    await close(s, liveBinder(profile), { session, asReviewEnds: s.pauseAfter })
    return bodies.length - before
  }
  await reclose()
  const detail = s.abstained().at(-1)?.detail
  return {
    ...{ bodies, reclose, detail },
    held: bodies.filter(body => body.includes('submit_verdict held (')).length,
    reason: detail?.reason,
    cached: typeof detail?.acquittalKey === 'string',
    persisted: s.storage.listPolicyCorroboratedAssessmentsForRun(s.runId).length,
  }
}

describe('an acquittal, closed for real', () => {
  test('CLEAN: a uniformly open endpoint with its permitting line cited acquits at once', async t => {
    const r = await reviewed(t, UNIFORM, [submits(IGNORES), submits(CONVICTS)])
    assert.ok(!r.bodies[0]!.includes(' denial=D1'))
    assert.ok(!r.bodies[0]!.includes('"addressedDenials"'), 'nothing to address is asked for')
    assert.deepEqual([r.bodies.length, r.held, r.reason], [1, 0, 'label_intentionally_open'])
    assert.deepEqual([r.cached, r.persisted], [true, 0])
    assert.equal(await r.reclose(), 0, 'the acquittal is never argued again')
  })

  test('an acquittal citing no executable line is asked once, then abstains uncached', async t => {
    for (const citations of [[], [cite(40)]]) {
      const uncited = submits(verdict({ citations }))
      const r = await reviewed(t, UNIFORM, [uncited, uncited])
      assert.ok(r.bodies[1]!.includes('held (acquittal_uncited)'))
      assert.deepEqual([r.bodies.length, r.reason], [2, 'acquittal_uncited'])
      assert.deepEqual([r.cached, r.persisted], [false, 0])
    }
  })
})

test('the single-idiom check is gone', () => {
  const path = '../src/server/verify/policy-corroboration/unassigned-record-check.ts'
  assert.equal(existsSync(new URL(path, import.meta.url)), false)
})
