/**
 * Rung-1 (<5s, $0, no network): a restricted credential's recorded `403`s on other routes are facts about that credential,
 * whatever collection they were on. Runs close for real through the production index, selector and binder against a loopback
 * model, which shows what the reviewer is sent and what the host then asks of its answer.
 *   TP     a restricted API token that wrote where the source restricts it: its refusals elsewhere reach the reviewer, and
 *          the conviction stands;
 *   CLEAN  the same scoped token on a deliberately open route: the same facts are shown, oblige nothing, and it acquits.
 * Whether the live model keeps its decoy rate is a live property, not measured here.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import type { AttorneyInvocation } from '../src/server/verify/policy-corroboration/attorney-runner.ts'
import { SPAN_CLAIM_TOOL_NAME } from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import { closeScan, stripped, type RecordedHit } from './helpers/close-scan.ts'
import {
  cite,
  close,
  CONVICTS,
  liveBinder,
  modelServer,
  verdict,
} from './helpers/post-loop-close.ts'
import { ORIGIN, PERSONAS } from './helpers/review-lead-premise-fixture.ts'

/** The probe's own actor: here, the handle of a restricted API token. */
const TOKEN = 'member_a'
/** Neither collection is one the probed route (`/api/orgs/{orgId}/api-keys/rotate`) names. */
const LONE = '/api/invoices'
const PAIRED = '/api/exports?page=1'
const ROUTES = [
  ...[LONE, '/api/exports', '/api/invoices/{invoiceId}'].map(path => ['GET', path] as const),
  ...[['POST', LONE] as const, ['POST', '/api/orgs/{orgId}/api-keys/rotate'] as const],
].map(([method, pathTemplate]) => ({
  ...{ method, pathTemplate, origin: ORIGIN, routeKey: `${method} ${pathTemplate}` },
}))

const hit = (who: string, path: string, status: number, method = 'GET'): RecordedHit => ({
  ...{ who, path, status, method },
  response: status === 200 ? '{"items":[]}' : '{"error":"forbidden"}',
})
const RESTRICTED = [hit(TOKEN, LONE, 403), hit(TOKEN, PAIRED, 403), hit('owner_a', PAIRED, 200)]

const submits = (reply: AttorneyInvocation) => {
  assert.ok(reply.kind === 'submitted')
  const args = reply.args as Record<string, unknown>
  return { text: '', calls: [{ name: 'submit_verdict', arguments: args }] }
}
const ACQUITTAL = submits(verdict({ citations: [cite(1, 'unguarded_path')] }))
const CONSISTENT = {
  text: '',
  calls: [{ name: SPAN_CLAIM_TOOL_NAME, arguments: { contradictions: [], verdict: 'consistent' } }],
}

/** Closes one real run over `hits`; the loopback model submits `replies` in order. */
async function reviewed(
  t: TestContext,
  hits: readonly RecordedHit[],
  replies: Parameters<typeof modelServer>[1],
) {
  const s = await closeScan(t)
  s.seal(stripped())
  s.record(hits)
  const { bodies, profile } = await modelServer(t, replies)
  const session = Object.assign(s.open(), { routes: ROUTES, personas: PERSONAS })
  await close(s, liveBinder(profile), { session, asReviewEnds: s.pauseAfter })
  const detail = s.abstained().at(-1)?.detail
  return {
    requests: bodies.length,
    sent: bodies[0]!,
    held: bodies.filter(body => body.includes('submit_verdict held (')).length,
    reason: detail?.reason,
    cached: typeof detail?.acquittalKey === 'string',
    convicted: s.storage.listPolicyCorroboratedAssessmentsForRun(s.runId).length,
  }
}

/** Both refusals are in the first request, each as this actor's own, and neither is numbered for an answer. */
function assertShownNeutrally(sent: string): void {
  assert.ok(sent.includes('unpaired object-free refusals (host-recorded wire'))
  assert.ok(sent.includes('operation: GET /api/invoices\\n'))
  assert.ok(sent.includes('\\nobject-free refusals (host-recorded wire'))
  assert.ok(sent.includes('operation: GET /api/exports\\n'))
  assert.equal(sent.split('status=403 refused_party=self').length - 1, 2)
  assert.ok(!sent.includes(' denial=D1'), 'a raw fact, never a conflict to answer')
}

describe('recorded refusals of the same credential on other collections', () => {
  test('TP: a restricted token convicts with its refusals elsewhere before the reviewer', async t => {
    const r = await reviewed(t, RESTRICTED, [submits(CONVICTS), CONSISTENT])
    assertShownNeutrally(r.sent)
    assert.deepEqual([r.convicted, r.held, r.reason], [1, 0, undefined])
  })

  test('CLEAN: a scoped token on a deliberately open route still acquits at once', async t => {
    const r = await reviewed(t, RESTRICTED, [ACQUITTAL, submits(CONVICTS)])
    assertShownNeutrally(r.sent)
    assert.deepEqual([r.requests, r.held, r.convicted], [1, 0, 0])
    assert.deepEqual([r.reason, r.cached], ['label_intentionally_open', true])
  })

  test('CLEAN: what is no refusal of this credential, or may mean something else, stays out', async t => {
    const r = await reviewed(
      t,
      [
        ...[hit('viewer_a', LONE, 403), hit(TOKEN, '/api/exports', 401)],
        ...[hit(TOKEN, '/api/invoices/5', 403), hit(TOKEN, LONE, 403, 'POST')],
        ...[hit(TOKEN, PAIRED, 403), hit(TOKEN, PAIRED, 200)],
      ],
      [ACQUITTAL],
    )
    assert.ok(!r.sent.includes('object-free refusals (host-recorded wire'))
    assert.ok(!r.sent.includes('refused_party=self\\n'))
    assert.equal(r.reason, 'label_intentionally_open')
  })
})
