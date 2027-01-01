/**
 * Rung-1 (<10s, $0, loopback only): a reviewer whose conviction came back with a claim the check found not established, and
 * who then answers a well-cited `INSUFFICIENT_EVIDENCE`, is asked once which fact is missing and may earn the one fresh
 * conversation, like any other, and so may one whose claim the check contradicted. An ill-cited answer, a second one, and a
 * second finding stay final.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import type { MissingFact } from '../src/server/verify/policy-corroboration/reviewer-reply.ts'
import { TIER2_JUDGED_EVENT } from '../src/server/orchestration/run-session-judged.ts'
import type { AttorneyInvocation } from '../src/server/verify/policy-corroboration/attorney-runner.ts'
import { SPAN_CLAIM_TOOL_NAME } from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import { closeScan, stripped } from './helpers/close-scan.ts'
import {
  cite,
  close,
  CONVICTS,
  liveBinder,
  modelServer,
  verdict,
} from './helpers/post-loop-close.ts'

const submits = (invocation: AttorneyInvocation) => {
  assert.ok(invocation.kind === 'submitted')
  const args = invocation.args as Record<string, unknown>
  return { text: '', calls: [{ name: 'submit_verdict', arguments: args }] }
}
const convicts = (violationCase: string) => {
  assert.ok(CONVICTS.kind === 'submitted')
  return submits(verdict({ ...(CONVICTS.args as object), violationCase }))
}
const report = (verdictOf: string, contradictions: readonly object[] = []) => ({
  ...{ text: '' },
  calls: [{ name: SPAN_CLAIM_TOOL_NAME, arguments: { contradictions, verdict: verdictOf } }],
})
const PATH = cite(1, 'unguarded_path')
const RESTRICTION = cite(2, 'restriction')
const hedge = (citations: readonly object[], missingFact: MissingFact | null = null) =>
  submits(verdict({ label: 'INSUFFICIENT_EVIDENCE', citations, missingFact }))

const WRONG = convicts('The list handler has no role check.')
const RIGHT = convicts('The rotate handler has no role check.')
const HEDGE = hedge([PATH, RESTRICTION])
const NAMED = hedge([PATH, RESTRICTION], {
  kind: 'unrecorded',
  detail: 'No recorded exchange states the role of this actor.',
})
const CONSISTENT = report('consistent')
const UNESTABLISHED = report('not_established')
const CONTRADICTED = report('contradicted', [
  { claim: 'no role check', opposingQuote: 'req.user.role', line: 'src/keys.js:2' },
])
const HELD = 'held (missing_fact)'

type Reply = Parameters<typeof modelServer>[1][number]

/** One run closed for real over the provider transport; replies that would convict follow the script. */
async function reviewed(t: TestContext, script: readonly Reply[]) {
  const s = await closeScan(t)
  s.seal(stripped())
  const { bodies, profile } = await modelServer(t, [...script, RIGHT, CONSISTENT])
  const session = s.open()
  await close(s, liveBinder(profile), { session })
  const settled = s.storage.eventsAfter(s.runId, 0).find(e => e.kind === TIER2_JUDGED_EVENT.settled)
  const { trace } = session.graph
  return {
    bodies,
    end: {
      outcomes: settled?.detail['outcomes'],
      persisted: s.storage.listPolicyCorroboratedAssessmentsForRun(s.runId).length,
      requests: bodies.length,
      sentBack: trace.get('policy.review.span_claim.sent_back') ?? 0,
      clarified: trace.get('policy.review.insufficient.clarified') ?? 0,
      retried: trace.get('policy.review.insufficient.retried') ?? 0,
    },
  }
}

describe('a well-cited INSUFFICIENT_EVIDENCE after an unestablished claim', () => {
  test('TP: it is asked which fact is missing, and the conviction that follows is checked and judged', async t => {
    const { bodies, end } = await reviewed(t, [WRONG, UNESTABLISHED, HEDGE, RIGHT, CONSISTENT])
    assert.deepEqual(end, {
      ...{ outcomes: { judged: 1 }, persisted: 1, requests: 5 },
      ...{ sentBack: 1, clarified: 1, retried: 0 },
    })
    assert.ok(!bodies[2]!.includes(HELD) && bodies[3]!.includes(HELD))
  })

  test('TP: one that still names a missing fact earns the fresh conversation', async t => {
    const script = [WRONG, UNESTABLISHED, HEDGE, NAMED, RIGHT, CONSISTENT]
    const { bodies, end } = await reviewed(t, script)
    assert.deepEqual(end, {
      ...{ outcomes: { judged: 1 }, persisted: 1, requests: 6 },
      ...{ sentBack: 1, clarified: 1, retried: 1 },
    })
    const inputOf = (body: string): unknown => (JSON.parse(body) as { input: unknown }).input
    assert.deepEqual(inputOf(bodies[4]!), inputOf(bodies[0]!), 'the same brief, and nothing else')
  })
})

describe('every other end stays final, although a conviction would follow', () => {
  const FINAL = [
    [
      'a second clarification is never asked, in either conversation',
      [WRONG, UNESTABLISHED, HEDGE, NAMED, WRONG, UNESTABLISHED, HEDGE, NAMED],
      { reason: 'label_insufficient_evidence', sentBack: 2, clarified: 2, retried: 1 },
    ],
    [
      'no unguarded path cited',
      [WRONG, UNESTABLISHED, hedge([RESTRICTION])],
      { reason: 'label_insufficient_evidence', sentBack: 1, clarified: 0, retried: 0 },
    ],
    [
      'nothing cited',
      [WRONG, UNESTABLISHED, hedge([])],
      { reason: 'label_insufficient_evidence', sentBack: 1, clarified: 0, retried: 0 },
    ],
    [
      'an unguarded path cited on a line that does not exist',
      [WRONG, UNESTABLISHED, hedge([cite(40, 'unguarded_path'), RESTRICTION])],
      { reason: 'label_insufficient_evidence', sentBack: 1, clarified: 0, retried: 0 },
    ],
    [
      'a second contradiction after the question',
      [WRONG, CONTRADICTED, HEDGE, RIGHT, CONTRADICTED],
      { reason: 'span_claim_mismatch', sentBack: 1, clarified: 1, retried: 0 },
    ],
    [
      'a second unestablished claim after the question',
      [WRONG, UNESTABLISHED, HEDGE, RIGHT, UNESTABLISHED],
      { reason: 'span_claim_not_established', sentBack: 1, clarified: 1, retried: 0 },
    ],
  ] as const
  for (const [name, script, { reason, ...counts }] of FINAL)
    test(`CLEAN: ${name}`, async t => {
      const { end } = await reviewed(t, script)
      const outcomes = { [`abstain.${reason}`]: 1 }
      assert.deepEqual(end, { outcomes, persisted: 0, requests: script.length, ...counts })
    })
})
