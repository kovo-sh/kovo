/**
 * Rung 1 (<10s, `$0`, loopback only): the two corrections of one reviewer conversation are independent, so each is given
 * once in either order. The other suites send a conviction back first and ask for the missing fact second; here the question
 * comes first.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import type { MissingFact } from '../src/server/verify/policy-corroboration/reviewer-reply.ts'
import { TIER2_JUDGED_EVENT } from '../src/server/orchestration/run-session-judged.ts'
import { SPAN_CLAIM_TOOL_NAME } from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import { closeScan, stripped } from './helpers/close-scan.ts'
import { close, CONVICTS, liveBinder, modelServer } from './helpers/post-loop-close.ts'

const call = (name: string, args: object) => ({
  ...{ text: '', calls: [{ name, arguments: args as Record<string, unknown> }] },
})
const submits = (violationCase: string, patch: object = {}) => {
  assert.ok(CONVICTS.kind === 'submitted')
  return call('submit_verdict', { ...(CONVICTS.args as object), violationCase, ...patch })
}
const hedge = (missingFact: MissingFact | null) =>
  submits('The lines do not decide it.', { label: 'INSUFFICIENT_EVIDENCE', missingFact })
const report = (verdict: string, contradictions: readonly object[] = []) =>
  call(SPAN_CLAIM_TOOL_NAME, { verdict, contradictions })

const WRONG = submits('The list handler has no role check.')
const RIGHT = submits('The rotate handler has no role check.')
const HEDGE = hedge(null)
const NAMED = hedge({
  kind: 'unrecorded',
  detail: 'No recorded exchange states the role of this actor.',
})
const CONSISTENT = report('consistent')
const FINDINGS = [
  ['not_established', report('not_established'), 'span_claim_not_established'],
  [
    'contradicted',
    report('contradicted', [
      { claim: 'no role check', opposingQuote: 'req.user.role', line: 'src/keys.js:2' },
    ]),
    'span_claim_mismatch',
  ],
] as const
const QUESTION = 'held (missing_fact)'

/** One run closed for real over the provider transport; replies that would convict follow the script. */
async function reviewed(t: TestContext, script: Parameters<typeof modelServer>[1]) {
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
      requests: bodies.length,
      sentBack: trace.get('policy.review.span_claim.sent_back') ?? 0,
      clarified: trace.get('policy.review.insufficient.clarified') ?? 0,
      retried: trace.get('policy.review.insufficient.retried') ?? 0,
    },
  }
}

for (const [kind, finding, reason] of FINDINGS)
  describe(`the question first, then a conviction found ${kind}`, () => {
    test('TP: the conviction still goes back once, and the corrected one is judged', async t => {
      const { bodies, end } = await reviewed(t, [HEDGE, WRONG, finding, RIGHT, CONSISTENT])
      assert.deepEqual(end, {
        ...{ outcomes: { judged: 1 }, requests: 5, sentBack: 1, clarified: 1, retried: 0 },
      })
      assert.ok(bodies[1]!.includes(QUESTION) && !bodies[1]!.includes(`rejected (${reason})`))
      assert.ok(bodies[3]!.includes(`rejected (${reason})`))
    })

    test('CLEAN: a second finding is final, with no fresh conversation', async t => {
      const { end } = await reviewed(t, [HEDGE, WRONG, finding, RIGHT, finding])
      assert.deepEqual(end, {
        ...{ outcomes: { [`abstain.${reason}`]: 1 }, requests: 5 },
        ...{ sentBack: 1, clarified: 1, retried: 0 },
      })
    })

    test('the question is not asked again, and the fresh conversation starts with both unused', async t => {
      const script = [HEDGE, WRONG, finding, NAMED, HEDGE, WRONG, finding, NAMED]
      const { end } = await reviewed(t, script)
      assert.deepEqual(end, {
        ...{ outcomes: { 'abstain.label_insufficient_evidence': 1 }, requests: 8 },
        ...{ sentBack: 2, clarified: 2, retried: 1 },
      })
    })
  })
