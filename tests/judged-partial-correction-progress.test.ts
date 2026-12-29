/**
 * Rung-1 (<5s, `$0`, loopback model): a rejected verdict corrected in steps is progress, even when each step earns the
 * same rejection text. The production binder runs over a real close; only the model and the container shell are stand-ins.
 *
 * - TP: the second call fixes one of two faults (or adds a citation of the role it already had), gets the same text
 *   again, and the third call judges.
 * - Clean twins: the same arguments sent again (keys reordered or not) end the review after two calls with an abstain,
 *   and steps that never reach a valid verdict persist nothing.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import { TIER2_JUDGED_EVENT } from '../src/server/orchestration/run-session-judged.ts'
import { SPAN_CLAIM_TOOL_NAME } from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import { closeScan, stripped } from './helpers/close-scan.ts'
import { cite, close, CONVICTS, liveBinder, modelServer } from './helpers/post-loop-close.ts'

type Args = Record<string, unknown>
type Replies = Parameters<typeof modelServer>[1]

assert.ok(CONVICTS.kind === 'submitted')
const VALID = CONVICTS.args as Args
const submits = (args: Args): Replies[number] => ({
  text: '',
  calls: [{ name: 'submit_verdict', arguments: args }],
})
const citing = (...citations: readonly unknown[]) => submits({ ...VALID, citations })
const REPORT: Replies[number] = {
  text: '',
  calls: [{ name: SPAN_CLAIM_TOOL_NAME, arguments: { contradictions: [], verdict: 'consistent' } }],
}
const reordered = (args: Args): Args => Object.fromEntries(Object.entries(args).reverse())

async function review(t: TestContext, replies: Replies) {
  const { bodies, profile } = await modelServer(t, replies)
  const s = await closeScan(t)
  s.seal(stripped())
  await close(s, liveBinder(profile))
  const end = s.storage
    .eventsAfter(s.runId, 0)
    .find(e => e.kind === TIER2_JUDGED_EVENT.settled || e.kind === TIER2_JUDGED_EVENT.failed)
  return {
    calls: bodies.length,
    outcomes: end?.detail['outcomes'],
    persisted: s.storage.listPolicyCorroboratedAssessmentsForRun(s.runId).length,
    bodies,
  }
}

const { role: _role, ...NO_ROLE } = cite(1, 'unguarded_path')
const LANES = [
  {
    name: 'malformed citation',
    first: citing({ ...NO_ROLE, startLine: '1' }, cite(2, 'restriction')),
    partial: citing(NO_ROLE, cite(2, 'restriction')),
    rejection: 'submit_verdict rejected (citation_malformed: citations[0])',
    unfinished: 'abstain.malformed_reply',
  },
  {
    name: 'missing citation role',
    first: citing(cite(1, 'unguarded_path')),
    partial: citing(cite(1, 'unguarded_path'), cite(3, 'unguarded_path')),
    rejection: 'submit_verdict rejected (missing_citation_role: restriction)',
    unfinished: 'abstain.attorney_failed', // how a structured-fact rejection settles
  },
] as const

for (const { name, first, partial, rejection, unfinished } of LANES)
  describe(name, () => {
    test('TP: a partial correction with the same rejection text goes on, and the full one judges', async t => {
      const { bodies, ...end } = await review(t, [first, partial, submits(VALID), REPORT])
      assert.deepEqual(end, { calls: 4, outcomes: { judged: 1 }, persisted: 1 })
      assert.equal(bodies[2]!.split(rejection).length - 1, 2, 'both calls got the same text')
    })

    test('clean twin: the same arguments again end the review unfinished', async t => {
      const args = first.calls[0]!.arguments as Args
      for (const again of [first, submits(reordered(args))]) {
        const { bodies: _bodies, ...end } = await review(t, [first, again, submits(VALID), REPORT])
        assert.deepEqual(end, { calls: 2, outcomes: { [unfinished]: 1 }, persisted: 0 })
      }
    })

    test('clean twin: a partial correction repeated unchanged persists nothing', async t => {
      const replies = [first, partial, partial, submits(VALID), REPORT]
      const { bodies: _bodies, ...end } = await review(t, replies)
      assert.deepEqual(end, { calls: 3, outcomes: { [unfinished]: 1 }, persisted: 0 })
    })
  })
