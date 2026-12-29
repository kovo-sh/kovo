/**
 * Rung-1 (<10s, $0, loopback only): an `INSUFFICIENT_EVIDENCE` with a verified `unguarded_path` span is asked once which fact
 * is missing, whether or not it cites a restriction: the reviewer that missed the restriction needs the question most.
 * Without such a span nothing is asked. Whether the live model then finds the restriction is not measured here.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import { TIER2_JUDGED_EVENT } from '../src/server/orchestration/run-session-judged.ts'
import type { AttorneyInvocation } from '../src/server/verify/policy-corroboration/attorney-runner.ts'
import { defenseAttorneySystemPromptOf } from '../src/server/verify/policy-corroboration/case-file.ts'
import { MISSING_FACT_QUESTION } from '../src/server/verify/policy-corroboration/insufficient-evidence-followup.ts'
import { SPAN_CLAIM_TOOL_NAME } from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import { ACQUITS, closeScan, stripped } from './helpers/close-scan.ts'
import {
  cite,
  close,
  CONVICTS,
  liveBinder,
  modelServer,
  verdict,
} from './helpers/post-loop-close.ts'

const flat = (text: string): string => text.replace(/\s+/g, ' ')
const submits = (invocation: AttorneyInvocation) => {
  assert.ok(invocation.kind === 'submitted')
  const args = invocation.args as Record<string, unknown>
  return { text: '', calls: [{ name: 'submit_verdict', arguments: args }] }
}
const hedge = (citations: readonly object[]) =>
  submits(verdict({ label: 'INSUFFICIENT_EVIDENCE', citations }))
const CONSISTENT = {
  ...{ text: '' },
  calls: [{ name: SPAN_CLAIM_TOOL_NAME, arguments: { contradictions: [], verdict: 'consistent' } }],
}
const PATH = cite(1, 'unguarded_path')
const RESTRICTION = cite(2, 'restriction')
const HELD = 'held (missing_fact)'

/** One run closed for real over the provider transport; replies that would convict follow the script. */
async function reviewed(t: TestContext, script: Parameters<typeof modelServer>[1]) {
  const s = await closeScan(t)
  s.seal(stripped())
  const { bodies, profile } = await modelServer(t, [...script, submits(CONVICTS), CONSISTENT])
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
      clarified: trace.get('policy.review.insufficient.clarified') ?? 0,
      retried: trace.get('policy.review.insufficient.retried') ?? 0,
    },
  }
}

describe('a verified unguarded path earns the one question', () => {
  const EARNS = [
    ['no restriction cited', [PATH]],
    ['a restriction cited on a line that does not exist', [PATH, cite(40, 'restriction')]],
    ['one of two unguarded paths verified', [cite(40, 'unguarded_path'), PATH]],
  ] as const
  for (const [name, citations] of EARNS) {
    test(`TP: ${name}: the checked conviction that follows is judged`, async t => {
      const { bodies, end } = await reviewed(t, [hedge(citations), submits(CONVICTS), CONSISTENT])
      assert.deepEqual(end, {
        ...{ outcomes: { judged: 1 }, persisted: 1, requests: 3 },
        ...{ clarified: 1, retried: 0 },
      })
      assert.ok(!bodies[0]!.includes(HELD) && bodies[1]!.includes(HELD))
    })

    test(`CLEAN: ${name}: the acquittal that follows settles the case`, async t => {
      const { end } = await reviewed(t, [hedge(citations), submits(ACQUITS)])
      assert.deepEqual(end, {
        ...{ outcomes: { 'abstain.label_intentionally_open': 1 }, persisted: 0, requests: 2 },
        ...{ clarified: 1, retried: 0 },
      })
    })
  }

  test('CLEAN: it is asked once per conversation, and one fresh conversation is the most it earns', async t => {
    const { end } = await reviewed(
      t,
      [1, 2, 3, 4].map(() => hedge([PATH])),
    )
    assert.deepEqual(end, {
      ...{ outcomes: { 'abstain.label_insufficient_evidence': 1 }, persisted: 0, requests: 4 },
      ...{ clarified: 2, retried: 1 },
    })
  })
})

describe('without a verified unguarded path nothing is asked, although a conviction would follow', () => {
  const SILENT = [
    ['nothing cited', []],
    ['only a restriction cited', [RESTRICTION]],
    ['an unguarded path on a line that does not exist', [cite(40, 'unguarded_path'), RESTRICTION]],
  ] as const
  for (const [name, citations] of SILENT)
    test(`CLEAN: ${name}`, async t => {
      const { end } = await reviewed(t, [hedge(citations)])
      assert.deepEqual(end, {
        ...{ outcomes: { 'abstain.label_insufficient_evidence': 1 }, persisted: 0, requests: 1 },
        ...{ clarified: 0, retried: 0 },
      })
    })
})

test('the question claims no restriction was cited or found, and prefers no answer', () => {
  const text = flat(MISSING_FACT_QUESTION)
  assert.ok(text.includes('cited the path under review (role unguarded_path)'))
  assert.ok(text.includes('No answer is preferred'))
  assert.doesNotMatch(text, /\bboth\b|role restriction|a restriction|same entity/)
})

test('the sibling-helper duty covers INSUFFICIENT_EVIDENCE as well as an acquittal', () => {
  const duty =
    'Before you acquit under a rule that unassigned (no-group) records are visible, or submit INSUFFICIENT_EVIDENCE on a ' +
    'case that turns on such a rule, read the whole policy, voter or scope file that states it: check the other access ' +
    'helpers there for the same owner or entity'
  assert.equal(flat(defenseAttorneySystemPromptOf('access_control')).split(duty).length, 2)
  assert.ok(!flat(defenseAttorneySystemPromptOf('not_access_control')).includes(duty))
})
