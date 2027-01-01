/**
 * Rung 1 (<5s, `$0`, loopback only): a contradiction the span-claim check reports counts only when it quotes a cited line or
 * the recorded probe. One that quotes the reviewer's own steelman asks the check again and never reaches the reviewer. A
 * reviewer sent back over a real contradiction, who then answers a well-cited `INSUFFICIENT_EVIDENCE`, gets the same one
 * question and one fresh conversation as any other; a second finding stays final.
 * Whether the live model quotes well is a live property, not measured here.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import { TIER2_JUDGED_EVENT } from '../src/server/orchestration/run-session-judged.ts'
import { fitProbe } from '../src/server/verify/policy-corroboration/span-claim-probe-fit.ts'
import { defenseCaseDocOf } from '../src/server/verify/policy-corroboration/case-file.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import {
  decodeSpanClaimReport,
  SPAN_CLAIM_TOOL_NAME,
  spanClaimProbeOf,
} from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import {
  QUOTE_SOURCE_RULE,
  quotableTextsOf,
  unheldQuoteOf,
} from '../src/server/verify/policy-corroboration/span-claim-quotes.ts'
import { closeScan, stripped } from './helpers/close-scan.ts'
import { close, CONVICTS, liveBinder, modelServer } from './helpers/post-loop-close.ts'
import { ROTATE } from './helpers/review-lead-premise-fixture.ts'

const STEELMAN = 'Members may be meant to rotate every key of their team.'
const SOURCE_LINE = "(req.user.role === 'owner' ? res.json(keys) : res.status(403).end())"

const call = (name: string, args: object) => ({
  ...{ text: '', calls: [{ name, arguments: args as Record<string, unknown> }] },
})
const submits = (violationCase: string, patch: object = {}) => {
  assert.ok(CONVICTS.kind === 'submitted')
  const args = { ...(CONVICTS.args as object), violationCase, steelmanDefense: STEELMAN, ...patch }
  return call('submit_verdict', args)
}
const quoting = (...quotes: readonly string[]) =>
  call(SPAN_CLAIM_TOOL_NAME, {
    verdict: 'contradicted',
    contradictions: quotes.map(opposingQuote => ({
      ...{ claim: 'list has no role check', opposingQuote, line: 'src/keys.js:2' },
    })),
  })
const FIRST = submits('The list handler has no role check.')
const SECOND = submits('The rotate handler has no role check.')
const HEDGE = submits('The lines do not decide it.', { label: 'INSUFFICIENT_EVIDENCE' })
const NAMED = submits('The lines do not decide it.', {
  ...{
    label: 'INSUFFICIENT_EVIDENCE',
    missingFact: { kind: 'unrecorded', detail: 'No exchange states the role of this actor.' },
  },
})
const CONSISTENT = call(SPAN_CLAIM_TOOL_NAME, { verdict: 'consistent' })
const GENUINE = quoting(SOURCE_LINE)
const FABRICATED = quoting(STEELMAN)

const HELD = 'held (missing_fact)'
const SENT_BACK = 'rejected (span_claim_mismatch)'

/** One run closed for real over the provider transport; replies that would convict follow the script. */
async function reviewed(t: TestContext, script: Parameters<typeof modelServer>[1]) {
  const s = await closeScan(t)
  s.seal(stripped())
  const { bodies, profile } = await modelServer(t, [...script, SECOND, CONSISTENT])
  const session = s.open()
  await close(s, liveBinder(profile), { session })
  const settled = s.storage.eventsAfter(s.runId, 0).find(e => e.kind === TIER2_JUDGED_EVENT.settled)
  const trace = session.graph.trace as { get(name: string): number | undefined }
  const count = (name: string): number => trace.get(`policy.review.${name}`) ?? 0
  return {
    bodies,
    end: {
      outcomes: settled?.detail['outcomes'],
      requests: bodies.length,
      sentBack: count('span_claim.sent_back'),
      clarified: count('insufficient.clarified'),
      retried: count('insufficient.retried'),
    },
  }
}

describe('1. a quote of the reviewer or of nothing asks the check again, never the reviewer', () => {
  for (const [name, report] of [
    ['the steelman', FABRICATED],
    ['a line nobody recorded', quoting('requireOwner(req)')],
    ['two quotes, neither of them recorded', quoting('requireOwner(req)', STEELMAN)],
  ] as const)
    test(`TP: ${name}: the re-asked check passes the same conviction`, async t => {
      const { bodies, end } = await reviewed(t, [FIRST, report, CONSISTENT])
      assert.deepEqual(end, {
        ...{ outcomes: { judged: 1 }, requests: 3, sentBack: 0, clarified: 0, retried: 0 },
      })
      const [, asked, again] = bodies as [string, string, string]
      const reminder = 'REPLY FORMAT'
      assert.ok(!asked.includes(reminder) && again.includes(reminder))
      assert.ok(again.includes(QUOTE_SOURCE_RULE) && again.includes('CITED SPANS'))
      assert.ok(!bodies.some(body => body.includes(SENT_BACK)))
    })

  test('CLEAN: the re-asked check that quotes the source sends the reviewer back', async t => {
    const { end } = await reviewed(t, [FIRST, FABRICATED, GENUINE, SECOND, GENUINE])
    assert.deepEqual(end, {
      ...{ outcomes: { 'abstain.span_claim_mismatch': 1 }, requests: 5, sentBack: 1 },
      ...{ clarified: 0, retried: 0 },
    })
  })

  test('CLEAN: a check that never quotes the evidence convicts nothing', async t => {
    const { end } = await reviewed(t, [FIRST, FABRICATED, FABRICATED, FABRICATED])
    assert.deepEqual(end, {
      ...{ outcomes: { 'abstain.span_claim_decode_failed': 1 }, requests: 4, sentBack: 0 },
      ...{ clarified: 0, retried: 0 },
    })
  })
})

test('2. CLEAN: a contradiction that quotes a cited line goes to the reviewer once, as before', async t => {
  const { bodies, end } = await reviewed(t, [FIRST, GENUINE, SECOND, CONSISTENT])
  assert.deepEqual(end, {
    ...{ outcomes: { judged: 1 }, requests: 4, sentBack: 1, clarified: 0, retried: 0 },
  })
  assert.ok(bodies[2]!.includes(SENT_BACK) && bodies[2]!.includes('CLAIM UNDER REVIEW'))
})

for (const [name, mixed] of [
  ['before', quoting(SOURCE_LINE, STEELMAN)],
  ['after', quoting(STEELMAN, SOURCE_LINE)],
] as const)
  describe(`2b. a cited line listed ${name} a quote of the steelman`, () => {
    test('CLEAN: it is never asked again, and a second one convicts nothing', async t => {
      const { end } = await reviewed(t, [FIRST, mixed, SECOND, mixed])
      assert.deepEqual(end, {
        ...{ outcomes: { 'abstain.span_claim_mismatch': 1 }, requests: 4, sentBack: 1 },
        ...{ clarified: 0, retried: 0 },
      })
    })

    test('TP: the reviewer sees it, and a corrected conviction still passes', async t => {
      const { bodies, end } = await reviewed(t, [FIRST, mixed, SECOND, CONSISTENT])
      assert.deepEqual(end, {
        ...{ outcomes: { judged: 1 }, requests: 4, sentBack: 1, clarified: 0, retried: 0 },
      })
      assert.ok(bodies[2]!.includes(SENT_BACK) && bodies[2]!.includes(SOURCE_LINE))
      assert.ok(!bodies[2]!.includes(`src/keys.js:2: ${STEELMAN}`))
    })
  })

describe('3. a well-cited INSUFFICIENT_EVIDENCE after a contradiction', () => {
  test('TP: it is asked which fact is missing, and the conviction that follows is checked', async t => {
    const { bodies, end } = await reviewed(t, [FIRST, GENUINE, HEDGE, SECOND, CONSISTENT])
    assert.deepEqual(end, {
      ...{ outcomes: { judged: 1 }, requests: 5, sentBack: 1, clarified: 1, retried: 0 },
    })
    assert.ok(!bodies[2]!.includes(HELD) && bodies[3]!.includes(HELD))
  })

  test('TP: one that names a missing fact earns one fresh conversation, checked in full', async t => {
    const script = [FIRST, GENUINE, HEDGE, NAMED, SECOND, CONSISTENT]
    const { bodies, end } = await reviewed(t, script)
    assert.deepEqual(end, {
      ...{ outcomes: { judged: 1 }, requests: 6, sentBack: 1, clarified: 1, retried: 1 },
    })
    const inputOf = (body: string): unknown => (JSON.parse(body) as { input: unknown }).input
    assert.deepEqual(inputOf(bodies[4]!), inputOf(bodies[0]!), 'the same brief, and nothing else')
  })

  test('CLEAN: the fresh conversation convicts nothing the check contradicts twice', async t => {
    const script = [FIRST, GENUINE, HEDGE, NAMED, FIRST, GENUINE, SECOND, GENUINE]
    const { end } = await reviewed(t, script)
    assert.deepEqual(end, {
      ...{ outcomes: { 'abstain.span_claim_mismatch': 1 }, requests: 8, sentBack: 2 },
      ...{ clarified: 1, retried: 1 },
    })
  })
})

describe('4. a second contradiction is final', () => {
  for (const [name, script, clarified] of [
    ['at once', [FIRST, GENUINE, SECOND, GENUINE], 0],
    ['after the question', [FIRST, GENUINE, HEDGE, SECOND, GENUINE], 1],
  ] as const)
    test(`CLEAN: ${name}: no question and no fresh conversation follow`, async t => {
      const { end } = await reviewed(t, script)
      assert.deepEqual(end, {
        ...{ outcomes: { 'abstain.span_claim_mismatch': 1 }, requests: script.length },
        ...{ sentBack: 1, clarified, retried: 0 },
      })
    })
})

describe('5. what counts as a quote of the evidence', () => {
  const BODY = '{"role":"member",\n "note":"a \\"b\\""}'
  const probe = spanClaimProbeOf(
    defenseCaseDocOf({
      lead: { method: 'POST', pathTemplate: ROTATE },
      ...{ snapshot: stripped(), secrets: [], observedDenials: [] },
      draw: hostDrawOf({ kind: 'seeded', seed: 5 }),
    }),
  )
  assert.ok(probe !== null)
  const answered = { ...probe, response: { kind: 'full', text: BODY } } as const
  const texts = quotableTextsOf(
    [
      {
        ...{ path: 'src/a.js', startLine: 3, endLine: 4, role: 'restriction' },
        text: 'if (!user.canRead) [masked]\n  throw new Denied()',
      },
    ],
    fitProbe(answered, 0, [], 'standard').json,
  )

  test('CLEAN: a faithful copy is held, however it was spaced, numbered or escaped', () => {
    for (const quote of [
      'throw new Denied()',
      'if (!user.canRead) throw new Denied()',
      '3| if (!user.canRead) [masked]\n4|   throw new Denied()',
      '"role":"member"',
      '"role": "member", "note"',
      BODY,
      JSON.stringify(BODY),
      `"status": ${probe.status}`,
    ])
      assert.equal(unheldQuoteOf([quote], texts), null, quote)
  })

  test('TP: reviewer prose, other code, masked text and no text at all are not', () => {
    for (const quote of [STEELMAN, 'user.canWrite', '"role":"owner"', '[masked]', '4|', ' ', ''])
      assert.equal(unheldQuoteOf(['throw new Denied()', quote], texts), quote, quote)
  })

  test('the refused report names the quote and where to quote from', () => {
    const contradictions = [{ claim: 'c', opposingQuote: STEELMAN, line: 'x1' }]
    const report = JSON.stringify({ verdict: 'contradicted', contradictions })
    const finding = decodeSpanClaimReport(report, () => texts)
    assert.ok(finding.kind === 'decode_failed')
    assert.ok(finding.detail.includes(STEELMAN) && finding.detail.includes(QUOTE_SOURCE_RULE))
  })
})
