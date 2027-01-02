/**
 * Rung 1 (<5s, `$0`, loopback only): a contradiction the span-claim check reports counts only when it quotes a cited line or
 * the recorded probe. One that quotes the reviewer's own steelman asks the check again.
 * Whether the live model quotes well is a live property, not measured here.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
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
import { checkLive, DISCLAIMED, DISCLAIMS } from './helpers/disclaimer-review.ts'
import { modelServer } from './helpers/post-loop-close.ts'
import { ROTATE } from './helpers/review-lead-premise-fixture.ts'

const STEELMAN = 'Members may be meant to rotate every key of their team.'
const SOURCE_LINE = "(req.user.role === 'owner' ? res.json(keys) : res.status(403).end())"

const call = (name: string, args: object) => ({
  ...{ text: '', calls: [{ name, arguments: args as Record<string, unknown> }] },
})
const quoting = (...quotes: readonly string[]) =>
  call(SPAN_CLAIM_TOOL_NAME, {
    verdict: 'contradicted',
    contradictions: quotes.map(opposingQuote => ({
      ...{ claim: 'list has no role check', opposingQuote, line: 'src/keys.js:2' },
    })),
  })
const HELD = call(SPAN_CLAIM_TOOL_NAME, DISCLAIMS)
const GENUINE = quoting(SOURCE_LINE)
const FABRICATED = quoting(STEELMAN)

/** One claim checked over the provider transport, beside the cited line; a report that would settle it follows the script. */
async function checked(t: TestContext, script: Parameters<typeof modelServer>[1]) {
  const { bodies, profile } = await modelServer(t, [...script, HELD])
  const claims = {
    steelmanDefense: STEELMAN,
    citedSpans: [{ path: 'src/keys.js', startLine: 2, endLine: 2, text: SOURCE_LINE }],
  }
  const finding = await checkLive(await closeScan(t), profile, { claims })
  return { bodies, finding, requests: bodies.length }
}

describe('1. a quote of the reviewer or of nothing asks the check again', () => {
  for (const [name, report] of [
    ['the steelman', FABRICATED],
    ['a line nobody recorded', quoting('requireOwner(req)')],
    ['two quotes, neither of them recorded', quoting('requireOwner(req)', STEELMAN)],
  ] as const)
    test(`${name}: the re-asked check upholds the same claim`, async t => {
      const { bodies, finding, requests } = await checked(t, [report])
      assert.deepEqual([finding, requests], [DISCLAIMED, 2])
      const [asked, again] = bodies as [string, string]
      const reminder = 'REPLY FORMAT'
      assert.ok(!asked.includes(reminder) && again.includes(reminder))
      assert.ok(again.includes(QUOTE_SOURCE_RULE) && again.includes('CITED SPANS'))
    })

  test('CLEAN: a check that never quotes the evidence upholds nothing', async t => {
    const { finding, requests } = await checked(t, [FABRICATED, FABRICATED, FABRICATED])
    assert.deepEqual([finding.kind, requests], ['decode_failed', 3])
  })
})

for (const [name, report] of [
  ['alone', GENUINE],
  ['before a quote of the steelman', quoting(SOURCE_LINE, STEELMAN)],
  ['after a quote of the steelman', quoting(STEELMAN, SOURCE_LINE)],
] as const)
  test(`2. CLEAN: a cited line listed ${name} withholds the claim, and the check is never asked again`, async t => {
    const { finding, requests } = await checked(t, [report])
    assert.ok(finding.kind === 'contradicted')
    assert.equal(requests, 1)
    assert.ok(finding.detail.includes(SOURCE_LINE) && !finding.detail.includes(STEELMAN))
  })

describe('3. what counts as a quote of the evidence', () => {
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
        ...{ path: 'src/a.js', startLine: 3, endLine: 4 },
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
