/**
 * Proof (hermetic, `$0`, < 5s): an editor of one tenant reads another tenant's document (`GET /api/docs/:id` has no tenant
 * filter, its list does). The first review convicts and its fact check reads `consistent`. A sibling case cites a line the
 * first did not, so the case is reviewed again. When no report of the second fact check can be read, that check settled
 * nothing, and the finished first conviction must stand.
 *
 * Real pass, case files, git intake and live fact check (its own re-asks included); only the two model edges are scripted.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import type { SwarmLlmPort } from '../src/server/engine/coding-swarm/swarm-llm-types.ts'
import {
  judgedSpanClaimMessagesOf,
  liveSpanClaimCheckOf,
} from '../src/server/orchestration/run-session-span-claims.ts'
import { SPAN_CLAIM_TOOL_NAME } from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import {
  acquits,
  AUTHZ,
  convicts,
  DOC,
  HISTORY,
  passOf,
  READ,
  route,
  SCOPED_LIST,
  type Review,
} from './helpers/sibling-review-pass.ts'
import { quotesMoreThanOneWord } from '../src/server/verify/policy-corroboration/span-claim-quotes.ts'
import { G4_FIXTURE_ROOT } from './fixtures/c111-open-by-design/g4-corpus.mts'
import { NOTHING_READ } from './helpers/review-offer.ts'

const CONVICTS = convicts('same_entity_read_restricted', READ, SCOPED_LIST)
const CONSISTENT = JSON.stringify({
  ...{ contradictions: [], verdict: 'consistent' },
  disclosedDataQuote: readFileSync(join(G4_FIXTURE_ROOT, 'apps', DOC.app, READ[0]), 'utf8')
    .split('\n')
    .slice(READ[1] - 1, READ[2])
    .find(quotesMoreThanOneWord),
})
const CUT = '{"contradictions": [], "verdict": "consis'
const CONTRADICTED = JSON.stringify({
  contradictions: [
    { claim: 'the read has no guard', opposingQuote: 'requireRole', line: 'src/docs.js:12' },
  ],
  verdict: 'contradicted',
})

/** The live fact check over a model that files `reports` in order, the last one from then on. */
function factCheckFiling(...reports: readonly string[]) {
  let calls = 0
  const llm: SwarmLlmPort = {
    ...{ model: 'scripted', calls: () => calls, spendUsd: () => 0 },
    complete: async () => {
      const raw = reports[Math.min(calls, reports.length - 1)]!
      calls += 1
      return {
        ...{ text: '', finishReason: 'tool_calls', model: 'scripted' },
        toolCalls: [
          {
            ...{ id: `c${calls}`, type: 'function' as const },
            function: { name: SPAN_CLAIM_TOOL_NAME, arguments: raw },
          },
        ],
        usage: { inputTokens: 0, cachedInputTokens: 0, outputTokens: 0, costUsd: 0 },
      }
    },
  }
  return liveSpanClaimCheckOf(() => llm, judgedSpanClaimMessagesOf, NOTHING_READ)
}

async function settledOn(t: TestContext, review: Review, ...reports: readonly string[]) {
  const run = await passOf(
    t,
    DOC,
    {
      held: { route, review },
      sibling: { route: HISTORY, review: () => acquits(READ, SCOPED_LIST, AUTHZ) },
    },
    { spanClaims: factCheckFiling(...reports) },
  )
  return {
    reviews: run.reviews['held'],
    settled: {
      judged: run.judged,
      withheld: run.endOf('held')?.assessment.reason ?? null,
    },
  }
}

describe("a checked conviction on another tenant's document, reviewed again on a sibling's lines", () => {
  test('TP: a second fact check with no readable report leaves the first conviction standing', async t => {
    const { settled } = await settledOn(t, () => CONVICTS, CONSISTENT, CUT)
    assert.deepEqual(settled, { judged: ['held'], withheld: null })
  })

  test('TP control: a second fact check that reads consistent records it', async t => {
    const { settled } = await settledOn(t, () => CONVICTS, CONSISTENT)
    assert.deepEqual(settled, { judged: ['held'], withheld: null })
  })

  test('CLEAN: a second review that cites the route as open by design withdraws it', async t => {
    const { reviews, settled } = await settledOn(
      t,
      (_brief, nth) => (nth === 1 ? CONVICTS : acquits(READ, AUTHZ)),
      CONSISTENT,
    )
    assert.equal(reviews, 2)
    assert.deepEqual(settled, { judged: [], withheld: 'label_intentionally_open' })
  })

  test('CLEAN: a second fact check that contradicts the claims withdraws it', async t => {
    const { reviews, settled } = await settledOn(t, () => CONVICTS, CONSISTENT, CONTRADICTED)
    assert.equal(reviews, 2)
    assert.deepEqual(settled, { judged: [], withheld: 'span_claim_mismatch' })
  })

  test('CLEAN: a conviction no fact check ever read is never recorded', async t => {
    const { reviews, settled } = await settledOn(t, () => CONVICTS, CUT)
    assert.equal(reviews, 1)
    assert.deepEqual(settled, { judged: [], withheld: 'span_claim_decode_failed' })
  })
})
