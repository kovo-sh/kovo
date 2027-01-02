/**
 * Rung 1 (<5s, `$0`, loopback only): a span-claim check is never cut at a low stored profile ceiling. Its reasoning and
 * its one report share the output ceiling, so on a profile row that stores 16,384 a long thought left no report at all.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  SPAN_CLAIM_OUTPUT_FLOOR_TOKENS,
  SPAN_CLAIM_OUTPUT_WINDOW_SHARE,
} from '../src/server/core/budgets/run-safety-budgets-llm.ts'
import {
  resolveProviderRuntimePolicy,
  type ProviderCallPurpose,
} from '../src/server/provider-runtime-policy.ts'
import { SPAN_CLAIM_TOOL_NAME } from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import { ACQUITS, closeScan, stripped } from './helpers/close-scan.ts'
import { checkLive, DISCLAIMED, DISCLAIMS } from './helpers/disclaimer-review.ts'
import { close, liveBinder, modelServer } from './helpers/post-loop-close.ts'

/** The recorded run's profile row; every cut check stopped at exactly its `maxTokens`. */
const RECORDED_PROFILE = {
  maxTokens: 16_384,
  contextWindow: 1_048_576,
  thinkingLevel: 'high',
} as const

describe('the output ceiling per call purpose', () => {
  const ceilingOf = (
    purpose: ProviderCallPurpose,
    maxTokens: number = RECORDED_PROFILE.maxTokens,
    contextWindow: number = RECORDED_PROFILE.contextWindow,
  ): number =>
    resolveProviderRuntimePolicy(
      { ...RECORDED_PROFILE, model: 'm', maxTokens, contextWindow },
      { purpose, env: {} },
    ).maxTokens

  test('the check gets its floor over a lower stored ceiling', () => {
    assert.ok(SPAN_CLAIM_OUTPUT_FLOOR_TOKENS > RECORDED_PROFILE.maxTokens)
    assert.equal(ceilingOf('dedupe-judge'), SPAN_CLAIM_OUTPUT_FLOOR_TOKENS)
  })

  test('a profile that allows more keeps its own ceiling', () => {
    const more = SPAN_CLAIM_OUTPUT_FLOOR_TOKENS * 2
    assert.equal(ceilingOf('dedupe-judge', more), more)
  })

  test('on a small window the floor takes its share alone, and never lowers the profile', () => {
    const window = 32_768
    const share = window * SPAN_CLAIM_OUTPUT_WINDOW_SHARE
    assert.equal(ceilingOf('dedupe-judge', 2_048, window), share)
    assert.equal(ceilingOf('dedupe-judge', share + 1, window), share + 1)
  })

  test('every other purpose keeps the stored ceiling', () => {
    for (const purpose of [
      'worker',
      'approval-safety-judge',
      'patch-author',
      'patch-reviewer',
      'connection',
    ] as const)
      assert.equal(ceilingOf(purpose), RECORDED_PROFILE.maxTokens, purpose)
  })
})

test('on the wire: the floor is asked for on the check and the stored ceiling on the review', async t => {
  const s = await closeScan(t)
  s.seal(stripped())
  assert.ok(ACQUITS.kind === 'submitted')
  const { bodies, profile } = await modelServer(t, [
    {
      text: '',
      calls: [{ name: 'submit_verdict', arguments: ACQUITS.args as Record<string, unknown> }],
    },
    { text: '', calls: [{ name: SPAN_CLAIM_TOOL_NAME, arguments: DISCLAIMS }] },
  ])
  const recorded = { ...profile, ...RECORDED_PROFILE }
  const session = s.open()
  await close(s, liveBinder(recorded), { session, asReviewEnds: s.pauseAfter })
  assert.deepEqual(await checkLive(s, recorded), DISCLAIMED)
  const sent = bodies.map(body => {
    const { max_output_tokens, tools } = JSON.parse(body) as {
      readonly max_output_tokens: number
      readonly tools: readonly { readonly name: string }[]
    }
    return { isCheck: tools.some(tool => tool.name === SPAN_CLAIM_TOOL_NAME), max_output_tokens }
  })
  assert.deepEqual(sent, [
    { isCheck: false, max_output_tokens: RECORDED_PROFILE.maxTokens },
    { isCheck: true, max_output_tokens: SPAN_CLAIM_OUTPUT_FLOOR_TOKENS },
  ])
})
