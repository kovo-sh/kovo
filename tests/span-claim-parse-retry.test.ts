/**
 * Rung 1 (<5s, `$0`, loopback only): a fact check whose lone report is cut or malformed JSON settled nothing, so the same
 * claims are asked again in a fresh context with a reminder of the reply's form. The third reply is final, and no report that
 * states a finding is ever re-asked.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import type {
  SwarmLlmPort,
  SwarmLlmRequest,
} from '../src/server/engine/coding-swarm/swarm-llm-types.ts'
import type { FactCheckPrompt } from '../src/server/observability/post-loop-verdict-records.ts'
import { TIER2_JUDGED_EVENT } from '../src/server/orchestration/run-session-judged.ts'
import { liveSpanClaimCheckOf } from '../src/server/orchestration/run-session-span-claims.ts'
import { POLICY_DISCLAIMER_TOOLS } from '../src/server/verify/policy-corroboration/policy-disclaimer-check.ts'
import {
  decodeSpanClaimReport,
  SPAN_CLAIM_TOOL_NAME,
} from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import { closeScan, stripped } from './helpers/close-scan.ts'
import { close, liveBinder, modelServer } from './helpers/post-loop-close.ts'
import {
  acquitsByPolicy,
  commitPolicyText,
  DISCLAIMS,
  TEXT_HELD,
  TEXT_REFUSED,
} from './helpers/disclaimer-review.ts'
import { NOTHING_READ } from './helpers/review-offer.ts'

const REAL = { claim: 'line 3 is guarded', opposingQuote: 'return rows', line: 'src/a.js:3' }
const OPEN = { claim: 'line 3 is guarded', evidence: 'no cited line shows a guard' }
const CONSISTENT = JSON.stringify({ contradictions: [], verdict: 'consistent' })
const CONTRADICTED = JSON.stringify({ contradictions: [REAL], verdict: 'contradicted' })
const SELF_CONTRADICTING = JSON.stringify({ contradictions: [REAL], verdict: 'consistent' })
const CUT = '{"contradictions": [], "verdict": "consis'
const PROSE = 'verdict: consistent'
const NOT_ESTABLISHED = JSON.stringify({
  ...{ contradictions: [], unestablished: [OPEN], verdict: 'not_established' },
})

/** The external LLM edge, scripted: each reply files the listed raw arguments, and an unscripted call throws. */
async function checkOver(
  replies: readonly (readonly string[])[],
  abort: { readonly afterCall: number } | null = null,
) {
  const requests: SwarmLlmRequest[] = []
  const prompts: FactCheckPrompt[] = []
  const stop = new AbortController()
  const llm: SwarmLlmPort = {
    ...{ model: 'scripted', calls: () => requests.length, spendUsd: () => 0 },
    complete: async req => {
      const reports = replies[requests.length]
      requests.push(req)
      if (reports === undefined) throw new Error('unscripted model call')
      if (requests.length === abort?.afterCall) stop.abort()
      return {
        ...{ text: '', finishReason: 'tool_calls', model: 'scripted' },
        toolCalls: reports.map((raw, i) => ({
          ...{ id: `c${requests.length}_${i}`, type: 'function' as const },
          function: { name: SPAN_CLAIM_TOOL_NAME, arguments: raw },
        })),
        usage: { inputTokens: 0, cachedInputTokens: 0, outputTokens: 0, costUsd: 0 },
      }
    },
  }
  const finding = await liveSpanClaimCheckOf(
    () => llm,
    (user: string) => ({
      system: 's',
      user,
      tools: POLICY_DISCLAIMER_TOOLS,
      quotable: () => ['  return rows'],
      decode: decodeSpanClaimReport,
    }),
    NOTHING_READ,
  ).verify('claims', stop.signal, (prompt, run) => {
    prompts.push(prompt)
    return run()
  })
  return { finding, requests, prompts }
}

describe('a report that is no JSON is asked for again, at most twice', () => {
  for (const [shape, garbled] of [
    ['cut JSON', CUT],
    ['prose', PROSE],
  ] as const) {
    test(`TP, ${shape}: a consistent retry is accepted, from the same claims and a format reminder`, async () => {
      const { finding, requests, prompts } = await checkOver([[garbled], [CONSISTENT]])
      assert.deepEqual(finding, { kind: 'consistent' })
      assert.equal(requests.length, 2)
      const [first, second] = prompts
      assert.deepEqual(first, { system: 's', user: 'claims' })
      assert.equal(second!.system, 's')
      assert.match(
        second!.user,
        /^claims\n\nREPLY FORMAT: .*exactly one report_span_check tool call/,
      )
      assert.doesNotMatch(second!.user, /consistent|contradict|establish/, 'it favors no verdict')
      for (const [i, { system, user }] of prompts.entries())
        assert.deepEqual(requests[i]!.messages, [
          { role: 'system', content: system },
          { role: 'user', content: user },
        ])
    })

    test(`CLEAN, ${shape}: a contradicted retry is rejected`, async () => {
      const { finding, requests } = await checkOver([[garbled], [CONTRADICTED]])
      assert.deepEqual(finding, {
        kind: 'contradicted',
        detail: `${REAL.claim} -> ${REAL.line}: ${REAL.opposingQuote}`,
      })
      assert.equal(requests.length, 2)
    })
  }

  for (const [report, kind] of [
    [CONSISTENT, 'consistent'],
    [CONTRADICTED, 'contradicted'],
    [SELF_CONTRADICTING, 'contradicted'],
    [NOT_ESTABLISHED, 'not_established'],
  ] as const)
    test(`two garbled reports, then ${kind} (${report}): the third reply settles it`, async () => {
      const { finding, requests, prompts } = await checkOver([[CUT], [PROSE], [report]])
      assert.deepEqual([finding.kind, requests.length], [kind, 3])
      assert.deepEqual(prompts[2], prompts[1], 'the reminder is stated once, never stacked')
    })

  test('CLEAN: whatever unusable reply the last retry gives, there is no fourth call', async () => {
    for (const last of [
      [CUT],
      [PROSE],
      [],
      [JSON.stringify({ contradictions: [], verdict: 'maybe' })],
      [CONSISTENT, CONSISTENT],
    ]) {
      const { finding, requests } = await checkOver([[CUT], [CUT], last, [CONSISTENT]])
      assert.equal(finding.kind, 'decode_failed', JSON.stringify(last))
      assert.equal(requests.length, 3, JSON.stringify(last))
    }
    const { finding, requests } = await checkOver([[CUT], [SELF_CONTRADICTING]])
    assert.deepEqual([finding.kind, requests.length], ['contradicted', 2])
  })

  test('CLEAN: silence and a garbled report share the two retries', async () => {
    const { finding, requests } = await checkOver([[], [CUT], [], [CONSISTENT]])
    assert.equal(finding.kind, 'decode_failed')
    assert.equal(requests.length, 3)
  })

  test('CLEAN: an aborted check is not asked again', async () => {
    for (const afterCall of [1, 2]) {
      const { finding, requests } = await checkOver([[CUT], [CUT], [CONSISTENT]], { afterCall })
      assert.deepEqual([finding.kind, requests.length], ['decode_failed', afterCall])
    }
  })
})

test('CLEAN: a readable verdict, or a garbled report beside another, is never re-asked', async () => {
  for (const [reports, kind] of [
    [[CONTRADICTED], 'contradicted'],
    [[CUT, CONTRADICTED], 'contradicted'],
    [[SELF_CONTRADICTING], 'contradicted'],
    [[NOT_ESTABLISHED], 'not_established'],
    [[CONSISTENT], 'consistent'],
  ] as const) {
    const { finding, requests } = await checkOver([reports, [CONSISTENT], [CONSISTENT]])
    assert.equal(finding.kind, kind, JSON.stringify(reports))
    assert.equal(requests.length, 1, JSON.stringify(reports))
  }
})

describe('a scan closed for real over the provider transport', () => {
  const VERDICT = {
    text: '',
    calls: [
      {
        name: 'submit_verdict',
        arguments: acquitsByPolicy().args as Record<string, unknown>,
      },
    ],
  }
  const settledOver = async (t: TestContext, ...reports: readonly string[]) => {
    const { bodies, profile } = await modelServer(t, [
      VERDICT,
      ...reports.map(raw => ({
        text: '',
        calls: [{ name: SPAN_CLAIM_TOOL_NAME, arguments: raw }],
      })),
    ])
    const s = await closeScan(t)
    commitPolicyText(s)
    s.seal(stripped())
    await close(s, liveBinder(profile))
    const end = s.storage
      .eventsAfter(s.runId, 0)
      .find(e => e.kind === TIER2_JUDGED_EVENT.settled || e.kind === TIER2_JUDGED_EVENT.failed)
    return { requests: bodies.length, outcomes: end?.detail['outcomes'] }
  }

  test('TP: malformed bytes on the wire, then a consistent report, settle the lead', async t => {
    for (const garbled of [[CUT], [CUT, CUT]])
      assert.deepEqual(await settledOver(t, ...garbled, JSON.stringify(DISCLAIMS)), {
        requests: 2 + garbled.length,
        outcomes: TEXT_HELD,
      })
  })

  test('CLEAN: malformed three times leaves the text unverified after three checker calls', async t => {
    assert.deepEqual(await settledOver(t, CUT, CUT, CUT, JSON.stringify(DISCLAIMS)), {
      requests: 4,
      outcomes: TEXT_REFUSED,
    })
  })
})
