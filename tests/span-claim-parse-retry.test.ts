/**
 * Rung 1 (<5s, `$0`, loopback only): a fact check whose lone report is cut or malformed JSON settled nothing, so the same
 * claims are asked once more in a fresh context. The second reply is final, and no report that states a finding is ever re-asked.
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
import { SPAN_CLAIM_TOOL_NAME } from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import { closeScan, stripped } from './helpers/close-scan.ts'
import { close, CONVICTS, liveBinder, modelServer } from './helpers/post-loop-close.ts'

const REAL = { claim: 'line 3 is guarded', evidence: '3| return rows' }
const CONSISTENT = JSON.stringify({ contradictions: [], verdict: 'consistent' })
const CONTRADICTED = JSON.stringify({ contradictions: [REAL], verdict: 'contradicted' })
const SELF_CONTRADICTING = JSON.stringify({ contradictions: [REAL], verdict: 'consistent' })
const CUT = '{"contradictions": [], "verdict": "consis'
const PROSE = 'verdict: consistent'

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
    (user: string) => ({ system: 's', user }),
  ).verify('claims', stop.signal, (prompt, run) => {
    prompts.push(prompt)
    return run()
  })
  return { finding, requests, prompts }
}

describe('a report that is no JSON is asked for once more', () => {
  for (const [shape, garbled] of [
    ['cut JSON', CUT],
    ['prose', PROSE],
  ] as const) {
    test(`TP, ${shape}: a consistent retry is accepted, from the same fresh prompt`, async () => {
      const { finding, requests, prompts } = await checkOver([[garbled], [CONSISTENT]])
      assert.deepEqual(finding, { kind: 'consistent' })
      assert.equal(requests.length, 2)
      assert.deepEqual(requests[1]!.messages, requests[0]!.messages)
      assert.deepEqual(prompts[1], prompts[0])
    })

    test(`CLEAN, ${shape}: a contradicted retry is rejected`, async () => {
      const { finding, requests } = await checkOver([[garbled], [CONTRADICTED]])
      assert.deepEqual(finding, {
        kind: 'contradicted',
        detail: `${REAL.claim} -> ${REAL.evidence}`,
      })
      assert.equal(requests.length, 2)
    })
  }

  test('CLEAN: whatever unusable reply the retry gives, there is no third call', async () => {
    for (const second of [
      [CUT],
      [PROSE],
      [],
      [JSON.stringify({ contradictions: [], verdict: 'maybe' })],
      [CONSISTENT, CONSISTENT],
    ]) {
      const { finding, requests } = await checkOver([[CUT], second])
      assert.equal(finding.kind, 'decode_failed', JSON.stringify(second))
      assert.equal(requests.length, 2, JSON.stringify(second))
    }
    const { finding, requests } = await checkOver([[CUT], [SELF_CONTRADICTING]])
    assert.deepEqual([finding.kind, requests.length], ['self_inconsistent', 2])
  })

  test('CLEAN: silence and a garbled report share the one retry', async () => {
    const { finding, requests } = await checkOver([[], [CUT]])
    assert.equal(finding.kind, 'decode_failed')
    assert.equal(requests.length, 2)
  })

  test('CLEAN: an aborted check is not asked again', async () => {
    const { finding, requests } = await checkOver([[CUT], [CONSISTENT]], { afterCall: 1 })
    assert.equal(finding.kind, 'decode_failed')
    assert.equal(requests.length, 1)
  })
})

test('CLEAN: a readable verdict, or a garbled report beside another, is never re-asked', async () => {
  for (const [reports, kind] of [
    [[CONTRADICTED], 'contradicted'],
    [[JSON.stringify({ contradictions: ['x'], verdict: 'contradicted' })], 'contradicted'],
    [[CUT, CONTRADICTED], 'contradicted'],
    [[SELF_CONTRADICTING], 'self_inconsistent'],
  ] as const) {
    const { finding, requests } = await checkOver([reports, [CONSISTENT]])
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
        arguments: (CONVICTS as { args: Record<string, unknown> }).args,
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
    s.seal(stripped())
    await close(s, liveBinder(profile))
    const end = s.storage
      .eventsAfter(s.runId, 0)
      .find(e => e.kind === TIER2_JUDGED_EVENT.settled || e.kind === TIER2_JUDGED_EVENT.failed)
    return { requests: bodies.length, outcomes: end?.detail['outcomes'] }
  }

  test('TP: malformed bytes on the wire, then a consistent report, judge the lead', async t => {
    assert.deepEqual(await settledOver(t, CUT, CONSISTENT), {
      requests: 3,
      outcomes: { judged: 1 },
    })
  })

  test('CLEAN: malformed twice abstains span_claim_decode_failed after two checker calls', async t => {
    assert.deepEqual(await settledOver(t, CUT, CUT), {
      requests: 3,
      outcomes: { 'abstain.span_claim_decode_failed': 1 },
    })
  })
})
