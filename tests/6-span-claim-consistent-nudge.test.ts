/**
 * Rung 1 (<5s, `$0`, loopback only): a fact check that says `consistent` and still lists a contradiction that quotes the
 * evidence is `contradicted`. It is never asked to correct itself, because a corrected report could launder the contradiction it
 * named. A listed note that quotes no evidence is asked again.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type {
  SwarmLlmPort,
  SwarmLlmRequest,
  SwarmLlmResponse,
} from '../src/server/engine/coding-swarm/swarm-llm-types.ts'
import type { FactCheckPrompt } from '../src/server/observability/post-loop-verdict-records.ts'
import { liveSpanClaimCheckOf } from '../src/server/orchestration/run-session-span-claims.ts'
import {
  POLICY_DISCLAIMER_SYSTEM_PROMPT,
  POLICY_DISCLAIMER_TOOLS,
} from '../src/server/verify/policy-corroboration/policy-disclaimer-check.ts'
import {
  decodeSpanClaimReport,
  SPAN_CLAIM_TOOL_NAME,
} from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import { NOTHING_READ } from './helpers/review-offer.ts'

type Report = Readonly<Record<string, unknown>>

const NOTE = 'matching the cited lines'
const REAL = { claim: 'line 3 is guarded', opposingQuote: 'return rows', line: 'src/a.js:3' }
/** The mechanical mistake: a confirming note filed as a contradiction, as a bare string or as an entry. */
const NOTED: Report = { contradictions: [NOTE], verdict: 'consistent' }
const NOTED_ENTRY: Report = {
  contradictions: [{ claim: 'line 3 has no guard', opposingQuote: NOTE, line: 'src/a.js:3' }],
  verdict: 'consistent',
}
const CONSISTENT: Report = { contradictions: [], verdict: 'consistent' }
const CONTRADICTED: Report = { contradictions: [REAL], verdict: 'contradicted' }

const REASONING = { wire: 'scripted', blocks: [] } as unknown as SwarmLlmResponse['reasoning']

/** The external LLM edge, scripted: each reply files the listed reports, and an unscripted call throws. */
async function checkOver(...replies: readonly (readonly Report[])[]) {
  const requests: SwarmLlmRequest[] = []
  const prompts: FactCheckPrompt[] = []
  const llm: SwarmLlmPort = {
    ...{ model: 'scripted', calls: () => requests.length, spendUsd: () => 0 },
    complete: async req => {
      const reports = replies[requests.length]
      requests.push(req)
      if (reports === undefined) throw new Error('unscripted model call')
      return {
        ...{
          text: 'Checked.',
          reasoning: REASONING,
          finishReason: 'tool_calls',
          model: 'scripted',
        },
        toolCalls: reports.map((report, i) => ({
          ...{ id: `c${requests.length}_${i}`, type: 'function' as const },
          function: { name: SPAN_CLAIM_TOOL_NAME, arguments: JSON.stringify(report) },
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
  ).verify('claims', new AbortController().signal, (prompt, run) => {
    prompts.push(prompt)
    return run()
  })
  return { finding, requests, prompts }
}

const flat = (text: string): string => text.replace(/\s+/g, ' ')

test('the decoder never reads such a report as consistent, whatever the shape of its entries', () => {
  const decoded = (report: Report) =>
    decodeSpanClaimReport(JSON.stringify(report), () => ['  return rows'])
  for (const report of [NOTED, NOTED_ENTRY]) assert.equal(decoded(report).kind, 'decode_failed')
  assert.equal(decoded({ contradictions: [REAL], verdict: 'consistent' }).kind, 'contradicted')
  assert.deepEqual(decoded(CONSISTENT), { kind: 'consistent' })
})

test('CLEAN: every report that states a finding is final after one model call', async () => {
  for (const [reports, kind] of [
    [[{ contradictions: [REAL], verdict: 'consistent' }], 'contradicted'],
    [[NOTED, CONTRADICTED], 'contradicted'],
    [[CONTRADICTED], 'contradicted'],
    [[CONSISTENT], 'consistent'],
  ] as const) {
    // A second call would file a consistent report.
    const { finding, requests } = await checkOver(reports, [CONSISTENT])
    assert.equal(finding.kind, kind, JSON.stringify(reports))
    assert.equal(requests.length, 1, JSON.stringify(reports))
  }
})

test('a confirming note filed as a contradiction, or none at all, is asked again, and passes nothing while it stays', async () => {
  for (const noted of [
    ...[NOTED, NOTED_ENTRY, { contradictions: [NOTE], verdict: 'contradicted' }],
    { contradictions: [], verdict: 'contradicted' },
  ]) {
    const kept = await checkOver([noted], [noted], [noted], [CONSISTENT])
    assert.deepEqual([kept.finding.kind, kept.requests.length], ['decode_failed', 3])
    const real = await checkOver([noted], [CONTRADICTED], [CONSISTENT])
    assert.deepEqual([real.finding.kind, real.requests.length], ['contradicted', 2])
  }
})

describe('what the model is told', () => {
  test('the tool schema and the prompt reserve contradictions for a contradicted verdict', () => {
    const carried = new Map(
      POLICY_DISCLAIMER_TOOLS[0].parameters.anyOf.map(v => [v.properties.verdict.enum[0], v]),
    )
    assert.deepEqual([...carried.keys()], ['consistent', 'contradicted', 'not_established'])
    assert.deepEqual(Object.keys(carried.get('consistent')!.properties), [
      'verdict',
      'disclaimedBoundaryQuote',
    ])
    assert.deepEqual(carried.get('contradicted')!.required, ['verdict', 'contradictions'])
    for (const variant of carried.values()) assert.equal(variant.additionalProperties, false)
    const prompt = flat(POLICY_DISCLAIMER_SYSTEM_PROMPT)
    assert.ok(prompt.includes('consistent carries disclaimedBoundaryQuote alone'))
    assert.ok(prompt.includes('opposingQuote (the exact bytes that refute it)'))
    assert.ok(prompt.includes('config_tenant'))
  })

  test('a harness tenant label is no application ID, and only the naming is excused', () => {
    const prompt = flat(POLICY_DISCLAIMER_SYSTEM_PROMPT)
    for (const rule of [
      'a harness label for the persona, not an ID the application emitted',
      'is not contradicted by the two being different names',
      'That excuses the naming alone',
    ])
      assert.ok(prompt.includes(rule), rule)
  })
})
