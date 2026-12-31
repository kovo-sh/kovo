/**
 * Rung 1 (<5s, `$0`, loopback only): a fact check that says `consistent` and still lists a contradiction that quotes the
 * evidence is `contradicted`. It is never asked to correct itself, because a corrected report could launder the contradiction it
 * named: the reviewer gets the one correction any contradiction earns. A listed note that quotes no evidence is asked again.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import type {
  SwarmLlmPort,
  SwarmLlmRequest,
  SwarmLlmResponse,
} from '../src/server/engine/coding-swarm/swarm-llm-types.ts'
import type { FactCheckPrompt } from '../src/server/observability/post-loop-verdict-records.ts'
import { TIER2_JUDGED_EVENT } from '../src/server/orchestration/run-session-judged.ts'
import { liveSpanClaimCheckOf } from '../src/server/orchestration/run-session-span-claims.ts'
import {
  decodeSpanClaimReport,
  SPAN_CLAIM_TOOL,
  SPAN_CLAIM_TOOL_NAME,
  SPAN_CLAIM_TOOLS,
  SPAN_CLAIM_SYSTEM_PROMPT,
} from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import { closeScan, stripped } from './helpers/close-scan.ts'
import { close, CONVICTS, liveBinder, modelServer } from './helpers/post-loop-close.ts'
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
      tools: SPAN_CLAIM_TOOLS,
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
  test('the tool schema and every prompt reserve contradictions for a contradicted verdict', () => {
    const carried = new Map(
      SPAN_CLAIM_TOOL.parameters.anyOf.map(v => [v.properties.verdict.enum[0], v]),
    )
    assert.deepEqual([...carried.keys()], ['consistent', 'contradicted', 'not_established'])
    assert.deepEqual(Object.keys(carried.get('consistent')!.properties), ['verdict'])
    assert.deepEqual(carried.get('contradicted')!.required, ['verdict', 'contradictions'])
    for (const variant of carried.values()) assert.equal(variant.additionalProperties, false)
    const prompt = flat(SPAN_CLAIM_SYSTEM_PROMPT)
    assert.ok(prompt.includes('consistent carries nothing else'))
    assert.ok(prompt.includes('never bytes that confirm it'))
    assert.ok(prompt.includes('config_tenant'))
  })

  test('a harness tenant label is no application ID, and only the naming is excused', () => {
    const prompt = flat(SPAN_CLAIM_SYSTEM_PROMPT)
    for (const rule of [
      'a harness label for the persona, not an ID the application emitted',
      'is not contradicted by the two being different names',
      'That excuses the naming alone',
    ])
      assert.ok(prompt.includes(rule), rule)
  })
})

describe('a scan closed for real over the provider transport', () => {
  const reply = (name: string, args: Record<string, unknown>) => ({
    text: '',
    calls: [{ name, arguments: args }],
  })
  const VERDICT = reply('submit_verdict', (CONVICTS as { args: Record<string, unknown> }).args)
  const settledOver = async (
    t: TestContext,
    first: ReturnType<typeof reply>,
    rest: readonly ReturnType<typeof reply>[],
  ) => {
    const { bodies, profile } = await modelServer(t, [VERDICT, first, ...rest])
    const s = await closeScan(t)
    s.seal(stripped())
    await close(s, liveBinder(profile))
    const end = s.storage
      .eventsAfter(s.runId, 0)
      .find(e => e.kind === TIER2_JUDGED_EVENT.settled || e.kind === TIER2_JUDGED_EVENT.failed)
    return { bodies, outcomes: end?.detail['outcomes'] as Record<string, number> }
  }

  const QUOTED = 'res.status(403)'
  const REFUTES = {
    contradictions: [
      { claim: 'line 2 has no guard', opposingQuote: QUOTED, line: 'src/keys.js:2' },
    ],
    verdict: 'consistent',
  }

  test('CLEAN: a reviewer that repeats the refuted call abstains, and the check is not asked again', async t => {
    const { bodies, outcomes } = await settledOver(t, reply(SPAN_CLAIM_TOOL_NAME, REFUTES), [
      ...[VERDICT, reply(SPAN_CLAIM_TOOL_NAME, CONSISTENT)],
    ])
    assert.deepEqual(outcomes, { 'abstain.span_claim_mismatch': 1 })
    assert.equal(bodies.length, 3)
    assert.ok(bodies[2]!.includes('rejected (span_claim_mismatch)'), 'the reviewer is told')
    assert.ok(bodies[2]!.includes(`line 2 has no guard -> src/keys.js:2: ${QUOTED}`))
  })
})
