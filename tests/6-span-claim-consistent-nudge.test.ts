/**
 * Rung 1 (<5s, `$0`, loopback only): a fact check that says `consistent` and still lists contradictions is `contradicted`. It is
 * never asked to correct itself, because a corrected report could launder the contradiction it named: the reviewer gets the one
 * correction any contradiction earns.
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
  spanClaimSystemPromptOf,
} from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import { closeScan, stripped } from './helpers/close-scan.ts'
import { close, CONVICTS, liveBinder, modelServer } from './helpers/post-loop-close.ts'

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
    (user: string) => ({ system: 's', user }),
  ).verify('claims', new AbortController().signal, (prompt, run) => {
    prompts.push(prompt)
    return run()
  })
  return { finding, requests, prompts }
}

const flat = (text: string): string => text.replace(/\s+/g, ' ')

test('the decoder never reads such a report as consistent, whatever the shape of its entries', () => {
  for (const report of [NOTED, NOTED_ENTRY])
    assert.equal(decodeSpanClaimReport(JSON.stringify(report)).kind, 'contradicted')
  assert.deepEqual(decodeSpanClaimReport(JSON.stringify(CONSISTENT)), { kind: 'consistent' })
})

test('CLEAN: every report that states a finding is final after one model call', async () => {
  for (const [reports, kind] of [
    [[NOTED], 'contradicted'],
    [[NOTED_ENTRY], 'contradicted'],
    [[NOTED, NOTED], 'contradicted'],
    [[NOTED, CONTRADICTED], 'contradicted'],
    [[CONTRADICTED], 'contradicted'],
    [[{ contradictions: [], verdict: 'contradicted' }], 'contradicted'],
    [[{ contradictions: [NOTE], verdict: 'contradicted' }], 'contradicted'],
    [[CONSISTENT], 'consistent'],
  ] as const) {
    // A second call would file a consistent report.
    const { finding, requests } = await checkOver(reports, [CONSISTENT])
    assert.equal(finding.kind, kind, JSON.stringify(reports))
    assert.equal(requests.length, 1, JSON.stringify(reports))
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
    for (const scope of ['access_control', 'not_access_control'] as const) {
      const prompt = flat(spanClaimSystemPromptOf({ kind: 'sealed_effect' }, scope))
      assert.ok(prompt.includes('consistent carries nothing else'))
      assert.ok(prompt.includes('never bytes that confirm it'))
      assert.ok(prompt.includes('config_tenant'), scope)
    }
  })

  test('a harness tenant label is no application ID, and only the naming is excused', () => {
    const prompt = flat(spanClaimSystemPromptOf({ kind: 'sealed_effect' }, 'access_control'))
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

  test('CLEAN: a reviewer that repeats the refuted call abstains, and the check is not asked again', async t => {
    const { bodies, outcomes } = await settledOver(t, reply(SPAN_CLAIM_TOOL_NAME, NOTED_ENTRY), [
      ...[VERDICT, reply(SPAN_CLAIM_TOOL_NAME, CONSISTENT)],
    ])
    assert.deepEqual(outcomes, { 'abstain.span_claim_mismatch': 1 })
    assert.equal(bodies.length, 3)
    assert.ok(bodies[2]!.includes('rejected (span_claim_mismatch)'), 'the reviewer is told')
    assert.ok(bodies[2]!.includes(`line 3 has no guard -> src/a.js:3: ${NOTE}`))
  })
})
