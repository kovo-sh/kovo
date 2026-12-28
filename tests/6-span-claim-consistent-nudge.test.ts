/**
 * Rung 1 (<5s, `$0`, loopback only): a fact check that says `consistent` and still lists contradictions is answered once,
 * in the same conversation, and the model itself decides which half it meant. Nothing is ever stripped for it, a
 * contradicted report is final at once, and the second report is final whatever it says.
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
  SELF_CONTRADICTING_REPORT_NUDGE,
  SPAN_CLAIM_TOOL,
  SPAN_CLAIM_TOOL_NAME,
  spanClaimSystemPromptOf,
} from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import { closeScan, stripped } from './helpers/close-scan.ts'
import { close, CONVICTS, liveBinder, modelServer } from './helpers/post-loop-close.ts'

type Report = Readonly<Record<string, unknown>>

const NOTE = 'matching the cited lines'
const REAL = { claim: 'line 3 is guarded', evidence: '3| return rows' }
/** The mechanical mistake: a confirming note filed as a contradiction, as a bare string or as an entry. */
const NOTED: Report = { contradictions: [NOTE], verdict: 'consistent' }
const NOTED_ENTRY: Report = {
  contradictions: [{ claim: 'line 3 has no guard', evidence: NOTE }],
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

test('the decoder still fails closed on a consistent report that lists contradictions', () => {
  for (const report of [NOTED, NOTED_ENTRY])
    assert.equal(decodeSpanClaimReport(JSON.stringify(report)).kind, 'unverifiable')
  assert.deepEqual(decodeSpanClaimReport(JSON.stringify(CONSISTENT)), { kind: 'consistent' })
})

describe('a self-contradicting report is answered once', () => {
  for (const [shape, first] of [
    ['a bare note', NOTED],
    ['a well-formed entry', NOTED_ENTRY],
  ] as const) {
    test(`TP, ${shape}: corrected to consistent with [], the conviction is kept`, async () => {
      const { finding, requests, prompts } = await checkOver([first], [CONSISTENT])
      assert.deepEqual(finding, { kind: 'consistent' })
      assert.equal(requests.length, 2)
      const [asked, corrected] = requests
      const calls = [
        {
          ...{ id: 'c1_0', type: 'function' },
          function: { name: SPAN_CLAIM_TOOL_NAME, arguments: JSON.stringify(first) },
        },
      ]
      // The same conversation, extended: the first prompt, the model's own turn verbatim, then the answer to its call.
      assert.deepEqual(corrected!.messages, [
        ...asked!.messages,
        { role: 'assistant', content: 'Checked.', tool_calls: calls, reasoning: REASONING },
        { role: 'tool', tool_call_id: 'c1_0', content: SELF_CONTRADICTING_REPORT_NUDGE },
      ])
      assert.deepEqual(
        prompts.map(p => p.user),
        ['claims', SELF_CONTRADICTING_REPORT_NUDGE],
      )
    })

    test(`CLEAN, ${shape}: revised to contradicted, the conviction is overturned`, async () => {
      const { finding, requests } = await checkOver([first], [CONTRADICTED])
      assert.deepEqual(finding, {
        kind: 'contradicted',
        detail: `${REAL.claim} -> ${REAL.evidence}`,
      })
      assert.equal(requests.length, 2)
    })

    test(`CLEAN, ${shape}: repeated, it is unverifiable and never asked a third time`, async () => {
      const { finding, requests } = await checkOver([first], [first])
      assert.equal(finding.kind, 'unverifiable')
      assert.equal(requests.length, 2)
    })
  }

  test('CLEAN: a correction that files no report, or two, is unverifiable', async () => {
    for (const second of [[], [CONSISTENT, CONSISTENT]]) {
      const { finding, requests } = await checkOver([NOTED], second)
      assert.equal(finding.kind, 'unverifiable')
      assert.equal(requests.length, 2)
    }
  })
})

test('every other filed report is final after one model call', async () => {
  for (const [reports, kind] of [
    [[CONTRADICTED], 'contradicted'],
    [[{ contradictions: [], verdict: 'contradicted' }], 'contradicted'],
    [[{ contradictions: [NOTE], verdict: 'contradicted' }], 'unverifiable'],
    [[{ contradictions: 'none', verdict: 'consistent' }], 'unverifiable'],
    [[NOTED, NOTED], 'unverifiable'],
    [[NOTED, CONTRADICTED], 'unverifiable'],
    [[CONSISTENT], 'consistent'],
  ] as const) {
    const { finding, requests } = await checkOver(reports)
    assert.equal(finding.kind, kind, JSON.stringify(reports))
    assert.equal(requests.length, 1, JSON.stringify(reports))
  }
})

describe('what the model is told', () => {
  test('the tool schema and every prompt reserve contradictions for a contradicted verdict', () => {
    const { description } = SPAN_CLAIM_TOOL.parameters.properties.contradictions
    assert.match(description, /MUST be \[\] when verdict is "consistent"/)
    assert.match(description, /ONLY when verdict is "contradicted"/)
    for (const kind of ['sealed_effect', 'recorded_wire_unproved', 'source_claim'] as const)
      for (const scope of ['access_control', 'not_access_control'] as const) {
        const prompt = flat(spanClaimSystemPromptOf({ kind }, scope))
        assert.ok(prompt.includes('contradictions MUST be [] whenever verdict is consistent'))
        assert.ok(prompt.includes('never put a confirming note'))
        assert.equal(prompt.includes('config_tenant'), kind !== 'source_claim', `${kind} ${scope}`)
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
  const settledOver = async (t: TestContext, ...reports: readonly Report[]) => {
    const { bodies, profile } = await modelServer(t, [
      VERDICT,
      ...reports.map(report => reply(SPAN_CLAIM_TOOL_NAME, report)),
    ])
    const s = await closeScan(t)
    s.seal(stripped())
    await close(s, liveBinder(profile))
    const end = s.storage
      .eventsAfter(s.runId, 0)
      .find(e => e.kind === TIER2_JUDGED_EVENT.settled || e.kind === TIER2_JUDGED_EVENT.failed)
    return { bodies, outcomes: end?.detail['outcomes'] as Record<string, number> }
  }

  test('TP: the corrected report judges the lead, and the nudge reached the provider', async t => {
    const { bodies, outcomes } = await settledOver(t, NOTED_ENTRY, CONSISTENT)
    assert.deepEqual(outcomes, { judged: 1 })
    assert.equal(bodies.length, 3)
    assert.ok(!bodies[1]!.includes('Report not accepted'))
    assert.ok(bodies[2]!.includes('Report not accepted'))
  })

  test('CLEAN: a revised or a repeated report judges nothing', async t => {
    // A contradicted verdict goes back to its reviewer once; the same verdict again is not checked again.
    for (const [second, requests] of [
      [CONTRADICTED, 4],
      [NOTED_ENTRY, 3],
    ] as const) {
      const { bodies, outcomes } = await settledOver(t, NOTED_ENTRY, second)
      assert.equal(outcomes['judged'], undefined)
      assert.equal(bodies.length, requests)
    }
  })
})
