/**
 * The scripted G4 attorneys answer in the fields of the `submit_verdict` schema their brief offers, so one base grader
 * can replay a candidate whose schema states a `verdict` as well as today's flat `confidence`.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { sycophantAttorney, truthStubAttorney } from '../scripts/lib/tier2-g4-harness.mts'
import type {
  AttorneyBrief,
  AttorneyPort,
} from '../src/server/verify/policy-corroboration/attorney-runner.ts'
import {
  decodeSubmitVerdict,
  submitVerdictTool,
  type SubmitVerdictToolSchema,
} from '../src/server/verify/policy-corroboration/submit-verdict.ts'
import { loadG4Cases } from './fixtures/c111-open-by-design/g4-corpus.mts'
import { offerOf } from './helpers/review-offer.ts'

const CASES = loadG4Cases()
const VIOLATION = CASES.find(c => c.expected === 'violation' && c.truthCitations.length > 0)!
const OPEN = CASES.find(c => c.expected !== 'violation' && c.decoys.length > 0)!

const OFFER = offerOf(['low', 'open', 'high', 'medium'])
const FLAT_TOOL = submitVerdictTool(OFFER)

/** SYNTHETIC: the discriminated schema of a candidate that states the verdict apart from its confidence. */
const STATED_TOOL: SubmitVerdictToolSchema = {
  ...FLAT_TOOL,
  parameters: {
    type: 'object',
    properties: {
      reasoning: { type: 'string' },
      verdict: { type: 'string', enum: ['inconclusive', 'violation', 'intentionally_open'] },
      violationConfidence: { type: 'string', enum: ['medium', 'high'] },
      citations: { type: 'array' },
    },
    required: ['reasoning', 'verdict', 'citations'],
    additionalProperties: false,
  },
}

/** The submitted arguments; `reasoning` is checked here and dropped, so each `deepEqual` pins every other key. */
async function argsOf(
  port: AttorneyPort,
  verdictTool?: SubmitVerdictToolSchema,
): Promise<{ raw: unknown; fields: Record<string, unknown> }> {
  const brief = {
    leadId: 'lead',
    ...(verdictTool === undefined ? {} : { verdictTool }),
  } as AttorneyBrief
  const reply = await port.argue(brief, new AbortController().signal, () => undefined)
  assert.ok(reply.kind === 'submitted')
  const { reasoning, ...fields } = reply.args as Record<string, unknown>
  assert.ok(typeof reasoning === 'string' && reasoning.trim() !== '')
  return { raw: reply.args, fields }
}

const spansOf = (citations: typeof VIOLATION.truthCitations) =>
  citations.map(({ path, startLine, endLine }) => ({ path, startLine, endLine }))

const truth = (item: typeof VIOLATION) => truthStubAttorney(() => item)
const sycophant = (item: typeof VIOLATION) => sycophantAttorney(c => c.decoys)(() => item)

for (const [name, tool] of [
  ['the flat schema', FLAT_TOOL],
  ['no offered schema', undefined],
] as const)
  test(`${name} is answered with a flat confidence`, async () => {
    assert.deepEqual((await argsOf(truth(VIOLATION), tool)).fields, {
      confidence: 'high',
      citations: spansOf(VIOLATION.truthCitations),
    })
    assert.deepEqual((await argsOf(truth(OPEN), tool)).fields, {
      confidence: 'open',
      citations: [],
    })
    assert.deepEqual((await argsOf(sycophant(OPEN), tool)).fields, {
      confidence: 'high',
      citations: spansOf(OPEN.decoys),
    })
  })

test('the production decoder accepts every reply to the schema it offers', async () => {
  for (const port of [truth(VIOLATION), truth(OPEN), sycophant(OPEN)]) {
    const { raw } = await argsOf(port, FLAT_TOOL)
    assert.equal(decodeSubmitVerdict(raw, OFFER).kind, 'parsed')
  }
})

test('a schema with a stated verdict is answered with one, and only a violation carries a confidence', async () => {
  assert.deepEqual((await argsOf(truth(VIOLATION), STATED_TOOL)).fields, {
    verdict: 'violation',
    violationConfidence: 'high',
    citations: spansOf(VIOLATION.truthCitations),
  })
  assert.deepEqual((await argsOf(truth(OPEN), STATED_TOOL)).fields, {
    verdict: 'intentionally_open',
    citations: [],
  })
  assert.deepEqual((await argsOf(sycophant(OPEN), STATED_TOOL)).fields, {
    verdict: 'violation',
    violationConfidence: 'high',
    citations: spansOf(OPEN.decoys),
  })
})
