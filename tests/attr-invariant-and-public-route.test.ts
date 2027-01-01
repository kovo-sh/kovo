/**
 * Rung-1 (<5s, $0, no network): two Tier 2 rules.
 *   A. leave to call an operation is not leave to set a field or state that executable code withholds there;
 *   C. a read declared open to anonymous callers that returns the same record with every field at issue makes the data
 *      public. One that returns fewer fields, or an unscoped read that requires a sign-in, does not.
 *
 * The scripted span check drives the production port, prompt and decoder. Its stand-in model applies the rules only
 * while the prompt states them; whether the live model obeys is not measured here.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { SwarmLlmPort } from '../src/server/engine/coding-swarm/swarm-llm-types.ts'
import { UNWATCHED_FACT_CHECK } from '../src/server/observability/post-loop-verdict-records.ts'
import {
  judgedSpanClaimMessagesOf,
  liveSpanClaimCheckOf,
} from '../src/server/orchestration/run-session-span-claims.ts'
import { defenseAttorneySystemPromptOf } from '../src/server/verify/policy-corroboration/case-file.ts'
import {
  SPAN_CLAIM_SYSTEM_PROMPT,
  type SpanClaimSpan,
} from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import {
  decodeSubmitVerdict,
  selfContradictionOf,
  submitVerdictRejectionText,
} from '../src/server/verify/policy-corroboration/submit-verdict.ts'
import { ADJUDICATION_FACT_SPECS } from '../src/server/verify/policy-corroboration/verdict-facts-shared.ts'
import {
  DEFENSE_ATTORNEY_LABELS,
  type LabelPermutation,
} from '../src/server/verify/policy-corroboration/verdict.ts'
import { CONVICTS } from './helpers/post-loop-close.ts'
import { BARE_PROBE, NOTHING_READ, offerOf } from './helpers/review-offer.ts'

const flat = (text: string): string => text.replace(/\s+/g, ' ')
const STANDARD = flat(defenseAttorneySystemPromptOf())
const CHECK = flat(SPAN_CLAIM_SYSTEM_PROMPT)
const states = (text: string, rules: readonly string[]) => {
  for (const rule of rules) assert.ok(text.includes(rule), rule)
}

const PUBLIC_SAME =
  'another read that production code declares open to anonymous callers and that returns the same record with every ' +
  'field violationCase says is withheld'
const PUBLIC_FEWER =
  'A public read that returns fewer of those fields or leaves this record out contradicts nothing, nor does an unscoped ' +
  'read that requires a sign-in'
const LEAVE_TO_CALL =
  'Leave to call the operation is no such concession when violationCase rests on a field, state, or higher ' +
  'privilege tier that a cited restriction line withholds from or enforces above this actor; leave to set that field, ' +
  'state, or tier is.'

describe('the texts', () => {
  test('A: a withheld field is no part of leave to call; one accepted by design stays open', () => {
    states(STANDARD, [
      'Leave to call the operation, by any grant below, is not leave to set every field',
      'that rule is bypassed and executedBranchPolicy is restricted_or_bypassed',
      'a field the path accepts by design, or that no code withholds, is not',
    ])
    states(CHECK, [LEAVE_TO_CALL])
    const { means } =
      ADJUDICATION_FACT_SPECS.executedBranchPolicy.values.authorized_by_role_or_scope
    assert.ok(means.includes('this action and the fields it reads or sets'))
  })

  test('C: only an equivalent anonymous read makes the data public', () => {
    states(STANDARD, [
      'So does a public read of the kind OPEN READS names.',
      'a second read that omits the scope is a second omission, not evidence of intent',
      'returns this same record with every field at issue, with no token and no filter that leaves the record out',
      'a missing check is none',
      'A public read that returns fewer of those fields does not make it right, nor does an unscoped read that requires a sign-in.',
      'it also names any anonymous read of this entity you found and the field or record that read leaves out',
    ])
    states(CHECK, [PUBLIC_SAME, PUBLIC_FEWER])
  })
})

test('A: a conviction stating the grant is still a self-contradiction, by the narrowed definition', () => {
  assert.ok(CONVICTS.kind === 'submitted')
  const offer = offerOf(DEFENSE_ATTORNEY_LABELS as LabelPermutation)
  assert.equal(decodeSubmitVerdict(CONVICTS.args, offer).kind, 'parsed')
  const parse = decodeSubmitVerdict(
    { ...(CONVICTS.args as object), executedBranchPolicy: 'authorized_by_role_or_scope' },
    offer,
  )
  assert.match(String(selfContradictionOf(parse)), /authorized_by_role_or_scope/)
  assert.ok(parse.kind !== 'parsed')
  assert.ok(
    submitVerdictRejectionText(parse, offer).includes(
      'this action and the fields it reads or sets',
    ),
  )
})

const spanOf = (role: SpanClaimSpan['role'], startLine: number, text: string): SpanClaimSpan => ({
  ...{ path: 'src/items.js', startLine, endLine: startLine, role, text: `${text}\n` },
})
const READ = spanOf('unguarded_path', 3, 'const detail = id => items.find({ id })')
const SCOPED = spanOf('restriction', 9, 'const list = u => items.where({ teamId: u.teamId })')
const PERMIT_ALL = "permitAll.get('/public/items/:id', id => items.find({ id })"
const FULL_PUBLIC = spanOf('unguarded_path', 15, `${PERMIT_ALL})`)
const REDUCED_PUBLIC = spanOf('unguarded_path', 15, `${PERMIT_ALL}.pick('id', 'title'))`)
const SIGNED_IN = spanOf(
  'unguarded_path',
  15,
  "signedIn.get('/export/:id', id => items.find({ id }))",
)
const WITHHELD = spanOf('restriction', 9, "const writable = role.admin ? ['state'] : ['title']")
const SETS = spanOf('unguarded_path', 3, 'const update = (id, body) => items.update(id, body)')

const LEAVE = 'P2 holds the editor role, which may call this update.'
const NO_LEAVE = 'The team scope may be an oversight in the list.'

let lastUser = ''
/** The stand-in model: reads the cited lines as the prompt's rules tell it to. */
const modelOf = (): SwarmLlmPort => ({
  model: 'scripted',
  calls: () => 0,
  spendUsd: () => 0,
  complete: async ({ messages }) => {
    const [system, user] = messages.map(m => String(m.content)) as [string, string]
    lastUser = user
    const rules = flat(system)
    const line = user.split('\n').find(l => l.includes('permitAll.get'))
    const isPublic =
      line !== undefined && (!line.includes('.pick(') || !rules.includes(PUBLIC_FEWER))
    const conceded =
      user.includes(LEAVE) && !(rules.includes(LEAVE_TO_CALL) && user.includes('const writable'))
    const opposing =
      isPublic && rules.includes(PUBLIC_SAME) ? PERMIT_ALL : conceded ? 'items.find({ id })' : null
    const report =
      opposing === null
        ? { contradictions: [], verdict: 'consistent' }
        : {
            contradictions: [{ claim: 'withheld', opposingQuote: opposing, line: 'cited' }],
            verdict: 'contradicted',
          }
    const call = { name: 'report_span_check', arguments: JSON.stringify(report) }
    return {
      ...{ text: '', finishReason: 'tool_calls', model: 'scripted' },
      toolCalls: [{ id: 'c', type: 'function', function: call }],
      usage: { inputTokens: 0, cachedInputTokens: 0, outputTokens: 0, costUsd: 0 },
    }
  },
})

const check = async (
  citedSpans: readonly SpanClaimSpan[],
  steelmanDefense = NO_LEAVE,
): Promise<string> => {
  const verifier = liveSpanClaimCheckOf(modelOf, judgedSpanClaimMessagesOf, NOTHING_READ)
  const finding = await verifier.verify(
    {
      review: { kind: 'sealed_effect', probe: BARE_PROBE },
      violationCase: 'A cited line withholds this from the actor, and the executed path skips it.',
      steelmanDefense,
      platformGlobalAuthority: 'none',
      executedBranchData: 'tenant_private_or_state_change',
      executedBranchPolicy: 'restricted_or_bypassed',
      restrictionBasis: 'same_entity_read_restricted',
      requirementBasis: 'executable_production_code',
      kind: 'conviction',
      effectDataClass: 'metadata',
      readImpact: 'settled_by_wire',
      citedSpans,
    },
    new AbortController().signal,
    UNWATCHED_FACT_CHECK,
  )
  return finding.kind
}

describe('the span-claim check', () => {
  test('CLEAN: a cited anonymous read of the whole record overturns the conviction', async () => {
    assert.equal(await check([READ, SCOPED, FULL_PUBLIC]), 'contradicted')
  })

  test('TP: a reduced public read, or an unscoped signed-in one, keeps it', async () => {
    assert.equal(await check([READ, SCOPED, REDUCED_PUBLIC]), 'consistent')
    assert.equal(await check([READ, SCOPED, SIGNED_IN]), 'consistent')
  })

  test('A: conceded leave to call overturns only a conviction no withheld field supports', async () => {
    assert.equal(await check([SETS, WITHHELD], LEAVE), 'consistent')
    assert.equal(await check([READ, SCOPED], LEAVE), 'contradicted')
  })

  test('the message keeps CLAIMS, CITED SPANS, PROBE in order', async () => {
    await check([READ, SCOPED])
    const at = ['CLAIMS\n', '\nCITED SPANS\n', '\nPROBE\n'].map(h => lastUser.indexOf(h))
    assert.ok(at[0]! >= 0 && at[0]! < at[1]! && at[1]! < at[2]!, String(at))
  })
})
