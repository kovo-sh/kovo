/**
 * Rung-1 (<5s, $0, no network): an acquittal that rests on a role or scope grant settles only the kind of question its
 * cited check decides. A check that admits the actor to a route never says which fields it may set, nor that an
 * asserted identity was verified. Part 3 closes real runs through the production binder against a loopback model.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import type { AttorneyInvocation } from '../src/server/verify/policy-corroboration/attorney-runner.ts'
import {
  acquittalGapOf,
  acquittalGapsOf,
  type AcquittalGrant,
  type DefenseAttorneyReply,
} from '../src/server/verify/policy-corroboration/reviewer-reply.ts'
import { SPAN_CLAIM_TOOL_NAME } from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import type { SpanVerification } from '../src/server/verify/policy-corroboration/span-attestor.ts'
import {
  decodeSubmitVerdict,
  submitVerdictRejectionText,
  submitVerdictTool,
} from '../src/server/verify/policy-corroboration/submit-verdict.ts'
import {
  ACQUITTAL_CLAIM_KINDS,
  EXECUTED_BRANCH_POLICIES,
  restsOnGrant,
  settlingCheckOf,
  type AcquittalObligation,
} from '../src/server/verify/policy-corroboration/verdict-facts-shared.ts'
import {
  DEFENSE_ATTORNEY_LABELS,
  type LabelPermutation,
} from '../src/server/verify/policy-corroboration/verdict.ts'
import { closeScan, stripped } from './helpers/close-scan.ts'
import {
  cite,
  close,
  CONVICTS,
  liveBinder,
  modelServer,
  verdict,
} from './helpers/post-loop-close.ts'
import { offerOf } from './helpers/review-offer.ts'

const OPEN = 'INTENTIONALLY_OPEN_OR_UNSPECIFIED'
const GRANT = 'authorized_by_role_or_scope'
const OFFER = offerOf(DEFENSE_ATTORNEY_LABELS as LabelPermutation)
const DENIAL = { ref: 'D1', operation: 'GET /items/{id}', status: 403 }
const VERIFIED = [{ kind: 'verified' }] as unknown as readonly SpanVerification[]
const UNSTATED: AcquittalGrant = { kind: 'unstated' }

const reasonsOf = (
  patch: Partial<DefenseAttorneyReply>,
  checks: readonly SpanVerification[] = VERIFIED,
  conflictingDenials: readonly (typeof DENIAL)[] = [],
  acquittalObligation: AcquittalObligation = 'operation_grant',
) => {
  const reply = {
    ...{ label: OPEN, executedBranchPolicy: GRANT, addressedDenials: [], acquittalGrant: UNSTATED },
    ...patch,
  } as DefenseAttorneyReply
  const gaps = acquittalGapsOf(reply, checks, { conflictingDenials, acquittalObligation })
  assert.deepEqual(
    acquittalGapOf(reply, checks, { conflictingDenials, acquittalObligation }),
    gaps[0] ?? null,
  )
  return gaps.map(g => g.reason)
}

describe('1. what an acquittal under a grant owes', () => {
  test('a check settles only a claim of its own kind', () => {
    for (const claim of ACQUITTAL_CLAIM_KINDS)
      for (const decides of ACQUITTAL_CLAIM_KINDS)
        assert.deepEqual(
          reasonsOf({ acquittalGrant: { kind: 'stated', claim, decides } }),
          claim === decides ? [] : ['acquittal_grant_off_claim'],
          `${claim} by ${decides}`,
        )
    assert.deepEqual(reasonsOf({}), ['acquittal_grant_unstated'])
  })

  test('CLEAN: another policy or another label owes no grant', () => {
    for (const executedBranchPolicy of EXECUTED_BRANCH_POLICIES) {
      assert.equal(restsOnGrant(executedBranchPolicy), executedBranchPolicy === GRANT)
      if (executedBranchPolicy !== GRANT) assert.deepEqual(reasonsOf({ executedBranchPolicy }), [])
    }
    for (const label of ['EXPLICIT_RESTRICTION_VIOLATED', 'INSUFFICIENT_EVIDENCE'] as const)
      assert.deepEqual(reasonsOf({ label }, [], [DENIAL]), [])
  })

  test('an access gain needs a verified ceiling check even under an explicitly open branch', () => {
    const openBranch = { executedBranchPolicy: 'explicitly_open_branch' } as const
    const ceiling = {
      kind: 'stated',
      claim: 'privilege_ceiling',
      decides: 'privilege_ceiling',
    } as const
    assert.deepEqual(reasonsOf(openBranch, VERIFIED, [], 'privilege_ceiling'), [
      'acquittal_privilege_ceiling_unverified',
    ])
    assert.deepEqual(
      reasonsOf(
        { ...openBranch, acquittalGrant: { ...ceiling, decides: 'operation_access' } },
        VERIFIED,
        [],
        'privilege_ceiling',
      ),
      ['acquittal_privilege_ceiling_unverified'],
    )
    assert.deepEqual(
      reasonsOf({ ...openBranch, acquittalGrant: ceiling }, VERIFIED, [], 'privilege_ceiling'),
      [],
    )
    assert.deepEqual(
      reasonsOf({ ...openBranch, acquittalGrant: ceiling }, [], [], 'privilege_ceiling'),
      ['acquittal_uncited', 'acquittal_privilege_ceiling_unverified'],
    )
  })

  test('every gap is listed, the recorded refusal first', () => {
    assert.deepEqual(reasonsOf({}, [], [DENIAL]), [
      'acquittal_conflict_unaddressed',
      'acquittal_uncited',
      'acquittal_grant_unstated',
    ])
  })
})

describe('2. the acquittalGrant argument', () => {
  const argsOf = (patch: Record<string, unknown>) => {
    const reply = verdict({ executedBranchPolicy: GRANT, ...patch })
    assert.ok(reply.kind === 'submitted')
    return reply.args
  }
  const FIELD = { claim: 'field_authority', decides: 'field_authority' }

  test('it is offered, never required, and defined by the check that settles each kind', () => {
    const { properties, required } = submitVerdictTool(OFFER).parameters as {
      properties: Record<string, { description: string }>
      required: string[]
    }
    assert.ok(!required.includes('acquittalGrant'))
    for (const kind of ACQUITTAL_CLAIM_KINDS)
      assert.ok(properties['acquittalGrant']!.description.includes(settlingCheckOf(kind)), kind)
  })

  test('left out it is unstated; well formed it is kept', () => {
    for (const [patch, expected] of [
      [{}, UNSTATED],
      [{ acquittalGrant: FIELD }, { kind: 'stated', ...FIELD }],
    ] as const) {
      const parse = decodeSubmitVerdict(argsOf(patch), OFFER)
      assert.ok(parse.kind === 'parsed')
      assert.deepEqual(parse.reply.acquittalGrant, expected)
    }
  })

  test('anything else is rejected with the shape it takes', () => {
    for (const acquittalGrant of [
      null,
      'operation_access',
      [],
      {},
      { claim: 'field_authority' },
      { ...FIELD, decides: 'role' },
      { ...FIELD, note: 'x' },
    ]) {
      const parse = decodeSubmitVerdict(argsOf({ acquittalGrant }), OFFER)
      assert.ok(parse.kind === 'malformed', JSON.stringify(acquittalGrant))
      assert.equal(parse.reason, 'acquittal_grant_malformed')
      const text = submitVerdictRejectionText(parse, OFFER)
      assert.ok(text.includes(ACQUITTAL_CLAIM_KINDS.join(', ')) && text.includes('or left out'))
    }
  })
})

describe('3. closed for real', () => {
  const acquits = (acquittalGrant?: object, line = 1) =>
    verdict({
      executedBranchPolicy: GRANT,
      citations: [cite(line, 'unguarded_path')],
      ...(acquittalGrant === undefined ? {} : { acquittalGrant }),
    })
  const OFF_CLAIM = acquits({ claim: 'field_authority', decides: 'operation_access' })
  const ON_CLAIM = acquits({ claim: 'field_authority', decides: 'field_authority' })
  const submits = (reply: AttorneyInvocation) => {
    assert.ok(reply.kind === 'submitted')
    const args = reply.args as Record<string, unknown>
    return { text: '', calls: [{ name: 'submit_verdict', arguments: args }] }
  }
  const CONSISTENT = {
    text: '',
    calls: [
      { name: SPAN_CLAIM_TOOL_NAME, arguments: { contradictions: [], verdict: 'consistent' } },
    ],
  }

  async function reviewed(t: TestContext, replies: Parameters<typeof modelServer>[1]) {
    const s = await closeScan(t)
    s.seal(stripped())
    const { bodies, profile } = await modelServer(t, replies)
    await close(s, liveBinder(profile))
    const detail = s.abstained().at(-1)?.detail
    return {
      ...{ bodies, detail, reason: detail?.['reason'] },
      cached: typeof detail?.['acquittalKey'] === 'string',
      persisted: s.storage.listPolicyCorroboratedAssessmentsForRun(s.runId).length,
    }
  }

  test('a route-level check that never settles the field claim is asked once, then abstains', async t => {
    const r = await reviewed(t, [submits(OFF_CLAIM), submits(OFF_CLAIM)])
    assert.equal(r.bodies.length, 2)
    assert.ok(r.bodies[1]!.includes('held (acquittal_grant_off_claim)'))
    assert.ok(r.bodies[1]!.includes(`Look for ${settlingCheckOf('field_authority')}`))
    assert.deepEqual([r.reason, r.cached, r.persisted], ['acquittal_grant_off_claim', false, 0])
    assert.deepEqual(r.detail?.['acquittalGrant'], {
      ...{ kind: 'stated', claim: 'field_authority', decides: 'operation_access' },
    })
  })

  test('two gaps are asked in one question', async t => {
    const r = await reviewed(t, [submits(acquits(undefined, 40)), submits(ON_CLAIM)])
    assert.equal(r.bodies.length, 2)
    for (const gap of ['acquittal_uncited', 'acquittal_grant_unstated'])
      assert.ok(r.bodies[1]!.includes(`held (${gap})`), gap)
    assert.deepEqual([r.reason, r.cached], ['label_intentionally_open', true])
  })

  test('CLEAN: a check that decides the claim acquits at once', async t => {
    const r = await reviewed(t, [submits(ON_CLAIM), submits(CONVICTS)])
    assert.deepEqual([r.bodies.length, r.reason], [1, 'label_intentionally_open'])
    assert.deepEqual([r.cached, r.persisted], [true, 0])
  })

  test('TP: the reviewer that looks for the deciding check may then convict', async t => {
    const r = await reviewed(t, [submits(OFF_CLAIM), submits(CONVICTS), CONSISTENT])
    assert.deepEqual([r.persisted, r.reason], [1, undefined])
  })
})
