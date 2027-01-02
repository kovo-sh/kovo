/**
 * Rung 1 (<5s, `$0`, loopback only): a Tier 2 conviction settles on its verified citations, its structured facts and the
 * sealed wire. No second model is asked about it, whatever optional evidence the case lacks. What the host itself refuses, and
 * the separate checks an acquittal owes, still fail closed.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import type {
  AttorneyInvocation,
  AttorneyPort,
} from '../src/server/verify/policy-corroboration/attorney-runner.ts'
import type { VerifiedCeiling } from '../src/server/verify/policy-corroboration/privilege-ceiling-check.ts'
import {
  SPAN_CLAIM_TOOL_NAME,
  type ReplySpanClaim,
  type SpanClaimCheckEnd,
} from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import { decodeSubmitVerdict } from '../src/server/verify/policy-corroboration/submit-verdict.ts'
import type { ThinWireSettlement } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import {
  DEFENSE_ATTORNEY_LABELS,
  settleTier2Assessment,
  type LabelPermutation,
} from '../src/server/verify/policy-corroboration/verdict.ts'
import type { ReviewPremise } from '../src/server/verify/policy-corroboration/verdict-facts-shared.ts'
import type { KernelInputSnapshotV1 } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { repoPath } from './helpers/branded-seams.ts'
import { ACQUITS, closeScan, stripped } from './helpers/close-scan.ts'
import {
  acquitsByPolicy,
  commitPolicyText,
  DISCLAIMED,
  outcomesOf,
  TEXT_HELD,
  TEXT_REFUSED,
} from './helpers/disclaimer-review.ts'
import {
  cite,
  close,
  CONVICTS,
  liveBinder,
  modelServer,
  scripted,
  verdict,
} from './helpers/post-loop-close.ts'
import { LIVE_EFFECT, NOT_ASKED, offerOf, WRITE_PREMISE } from './helpers/review-offer.ts'

const SECRET = 'plantedcookievalue7b1e40c2'
const UNASKED: AttorneyPort['spanClaims'] = {
  verify: async () => assert.fail('a conviction asks no second model'),
}

/** The sealed round, its probe answered with a body that holds a value the host redacts. */
function answeringSecret(): KernelInputSnapshotV1 {
  const s = stripped()
  return {
    ...s,
    facts: s.facts.map(f => {
      if (f.exchangeId !== s.claims.probe) return f
      const { responseJson: _json, ...fact } = f
      return { ...fact, responseBody: JSON.stringify({ rotated: true, session: SECRET }) }
    }),
  }
}

describe('(a) a conviction settles without a second model call', () => {
  for (const [name, snapshot] of [
    ['a case without identity reads', stripped],
    ['a case whose probe body is redacted', answeringSecret],
  ] as const)
    test(`${name}: one request, and judged`, async t => {
      const s = await closeScan(t, {
        personas: [{ handle: 'member_a', roleLabel: 'Member', authKind: 'cookie', secret: SECRET }],
      })
      s.seal(snapshot())
      assert.ok(CONVICTS.kind === 'submitted')
      const args = CONVICTS.args as Record<string, unknown>
      const { bodies, profile } = await modelServer(t, [
        { text: '', calls: [{ name: 'submit_verdict', arguments: args }] },
      ])
      const session = s.open()
      await close(s, liveBinder(profile), { session })
      assert.deepEqual([outcomesOf(s), bodies.length], [{ judged: 1 }, 1])
      assert.equal(s.storage.listPolicyCorroboratedAssessmentsForRun(s.runId).length, 1)
      const [asked] = bodies as [string]
      for (const absent of [SPAN_CLAIM_TOOL_NAME, 'identity reads (', SECRET])
        assert.ok(!asked.includes(absent), absent)
      for (const kind of [
        'consistent',
        'contradicted',
        'not_established',
        'decode_failed',
      ] as const)
        assert.equal(session.graph.trace.get(`policy.review.span_claim.${kind}`), 0, kind)
    })
})

const settledBy = async (
  t: TestContext,
  invocation: AttorneyInvocation,
  spanClaims: AttorneyPort['spanClaims'] = UNASKED,
) => {
  const s = await closeScan(t)
  commitPolicyText(s)
  s.seal(stripped())
  await close(
    s,
    scripted(async () => invocation, spanClaims),
  )
  return outcomesOf(s)
}

const LABELS = DEFENSE_ATTORNEY_LABELS as LabelPermutation
const SPAN = {
  ...{ spanId: 's', path: repoPath('src/keys.js'), startLine: 1, endLine: 1, commitSha: 'c' },
  ...{ fileSha256: 'f', spanSha256: 's', text: 'if (!isOwner(user)) deny()' },
}
/** One call through the production decoder and the pure mint. */
function mint({
  invocation = CONVICTS,
  premise = { ...WRITE_PREMISE, operation: { kind: 'decoded', effect: 'read' } },
  thinWire = LIVE_EFFECT,
  spanClaim = NOT_ASKED,
}: {
  readonly invocation?: AttorneyInvocation
  readonly premise?: ReviewPremise
  readonly thinWire?: ThinWireSettlement
  readonly spanClaim?: ReplySpanClaim
}): string {
  assert.ok(invocation.kind === 'submitted')
  const parse = decodeSubmitVerdict(invocation.args, offerOf(LABELS, premise))
  assert.ok(parse.kind === 'parsed', JSON.stringify(parse))
  const settled = settleTier2Assessment({
    ...{ operation: 'op', packetSha256: '', intakeCommitSha: 'c', premise, thinWire },
    ...{ preWriteOwner: 'none', probeResponse: { kind: 'none' } },
    outcome: {
      ...{ kind: 'replied', reply: parse.reply, spanClaim },
      checks: parse.reply.citations.map(() => ({
        ...{ kind: 'verified', span: SPAN, executableText: SPAN.text },
      })),
    },
  })
  return settled.tier === 'judged' ? 'judged' : settled.reason
}

describe('(b) what still fails closed', () => {
  test('a cited line that does not exist', async t => {
    assert.ok(CONVICTS.kind === 'submitted')
    const citations = [cite(40, 'unguarded_path'), cite(2, 'restriction')]
    const unverified = verdict({ ...(CONVICTS.args as object), citations })
    assert.deepEqual(await settledBy(t, unverified), { 'abstain.span_unverified': 1 })
  })

  test('a probe that left no live effect', () => {
    assert.equal(mint({}), 'judged')
    const served: ThinWireSettlement = {
      kind: 'source_only',
      witness: { kind: 'served_only', probeExchangeId: 'p', status: 200 },
      bearing: 'wire_only',
    }
    assert.equal(mint({ thinWire: served }), 'effect_served_only')
    const refused = { kind: 'refused', reason: 'probe_not_served', detail: 'status 403' } as const
    assert.equal(mint({ thinWire: refused }), 'probe_not_served')
  })

  test('an acquittal on policy text stands only on the quote its check verified', async t => {
    const ends = (end: SpanClaimCheckEnd): AttorneyPort['spanClaims'] => ({
      verify: async input => {
        assert.equal(input.kind, 'policy_disclaimer_acquittal')
        return end
      },
    })
    const detail = 'it names no boundary'
    for (const [end, outcomes] of [
      [DISCLAIMED, TEXT_HELD],
      [{ kind: 'consistent' }, TEXT_REFUSED],
      [{ kind: 'contradicted', detail }, TEXT_REFUSED],
      [{ kind: 'not_established', detail }, TEXT_REFUSED],
      [{ kind: 'decode_failed', detail }, TEXT_REFUSED],
    ] as const)
      assert.deepEqual(await settledBy(t, acquitsByPolicy(), ends(end)), outcomes, end.kind)
    const broken: AttorneyPort['spanClaims'] = {
      verify: async () => {
        throw new Error('HTTP 502')
      },
    }
    assert.deepEqual(await settledBy(t, acquitsByPolicy(), broken), { 'faulted.lead_fault': 1 })
  })

  test('an acquittal of an observed increase in access stands only on a verified ceiling', () => {
    assert.ok(ACQUITS.kind === 'submitted')
    const ceiling = { claim: 'privilege_ceiling', decides: 'privilege_ceiling' }
    const invocation = verdict({ acquittalGrant: ceiling })
    const premise: ReviewPremise = { ...WRITE_PREMISE, acquittalObligation: 'privilege_ceiling' }
    const verifiedCeiling = {
      ...{ path: 'src/keys.js', startLine: 1, endLine: 1, quote: SPAN.text },
    } as VerifiedCeiling
    for (const [spanClaim, reason] of [
      [{ kind: 'consistent', verifiedCeiling }, 'label_intentionally_open'],
      [{ kind: 'consistent' }, 'acquittal_privilege_ceiling_unverified'],
      [{ kind: 'contradicted', detail: 'd' }, 'acquittal_privilege_ceiling_unverified'],
      [NOT_ASKED, 'acquittal_privilege_ceiling_unverified'],
    ] as const)
      assert.equal(mint({ invocation, premise, spanClaim }), reason, JSON.stringify(spanClaim))
  })
})
