/**
 * Rung-1 (<5s, $0, no network): an acquittal rests on evidence, as a conviction does. Runs close for real through the
 * production binder against a loopback model.
 *   - a uniformly open endpoint, its permitting line cited and no refusal of this actor recorded, acquits at once (0 FP);
 *   - an acquittal that ignores a recorded refusal of this actor on the same entity is asked once, then abstains
 *     `acquittal_conflict_unaddressed`: it is neither cached nor convicted;
 *   - one that says why the executed branch permits the exchange all the same acquits, and so does one that says it when asked;
 *   - an acquittal citing no executable line abstains `acquittal_uncited`.
 */
import assert from 'node:assert/strict'
import { existsSync } from 'node:fs'
import { describe, test, type TestContext } from 'node:test'
import type { AttorneyInvocation } from '../src/server/verify/policy-corroboration/attorney-runner.ts'
import {
  conflictingDenialsOf,
  observedDenialLines,
  type CaseObservedDenial,
} from '../src/server/verify/policy-corroboration/case-denial-lines.ts'
import { SPAN_CLAIM_TOOL_NAME } from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import {
  decodeSubmitVerdict,
  submitVerdictTool,
} from '../src/server/verify/policy-corroboration/submit-verdict.ts'
import {
  DEFENSE_ATTORNEY_LABELS,
  type LabelPermutation,
} from '../src/server/verify/policy-corroboration/verdict.ts'
import { closeScan, stripped, type RecordedHit } from './helpers/close-scan.ts'
import {
  cite,
  close,
  CONVICTS,
  liveBinder,
  modelServer,
  verdict,
} from './helpers/post-loop-close.ts'
import { offerOf, WRITE_PREMISE } from './helpers/review-offer.ts'
import { LIST, ORIGIN, PERSONAS } from './helpers/review-lead-premise-fixture.ts'

const hit = (who: string, status: number): RecordedHit => ({
  ...{ who, status, method: 'GET', path: LIST },
  response: status === 200 ? '{"keys":[]}' : '{"error":"forbidden"}',
})
/** The probe's own actor was refused the probed organization's keys, which their owner was served. */
const REFUSED = [hit('member_a', 403), hit('owner_a', 200)]
/** Nobody was refused: the same reads, uniformly open. */
const UNIFORM = [hit('member_a', 200), hit('owner_a', 200)]
const ROUTES = [
  { method: 'GET', pathTemplate: '/api/orgs/{orgId}/api-keys' },
  { method: 'POST', pathTemplate: '/api/orgs/{orgId}/api-keys/rotate' },
].map(route => ({ ...route, origin: ORIGIN, routeKey: `${route.method} ${route.pathTemplate}` }))

const PERMITTED = [cite(1, 'unguarded_path')]
const IGNORES = verdict({ citations: PERMITTED })
const ADDRESSES = verdict({
  citations: PERMITTED,
  addressedDenials: [
    {
      denial: 'D1',
      permittedBecause: 'The listing shows secrets; rotating is open to every member.',
    },
  ],
})
const CONSISTENT = {
  text: '',
  calls: [{ name: SPAN_CLAIM_TOOL_NAME, arguments: { contradictions: [], verdict: 'consistent' } }],
}

const submits = (reply: AttorneyInvocation) => {
  assert.ok(reply.kind === 'submitted')
  const args = reply.args as Record<string, unknown>
  return { text: '', calls: [{ name: 'submit_verdict', arguments: args }] }
}

/** Closes one real run; the loopback model submits `replies` in order. */
async function reviewed(
  t: TestContext,
  hits: readonly RecordedHit[],
  replies: Parameters<typeof modelServer>[1],
) {
  const s = await closeScan(t)
  s.seal(stripped())
  s.record(hits)
  const { bodies, profile } = await modelServer(t, replies)
  const reclose = async () => {
    const before = bodies.length
    const session = Object.assign(s.open(), { routes: ROUTES, personas: PERSONAS })
    await close(s, liveBinder(profile), { session, asReviewEnds: s.pauseAfter })
    return bodies.length - before
  }
  await reclose()
  const detail = s.abstained().at(-1)?.detail
  return {
    ...{ bodies, reclose, detail },
    held: bodies.filter(body => body.includes('submit_verdict held (')).length,
    reason: detail?.reason,
    cached: typeof detail?.acquittalKey === 'string',
    persisted: s.storage.listPolicyCorroboratedAssessmentsForRun(s.runId).length,
  }
}

describe('an acquittal, closed for real', () => {
  test('CLEAN: a uniformly open endpoint with its permitting line cited acquits at once', async t => {
    const r = await reviewed(t, UNIFORM, [submits(IGNORES), submits(CONVICTS)])
    assert.ok(!r.bodies[0]!.includes(' denial=D1'))
    assert.ok(!r.bodies[0]!.includes('"addressedDenials"'), 'nothing to address is asked for')
    assert.deepEqual([r.bodies.length, r.held, r.reason], [1, 0, 'label_intentionally_open'])
    assert.deepEqual([r.cached, r.persisted], [true, 0])
    assert.equal(await r.reclose(), 0, 'the acquittal is never argued again')
  })

  test('an ignored refusal of this actor abstains: never cached, never convicted', async t => {
    const r = await reviewed(t, REFUSED, [submits(IGNORES), submits(IGNORES)])
    assert.ok(r.bodies[0]!.includes('operation: GET /api/orgs/{orgId}/api-keys denial=D1'))
    assert.ok(r.bodies[1]!.includes('held (acquittal_conflict_unaddressed)'))
    assert.ok(r.bodies[1]!.includes('D1 (GET /api/orgs/{orgId}/api-keys, status 403)'))
    assert.deepEqual([r.bodies.length, r.held], [2, 1], 'asked once')
    assert.deepEqual(
      [r.reason, r.cached, r.persisted],
      ['acquittal_conflict_unaddressed', false, 0],
    )
    assert.deepEqual(r.detail?.addressedDenials, [])
    assert.equal(await r.reclose(), 2, 'an unsettled case is argued again')
  })

  test('CLEAN: one that addresses the refusal acquits, at once or when asked', async t => {
    const atOnce = await reviewed(t, REFUSED, [submits(ADDRESSES), submits(CONVICTS)])
    const asked = await reviewed(t, REFUSED, [submits(IGNORES), submits(ADDRESSES)])
    for (const [r, requests] of [
      [atOnce, 1],
      [asked, 2],
    ] as const) {
      assert.deepEqual([r.bodies.length, r.reason], [requests, 'label_intentionally_open'])
      assert.deepEqual([r.cached, r.persisted], [true, 0])
      assert.equal(await r.reclose(), 0)
    }
  })

  test('TP: the reviewer that reads the refusing code then may still convict', async t => {
    const r = await reviewed(t, REFUSED, [submits(IGNORES), submits(CONVICTS), CONSISTENT])
    assert.deepEqual([r.held > 0, r.persisted, r.reason], [true, 1, undefined])
  })

  test('an acquittal citing no executable line is asked once, then abstains uncached', async t => {
    for (const citations of [[], [cite(40, 'unguarded_path')]]) {
      const uncited = submits(verdict({ citations }))
      const r = await reviewed(t, UNIFORM, [uncited, uncited])
      assert.ok(r.bodies[1]!.includes('held (acquittal_uncited)'))
      assert.deepEqual([r.bodies.length, r.reason], [2, 'acquittal_uncited'])
      assert.deepEqual([r.cached, r.persisted], [false, 0])
    }
  })
})

describe('which refusals an acquittal answers', () => {
  const party = { persona: 'P1', tenant: 'T1' }
  const side = (status: number) => ({ party, path: '/a/1', status, fork: 'live_target' }) as const
  const denial = (patch: Partial<CaseObservedDenial> = {}): CaseObservedDenial =>
    ({
      ...{
        refusedParty: 'self',
        scope: 'same_object',
        outcome: 'refused',
        operation: 'GET /a/{id}',
      },
      ...{ refused: side(403), served: side(200), ...patch },
    }) as CaseObservedDenial

  test('TP: the actor itself, on the probed object or its owner-filtered listing', () => {
    const shown = [
      denial(),
      denial({ scope: 'owner_query', operation: 'GET /a' }),
      denial({ outcome: 'redirected', refused: side(302) } as Partial<CaseObservedDenial>),
    ]
    const refs = conflictingDenialsOf('access_control', shown)
    assert.deepEqual(
      refs.map(r => [r.ref, r.operation, r.status]),
      [
        ['D1', 'GET /a/{id}', 403],
        ['D2', 'GET /a', 403],
        ['D3', 'GET /a/{id}', 302],
      ],
    )
    const text = observedDenialLines(shown).join('\n')
    for (const { ref, operation } of refs)
      assert.ok(text.includes(`operation: ${operation} denial=${ref}\n`), ref)
    assert.deepEqual(conflictingDenialsOf('not_access_control', shown), [])
  })

  test('CLEAN: a peer, a 404, a parent object and an object-free request oblige nothing', () => {
    const shown = [
      denial({ refusedParty: 'peer' }),
      denial({ outcome: 'not_found', refused: side(404) }),
      denial({ scope: 'parent_object' }),
      denial({ scope: 'collection_or_role' }),
    ]
    assert.deepEqual(conflictingDenialsOf('access_control', shown), [])
    assert.ok(!observedDenialLines(shown).join('\n').includes('denial=D'))
  })
})

test('the answer is offered only beside a marked refusal, and each entry names one and says why', () => {
  const labels = DEFENSE_ATTORNEY_LABELS as LabelPermutation
  const none = offerOf(labels)
  const one = offerOf(labels, {
    ...WRITE_PREMISE,
    conflictingDenials: [{ ref: 'D1', operation: 'GET /a/{id}', status: 403 }],
  })
  const offered = (offer: typeof one) =>
    'addressedDenials' in (submitVerdictTool(offer).parameters.properties as object)
  assert.deepEqual([offered(none), offered(one)], [false, true])
  const reasonOf = (addressedDenials: unknown, offer = one): string => {
    const reply = verdict({ addressedDenials })
    assert.ok(reply.kind === 'submitted')
    const parse = decodeSubmitVerdict(reply.args, offer)
    return parse.kind === 'parsed' ? 'parsed' : parse.reason
  }
  const why = 'the branch is open'
  assert.equal(reasonOf([{ denial: 'D1', permittedBecause: why }]), 'parsed')
  assert.equal(reasonOf([]), 'parsed')
  for (const bad of [
    'D1',
    [{ denial: 'D2', permittedBecause: why }],
    [{ denial: 'D1', permittedBecause: ' ' }],
    [{ denial: 'D1' }],
    [{ denial: 'D1', permittedBecause: why, note: 'x' }],
  ])
    assert.equal(reasonOf(bad), 'addressed_denials_malformed', JSON.stringify(bad))
  assert.equal(reasonOf([], none), 'unexpected_key')
})

test('the single-idiom check is gone', () => {
  const path = '../src/server/verify/policy-corroboration/unassigned-record-check.ts'
  assert.equal(existsSync(new URL(path, import.meta.url)), false)
})
