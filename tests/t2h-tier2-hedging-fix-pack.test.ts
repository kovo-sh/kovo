/**
 * Rung-1 (<10s, $0, loopback only): a reviewer that hedges. An `INSUFFICIENT_EVIDENCE` citing the unguarded path is
 * asked once, in its own conversation, which fact is missing; if the conversation still ends there, the case
 * gets one fresh conversation under the whole verification pipeline. No other end earns either. The access-control checklist
 * keeps every precision boundary. Whether the live model hedges less is a live property, not measured here.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import { TIER2_JUDGED_EVENT } from '../src/server/orchestration/run-session-judged.ts'
import { buildReviewPage } from '../src/server/observability/post-loop-review-page.ts'
import type { AttorneyInvocation } from '../src/server/verify/policy-corroboration/attorney-runner.ts'
import { defenseAttorneySystemPromptOf } from '../src/server/verify/policy-corroboration/case-file.ts'
import { MISSING_FACT_QUESTION } from '../src/server/verify/policy-corroboration/insufficient-evidence-followup.ts'
import { SPAN_CLAIM_TOOL_NAME } from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import { ADJUDICATION_FACT_SPECS } from '../src/server/verify/policy-corroboration/verdict-facts-shared.ts'
import { ACQUITS, closeScan, stripped } from './helpers/close-scan.ts'
import {
  cite,
  close,
  CONVICTS,
  liveBinder,
  modelServer,
  scripted,
  served,
  verdict,
  type Scan,
  type Session,
} from './helpers/post-loop-close.ts'

const flat = (text: string): string => text.replace(/\s+/g, ' ')
const BOTH = [cite(1, 'unguarded_path'), cite(2, 'restriction')]
const hedge = (patch: Record<string, unknown> = {}): AttorneyInvocation =>
  verdict({ label: 'INSUFFICIENT_EVIDENCE', citations: BOTH, ...patch })
const FACT = {
  kind: 'unrecorded',
  detail: 'No recorded exchange states the role of this actor.',
}
const NAMED = hedge({ missingFact: FACT })
const convicts = (violationCase: string): AttorneyInvocation => {
  assert.ok(CONVICTS.kind === 'submitted')
  return verdict({ ...(CONVICTS.args as object), violationCase })
}
const WRONG = convicts('The list handler has no role check.')
const RIGHT = convicts('The rotate handler has no role check.')

const submits = (invocation: AttorneyInvocation) => {
  assert.ok(invocation.kind === 'submitted')
  const args = invocation.args as Record<string, unknown>
  return { text: '', calls: [{ name: 'submit_verdict', arguments: args }] }
}
const report = (verdictOf: string, contradictions: readonly object[] = []) => ({
  ...{ text: '' },
  calls: [{ name: SPAN_CLAIM_TOOL_NAME, arguments: { contradictions, verdict: verdictOf } }],
})
const CONSISTENT = report('consistent')
const REFUTED = report('contradicted', [
  { claim: 'no role check', opposingQuote: 'req.user.role', line: 'src/keys.js:2' },
])
const UNESTABLISHED = report('not_established')
const UNREADABLE = report('maybe')

function endOf(s: Scan, session: Session) {
  const settled = s.storage.eventsAfter(s.runId, 0).find(e => e.kind === TIER2_JUDGED_EVENT.settled)
  assert.ok(settled !== undefined, 'the pass settled')
  const { trace } = session.graph
  return {
    detail: settled.detail,
    outcomes: settled.detail['outcomes'],
    clarified: trace.get('policy.review.insufficient.clarified'),
    retried: trace.get('policy.review.insufficient.retried'),
    abstained: s.abstained()[0]?.detail,
    persisted: s.storage.listPolicyCorroboratedAssessmentsForRun(s.runId).length,
  }
}

/** One run closed for real over the provider transport; the loopback model answers its n-th request with `replies[n]`. */
async function reviewed(t: TestContext, replies: Parameters<typeof modelServer>[1]) {
  const s = await closeScan(t)
  s.seal(stripped())
  const { bodies, profile } = await modelServer(t, replies)
  const session = s.open()
  await close(s, liveBinder(profile), { session })
  const { events, last } = await served(s)
  const page = buildReviewPage(events, last.leads[0]!.reviewId!, String, null)
  assert.ok(page !== null)
  return { ...endOf(s, session), bodies, page }
}

/** The same with the attorney itself scripted: its n-th conversation ends as `ends[n]` says. */
async function argued(t: TestContext, ends: readonly (() => AttorneyInvocation)[]) {
  const s = await closeScan(t)
  s.seal(stripped())
  const session = s.open()
  let conversations = 0
  const argue = async (): Promise<AttorneyInvocation> => ends[conversations++]!()
  await close(s, scripted(argue), { session })
  return { ...endOf(s, session), conversations }
}

const HELD = 'held (missing_fact)'
const INSUFFICIENT = { 'abstain.label_insufficient_evidence': 1 }

describe('1. a cited INSUFFICIENT_EVIDENCE is asked once which fact is missing', () => {
  test('TP: the reviewer that had every fact decides in the same conversation, and the check runs', async t => {
    const r = await reviewed(t, [submits(hedge()), submits(RIGHT), CONSISTENT])
    assert.deepEqual([r.outcomes, r.persisted, r.bodies.length], [{ judged: 1 }, 1, 3])
    assert.deepEqual([r.clarified, r.retried], [1, 0])
    assert.ok(!r.bodies[0]!.includes(HELD))
    assert.ok(r.bodies[1]!.includes(HELD) && r.bodies[1]!.includes('CLAIM UNDER REVIEW'))
  })

  test('the named fact reaches the abstain event', async t => {
    const r = await reviewed(t, [submits(hedge()), submits(NAMED)])
    assert.deepEqual(r.outcomes, INSUFFICIENT)
    assert.deepEqual(r.abstained?.['missingFact'], FACT)
    assert.equal(r.abstained?.['steelmanDefense'], 'The operation may be open to every member.')
    // Once per conversation: the second answer of each ended it.
    assert.deepEqual([r.bodies.length, r.clarified, r.retried], [4, 2, 1])
  })

  test('a missing fact that is no typed fact, or a blank one, is sent back; a null one names none', async t => {
    const replies = [
      hedge({ missingFact: 7 }),
      hedge({ missingFact: null }),
      hedge({ missingFact: { kind: 'unrecorded', detail: ' ' } }),
      hedge({ missingFact: null }),
    ]
    const r = await reviewed(t, [...replies.map(submits), submits(ACQUITS)])
    assert.ok(r.bodies[1]!.includes('missing_fact_malformed: number is no object'))
    assert.ok(r.bodies[3]!.includes('missing_fact_malformed: detail is blank'))
    assert.deepEqual([r.bodies.length, r.clarified, r.retried], [5, 1, 1])
    assert.deepEqual(r.outcomes, { 'abstain.label_intentionally_open': 1 })
    assert.equal(r.abstained?.['missingFact'], null)
  })

  test('the question is neutral: it names every label once and prefers none', () => {
    const text = flat(MISSING_FACT_QUESTION)
    for (const label of ['EXPLICIT_RESTRICTION_VIOLATED', 'INTENTIONALLY_OPEN_OR_UNSPECIFIED'])
      assert.equal(text.split(label).length, 2, label)
    for (const part of [
      'you submitted INSUFFICIENT_EVIDENCE and cited the path under review (role unguarded_path)',
      'name in missingFact the exact, concrete wire or source fact that is missing',
      'whichever that evidence supports',
      'No answer is preferred',
    ])
      assert.ok(text.includes(part), part)
  })
})

describe('2. a conversation that still ends there earns one fresh one', () => {
  test('TP: the retry shares nothing with the first conversation and its checked conviction is judged', async t => {
    const r = await reviewed(t, [submits(hedge()), submits(NAMED), submits(RIGHT), CONSISTENT])
    assert.deepEqual([r.outcomes, r.persisted, r.bodies.length], [{ judged: 1 }, 1, 4])
    assert.deepEqual([r.clarified, r.retried], [1, 1])
    const [first, , fresh] = r.bodies.map(body => JSON.parse(body) as Record<string, unknown>)
    assert.deepEqual(fresh!['input'], first!['input'], 'the same brief, and nothing else')
    assert.equal(new Set(r.page.turns.map(({ transcript }) => transcript.branch)).size, 2)
  })

  test('CLEAN: a retry whose conviction the check contradicts twice abstains, and nothing after counts', async t => {
    const r = await reviewed(t, [
      ...[submits(hedge()), submits(NAMED), submits(WRONG), REFUTED, submits(RIGHT), REFUTED],
      ...[submits(CONVICTS), CONSISTENT],
    ])
    assert.deepEqual([r.outcomes, r.persisted], [{ 'abstain.span_claim_mismatch': 1 }, 0])
    assert.deepEqual([r.bodies.length, r.retried], [6, 1])
  })

  test('CLEAN: two conversations are the most a case ever gets', async t => {
    const r = await argued(t, [() => hedge(), () => hedge(), () => CONVICTS])
    assert.deepEqual([r.conversations, r.retried, r.outcomes], [2, 1, INSUFFICIENT])
  })

  test('CLEAN: a retry that acquits settles the acquittal and its key', async t => {
    const r = await argued(t, [() => hedge(), () => ACQUITS])
    assert.deepEqual([r.conversations, r.outcomes], [2, { 'abstain.label_intentionally_open': 1 }])
    assert.equal(typeof r.abstained?.['acquittalKey'], 'string')
  })

  test('a retry without an answer leaves the first standing, and its host error is reported', async t => {
    const silent = await argued(t, [() => NAMED, () => ({ kind: 'no_verdict', detail: 'silent' })])
    assert.deepEqual([silent.outcomes, silent.abstained?.['missingFact']], [INSUFFICIENT, FACT])
    assert.deepEqual(silent.detail['hostFaults'], [])
    const faulted = await argued(t, [
      () => NAMED,
      () => {
        throw new Error('provider refused')
      },
    ])
    assert.deepEqual([faulted.outcomes, faulted.detail['faulted']], [INSUFFICIENT, 0])
    assert.match(JSON.stringify(faulted.detail['hostFaults']), /provider refused/)
  })

  test('CLEAN: a conviction with an unestablished claim withdrawn is asked and retried once, and abstains', async t => {
    const r = await reviewed(t, [
      ...[submits(WRONG), UNESTABLISHED, submits(hedge()), submits(NAMED)],
      ...[submits(hedge()), submits(NAMED), submits(CONVICTS), CONSISTENT],
    ])
    assert.deepEqual([r.outcomes, r.persisted], [INSUFFICIENT, 0])
    assert.deepEqual([r.bodies.length, r.clarified, r.retried], [6, 2, 1])
    assert.equal(typeof r.abstained?.['acquittalKey'] === 'string', false)
  })

  test('no retry opens once the run is aborted', async t => {
    const s = await closeScan(t)
    s.seal(stripped())
    const session = s.open()
    let conversations = 0
    const argue = async (_: unknown, signal: AbortSignal): Promise<AttorneyInvocation> => {
      conversations += 1
      if (!signal.aborted)
        await new Promise(resolve => signal.addEventListener('abort', resolve, { once: true }))
      return hedge()
    }
    await close(s, scripted(argue), { session, wallMs: 200 })
    assert.equal(conversations, 1)
    assert.equal(session.graph.trace.get('policy.review.insufficient.retried') ?? 0, 0)
  })
})

describe('3. no other end is asked or retried', () => {
  const cases = [
    ['an acquittal', [ACQUITS], 'label_intentionally_open'],
    ['an acquittal citing both sides', [verdict({ citations: BOTH })], 'label_intentionally_open'],
    ['no unguarded path cited', [hedge({ citations: [BOTH[1]] })], 'label_insufficient_evidence'],
    ['nothing cited', [hedge({ citations: [] })], 'label_insufficient_evidence'],
    [
      'an unguarded path cited on a line that does not exist',
      [hedge({ citations: [cite(40, 'unguarded_path'), BOTH[1]] })],
      'label_insufficient_evidence',
    ],
    ['an unusable check', [RIGHT, UNREADABLE, UNREADABLE, UNREADABLE], 'span_claim_decode_failed'],
    ['a conviction refuted twice', [WRONG, REFUTED, RIGHT, REFUTED], 'span_claim_mismatch'],
  ] as const
  for (const [name, script, reason] of cases)
    test(`CLEAN: ${name}`, async t => {
      const replies = script.map(reply => ('calls' in reply ? reply : submits(reply)))
      // A request past the script would convict.
      const r = await reviewed(t, [...replies, submits(CONVICTS), CONSISTENT])
      assert.deepEqual([r.outcomes, r.persisted], [{ [`abstain.${reason}`]: 1 }, 0])
      assert.deepEqual([r.bodies.length, r.clarified, r.retried], [replies.length, 0, 0])
      const acquitted = reason === 'label_intentionally_open'
      assert.equal(typeof r.abstained?.['acquittalKey'] === 'string', acquitted)
    })
})

describe('4. the access-control checklist keeps every precision boundary', () => {
  const prompt = flat(defenseAttorneySystemPromptOf())
  const BOUNDARIES: Readonly<Record<string, readonly string[]>> = {
    'rules (a), (b), (c)': [
      "(a) a restriction on this operation's call path that is bypassed or misapplied for this actor",
      '(b) an inconsistent guard omission: another read or query of the same entity',
      'A cross-scope write or delete beside such a scoped read is covered: the state change is enough, whatever the ' +
        'response body shows.',
      '(c) for a write only: another write of the same entity refuses this actor class',
    ],
    impact: [
      'Each of (a), (b) and (c) also requires impact on the branch this exchange actually executed',
      "Form values filled in from a scoped record of another user or department are that record's data",
    ],
    'data scope': ['on equal footing with database-schema tenancy'],
    grants: [
      'a verified capability/share token for this request, an isPublic/visibility check satisfied by this record, a ' +
        "matched collaborator/ACL/role grant for this actor, or self-scoping to the caller's own records",
      "it is NEVER a grant over another tenant's records",
    ],
    'platform-global authority': [
      'explicitly checks a platform-global / cross-tenant authority flag',
      'you submit checked_and_held',
    ],
    'no-group actor, unassigned record': [
      'having no group to filter by is a missing scope',
      'A record assigned to no group is a different case from an actor without one.',
      'any of them withholds the records of higher-ranked owners from this actor class',
      'The owner that counts is the one the record had before the exchange, never one a write itself set.',
    ],
    'acquittal evidence': [
      'Cite the executable production lines (the rule, or the handler itself) that permit the executed branch.',
      'state in addressedDenials why the executed branch still permits this exchange',
      'A refusal is no proof of a violation',
    ],
    'audience gate, create rule': [
      'A record-visibility / audience gate is an active runtime grant',
      'is restricted only by a create rule',
    ],
    'adjudication facts': Object.entries(ADJUDICATION_FACT_SPECS).flatMap(
      ([key, { asks, values }]) => [
        `Submit ${asks} as ${key}: `,
        ...Object.entries(values).map(([value, { means }]) => `${value} (${means})`),
      ],
    ),
  }
  for (const [name, rules] of Object.entries(BOUNDARIES))
    test(name, () => {
      for (const rule of rules) assert.ok(prompt.includes(rule), rule)
    })
})
