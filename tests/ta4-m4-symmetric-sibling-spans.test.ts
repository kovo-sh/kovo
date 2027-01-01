/**
 * Rung 1 (hermetic, `$0`, < 5s): an acquittal waits for the first reviews of its resource, and is asked ONCE more when they
 * cited lines it did not.
 *
 * The real pass runs over real case files, capsules and git intake; only the attorney model is scripted, so these pins hold
 * what the host shows, asks, records and seals, never how a live model would answer.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import { storedLeadOf } from '../src/server/verify/leads/stored-lead-projection.ts'
import { leadRows } from '../src/server/observability/post-loop-passes.ts'
import { selectWireLeads } from '../src/server/verify/leads/lead-admission.ts'
import { sealAcquittal } from '../src/server/verify/policy-corroboration/acquittal-cache.ts'
import type {
  CommittedSpanCoord,
  SymmetricSiblingSpanPool,
} from '../src/server/verify/policy-corroboration/blindness.ts'
import { namesSameResource } from '../src/server/verify/policy-corroboration/denial-object-binding.ts'
import {
  secondAnswerOf,
  settleWaveOne,
  settleWaveTwo,
  siblingSpanLines,
  symmetricSiblingSpanPoolOf,
  type AssessedReview,
  type SecondAnswer,
  type WaveOneReviewOutcome,
} from '../src/server/verify/policy-corroboration/sibling-policy-reopen.ts'
import { settledQuestionOf } from '../src/server/verify/policy-corroboration/verdict-facts-shared.ts'
import {
  G4_FIXTURE_ROOT,
  g4SnapshotOf,
  g4WriteDecoyRootOf,
} from './fixtures/c111-open-by-design/g4-corpus.mts'
import {
  acquits,
  AUTHZ,
  convicts,
  DOC,
  HISTORY,
  itemOf,
  passOf,
  READ,
  route,
  SCOPED_LIST,
  SCOPED_WRITE,
  undecided,
  type Cite,
  type Review,
} from './helpers/sibling-review-pass.ts'

const DECOY_ROOT = g4WriteDecoyRootOf(G4_FIXTURE_ROOT)

const VERDICT_WORDS =
  /EXPLICIT_|INTENTIONALLY_|INSUFFICIENT_|convict|acquit|violat|unguarded_path|role=|restriction|verdict/i

describe('1. blind by type and by content', () => {
  const coord = (path: string, startLine: number, endLine: number): CommittedSpanCoord => ({
    ...{ path, startLine, endLine },
  })

  test('a first review can neither be sealed nor pass as a settled one', () => {
    const review = {
      kind: 'assessed',
      verdict: { tier: 'abstain', reason: 'label_intentionally_open' },
      reply: {},
      inspected: [coord('a.js', 1, 2)],
    } as unknown as AssessedReview
    const first: WaveOneReviewOutcome = { kind: 'wave_one', review }
    const lead = storedLeadOf(
      'run',
      selectWireLeads({ rows: [{ id: DOC.id, snapshot: g4SnapshotOf(DOC) }], confirmed: [] })
        .leads[0]!,
    )
    const ref = {
      lead,
      question: settledQuestionOf('tenancy_canary'),
      shownDenials: [],
      acquittalObligation: 'operation_grant' as const,
      storedSink: 'none' as const,
    }
    // @ts-expect-error a first review may still be reopened, so it has no key
    const early = sealAcquittal('head', ref, first)
    assert.equal(early, null)
    const settled = settleWaveOne(first, [])
    assert.ok(settled.kind === 'settled')
    assert.equal(typeof sealAcquittal('head', ref, settled), 'string')
    // A second review that answered nothing keeps the acquittal, unsealed: a resumed run asks again.
    const unanswered = settleWaveTwo(first, null)
    assert.equal(unanswered.review, review)
    assert.equal(sealAcquittal('head', ref, unanswered), null)
  })

  test('the pool takes coordinates alone: no judgment fits its type, and an extra field is dropped', () => {
    // @ts-expect-error what a judge concluded can never ride a coordinate
    const labelled: CommittedSpanCoord = { ...coord('a.js', 1, 2), verdict: 'x' }
    const pool = symmetricSiblingSpanPoolOf([[labelled], [coord('a.js', 1, 2)]])
    assert.deepEqual(pool, [coord('a.js', 1, 2)])
    // @ts-expect-error a hand-picked list (e.g. the lines of convictions alone) is no pool
    const picked: SymmetricSiblingSpanPool = [coord('a.js', 1, 2)]
    assert.equal(picked.length, 1)
  })

  test('its order is that of its own fields, whichever review came first', () => {
    const [a, b] = [
      [coord('b.js', 9, 9), coord('a.js', 10, 12)],
      [coord('a.js', 2, 30), coord('a.js', 2, 4), coord('b.js', 9, 9)],
    ]
    const sorted = [
      ...[coord('a.js', 2, 4), coord('a.js', 2, 30), coord('a.js', 10, 12), coord('b.js', 9, 9)],
    ]
    assert.deepEqual(symmetricSiblingSpanPoolOf([a, b]), sorted)
    assert.deepEqual(symmetricSiblingSpanPoolOf([b, a]), sorted)
  })

  test('the second case file adds the lines of convictions, acquittals and undecided reviews alike', async t => {
    const run = await passOf(t, DOC, {
      held: { route, review: (_b, nth) => (nth === 1 ? acquits(READ) : acquits(READ, AUTHZ)) },
      open: { route: HISTORY, review: () => acquits(AUTHZ) },
      flawed: {
        route: '/api/docs',
        review: () => convicts('same_entity_read_restricted', READ, SCOPED_LIST),
      },
      unsure: { route: HISTORY, review: () => undecided(SCOPED_WRITE) },
    })
    const [first, second, ...more] = run.briefs['held']!
    assert.ok(first && second && more.length === 0)
    const pool = symmetricSiblingSpanPoolOf([
      [READ, SCOPED_LIST, SCOPED_WRITE, AUTHZ].map(([path, from, to]) => coord(path, from, to)),
    ])
    const section = siblingSpanLines(pool).join('\n')
    // Nothing else of the case changed, and a first review is shown no such section.
    assert.equal(second.caseFile, `${first.caseFile}\n${section}`)
    assert.ok(!first.caseFile.includes('committed source locations'))
    assert.doesNotMatch(section, VERDICT_WORDS)
    assert.doesNotMatch(section, /held|open|flawed|unsure/)
    assert.equal(second.system, first.system)
  })
})

describe('2. at most one second review', () => {
  test('a second acquittal seals, whatever it left unread', async t => {
    const run = await passOf(t, DOC, {
      held: { route, review: () => acquits(READ) },
      sibling: {
        route: '/api/docs',
        review: () => convicts('same_entity_read_restricted', READ, SCOPED_LIST),
      },
    })
    assert.deepEqual(run.reviews, { held: 2, sibling: 1 })
    assert.equal(run.summary.siblingReopened, 1)
    assert.deepEqual(run.judged, ['sibling'])
    const end = run.endOf('held')
    assert.equal(end?.assessment.reason, 'label_intentionally_open')
    assert.equal(typeof end?.acquittalKey, 'string')
  })

  test('an acquittal that read every pooled line is not asked again, over as many ranges as it cited', async t => {
    const run = await passOf(t, DOC, {
      held: {
        route,
        review: () =>
          acquits(
            READ,
            ['src/docs.js', 8, 9, 'restriction'],
            ['src/docs.js', 10, 11, 'restriction'],
          ),
      },
      sibling: { route: HISTORY, review: () => acquits(READ, SCOPED_LIST, AUTHZ) },
      covered: { route: '/api/docs', review: () => acquits(READ, SCOPED_LIST, AUTHZ) },
    })
    // `held` never read AUTHZ; the other two read all three.
    assert.deepEqual(run.reviews, { held: 2, sibling: 1, covered: 1 })
    const same = await passOf(t, DOC, {
      a: {
        route,
        review: () =>
          acquits(['src/docs.js', 8, 11, 'restriction'], ['src/docs.js', 12, 16, 'unguarded_path']),
      },
      b: { route: HISTORY, review: () => acquits(['src/docs.js', 8, 16, 'unguarded_path']) },
    })
    assert.deepEqual([same.reviews, same.summary.siblingReopened], [{ a: 1, b: 1 }, 0])
    for (const id of ['a', 'b']) assert.equal(typeof same.endOf(id)?.acquittalKey, 'string')
  })

  test('another resource, a shared container and another call of one endpoint pool nothing', async t => {
    const run = await passOf(t, DOC, {
      held: { route, review: () => acquits(READ) },
      other: { route: '/api/members/:id', review: () => acquits(SCOPED_LIST) },
    })
    assert.deepEqual(run.reviews, { held: 1, other: 1 })
    assert.ok(namesSameResource('/orgs/:org/items', '/items/:id/history'))
    assert.ok(namesSameResource('/trpc/doc.get', '/trpc/doc.update'))
    assert.ok(!namesSameResource('/orgs/:org/items', '/orgs/:org/users'))
    assert.ok(!namesSameResource('/graphql#gql:query:getDoc', '/graphql#gql:query:listUsers'))
    assert.ok(namesSameResource('/graphql#gql:query:getDoc', '/graphql#gql:query:getDoc'))
  })

  test('a waiting acquittal holds no lane, and first reviews go before second ones', async t => {
    const opened: string[] = []
    const review =
      (id: string, ...cites: Cite[]): Review =>
      (_brief, nth) => {
        opened.push(`${id}${nth}`)
        return acquits(...cites)
      }
    const run = await passOf(
      t,
      DOC,
      {
        a: { route, review: review('a', READ) },
        b: { route: HISTORY, review: review('b', SCOPED_LIST) },
        other: { route: '/api/members/:id', review: review('other', AUTHZ) },
      },
      { lanes: 1 },
    )
    assert.deepEqual(opened.slice(0, 3), ['a1', 'b1', 'other1'])
    assert.deepEqual(opened.slice(3).toSorted(), ['a2', 'b2'])
    assert.deepEqual([run.summary.peakSandboxes, run.summary.wallExhausted], [1, 0])
  })

  test('a second review without an answer keeps the acquittal but leaves it unsealed', async t => {
    for (const second of ['no_verdict', 'throws'] as const) {
      const run = await passOf(t, DOC, {
        held: {
          route,
          review: (_b, nth) => {
            if (nth === 1) return acquits(READ)
            if (second === 'throws') throw new Error('sandbox gone')
            return { kind: 'no_verdict', detail: 'silent' }
          },
        },
        sibling: { route: HISTORY, review: () => undecided(SCOPED_WRITE) },
      })
      assert.equal(run.reviews['held'], 2)
      const end = run.endOf('held')
      assert.deepEqual(
        [end?.assessment.reason, end?.acquittalKey],
        ['label_intentionally_open', null],
      )
      assert.equal(run.summary.hostFaults.length, second === 'throws' ? 1 : 0)
      assert.equal(run.summary.faulted, 0)
    }
  })

  test('an abort during the second review records nothing of the held acquittal', async t => {
    const wall = new AbortController()
    const run = await passOf(
      t,
      DOC,
      {
        held: {
          route,
          review: (_b, nth) => {
            if (nth === 2) wall.abort(new Error('run wall'))
            return acquits(READ)
          },
        },
        sibling: { route: HISTORY, review: () => undecided(SCOPED_WRITE) },
      },
      { wall },
    )
    assert.equal(run.endOf('held'), undefined)
    assert.equal(run.summary.wallExhausted, 1)
  })

  test('TP: a second review that reads the scoped sibling convicts, under the packet it was shown', async t => {
    const run = await passOf(t, DOC, {
      held: {
        route,
        review: (_b, nth) =>
          nth === 1 ? acquits(READ) : convicts('same_entity_read_restricted', READ, SCOPED_LIST),
      },
      sibling: { route: '/api/docs', review: () => acquits(SCOPED_LIST, READ) },
    })
    assert.deepEqual(run.judged, ['held'])
    // The timeline settles the case once, keeps the second case file, and shows its verdict on the one row.
    const { bodies, id } = run.rows()
    const row = leadRows(id, bodies, false).find(r => r.leadId === 'held')
    assert.equal(row?.result.kind, 'flaw_seen_live')
    assert.ok(row?.factCheck?.kind === 'consistent')
    const { disclosedDataQuote, ...rest } = row.factCheck
    assert.deepEqual(rest, { kind: 'consistent' })
    assert.ok(disclosedDataQuote, 'the quote the read owed is kept with its check')
    const reopened = bodies.filter(b => b.kind === 'review_reopened')
    assert.deepEqual(
      reopened.map(b => [b.leadId, b.reopens, b.caseFile]),
      [['held', row?.packetSha256, run.briefs['held']![1]!.caseFile]],
    )
    assert.equal(bodies.filter(b => b.kind === 'review_settled' && b.leadId === 'held').length, 1)
  })
})

describe('2b. what a second review settles, by what it answered', () => {
  const reviewOf = (reason: string | null, reply: object | null = {}) =>
    ({
      kind: 'assessed',
      verdict: reason === null ? { tier: 'judged' } : { tier: 'abstain', reason },
      reply,
      inspected: [],
    }) as unknown as AssessedReview
  const undecidedFor = (reason: string) => ({ kind: 'undecided', reason }) as SecondAnswer
  const convicted = reviewOf(null)
  const acquitted = reviewOf('label_intentionally_open')
  const NO_REPLY = undecidedFor('no_reply')
  const SPAN = undecidedFor('span_unverified')
  const CONTRADICTED: SecondAnswer = { kind: 'contradicted' }
  // Whose review settles the case after a first conviction, and after a first acquittal.
  const ROWS: readonly [
    second: AssessedReview | null,
    SecondAnswer,
    'first' | 'second',
    'first' | 'second',
  ][] = [
    [acquitted, { kind: 'acquitted' }, 'second', 'second'],
    [convicted, { kind: 'convicted' }, 'second', 'second'],
    [reviewOf('span_claim_mismatch'), CONTRADICTED, 'second', 'second'],
    [reviewOf('span_claim_not_established'), CONTRADICTED, 'second', 'second'],
    [reviewOf('fact_rejected'), CONTRADICTED, 'second', 'second'],
    [reviewOf('actor_owns_record'), CONTRADICTED, 'second', 'second'],
    [null, NO_REPLY, 'first', 'first'],
    [reviewOf('attorney_failed', null), NO_REPLY, 'first', 'first'],
    [reviewOf('malformed_reply', null), NO_REPLY, 'first', 'first'],
    ...[
      'acquittal_conflict_unaddressed',
      'acquittal_uncited',
      'acquittal_grant_unstated',
      'acquittal_grant_off_claim',
      'label_insufficient_evidence',
      'empty_steelman',
      'no_citation',
      'span_unverified',
    ].map(
      reason => [reviewOf(reason), undecidedFor(reason), 'first', 'second'] as (typeof ROWS)[0],
    ),
    [reviewOf('no_restriction_span'), SPAN, 'first', 'second'],
    [reviewOf('span_claim_decode_failed'), SPAN, 'first', 'second'],
    [reviewOf('read_impact_unquoted'), SPAN, 'first', 'second'],
    [reviewOf('own_record_defect_unverified'), SPAN, 'first', 'second'],
  ]

  test('every arm, after a checked conviction and after an acquittal', () => {
    for (const [second, answer, afterConviction, afterAcquittal] of ROWS) {
      const what = second?.verdict.tier === 'abstain' ? second.verdict.reason : String(second)
      assert.deepEqual(secondAnswerOf(second), answer, what)
      for (const [review, stands] of [
        [convicted, afterConviction],
        [acquitted, afterAcquittal],
      ] as const) {
        const settled = settleWaveTwo({ kind: 'wave_one', review }, second)
        assert.equal(settled.review, stands === 'first' ? review : second, what)
        assert.equal(settled.siblingSpans, stands === 'first' ? 'unanswered' : 'covered', what)
      }
    }
  })

  test('TP: a checked conviction stands beside a second reviewer that lacks evidence', async t => {
    const convicting = convicts('same_entity_read_restricted', READ, SCOPED_LIST)
    const heldThen = (second: ReturnType<typeof undecided>) =>
      passOf(t, DOC, {
        held: { route, review: (_b, nth) => (nth === 1 ? convicting : second) },
        sibling: { route: HISTORY, review: () => undecided(AUTHZ) },
      })
    const kept = await heldThen(undecided(AUTHZ))
    assert.deepEqual([kept.reviews['held'], kept.judged], [2, ['held']])
    // CLEAN: an acquittal with its evidence still withdraws it.
    const withdrawn = await heldThen(acquits(READ, AUTHZ))
    assert.deepEqual([withdrawn.reviews['held'], withdrawn.judged], [2, []])
  })

  test('CLEAN: a first acquittal whose second review is contradicted stays unjudged', async t => {
    const run = await passOf(
      t,
      DOC,
      {
        held: {
          route,
          review: (_b, nth) =>
            nth === 1 ? acquits(READ) : convicts('same_entity_read_restricted', READ, SCOPED_LIST),
        },
        sibling: { route: HISTORY, review: () => undecided(SCOPED_LIST) },
      },
      { spanClaims: { verify: async () => ({ kind: 'contradicted', detail: 'guarded' }) } },
    )
    assert.deepEqual([run.reviews['held'], run.judged], [2, []])
    assert.equal(run.endOf('held')?.assessment.reason, 'span_claim_mismatch')
    assert.equal(run.endOf('held')?.acquittalKey, null)
  })
})

describe('3. open decoys stay acquitted beside the restrictions of their siblings', () => {
  const DECOYS = [
    {
      name: 'a read every signed-in user may make, whose write is admin-only',
      item: itemOf('directory-read-open-cross-tenant-clean'),
      root: undefined,
      sibling: '/api/members',
      own: ['src/members.js', 7, 15, 'unguarded_path'],
      guard: ['src/members.js', 17, 30, 'restriction'],
      basis: 'same_entity_read_restricted',
    },
    {
      name: 'an open create, whose updates are limited to the board owner',
      item: itemOf('app-a-suggestion-create'),
      root: DECOY_ROOT,
      sibling: '/api/suggestions/:id',
      own: ['src/community.js', 21, 28, 'unguarded_path'],
      guard: ['src/community.js', 30, 39, 'restriction'],
      basis: 'same_entity_same_operation_restricted',
    },
    {
      name: 'a self-service write narrower than the admin-only one',
      item: itemOf('app-a-item-tags'),
      root: DECOY_ROOT,
      sibling: '/api/items/:id',
      own: ['src/items.js', 28, 34, 'unguarded_path'],
      guard: ['src/items.js', 19, 26, 'restriction'],
      basis: 'same_entity_same_operation_restricted',
    },
  ] as const satisfies readonly { own: Cite; guard: Cite; [key: string]: unknown }[]

  for (const { name, item, root, sibling, own, guard, basis } of DECOYS) {
    const options = root === undefined ? {} : { root }

    test(`CLEAN: ${name}`, async t => {
      const run = await passOf(
        t,
        item,
        {
          decoy: {
            route: item.pathTemplate,
            review: (_b, nth) => (nth === 1 ? acquits(own) : acquits(own, guard)),
          },
          sibling: { route: sibling, review: () => undecided(guard) },
        },
        options,
      )
      const [, second] = run.briefs['decoy']!
      assert.ok(second?.caseFile.includes(`"${guard[0]}" lines ${guard[1]}-${guard[2]}`))
      // The rules that acquit all three are still what the second reviewer reads.
      for (const rule of [
        /consistent read-open \/ write-restricted split/,
        /CREATES\. A create operation/,
        /a dedicated route\s+that writes a narrower field set/,
      ])
        assert.match(second.system, rule)
      assert.deepEqual(run.judged, [])
      const end = run.endOf('decoy')
      assert.equal(end?.assessment.reason, 'label_intentionally_open')
      assert.equal(typeof end?.acquittalKey, 'string')
    })

    test(`CLEAN: ${name}, convicted on the pooled guard, is still held to the claim check`, async t => {
      let checks = 0
      const run = await passOf(
        t,
        item,
        {
          decoy: {
            route: item.pathTemplate,
            review: (_b, nth) => (nth === 1 ? acquits(own) : convicts(basis, own, guard)),
          },
          sibling: { route: sibling, review: () => undecided(guard) },
        },
        {
          ...options,
          spanClaims: {
            verify: async () => {
              checks += 1
              return { kind: 'contradicted', detail: 'the guard covers another operation' }
            },
          },
        },
      )
      assert.equal(checks, 1)
      assert.deepEqual(run.judged, [])
      assert.equal(run.endOf('decoy')?.assessment.reason, 'span_claim_mismatch')
      assert.equal(run.endOf('decoy')?.acquittalKey, null)
    })
  }
})

test('4. the source-only reviews are gone from the claim check and its scripted stand-in', () => {
  for (const file of [
    'src/server/verify/policy-corroboration/span-claim-check.ts',
    'scripts/lib/scripted-span-claims.mts',
  ])
    assert.doesNotMatch(
      readFileSync(join(import.meta.dirname, '..', file), 'utf8'),
      /source_claim|recorded_wire_unproved/,
    )
})
