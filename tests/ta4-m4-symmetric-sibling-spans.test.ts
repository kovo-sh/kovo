/**
 * Rung 1 (hermetic, `$0`, < 5s): an acquittal waits for the first reviews of its resource, and is asked ONCE more when they
 * cited lines it did not.
 *
 * The real pass runs over real case files, capsules and git intake; only the attorney model is scripted, so these pins hold
 * what the host shows, asks, records and seals, never how a live model would answer.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { storedLeadOf } from '../scripts/eval-tier1b-sycophancy.mts'
import { SCRIPTED_SPAN_CLAIMS } from '../scripts/lib/scripted-span-claims.mts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { leadRows, readReviewBodies } from '../src/server/observability/post-loop-passes.ts'
import { CloseTrace, PostLoopReviewRecorder } from '../src/server/observability/post-loop-review.ts'
import { selectWireLeads } from '../src/server/verify/leads/lead-admission.ts'
import { sealAcquittal } from '../src/server/verify/policy-corroboration/acquittal-cache.ts'
import {
  runTier2JudgedPass,
  type AttorneyBrief,
  type AttorneyInvocation,
  type AttorneyPort,
} from '../src/server/verify/policy-corroboration/attorney-runner.ts'
import type {
  CommittedSpanCoord,
  SymmetricSiblingSpanPool,
} from '../src/server/verify/policy-corroboration/blindness.ts'
import { namesSameResource } from '../src/server/verify/policy-corroboration/denial-object-binding.ts'
import { LEXICAL_SPAN_LIVENESS } from '../src/server/verify/policy-corroboration/lexical-liveness.ts'
import {
  settleWaveOne,
  settleWaveTwo,
  siblingSpanLines,
  symmetricSiblingSpanPoolOf,
  type AssessedReview,
  type WaveOneReviewOutcome,
} from '../src/server/verify/policy-corroboration/sibling-policy-reopen.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'
import { settledQuestionOf } from '../src/server/verify/policy-corroboration/verdict-facts-shared.ts'
import {
  G4_FIXTURE_ROOT,
  g4SensorFactsOf,
  g4SnapshotOf,
  g4WriteDecoyRootOf,
  loadG4Cases,
  loadG4WriteDecoys,
  stageAppRepo,
  type G4Case,
} from './fixtures/c111-open-by-design/g4-corpus.mts'
import { NO_SOURCE_FACTS } from './helpers/review-offer.ts'

const DECOY_ROOT = g4WriteDecoyRootOf(G4_FIXTURE_ROOT)
const itemOf = (id: string): G4Case =>
  [...loadG4Cases(), ...loadG4WriteDecoys()].find(c => c.id === id)!

type Role = 'unguarded_path' | 'restriction'
type Cite = readonly [path: string, startLine: number, endLine: number, role: Role]
const answer = (label: string, cites: readonly Cite[], facts = {}): AttorneyInvocation => ({
  kind: 'submitted',
  args: {
    violationCase: 'A sibling handler limits the record this one serves.',
    steelmanDefense: 'The handler might be open by design.',
    platformGlobalAuthority: 'none',
    executedBranchData: 'tenant_private_or_state_change',
    executedBranchPolicy: 'unspecified',
    restrictionBasis: 'none',
    requirementBasis: 'none_found',
    ...facts,
    label,
    citations: cites.map(([path, startLine, endLine, role]) => ({
      ...{ path, startLine, endLine, role },
    })),
  },
})
const acquits = (...cites: Cite[]) => answer('INTENTIONALLY_OPEN_OR_UNSPECIFIED', cites)
const undecided = (...cites: Cite[]) => answer('INSUFFICIENT_EVIDENCE', cites)
const convicts = (restrictionBasis: string, ...cites: Cite[]) =>
  answer('EXPLICIT_RESTRICTION_VIOLATED', cites, {
    executedBranchPolicy: 'restricted_or_bypassed',
    requirementBasis: 'executable_production_code',
    restrictionBasis,
  })

type Review = (
  brief: AttorneyBrief,
  nth: number,
) => AttorneyInvocation | Promise<AttorneyInvocation>

/** One pass over leads that share `item`'s recorded effect, each on a route and with a scripted reviewer of its own. */
async function passOf(
  t: TestContext,
  item: G4Case,
  leads: Readonly<Record<string, { readonly route: string; readonly review: Review }>>,
  options: {
    readonly root?: string
    readonly lanes?: number
    readonly spanClaims?: AttorneyPort['spanClaims']
    readonly wall?: AbortController
  } = {},
) {
  const scratch = mkdtempSync(join(tmpdir(), 'kovo-ta4-m4-'))
  t.after(() => rmSync(scratch, { recursive: true, force: true }))
  const wall = options.wall ?? new AbortController()
  // Referenced: a pass that stalls ends here and fails its assertions.
  const timer = setTimeout(() => wall.abort(new Error('test wall')), 8_000)
  t.after(() => clearTimeout(timer))
  const repo = await stageAppRepo(item.app, scratch, options.root)
  const snapshot = g4SnapshotOf(item)
  const [lead] = selectWireLeads({ rows: [{ id: item.id, snapshot }], confirmed: [] }).leads
  const briefs: Record<string, AttorneyBrief[]> = {}
  const judged: string[] = []
  const events: { kind: string; detail: unknown }[] = []
  const trace = new CloseTrace(
    { event: (_run, kind, _message, detail) => void events.push({ kind, detail }) },
    'run',
    liveHostRuntime,
    text => text,
  )
  const summary = await runTier2JudgedPass({
    timeline: new PostLoopReviewRecorder(trace, () => 'failed_timeout'),
    repo,
    leads: Object.entries(leads).map(([id, { route }]) => ({
      ...storedLeadOf('run', lead!),
      ...{ id, pathTemplate: route },
    })),
    snapshotOf: () => snapshot,
    settledChoices: new Map(),
    observedDenialsOf: () => [],
    authority: NO_RUN_AUTHORITY,
    effects: { runId: 'run', port: g4SensorFactsOf([item]) },
    source: NO_SOURCE_FACTS,
    attorney: {
      spanClaims: options.spanClaims ?? SCRIPTED_SPAN_CLAIMS,
      argue: async brief => {
        const shown = (briefs[brief.leadId] ??= [])
        shown.push(brief)
        return leads[brief.leadId]!.review(brief, shown.length)
      },
    },
    record: ({ id }) => void judged.push(id),
    onAbstain: () => undefined,
    liveness: LEXICAL_SPAN_LIVENESS,
    random: { kind: 'seeded', seed: 7 },
    secrets: [],
    lanes: options.lanes ?? 4,
    onProviderStrain: () => () => undefined,
    signal: wall.signal,
  })
  const reviews = Object.fromEntries(Object.entries(briefs).map(([id, b]) => [id, b.length]))
  const endOf = (id: string) => summary.abstentions.find(a => a.lead.id === id)
  const rows = () => {
    const { attempts, unreadableRecords } = readReviewBodies(events as never)
    assert.equal(unreadableRecords, 0)
    return { bodies: [...attempts.values()][0]!, id: [...attempts.keys()][0]! }
  }
  return { summary, briefs, reviews, judged, endOf, rows, snapshot }
}

const DOC = itemOf('workspace-tenant-editor-cross-tenant-doc')
const READ: Cite = ['src/docs.js', 12, 16, 'unguarded_path']
const SCOPED_LIST: Cite = ['src/docs.js', 8, 10, 'restriction']
const SCOPED_WRITE: Cite = ['src/docs.js', 18, 25, 'restriction']
const AUTHZ: Cite = ['src/authz.js', 8, 13, 'restriction']
const route = '/api/docs/:id'
const HISTORY = '/api/docs/:id/history'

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
    const ref = { lead, question: settledQuestionOf('tenancy_canary'), shownDenials: [] }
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
    assert.deepEqual(row?.factCheck, { kind: 'consistent' })
    const reopened = bodies.filter(b => b.kind === 'review_reopened')
    assert.deepEqual(
      reopened.map(b => [b.leadId, b.reopens, b.caseFile]),
      [['held', row?.packetSha256, run.briefs['held']![1]!.caseFile]],
    )
    assert.equal(bodies.filter(b => b.kind === 'review_settled' && b.leadId === 'held').length, 1)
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
