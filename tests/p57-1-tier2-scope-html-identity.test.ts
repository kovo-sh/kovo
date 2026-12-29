/**
 * Rung-1 (<5s, $0, no network): what a Tier 2 reviewer is told and shown, and what an excluded lead keeps.
 *   1. the one access-control standard puts a data scope inside one schema on equal footing with schema tenancy;
 *   2. a server-rendered page can show who the actor is, a page everyone gets and a JSON listing cannot;
 *   3. a lead excluded for state pollution keeps the code and the raw events behind it, up to the run timeline.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { StoredVerificationLead } from '../src/server/storage/repos/verification-leads.ts'
import { actorIdentityReadsOf } from '../src/server/verify/policy-corroboration/actor-identity-reads.ts'
import {
  reviewEndOf,
  type LeadJudgedOutcome,
} from '../src/server/verify/policy-corroboration/attorney-outcomes.ts'
import { defenseAttorneySystemPromptOf } from '../src/server/verify/policy-corroboration/case-file.ts'
import type { StateUniverse } from '../src/server/verify/policy-corroboration/fork-universe-scope.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import { reviewPlanOf } from '../src/server/verify/policy-corroboration/review-plan.ts'
import {
  NO_RUN_AUTHORITY,
  PERSONA_AUTHORITY_CHANGED,
  SEALED_GRANT_BEFORE_PROBE,
  type RunAuthority,
} from '../src/server/verify/policy-corroboration/state-pollution.ts'
import {
  exclusionDetailOf,
  selectUnifiedReviewCandidates,
} from '../src/server/verify/policy-corroboration/unified-intake.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { ACQUITS, closeScan, stripped } from './helpers/close-scan.ts'
import { leadWitness, leadWitnessesOf } from './helpers/lead-witness.ts'
import { NO_SOURCE_FACTS, WIRE_ONLY } from './helpers/review-offer.ts'
import { rankedAbove } from './helpers/wire-dominance.ts'

const ORIGIN = 'https://app-a.test'
const ACTOR = 'principal_b'
const OWNER = 'principal_a'
const PEER = 'principal_c'
const DOC = '/api/docs/7'
const LIVE: StateUniverse = { kind: 'canonical' }
const [A, B] = ['fork-a', 'fork-b'].map((forkId): StateUniverse => ({ kind: 'fork', forkId })) as [
  StateUniverse,
  StateUniverse,
]

const fact = (
  exchangeId: string,
  who: string,
  method: string,
  path: string,
  status: number,
  over: Partial<KisFact> = {},
): KisFact => ({
  ...{ exchangeId, seq: null, origin: ORIGIN, method, path, status, stateUniverse: LIVE },
  ...{ actorPersona: who, actorTenant: 'team-a' },
  ...over,
})

/** The probe discloses a record a higher-ranked peer is refused: a live effect, before `extra`. */
const attempt = (extra: readonly KisFact[] = [], at: StateUniverse = LIVE) => {
  const responseBody = JSON.stringify({ id: 7, title: 'Plan' })
  const probe = fact('p', ACTOR, 'GET', DOC, 200, { responseBody, stateUniverse: at })
  const peer = fact('peer', PEER, 'GET', DOC, 403, { stateUniverse: at })
  const ranks = rankedAbove(peer, probe).map(f => ({ ...f, stateUniverse: at }))
  return {
    ...{ schemaVersion: 1, oracle: 'intra_tenant_rbac', opId: null, outcome: 'rejected' },
    ...{ reasonCode: 'missing_role_restriction_premise', failedStage: null },
    facts: [probe, peer, ...ranks, ...extra],
    personas: [],
    claims: {
      ...{ probe: 'p', anonControls: [], controls: [], transcript: ['p', 'peer'] },
      priorRunGrants: extra.map(f => f.exchangeId),
    },
    ...{ canaries: [], policyPremise: null },
    verdict: { confirmed: false, reasonCode: 'r', rejectedBy: 'r', reason: 'rejected' },
  } satisfies KernelInputSnapshotV1
}

describe('1. a data scope inside one schema is an authorization boundary', () => {
  const flat = (scope: 'access_control' | 'not_access_control'): string =>
    defenseAttorneySystemPromptOf(scope).replace(/\s+/g, ' ')

  test('the one access-control standard says so, beside the grants that still open an exchange', () => {
    const prompt = flat('access_control')
    for (const phrase of [
      "limits records to the actor's own organization, office, branch, department or team",
      'is an explicit authorization boundary, on equal footing with database-schema tenancy',
      'Serving this actor records outside a scope that (a) or (b) shows restricting its class is the violation',
      'neither "data-scope, not tenant", nor "the application\'s tenant is a database schema"',
      'unless an active runtime grant or the platform-global authority below covers this exchange',
      'Platform-global authority is the one exception',
      'A record-visibility / audience gate is an active runtime grant',
    ])
      assert.ok(prompt.includes(phrase), phrase)
  })

  test('CLEAN: a defect review, which asks nothing about who may call, is not told', () => {
    assert.ok(!flat('not_access_control').includes('data-scope'))
  })
})

describe('2. a server-rendered page can show who the actor is', () => {
  const page = (id: string, who: string, body: string, over: Partial<KisFact> = {}): KisFact =>
    fact(id, who, 'GET', '/account', 200, {
      ...{ responseBody: body, responseHeaders: { 'content-type': 'text/html' } },
      ...over,
    })
  const pageFor = (name: string): string => `<html><nav>Signed in as <b>${name}</b></nav></html>`
  const picked = (
    reads: readonly KisFact[],
    snapshot: KernelInputSnapshotV1 = attempt(),
  ): readonly string[] => {
    const probe = { ...snapshot.facts[0]!, actorPersona: ACTOR }
    return actorIdentityReadsOf(snapshot, probe, new Map(), reads).map(f => f.exchangeId)
  }

  test('TP: personas answered different pages for the same request', () => {
    const reads = [page('own', ACTOR, pageFor('Bo')), page('other', OWNER, pageFor('Al'))]
    assert.deepEqual(picked(reads), ['own'])
  })

  test('TP: a page no other persona read states an attested identity, whatever its case', () => {
    assert.deepEqual(picked([page('own', ACTOR, pageFor('Principal_B'))]), ['own'])
  })

  test('CLEAN: a page naming nobody, or the identity only inside a longer word', () => {
    for (const name of ['Bo', `${ACTOR}2`, `x-${ACTOR}`])
      assert.deepEqual(picked([page('own', ACTOR, pageFor(name))]), [], name)
  })

  test('CLEAN: an attested bare number in running text names nobody', () => {
    const base = attempt()
    const numbered = {
      ...base,
      claims: { ...base.claims, probeIdentifiers: ['41', 'bo@app-a.test'] },
    }
    assert.deepEqual(picked([page('own', ACTOR, '<p>41 open items</p>')], numbered), [])
    assert.deepEqual(picked([page('own', ACTOR, pageFor('bo@app-a.test'))], numbered), ['own'])
  })

  test('CLEAN: one page for everyone, even one that names the actor', () => {
    const shared = pageFor(ACTOR)
    assert.deepEqual(picked([page('own', ACTOR, shared), page('other', OWNER, shared)]), [])
  })

  test('CLEAN: a JSON listing or scalar, an empty body, binary bytes, an object read and a refusal', () => {
    const cases: readonly (readonly [string, (who: string) => string, Partial<KisFact>?])[] = [
      ['listing', who => JSON.stringify([{ login: who }])],
      ['scalar', who => JSON.stringify(who)],
      ['number', who => String(who.length + who.charCodeAt(who.length - 1))],
      ['empty', () => ' \n'],
      ['binary', who => who, { responseBinary: { bodyBase64: 'AAEC', truncated: false } }],
      ['query', pageFor, { query: { user: '41' } }],
      ['refusal', pageFor, { status: 403 }],
    ]
    for (const [name, bodyOf, over] of cases) {
      const own = page('own', ACTOR, bodyOf(ACTOR), over)
      assert.deepEqual(picked([own]), [], `${name}, alone`)
      assert.deepEqual(picked([own, page('other', OWNER, bodyOf(OWNER), over)]), [], name)
    }
  })

  test('the probe own universe is preferred, then the live target, then record order', () => {
    const on = (id: string, stateUniverse: StateUniverse) =>
      page(id, ACTOR, pageFor(ACTOR), { stateUniverse })
    const reads = [on('b', B), on('live', LIVE), on('a', A), on('a-later', A)]
    assert.deepEqual(picked(reads, attempt([], A)), ['a'])
    assert.deepEqual(picked(reads.slice(0, 2), attempt([], A)), ['live'])
    assert.deepEqual(picked(reads.slice(0, 1), attempt([], A)), ['b'])
  })

  test('a run closed for real shows the page to its reviewer, and a shared page never', async t => {
    const s = await closeScan(t)
    s.seal(stripped())
    const get = { status: 200, method: 'GET' }
    s.record(
      ['member_a', 'owner_a'].flatMap(who => [
        { ...get, who, path: '/account', response: pageFor(`${who}-shown`) },
        { ...get, who, path: '/about', response: pageFor('everyone') },
      ]),
    )
    const session = s.open()
    let caseFile = ''
    await s.close(session, 'complete', async brief => {
      caseFile = brief.caseFile
      return ACQUITS
    })
    assert.equal(session.graph.trace.get('policy.review.actor_identity_reads'), 1)
    assert.match(caseFile, /GET \/account status=200/)
    assert.ok(caseFile.includes('member_a-shown') && !caseFile.includes('owner_a-shown'))
    assert.ok(!caseFile.includes('/about'))
  })
})

describe('3. an excluded lead keeps what polluted it', () => {
  const LEAD = {
    ...{ id: 'lead-1', origin: ORIGIN, method: 'GET', pathTemplate: '/api/docs/{id}' },
    ...{ operationKey: 'GET /api/docs/:id', vulnClass: 'intra_tenant_rbac' },
    ...{ rejectCode: 'missing_role_restriction_premise', admitClass: 'premise_gap' },
    kisSnapshotId: 'kis-0',
  } as StoredVerificationLead
  const sharedOn = (at: StateUniverse, path = `${DOC}/shares`): KernelInputSnapshotV1 =>
    attempt(
      [fact('g', OWNER, 'POST', path, 201, { requestBody: { to: ACTOR }, stateUniverse: at })],
      at,
    )
  const SHARED = `POST ${DOC}/shares -> 201`

  /** The intake entry of one lead over `attempts`, and the row the run timeline records for it. */
  const decide = (
    attempts: readonly KernelInputSnapshotV1[],
    authority: RunAuthority = NO_RUN_AUTHORITY,
  ) => {
    const intake = selectUnifiedReviewCandidates(
      {
        leads: [LEAD],
        witnessesOf: lead =>
          leadWitnessesOf(attempts.map((s, i) => leadWitness(lead, s, `kis-${i}`))),
        settledChoices: new Map(),
        ...{ observedDenialsOf: () => [], authority, effects: WIRE_ONLY, secrets: [] },
        source: NO_SOURCE_FACTS,
      },
      hostDrawOf({ kind: 'seeded', seed: 1 }),
    )
    const [entry] = intake
    assert.ok(entry)
    const plan = () => reviewPlanOf({ leads: [LEAD], source: NO_SOURCE_FACTS }, intake, [])
    return { entry, decision: () => plan().leads[0]?.decision }
  }
  const pollutionOf = (...args: Parameters<typeof decide>) => {
    const { entry, decision } = decide(...args)
    assert.ok(entry.kind === 'excluded' && entry.reason === 'state_pollution', entry.kind)
    return { entry, pollution: entry.pollution, decision: decision() }
  }

  test('the code and the raw events reach the entry, the plan row and the settled outcome', () => {
    const { entry, pollution, decision } = pollutionOf([sharedOn(LIVE)])
    assert.deepEqual(pollution, [
      { code: SEALED_GRANT_BEFORE_PROBE, events: [SHARED], forkScope: ['live_target'] },
    ])
    const detail = `${SEALED_GRANT_BEFORE_PROBE}: ${SHARED} (live_target)`
    assert.deepEqual(decision, { kind: 'skipped', reason: 'state_pollution', detail })
    const outcome: LeadJudgedOutcome = {
      ...{ kind: 'source_excluded', reason: entry.reason, detail: exclusionDetailOf(entry) },
    }
    assert.deepEqual(reviewEndOf(outcome, new AbortController().signal), {
      kind: 'settled',
      result: { kind: 'skipped', reason: 'state_pollution', detail },
    })
  })

  test('a flip of the run keeps its own code and event', () => {
    const event = `GET ${DOC} answered one persona 403, then 200, across a served write`
    const flip = {
      ...{ persona: ACTOR, origin: ORIGIN, forkId: 'fork-a', path: DOC, event },
      ...{ target: { objectKey: null, document: null, calls: [] }, reach: 'exact_target' },
    } as unknown as Extract<ReturnType<RunAuthority['flips']>, { kind: 'flipped' }>['flip']
    const authority: RunAuthority = {
      ...NO_RUN_AUTHORITY,
      flips: () => ({ kind: 'flipped', flip }),
    }
    const { pollution } = pollutionOf([attempt()], authority)
    assert.deepEqual(pollution, [
      { code: PERSONA_AUTHORITY_CHANGED, events: [event], forkScope: [] },
    ])
  })

  test('every polluted witness is kept, and a repeated cause is told once', () => {
    const members = `${DOC}/members`
    const { pollution, decision } = pollutionOf([sharedOn(A), sharedOn(B, members), sharedOn(A)])
    assert.deepEqual(
      pollution.map(p => p.events),
      [[SHARED], [`POST ${members} -> 201`], [SHARED]],
    )
    assert.ok(decision?.kind === 'skipped')
    assert.equal(
      decision.detail,
      [SHARED, `POST ${members} -> 201`]
        .map(e => `${SEALED_GRANT_BEFORE_PROBE}: ${e} (same_fork)`)
        .join(' | '),
    )
  })

  test('fail closed: a clean witness the pollution may have reached stays excluded, an isolated one is argued', () => {
    assert.equal(pollutionOf([attempt(), sharedOn(LIVE)]).pollution.length, 1)
    assert.equal(pollutionOf([attempt([], A), sharedOn(A)]).pollution.length, 1)
    assert.equal(decide([sharedOn(A), attempt([], B)]).entry.kind, 'review')
  })

  test('CLEAN: an exclusion with nothing recorded behind it still has no detail', () => {
    const post = { id: 'post-1', area: 'docs', origin: null, route: null, routePath: null }
    const source = { ...NO_SOURCE_FACTS, boardLeads: [{ ...post, oracle: null, text: 'lead' }] }
    const intake = selectUnifiedReviewCandidates(
      {
        leads: [],
        witnessesOf: () => assert.fail('no stored lead'),
        settledChoices: new Map(),
        ...{ observedDenialsOf: () => [], authority: NO_RUN_AUTHORITY, effects: WIRE_ONLY },
        ...{ secrets: [], source },
      },
      hostDrawOf({ kind: 'seeded', seed: 1 }),
    )
    assert.deepEqual(reviewPlanOf({ leads: [], source }, intake, []).leads[0]?.decision, {
      ...{ kind: 'skipped', reason: 'unwitnessed_source_only', detail: null },
    })
  })
})
