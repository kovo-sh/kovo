/**
 * Run state pollution is scoped to what it can have touched, and a polluted sealed lead is read from source, not dropped:
 *   1. another principal's `GET` and an unrelated run-wide write are no grant before the probe;
 *   2. a `403` / `2xx` flip speaks for one persona on one resource family;
 *   3. a polluted live effect never settles Tier 2: it is a `source_only` case whose brief names the raw event.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { leadSnapshotSource } from '../src/server/orchestration/judged-lead-snapshots.ts'
import type { StoredVerificationLead } from '../src/server/storage/repos/verification-leads.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import { projectSourceCase } from '../src/server/verify/policy-corroboration/source-only-case.ts'
import {
  authorityFlipsOf,
  flipReaching,
  PERSONA_AUTHORITY_CHANGED,
  SEALED_GRANT_BEFORE_PROBE,
  statePollutionOf,
  type AuthorityRow,
} from '../src/server/verify/policy-corroboration/state-pollution.ts'
import { thinWireEffectOf } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import {
  selectUnifiedReviewCandidates,
  type ReviewIntake,
} from '../src/server/verify/policy-corroboration/unified-intake.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { NO_SOURCE_FACTS, WIRE_ONLY } from './helpers/review-offer.ts'

const ORIGIN = 'http://app-a.test'
const DOC = '/api/docs/7'
const SECRETS = [{ value: 'zq81-secret', placeholder: '[token]' }]

function fact(
  exchangeId: string,
  who: string,
  method: string,
  path: string,
  status: number,
  body?: unknown,
  extra: Partial<KisFact> = {},
): KisFact {
  return {
    exchangeId,
    seq: null,
    origin: ORIGIN,
    method,
    path,
    requestHeaders: {},
    status,
    actorPersona: who,
    actorTenant: null,
    ...(body === undefined ? {} : { responseBody: JSON.stringify(body), responseJson: body }),
    ...extra,
  }
}

const RANK = { actorTenant: 'team-a', actorRole: 'member' } as const
const PROBE = fact('p', 'member_a', 'GET', DOC, 200, { id: 7, title: 'Plan' }, RANK)
/** The witness that the probe's data is not simply its own: an equal-rank peer was refused the same record. */
const PEER_REFUSED = fact('peer', 'member_c', 'GET', DOC, 403, undefined, RANK)

/** A rejected round whose probe disclosed a record; `runWide` exchanges came from the rest of the run. */
function capsule(
  runWide: readonly KisFact[] = [],
  facts: readonly KisFact[] = [PROBE, PEER_REFUSED],
): KernelInputSnapshotV1 {
  return {
    schemaVersion: 1,
    oracle: 'intra_tenant_rbac',
    opId: null,
    outcome: 'rejected',
    reasonCode: 'missing_role_restriction_premise',
    failedStage: null,
    facts: [...facts, ...runWide],
    personas: [],
    claims: {
      probe: 'p',
      anonControls: [],
      controls: [],
      transcript: facts.map(f => f.exchangeId),
      priorRunGrants: runWide.map(f => f.exchangeId),
    },
    canaries: [],
    policyPremise: null,
    verdict: { confirmed: false, reasonCode: 'r', rejectedBy: 'r', reason: 'rejected' },
  }
}

const settle = (s: KernelInputSnapshotV1): string => {
  const settled = thinWireEffectOf(s, WIRE_ONLY)
  return settled.kind === 'refused' ? settled.reason : settled.kind
}

const share = (path: string, body: object): KisFact =>
  fact('g', 'owner_a', 'POST', path, 201, { id: 's-1' }, { requestBody: body })

describe('1. a grant before the probe', () => {
  test('unrelated explore writes and read-only requests taint nothing', () => {
    const unrelated: readonly KisFact[] = [
      share('/api/teams/3/shares', { to: 'viewer_b' }),
      fact('g', 'owner_a', 'POST', '/api/notes', 201, { id: 9 }, { requestBody: { title: 't' } }),
      fact('g', 'owner_a', 'GET', '/api/notes/9', 200, { id: 9 }),
      fact('g', 'owner_a', 'GET', DOC, 200, { id: 7 }),
      // The same rows on a grant route, naming both the object and the actor: still only a read by someone else.
      fact('g', 'owner_a', 'GET', '/api/invitations/7', 200, { doc: 7, to: 'member_a' }),
    ]
    for (const f of unrelated) {
      const name = `${f.method} ${f.path}`
      assert.equal(statePollutionOf(capsule([f])), null, name)
      assert.equal(settle(capsule([f])), 'live_effect', name)
    }
  })

  test('a grant naming the object or the actor, or a link the actor itself redeemed, still taints', () => {
    for (const f of [
      share(`${DOC}/shares`, { to: 'viewer_b' }),
      share('/api/teams/3/shares', { to: 'member_a' }),
      fact('g', 'member_a', 'GET', '/api/invitations/zq81', 200, { doc: 7 }),
    ])
      assert.equal(
        statePollutionOf(capsule([f])),
        SEALED_GRANT_BEFORE_PROBE,
        `${f.method} ${f.path}`,
      )
  })
})

const row = (who: string, method: string, path: string, status: number): AuthorityRow => ({
  origin: ORIGIN,
  method,
  pathAndQuery: path,
  personaHandle: who,
  status,
})
const flipOn = (path: string, who = 'member_a'): readonly AuthorityRow[] => [
  row(who, 'GET', path, 403),
  row('owner_a', 'PATCH', '/api/users/3', 200),
  row(who, 'GET', path, 200),
]

describe('2. a persona authority flip', () => {
  const reaches = (path: string, read: KisFact): boolean =>
    flipReaching(authorityFlipsOf(flipOn(path)), [read]) !== undefined
  const read = (path: string, who = 'member_a', extra: Partial<KisFact> = {}): KisFact =>
    fact('r', who, 'GET', path, 200, { id: 1 }, extra)

  test('reaches the persona on the flipped resource family only', () => {
    for (const path of [DOC, '/api/docs/8', '/api/docs', `${DOC}/history`])
      assert.equal(reaches(DOC, read(path)), true, path)
    // Nested under what flipped (joining an organization opens its projects).
    assert.equal(reaches('/api/orgs/1', read('/api/orgs/1/projects/2')), true)
    // Two collections of one organization are two resources.
    assert.equal(reaches('/api/orgs/1/projects/2', read('/api/orgs/1/invoices/2')), false)
    for (const path of ['/api/billing/2', '/api/docsets/7'])
      assert.equal(reaches(DOC, read(path)), false, path)
    assert.equal(reaches(DOC, read(DOC, 'member_b')), false, 'another persona')
    assert.equal(reaches(DOC, read(DOC, 'member_a', { origin: 'http://b.test' })), false)
  })

  test('sibling sub-collections of one parent are distinct resources', () => {
    for (const [flipped, path] of [
      ['/api/orgs/1/projects', '/api/orgs/1/invoices'],
      ['/api/orgs/1/projects', '/api/orgs/1/invoices/2'],
      ['/api/orgs/1/projects/2', '/api/orgs/1/invoices'],
      ['/items/1/comments', '/items/1/members'],
    ] as const)
      assert.equal(reaches(flipped, read(path)), false, `${flipped} -> ${path}`)
  })

  test('the same sub-collection, its items and everything under a flipped parent stay reached', () => {
    for (const [flipped, path] of [
      ['/api/orgs/1/projects', '/api/orgs/1/projects'],
      ['/api/orgs/1/projects', '/api/orgs/1/projects/2'],
      ['/api/orgs/1/projects/2', '/api/orgs/1/projects'],
      ['/api/orgs/1/projects/2', '/api/orgs/1/projects/9'],
      ['/api/orgs/1/projects/2', '/api/orgs/1/projects/2/tasks'],
      ['/api/orgs/1', '/api/orgs/1/invoices'],
    ] as const)
      assert.equal(reaches(flipped, read(path)), true, `${flipped} -> ${path}`)
  })

  test('a root-ID route or the root itself never stands for the whole origin', () => {
    for (const [flipped, path, reached] of [
      ['/1/projects', '/1/invoices', false],
      ['/1/projects', '/', false],
      ['/', '/1/projects', false],
      ['/', '/billing', false],
      ['/', '/', true],
      ['/1', '/1/projects', true],
      ['/1/projects', '/1/projects/2', true],
    ] as const)
      assert.equal(reaches(flipped, read(path)), reached, `${flipped} -> ${path}`)
  })

  test('through the production snapshot source: only the reached lead carries the flip', () => {
    const judge = (
      rows: readonly AuthorityRow[],
      sealed: KernelInputSnapshotV1 = capsule(),
    ): KernelInputSnapshotV1 => {
      const lead = { kisSnapshotId: 'kis-1', admitClass: 'premise_gap', evidence: {} }
      const source = leadSnapshotSource({
        runId: 'run-1',
        leads: [lead],
        personas: new Map(),
        storage: {
          findingsRepo: { listRunBrokerOriginRows: () => rows },
          listKernelInputSnapshots: () => [{ id: 'kis-1', snapshotJson: JSON.stringify(sealed) }],
          createKisExchangeReader: () => ({ read: () => null, dispose: () => undefined }),
        },
      } as unknown as Parameters<typeof leadSnapshotSource>[0])
      const snapshot = source.snapshotOf(lead as unknown as StoredVerificationLead)
      source.dispose()
      assert.ok(snapshot)
      return snapshot
    }
    assert.equal(statePollutionOf(judge(flipOn(DOC))), PERSONA_AUTHORITY_CHANGED)
    assert.equal(statePollutionOf(judge(flipOn('/api/billing/2'))), null)
    assert.equal(statePollutionOf(judge(flipOn(DOC, 'member_b'))), null)
    // A lead on one sub-collection keeps its live effect when only a sibling flipped, and loses it when its own did.
    const invoices = '/api/orgs/1/invoices'
    const onInvoices = capsule(
      [],
      [
        { ...PROBE, path: invoices },
        { ...PEER_REFUSED, path: invoices },
      ],
    )
    const sibling = judge(flipOn('/api/orgs/1/projects'), onInvoices)
    assert.equal(statePollutionOf(sibling), null)
    assert.equal(settle(sibling), 'live_effect')
    const own = judge(flipOn(invoices), onInvoices)
    assert.equal(statePollutionOf(own), PERSONA_AUTHORITY_CHANGED)
    assert.notEqual(settle(own), 'live_effect')
    const [entry] = intakeOf([judge(flipOn(DOC))])
    const { unproved, brief } = sourceReviewOf(entry)
    const event = `GET ${DOC} answered one persona 403, then 200, across a served write`
    for (const text of [unproved, brief]) assert.ok(text.includes(event), text)
  })
})

function intakeOf(
  readable: readonly KernelInputSnapshotV1[],
  over: Partial<StoredVerificationLead> = {},
): readonly ReviewIntake[] {
  const lead = {
    id: 'lead-1',
    origin: ORIGIN,
    method: 'GET',
    pathTemplate: '/api/docs/{id}',
    operationKey: 'GET /api/docs/:id',
    vulnClass: 'intra_tenant_rbac',
    rejectCode: 'missing_role_restriction_premise',
    admitClass: 'premise_gap',
    kisSnapshotId: 'kis-1',
    ...over,
  } as StoredVerificationLead
  return selectUnifiedReviewCandidates(
    {
      leads: [lead],
      witnessesOf: () => ({
        readable: readable.map((snapshot, i) => ({
          kisSnapshotId: i === 0 ? lead.kisSnapshotId : `kis-${i + 1}`,
          snapshot,
        })),
        complete: true,
      }),
      observedDenialsOf: () => [],
      effects: WIRE_ONLY,
      secrets: SECRETS,
      personaLabelOf: () => null,
      source: { ...NO_SOURCE_FACTS, approvedOrigins: [ORIGIN] },
    },
    hostDrawOf({ kind: 'seeded', seed: 1 }),
  )
}

function sourceReviewOf(entry: ReviewIntake | undefined): { unproved: string; brief: string } {
  assert.ok(entry?.kind === 'source_review', String(entry?.kind))
  assert.equal(entry.case.kind, 'source_only')
  const { caseFile } = projectSourceCase(entry.case, {
    secrets: SECRETS,
    draw: hostDrawOf({ kind: 'seeded', seed: 1 }),
    personaLabelOf: () => null,
  })
  return { unproved: entry.case.unproved, brief: caseFile }
}

describe('3. a polluted lead is demoted to source_only', () => {
  const polluted = capsule([share(`${DOC}/shares`, { to: 'viewer_b' })])
  const EVENT = `POST ${DOC}/shares -> 201`

  test('never Tier 2; the raw event is disclosed, the host code and handles are not', () => {
    assert.equal(intakeOf([capsule()])[0]?.kind, 'review', 'the clean twin argues its live effect')
    assert.equal(settle(polluted), 'intervening_state_pollution')
    // A cleaner attempt on the same operation never argues around the polluted one, whichever comes first.
    for (const readable of [[polluted], [capsule(), polluted], [polluted, capsule()]]) {
      const { unproved, brief } = sourceReviewOf(intakeOf(readable)[0])
      assert.ok(unproved.includes(EVENT) && unproved.includes(SEALED_GRANT_BEFORE_PROBE), unproved)
      assert.ok(brief.includes('HOST NOTE') && brief.includes(EVENT), brief)
      for (const hidden of [SEALED_GRANT_BEFORE_PROBE, 'missing_role', 'premise_gap', 'member_a'])
        assert.ok(!brief.includes(hidden), hidden)
    }
  })

  test('a kernel-cited grant is named, and a secret in its path is redacted', () => {
    const cited = capsule([share('/api/join/zq81-secret', { team: 3 })])
    const vetoed: KernelInputSnapshotV1 = {
      ...cited,
      reasonCode: 'intervening_share_or_grant',
      verdict: { ...cited.verdict, reason: 'share/grant g' },
    }
    const { unproved, brief } = sourceReviewOf(intakeOf([vetoed])[0])
    for (const text of [unproved, brief]) {
      assert.match(text, /POST \/api\/join\/.* -> 201/)
      assert.ok(!text.includes('zq81-secret'), text)
    }
  })

  test('every other host veto outranks the demotion', () => {
    const refusalOf = (s: KernelInputSnapshotV1, over: Partial<StoredVerificationLead> = {}) => {
      const [entry] = intakeOf([s], over)
      assert.ok(entry?.kind === 'refused', String(entry?.kind))
      return entry.refusal.reason
    }
    const grant = share(`${DOC}/shares`, { to: 'viewer_b' })
    const anonymous = { ...PROBE, exchangeId: 'anon', actorPersona: null, isAnonymous: true }
    assert.equal(refusalOf(capsule([grant], [PROBE, anonymous])), 'anonymous_public_object')
    assert.equal(refusalOf(capsule([grant], [{ ...PROBE, status: 403 }])), 'probe_not_served')
    // An explore read has no sealed capsule for a Tier 3 row to name: it stays an internal lead.
    const explore = { kisSnapshotId: null, admitClass: 'explore_unproved', rejectCode: null }
    assert.equal(refusalOf(polluted, explore), 'intervening_state_pollution')
  })
})
