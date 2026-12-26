/**
 * Rung-1 (<10s, $0, no Docker, no network, no model): a lead answers for the one question it asks and for the witnesses
 * it cites. Every close is real (`helpers/close-scan.ts`); only the attorney is scripted.
 *   1. a confirm supersedes and suppresses only leads of the question its class settles, live and after a resume;
 *   2. an attempt or finding of another contract never drops an explore lead, whose further witnesses all survive;
 *   3. an acquittal is keyed on every one of those witnesses;
 *   4. run pollution reaches an explore lead only through the reads its claim rests on.
 * Each true positive runs beside the clean twin it differs from by one fact.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { alternateWitnessRefsOf, WITNESS_REFS_EVIDENCE_KEY } from '../src/lead.ts'
import {
  selectUnprovedExploreLeads,
  type ExploreExchangeRow,
} from '../src/server/verify/leads/explore-lead-admission.ts'
import { selectWireLeads } from '../src/server/verify/leads/lead-admission.ts'
import { canonicalizeLeadOperationKey } from '../src/server/core/url/lead-operation-key.ts'
import type { StoredVerificationLead } from '../src/server/storage/repos/verification-leads.ts'
import { sealedAcquittalKeyOf } from '../src/server/verify/policy-corroboration/acquittal-cache.ts'
import {
  authorityFlipReader,
  NO_RUN_AUTHORITY,
  PERSONA_AUTHORITY_CHANGED,
  statePollutionOf,
} from '../src/server/verify/policy-corroboration/state-pollution.ts'
import { reviewedQuestionOf } from '../src/server/verify/policy-corroboration/verdict-facts-shared.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { closeScan, stripped, type RecordedHit } from './helpers/close-scan.ts'
import { committedFinding } from './helpers/committed-finding.ts'
import { ORIGIN, ROTATE } from './helpers/review-lead-premise-fixture.ts'
import { wireSummariesOf } from './helpers/run-wire-summaries.ts'
import { rankedAbove } from './helpers/wire-dominance.ts'
import type { ApprovedRunPersona } from './v4-tier-helpers.ts'

/** A committed finding of `vulnClass` on the operation the sealed role lead was rejected on. */
const findingOf = (vulnClass: string) =>
  committedFinding({ path: ROTATE, exchangeIds: ['elsewhere'], vulnClass })

describe('1. a confirm settles its own question on the operation', () => {
  for (const [name, vulnClass, isOpen] of [
    ['TP: an injection finding leaves the role lead open', 'sqli', true],
    ['CLEAN: a role finding supersedes it', 'bfla', false],
  ] as const) {
    test(`${name} (one session)`, async t => {
      const s = await closeScan(t)
      s.seal(stripped())
      const session = s.open()
      session.findingSink.confirm(findingOf(vulnClass))
      assert.equal((await s.close(session, 'complete')).argued.length, isOpen ? 1 : 0)
    })

    test(`${name} (stored lead, resumed run)`, async t => {
      const s = await closeScan(t)
      s.seal(stripped())
      await s.close(s.open(), 'budget_paused')
      const [stored] = s.leads()
      assert.ok(stored)
      const { findingId } = s.open().findingSink.confirm(findingOf(vulnClass))
      assert.equal(s.leads()[0]?.supersededByFindingId, isOpen ? null : findingId)
      const { argued } = await s.close(s.open(), 'complete')
      assert.deepEqual(argued, isOpen ? [stored.id] : [])
    })
  }
})

const persona = (handle: string, tenantRef: string, privilege: 'member' | 'admin') =>
  ({
    ...{ handle, roleLabel: privilege, privilege, tenantRef },
    ...{ authKind: 'bearer', secret: `synthetic-credential-of-${handle}` },
  }) as ApprovedRunPersona
const PERSONAS = [
  persona('member_a', 'tenant-a', 'member'),
  persona('admin', 'tenant-a', 'admin'),
  persona('outsider', 'tenant-b', 'member'),
]
const read = (who: string | null, status: number, path: string): RecordedHit => ({
  ...{ who, status, method: 'GET', path },
  response: status < 300 ? '{"id":7,"title":"Quarterly plan"}' : '{"error":"forbidden"}',
})
const AUDIT = '/api/admin/audit-log'
/** The wire ranks `admin` above `member_a`. */
const RANKED = [read('admin', 200, AUDIT), read('member_a', 403, AUDIT)]
const [FIRST, SECOND] = ['/api/docs/1', '/api/docs/7']
/** Tenant isolation at work: the refusal of a stranger restricts nobody of the reader's own tenant. */
const ISOLATED = [read('member_a', 200, FIRST), read('outsider', 403, FIRST)]
/** The reader is served what its superior is refused. */
const VIOLATED = [read('member_a', 200, SECOND), read('admin', 403, SECOND)]
const DOCS = 'GET /api/docs/:id'

const rowsOf = (hits: readonly RecordedHit[]): ExploreExchangeRow[] =>
  hits.map((h, i) => ({
    ...{ id: `x${i}`, origin: ORIGIN, finalOrigin: ORIGIN, method: h.method, status: h.status },
    ...{ pathAndQuery: h.path, personaHandle: h.who },
  }))
const exploreOf = (over: Partial<Parameters<typeof selectUnprovedExploreLeads>[0]> = {}) => {
  const rows = rowsOf([...RANKED, ...ISOLATED, ...VIOLATED])
  const { leads, drops } = selectUnprovedExploreLeads({
    ...{ rows, attempted: [], confirmed: [] },
    ...over,
  })
  return { docs: leads.find(l => l.operationKey === DOCS), drops }
}

describe('1b. a proof settles its own probe exchange for every oracle of its contract', () => {
  const role = stripped()
  /** The cross-tenant evaluation that confirmed the probe the role oracle rejected. */
  const tenancy = { ...role, oracle: 'tenancy_canary', outcome: 'confirmed' } as typeof role
  const reprobed = {
    ...role,
    facts: role.facts.map(f =>
      f.exchangeId === role.claims.probe ? { ...f, exchangeId: 'other-probe' } : f,
    ),
    claims: { ...role.claims, probe: 'other-probe' },
  }
  const at = { origin: ORIGIN, operationKey: canonicalizeLeadOperationKey(`POST ${ROTATE}`) }
  const probesOf = (rejected: typeof role, ...classes: string[]) => {
    const rows = [tenancy, rejected].map((snapshot, i) => ({ id: `kis-${i}`, snapshot }))
    const confirmed = classes.map(vulnClass => ({ ...at, vulnClass }))
    return selectWireLeads({ rows, confirmed }).leads.map(l => l.probeExchangeId)
  }

  test('CLEAN: the role reading of the proved exchange is no second lead', () => {
    assert.deepEqual(probesOf(role, 'bola'), [])
  })
  test('TP: a role lead on another exchange of the operation stays open', () => {
    assert.deepEqual(probesOf(reprobed, 'bola'), ['other-probe'])
  })
  test('TP: a confirmed round that no finding of its class committed settles nothing', () => {
    assert.deepEqual(probesOf(role), [role.claims.probe])
    assert.deepEqual(probesOf(role, 'sqli'), [role.claims.probe])
  })
})

describe('2. an explore lead keeps its question and all its witnesses', () => {
  test('only an access-control attempt or finding on the operation drops it', () => {
    const on = { origin: ORIGIN, operationKey: DOCS }
    const scoped = (vulnClass: string) => [{ ...on, vulnClass }]
    assert.ok(exploreOf({ attempted: [{ ...on, oracle: 'query_differential' }] }).docs)
    assert.ok(exploreOf({ confirmed: scoped('sqli') }).docs)
    for (const oracle of ['tenancy_canary', 'access_control', 'intra_tenant_rbac']) {
      const { docs, drops } = exploreOf({ attempted: [{ ...on, oracle }] })
      assert.equal(docs, undefined, oracle)
      assert.equal(drops.get('operation_prove_attempted'), 1, oracle)
    }
    for (const vulnClass of ['bola', 'bfla', 'auth_bypass'])
      assert.equal(exploreOf({ confirmed: scoped(vulnClass) }).docs, undefined, vulnClass)
  })

  test('each witness cites the refusals of its own object alone', () => {
    const { docs } = exploreOf()
    assert.deepEqual(docs?.witnesses, [{ kind: 'explore_served_2xx', exchangeIds: ['x2', 'x3'] }])
    assert.deepEqual(docs?.alternateWitnesses, [
      {
        ...{ kind: 'explore', probeExchangeId: 'x4' },
        denial: { kind: 'same_operation_peer', denialExchangeIds: ['x5'] },
      },
    ])
  })

  for (const [name, hits, live] of [
    ['TP: the second object is argued', [...ISOLATED, ...VIOLATED], true],
    ['CLEAN: its superior was never refused it', [...ISOLATED, VIOLATED[0]!], false],
    ['CLEAN: it is public', [...ISOLATED, ...VIOLATED, read(null, 200, SECOND)], false],
  ] as const)
    test(`a first witness proving nothing hides no other. ${name}`, async t => {
      const s = await closeScan(t, { personas: PERSONAS })
      s.record([...RANKED, ...hits])
      const { argued } = await s.close(s.open(), 'complete')
      const docs = s.leads().find(l => l.operationKey === DOCS)
      assert.ok(docs, 'the first object admits the lead either way')
      assert.deepEqual(argued, live ? [docs.id] : [])
    })
})

describe('3. an acquittal covers the witnesses it was reached on', () => {
  const explore = (probeExchangeId: string, ...denialExchangeIds: string[]) => ({
    ...{ kind: 'explore', probeExchangeId },
    denial: { kind: 'same_operation_peer', denialExchangeIds },
  })
  const leadOf = (evidence: Record<string, unknown>) =>
    ({
      ...{ id: 'lead-1', origin: ORIGIN, operationKey: DOCS, vulnClass: 'explore_unproved' },
      ...{ kisSnapshotId: null, admitClass: 'explore_unproved', rejectCode: null },
      ...{ exchangeIds: ['p1', 'd1'], evidence },
    }) as unknown as StoredVerificationLead
  const refs = (...all: unknown[]) => leadOf({ [WITNESS_REFS_EVIDENCE_KEY]: all })
  const keyOf = (lead: StoredVerificationLead) =>
    sealedAcquittalKeyOf('head', {
      lead,
      question: reviewedQuestionOf('explore_unproved'),
      shownDenials: [],
    })
  const own = explore('p1', 'd1')

  test('a new explore witness reopens the case; the same ones in any order do not', () => {
    const [b, c] = [explore('p2', 'd2'), explore('p3', 'd3')]
    assert.deepEqual(alternateWitnessRefsOf(refs(own, b, c)), [b, c])
    assert.notEqual(keyOf(refs(own)), keyOf(refs(own, b)))
    assert.equal(keyOf(refs(own, b, c)), keyOf(refs(own, c, b)))
    assert.equal(keyOf(refs(own)), keyOf(leadOf({})), 'a row naming no alternate keeps its key')
  })

  test('a witness recorded before its denial was tagged reads as a peer one', () => {
    const untagged = { kind: 'explore', probeExchangeId: 'p2', denialExchangeIds: ['d2'] }
    assert.deepEqual(alternateWitnessRefsOf(refs(own, untagged)), [explore('p2', 'd2')])
    assert.equal(keyOf(refs(own, untagged)), keyOf(refs(own, explore('p2', 'd2'))))
  })

  test('malformed witnesses never share the key of a lead that has none', () => {
    assert.notEqual(keyOf(refs(own)), keyOf(refs(own, { kind: 'explore' })))
  })
})

describe('4. pollution reaches the reads the claim rests on', () => {
  const fact = (exchangeId: string, who: string, tenant: string, path: string, status: number) =>
    ({
      ...{ exchangeId, seq: null, origin: ORIGIN, method: 'GET', path, status },
      ...{ requestHeaders: {}, actorPersona: who, actorTenant: tenant, actorRole: 'member' },
      ...(status === 200 ? { responseBody: '{"id":7}', responseJson: { id: 7 } } : {}),
    }) as KisFact
  const probe = fact('p', 'member_a', 'tenant-a', SECOND, 200)
  const peer = fact('peer', 'admin', 'tenant-a', SECOND, 403)
  const stranger = fact('stranger', 'outsider', 'tenant-b', SECOND, 403)
  const capsule = {
    ...{ schemaVersion: 1, oracle: 'explore_unproved', opId: null, outcome: 'rejected' },
    ...{ reasonCode: null, failedStage: null, personas: [], canaries: [], policyPremise: null },
    facts: [probe, peer, stranger, ...rankedAbove(peer, probe)],
    claims: {
      ...{ probe: 'p', anchor: null, anonControls: [], transcript: null },
      controls: ['peer', 'stranger'],
    },
    verdict: { confirmed: false, reasonCode: null, rejectedBy: null, reason: 'explore_unproved' },
  } as unknown as KernelInputSnapshotV1

  /** `who`'s own answer on the document flipped across a served write. */
  const flippedFor = (who: string) => ({
    ...NO_RUN_AUTHORITY,
    flips: authorityFlipReader(
      wireSummariesOf(
        [
          read(who, 200, SECOND),
          { ...read('owner_a', 200, '/api/users/3'), method: 'PATCH' },
          read(who, 403, SECOND),
        ].map(h => ({
          ...{ origin: ORIGIN, method: h.method, pathAndQuery: h.path, personaHandle: h.who },
          ...{ status: h.status, forkId: 'canonical' },
        })),
      ),
    ),
  })

  test('TP: a flip of a refusal the claim never credits taints nothing', () => {
    assert.equal(statePollutionOf(capsule, flippedFor('outsider')), null)
  })
  test('CLEAN: a flip of the reader or of the credited peer still does', () => {
    for (const who of ['member_a', 'admin'])
      assert.equal(statePollutionOf(capsule, flippedFor(who))?.code, PERSONA_AUTHORITY_CHANGED, who)
  })
  test('CLEAN: an attempt the kernel vetoed with no cited exchange taints every read', () => {
    const run = {
      ...flippedFor('outsider'),
      sealedTaints: [{ kind: 'run_wide', code: 'intervening_grant' } as const],
    }
    assert.equal(statePollutionOf(capsule, run)?.code, 'intervening_grant')
  })
})
