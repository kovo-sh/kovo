/**
 * Rung-1 (<10s, $0, no Docker, no network, no model): a lead answers for the one question it asks and for the witnesses
 * it cites. Every close is real (`helpers/close-scan.ts`); only the attorney is scripted.
 *   1. a confirm supersedes and suppresses only leads of the question its class settles, live and after a resume;
 *   2. an acquittal is keyed on every witness of its lead;
 *   3. run pollution reaches a lead only through the reads its claim rests on.
 * Each true positive runs beside the clean twin it differs from by one fact.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { alternateWitnessRefsOf, WITNESS_REFS_EVIDENCE_KEY } from '../src/lead.ts'
import { selectWireLeads } from '../src/server/verify/leads/lead-admission.ts'
import { canonicalizeLeadOperationKey } from '../src/server/core/url/lead-operation-key.ts'
import type { StoredVerificationLead } from '../src/server/storage/repos/verification-leads.ts'
import { sealedAcquittalKeyOf } from '../src/server/verify/policy-corroboration/acquittal-cache.ts'
import { authorityFlipReader } from '../src/server/verify/policy-corroboration/authority-flips.ts'
import {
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

const read = (who: string | null, status: number, path: string): RecordedHit => ({
  ...{ who, status, method: 'GET', path },
  response: status < 300 ? '{"id":7,"title":"Quarterly plan"}' : '{"error":"forbidden"}',
})
const SECOND = '/api/docs/7'
const DOCS = 'GET /api/docs/:id'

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

describe('2. an acquittal covers the witnesses it was reached on', () => {
  const sealed = (kisSnapshotId: string) => ({
    ...{ kind: 'sealed', kisSnapshotId, admitClass: 'premise_gap' },
    ...{ rejectCode: 'missing_role_restriction_premise', missingFact: null },
  })
  const leadOf = (evidence: Record<string, unknown>) =>
    ({
      ...{ id: 'lead-1', origin: ORIGIN, operationKey: DOCS, vulnClass: 'bola' },
      ...{ kisSnapshotId: 'k1', admitClass: 'premise_gap' },
      rejectCode: 'missing_role_restriction_premise',
      ...{ exchangeIds: ['p1', 'd1'], evidence },
    }) as unknown as StoredVerificationLead
  const refs = (...all: unknown[]) => leadOf({ [WITNESS_REFS_EVIDENCE_KEY]: all })
  const keyOf = (lead: StoredVerificationLead) =>
    sealedAcquittalKeyOf('head', {
      lead,
      question: reviewedQuestionOf('bola'),
      shownDenials: [],
      acquittalObligation: 'operation_grant',
      storedSink: 'none',
    })
  const own = sealed('k1')

  test('a new witness reopens the case; the same ones in any order do not', () => {
    const [b, c] = [sealed('k2'), sealed('k3')]
    assert.deepEqual(alternateWitnessRefsOf(refs(own, b, c)), [b, c])
    assert.notEqual(keyOf(refs(own)), keyOf(refs(own, b)))
    assert.equal(keyOf(refs(own, b, c)), keyOf(refs(own, c, b)))
    assert.equal(keyOf(refs(own)), keyOf(leadOf({})), 'a row naming no alternate keeps its key')
  })

  test('malformed witnesses never share the key of a lead that has none', () => {
    assert.notEqual(keyOf(refs(own)), keyOf(refs(own, { kind: 'sealed' })))
  })
})

describe('3. pollution reaches the reads the claim rests on', () => {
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
    ...{ schemaVersion: 1, oracle: 'access_control', opId: null, outcome: 'rejected' },
    ...{
      reasonCode: 'missing_role_restriction_premise',
      failedStage: null,
      personas: [],
      canaries: [],
      policyPremise: null,
    },
    facts: [probe, peer, stranger, ...rankedAbove(peer, probe)],
    claims: {
      ...{ probe: 'p', anchor: null, anonControls: [], transcript: null },
      controls: ['peer', 'stranger'],
    },
    verdict: { confirmed: false, reasonCode: null, rejectedBy: null, reason: 'rejected' },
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
})
