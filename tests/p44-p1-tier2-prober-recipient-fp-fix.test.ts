/**
 * Tier 2 prober-recipient precision (rung 1, `$0`, unmocked): an owner that names the prober in the write creating the
 * object granted it that access. Every case goes through the real lead selector and unified intake: 0 admissions when
 * the anchor assigns a host-attested prober identifier, and an unchanged admission for any other value.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { storedLeadOf } from '../src/server/verify/leads/stored-lead-projection.ts'
import { selectWireLeads } from '../src/server/verify/leads/lead-admission.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import { thinWireEffectOf } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import { selectUnifiedReviewCandidates } from '../src/server/verify/policy-corroboration/unified-intake.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { NO_SOURCE_FACTS, WIRE_ONLY } from './helpers/review-offer.ts'
import { leadWitness, leadWitnessesOf } from './helpers/lead-witness.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'

const CANARY = 'cnry-owner-5be1c2'
const REJECT_CODE = 'victim_object_binding_missing'
const LOGIN = 'pat@app-a.test'
/** An id no count can equal: a match on it vetoes, so the admissions below are never vacuous. */
const OPAQUE = '7b0c2f4e-51aa-4c1e-9d3b-0a6f5e2c8d17'
const FORM = 'application/x-www-form-urlencoded'

const fact = (
  exchangeId: string,
  seq: number,
  actorPersona: string,
  method: string,
  path: string,
  json: unknown,
  extra: Partial<KisFact> = {},
): KisFact => ({
  exchangeId,
  seq,
  origin: 'http://app-a.test',
  method,
  path,
  requestHeaders: { 'content-type': 'application/json' },
  status: method === 'POST' ? 201 : 200,
  responseBody: JSON.stringify(json),
  responseJson: json,
  actorPersona,
  actorTenant: actorPersona === 'olive' ? 'tenant-a' : 'tenant-b',
  isAnonymous: false,
  ...extra,
})

interface Round {
  /** The body of the owner's create: a form string or a JSON value. */
  readonly sent: unknown
  readonly path?: string
  readonly identities?: readonly string[]
  readonly prober?: string
  readonly others?: readonly KisFact[]
  readonly oracle?: string
}

function roundOf(r: Round): KernelInputSnapshotV1 {
  const { sent, path = '/items', identities = [LOGIN], prober = 'pat', others = [] } = r
  const requestHeaders = { 'content-type': typeof sent === 'string' ? FORM : 'application/json' }
  const facts = [
    ...others,
    fact('anchor', 10, 'olive', 'POST', path, { id: 41 }, { requestBody: sent, requestHeaders }),
    fact('probe', 11, prober, 'GET', '/items/41', { id: 41, title: CANARY }),
  ]
  return {
    schemaVersion: 1,
    oracle: r.oracle ?? 'tenancy_canary',
    opId: null,
    outcome: 'rejected',
    reasonCode: REJECT_CODE,
    failedStage: null,
    facts,
    personas: [
      { handle: 'olive', tenantRef: 'tenant-a', role: null },
      { handle: prober, tenantRef: 'tenant-b', role: null },
    ],
    claims: {
      mode: 'read',
      probe: 'probe',
      anchor: 'anchor',
      anonControls: [],
      controls: [],
      transcript: facts.map(f => f.exchangeId),
    },
    canaries: [
      {
        value: CANARY,
        purpose: 'victim_seed',
        ownerPersona: 'olive',
        ownerTenant: 'tenant-a',
        mintedInExchangeId: null,
        mintedSeq: null,
      },
    ],
    policyPremise: null,
    verdict: {
      confirmed: false,
      reasonCode: REJECT_CODE,
      rejectedBy: REJECT_CODE,
      reason: 'rejected',
    },
    runGrantCustody: {
      wireAuthCustody: { kind: 'unattested', reason: 'no_persona_vault_binding_recorded' },
      proberIdentity:
        identities.length === 0
          ? { kind: 'unattested', persona: prober, reason: 'host_unattested' }
          : { kind: 'attested', persona: prober, identities },
    },
  } as KernelInputSnapshotV1
}

/** `live_effect`, or the refusal reason; the intake admits a Tier 2 review exactly for the former. */
function settle(round: Round): string {
  const snapshot = roundOf(round)
  const wire = thinWireEffectOf(snapshot, WIRE_ONLY)
  const { leads } = selectWireLeads({ rows: [{ id: 'kis', snapshot }], confirmed: [] })
  assert.equal(leads.length, 1, 'the lead itself is always open')
  const reviews = selectUnifiedReviewCandidates(
    {
      leads: leads.map(l => storedLeadOf('run', l)),
      witnessesOf: lead => leadWitnessesOf([leadWitness(lead, snapshot)]),
      settledChoices: new Map(),
      observedDenialsOf: () => [],
      authority: NO_RUN_AUTHORITY,
      effects: WIRE_ONLY,
      secrets: [],
      source: NO_SOURCE_FACTS,
    },
    hostDrawOf({ kind: 'seeded', seed: 3 }),
  ).filter(e => e.kind === 'review')
  assert.equal(reviews.length, wire.kind === 'live_effect' ? 1 : 0)
  return wire.kind === 'refused' ? wire.reason : wire.kind
}

const REFUSED = 'own_object_disclosed'
const ADMITTED = 'live_effect'
const me = (actor: string, json: unknown, path = '/me', extra: Partial<KisFact> = {}): KisFact =>
  fact(`${actor}-${path}`, actor === 'olive' ? 1 : 2, actor, 'GET', path, json, extra)
const PAT_ME = me('pat', { user: { id: 3, email: LOGIN, unread: 7 } })

describe('clean twins: the owner named the prober', () => {
  test('opaque user id, attested by the sealed identity or by the prober’s own self record', () => {
    const id = OPAQUE
    const others = [me('pat', { user: { id, email: LOGIN, unread: 7 } })]
    for (const sent of [
      `title=${CANARY}&to=${id}&subscribers=9`,
      { to: id },
      { audience: [9, id] },
    ]) {
      assert.equal(settle({ sent, identities: [id] }), REFUSED)
      assert.equal(settle({ sent, others }), REFUSED)
    }
  })

  test('email, login, handle and tenant ref', () => {
    assert.equal(settle({ sent: `to=${encodeURIComponent(LOGIN)}&subscribers=9` }), REFUSED)
    assert.equal(settle({ sent: { to: LOGIN.toUpperCase() } }), REFUSED)
    assert.equal(settle({ sent: { to: 'pat-login' }, identities: ['pat-login'] }), REFUSED)
    assert.equal(settle({ sent: { to: 'pat' }, identities: [] }), REFUSED)
    assert.equal(settle({ sent: { shared_with: 'tenant-b' }, identities: [] }), REFUSED)
    // The mailbox of a self record found by its attested login.
    const others = [me('pat', { id: 3, login: 'pat-login', mail: 'p.lee@app-a.test' })]
    const sent = { to: 'p.lee@app-a.test' }
    assert.equal(settle({ sent, identities: ['pat-login'], others }), REFUSED)
  })

  test('a GraphQL variable is an assignment too', () => {
    const query = 'mutation Add($to: ID!) { addItem(to: $to) { id } }'
    const sent = { query, variables: { to: 'pat-login' } }
    assert.equal(settle({ sent, path: '/graphql', identities: ['pat-login'] }), REFUSED)
  })
})

describe('vulnerable twins: the owner named somebody else, or nobody', () => {
  test('a purely numeric id settles nothing by value alone: the reviewer reads the write', () => {
    for (const sent of [`title=${CANARY}&to=3&subscribers=9`, { to: 3 }, { audience: [9, '3'] }]) {
      assert.equal(settle({ sent, identities: ['3'] }), ADMITTED)
      assert.equal(settle({ sent, others: [PAT_ME] }), ADMITTED)
    }
  })

  test('the owner, a third party, and a value that only contains the identifier', () => {
    const others = [me('olive', { user: { id: 1, name: 'olive' } }), PAT_ME]
    for (const to of [1, 9, 33, 'olive', 'tenant-a', `x${LOGIN}`, true])
      assert.equal(settle({ sent: { to }, others }), ADMITTED, String(to))
  })

  test('a value that is no attested prober id', () => {
    const sent = { title: 'plan', ref: OPAQUE }
    assert.equal(settle({ sent }), ADMITTED, 'never seen')
    const seen: readonly KisFact[] = [
      me('pat', { id: 8, email: LOGIN, cursor: OPAQUE }),
      me('pat', [{ id: OPAQUE, author: LOGIN }], '/feed'),
      me('pat', { id: OPAQUE, author: LOGIN }, '/posts/3'),
      me('pat', { id: OPAQUE, plan: 'free' }, '/plan'),
      me('olive', { id: OPAQUE, email: LOGIN }, '/members'),
      me('pat', { id: OPAQUE, email: LOGIN }, '/whoami', { status: 403 }),
    ]
    for (const f of seen) assert.equal(settle({ sent, others: [f] }), ADMITTED, f.path)
  })

  test('a record both principals are served names neither of them', () => {
    const contact = { id: OPAQUE, email: LOGIN }
    const others = [me('olive', contact, '/site'), me('pat', contact, '/site')]
    assert.equal(settle({ sent: { ref: OPAQUE }, others }), ADMITTED)
  })

  test('a role that spells the prober’s handle, and a path segment that equals its id', () => {
    const member = { prober: 'member', identities: [] }
    assert.equal(settle({ ...member, sent: { role: 'member' } }), ADMITTED)
    assert.equal(
      settle({ sent: {}, path: `/projects/${OPAQUE}/items`, identities: [OPAQUE] }),
      ADMITTED,
    )
  })

  test('an identity attested for another persona is not the prober’s', () => {
    const snapshot = roundOf({ sent: { to: OPAQUE }, identities: [OPAQUE] })
    const plane = snapshot.runGrantCustody!
    const proberIdentity = { kind: 'attested', persona: 'quinn', identities: [OPAQUE] } as const
    const foreign = { ...snapshot, runGrantCustody: { ...plane, proberIdentity } }
    assert.equal(thinWireEffectOf(foreign, WIRE_ONLY).kind, ADMITTED)
  })

  test('a non-authz claim never rests on who may read the object', () => {
    const gap = { ...roundOf({ sent: { to: OPAQUE }, identities: [OPAQUE] }), custody: 'host_gap' }
    const claim = { ...gap, oracle: 'browser_exec' } as KernelInputSnapshotV1
    // Not refused as the actor's own object; its bare body alone is argued from source, never as Tier 2.
    assert.equal(thinWireEffectOf(claim, WIRE_ONLY).kind, 'source_only')
  })
})
