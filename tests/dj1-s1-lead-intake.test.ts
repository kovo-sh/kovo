/**
 * DJ-1 S1 Rung-1 (<1s, `$0`, no network) pins for the broadened Tier 2 lead intake (zero kernel edits):
 *   TP   a live authenticated 2xx probe blocked by a structural host block (`causal_write_unarmed`,
 *        `intervening_share_or_grant`, `missing_protocol_state_custody`, `collection_audience_unscoped`) admits as a
 *        `structural_block` lead; an explore-only low-privilege 2xx no prove round sealed admits as an
 *        `explore_unproved` lead when another persona is refused there and the actor was refused on a sibling route;
 *   TRAP `refuted`, `integrity`, and anonymous-public rows stay hard-dropped with an explicit drop reason, and an explore
 *        hit with no denial witness (an auth-gated self route only anonymous is refused on), a public route, or an
 *        already-sealed attempt never admits (0 FP).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  classifyKernelRejectCode,
  isHardDropRejectClass,
  isKernelRefutation,
} from '../src/server/verify/leads/reject-lattice.ts'
import {
  selectUnprovedExploreLeads,
} from '../src/server/verify/leads/explore-lead-admission.ts'
import {
  createWireLeadAccumulator,
  selectWireLeads,
  type SealedKisRow,
} from '../src/server/verify/leads/lead-admission.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { wireSummariesOf, type RecordedRow } from './helpers/run-wire-summaries.ts'

const ORIGIN = 'http://127.0.0.1:4410'
const PATH = '/api/orgs/42/settings'
const STRUCTURAL = [
  'causal_write_unarmed',
  'intervening_share_or_grant',
  'missing_protocol_state_custody',
  'collection_audience_unscoped',
] as const

interface FactSpec {
  readonly id: string
  readonly status: number
  readonly persona: string | null
  readonly path?: string
}
const fact = (f: FactSpec, seq: number): KisFact => ({
  exchangeId: f.id,
  seq,
  origin: ORIGIN,
  method: 'POST',
  path: f.path ?? PATH,
  status: f.status,
  actorPersona: f.persona,
  actorTenant: f.persona ? 'tenant-a' : null,
  actorRole: f.persona ? 'member' : null,
  isAnonymous: f.persona === null,
})

/** A minimal rejected capsule: `facts[0]` is the probe, `anon` ids form the claim's anon arm. */
function row(
  id: string,
  reasonCode: string,
  facts: readonly FactSpec[],
  oracle = 'protocol_state',
): SealedKisRow {
  const snapshot = {
    schemaVersion: 1,
    oracle,
    opId: null,
    outcome: 'rejected',
    reasonCode,
    failedStage: null,
    facts: facts.map(fact),
    personas: [],
    claims: {
      probe: facts[0]!.id,
      anonControls: facts.filter(f => f.persona === null).map(f => f.id),
      controls: [],
      transcript: null,
    },
    canaries: [],
    policyPremise: null,
    verdict: {
      confirmed: false,
      reasonCode,
      rejectedBy: reasonCode,
      reason: reasonCode,
      missingFact: null,
    },
  } as unknown as KernelInputSnapshotV1
  return { id, snapshot }
}

/** Live authenticated 2xx probe + a same-operation anonymous 401 (never public). */
const ROUTES = ['/api/settings', '/api/invites', '/api/transfers', '/api/reports'] as const
const liveRow = (id: string, code: string, path: string = ROUTES[0]) =>
  row(id, code, [
    { id: `${id}-prb`, status: 200, persona: 'member_a', path },
    { id: `${id}-anon`, status: 401, persona: null, path },
  ])

const select = (rows: readonly SealedKisRow[]) => selectWireLeads({ rows, confirmed: [] })

test('TP: every structural block on a live authenticated 2xx probe admits as a structural_block lead', () => {
  for (const code of STRUCTURAL) {
    const cls = classifyKernelRejectCode(code)
    assert.equal(cls, 'structural_block', code)
    assert.equal(isHardDropRejectClass(cls), false, code)
    assert.equal(isKernelRefutation(code), false, code)
  }
  const { leads, drops } = select(STRUCTURAL.map((code, i) => liveRow(`kis-${i}`, code, ROUTES[i])))
  assert.deepEqual(
    leads.map(l => [l.reasonCode, l.admitClass, l.kisSnapshotId]),
    STRUCTURAL.map((code, i) => [code, 'structural_block', `kis-${i}`]),
  )
  assert.equal(drops.size, 0)
})

test('TP: a protocol_state step-up custody block keeps its sealed snapshot id and the probe as its witness', () => {
  const { leads } = select([
    liveRow('kis-step', 'missing_protocol_state_custody', '/api/step-up/transfer'),
  ])
  assert.equal(leads.length, 1)
  const [lead] = leads
  assert.equal(lead!.oracle, 'protocol_state')
  assert.equal(lead!.probeExchangeId, 'kis-step-prb')
  assert.deepEqual(lead!.witnesses, [
    { kind: 'wire_probe_2xx', exchangeIds: ['kis-step-prb', 'kis-step-anon'] },
  ])
})

test('TRAP: refuted, integrity, and anonymous-public rows stay hard-dropped with an explicit reason', () => {
  const refuted = 'same_tenant'
  const integrity = 'sandbox_api_misuse'
  assert.equal(classifyKernelRejectCode(refuted), 'refuted')
  assert.equal(classifyKernelRejectCode(integrity), 'integrity')
  const rejected = select([liveRow('r1', refuted, ROUTES[0]), liveRow('r2', integrity, ROUTES[1])])
  assert.equal(rejected.leads.length, 0)
  assert.equal(rejected.drops.get('reject_class_not_admissible'), 2)
  // A structural block on an operation an anonymous caller was served 2xx on: public, never a lead.
  const anonPublic = select([
    row('pub', 'causal_write_unarmed', [
      { id: 'pub-prb', status: 200, persona: 'member_a' },
      { id: 'pub-anon', status: 200, persona: null },
    ]),
  ])
  assert.equal(anonPublic.leads.length, 0)
  assert.equal(anonPublic.drops.get('operation_anon_2xx'), 1)
  // A structural block whose probe was refused (no live 2xx) is never a lead either.
  const refusedProbe = select([
    row('den', 'intervening_share_or_grant', [{ id: 'den-prb', status: 403, persona: 'member_a' }]),
  ])
  assert.equal(refusedProbe.drops.get('probe_not_live_authenticated_2xx'), 1)
})

let seq = 0
const ex = (
  persona: string | null,
  status: number,
  path: string,
  extra: Partial<RecordedRow> = {},
): RecordedRow => ({
  id: `bx-${++seq}`,
  origin: ORIGIN,
  finalOrigin: ORIGIN,
  method: 'GET',
  pathAndQuery: path,
  personaHandle: persona,
  status,
  ...extra,
})

/** The member is refused where the admin is served: a restricted principal (its sibling denial). */
const restricted = (persona: string): RecordedRow[] => [
  ex('admin_a', 200, '/api/admin/users'),
  ex(persona, 403, '/api/admin/users'),
]

test('TP: explore-only low-priv 2xx where another persona is refused admits as explore_unproved', () => {
  const rows = [
    ...restricted('member_a'),
    // Unproved hit: the restricted member is served an org's billing record another member is refused.
    ex('member_a', 200, '/api/orgs/7/billing?tab=1'),
    ex('member_b', 403, '/api/orgs/7/billing'),
  ]
  const { leads, drops } = selectUnprovedExploreLeads({
    rows: wireSummariesOf(rows),
    attempted: [],
    confirmed: [],
  })
  assert.deepEqual(
    leads.map(l => l.operationKey),
    ['GET /api/orgs/:id/billing'],
  )
  const [billing] = leads
  assert.equal(billing!.admitClass, 'explore_unproved')
  assert.equal(billing!.kisSnapshotId, null)
  assert.equal(billing!.reasonCode, null)
  // The probe and the other persona's same-operation refusal; the member's own sibling refusal only qualifies it.
  assert.deepEqual(billing!.witnesses[0]!.kind, 'explore_served_2xx')
  assert.equal(billing!.witnesses[0]!.exchangeIds.length, 2)
  // The admin route itself: the admin was never refused anywhere (no restricted-principal witness).
  assert.equal(drops.get('no_denial_witness'), 1)
})

test('TRAP (clean twin): an auth-gated self route and an owner-only tenant read never admit', () => {
  const rows = [
    // Every member is served its own profile; anonymous is refused (authentication, never authorization).
    ex('member_a', 200, '/api/me'),
    ex('member_b', 200, '/api/me'),
    ex(null, 401, '/api/me'),
    // Tenant A's owner reads its records; tenant B's member is refused (correct tenancy).
    ex('member_a', 200, '/api/tenants/a/records'),
    ex('member_b', 403, '/api/tenants/a/records'),
  ]
  const { leads, drops } = selectUnprovedExploreLeads({
    rows: wireSummariesOf(rows),
    attempted: [],
    confirmed: [],
  })
  assert.deepEqual(leads, [])
  assert.deepEqual(Object.fromEntries(drops), { no_denial_witness: 2 })
})

test('TRAP: explore hits that are public, cross-origin, attempted, or confirmed never admit', () => {
  const rows = [
    ...restricted('member_a'),
    ex('member_a', 200, '/api/public/news'),
    ex(null, 200, '/api/public/news'),
    ex('member_a', 200, '/api/redirected', { finalOrigin: 'http://127.0.0.1:9999' }),
    ex('member_b', 403, '/api/redirected'),
    ex('member_a', 200, '/api/orgs/3/members'),
    ex('member_b', 403, '/api/orgs/3/members'),
    ex('member_a', 200, '/api/orgs/4/keys'),
    ex('member_b', 403, '/api/orgs/4/keys'),
  ]
  const acc = createWireLeadAccumulator()
  acc.add(liveRow('att', 'causal_write_unarmed', '/api/orgs/5/members'))
  assert.deepEqual(acc.attemptedOperations(), [
    { origin: ORIGIN, operationKey: 'POST /api/orgs/:id/members' },
  ])
  const attempted = [{ origin: ORIGIN, operationKey: 'GET /api/orgs/:id/members' }]
  const { leads, drops } = selectUnprovedExploreLeads({
    rows: wireSummariesOf(rows),
    attempted,
    confirmed: [
      { origin: ORIGIN, operationKey: 'GET /api/orgs/:id/keys', scope: { kind: 'any_oracle' } },
    ],
  })
  assert.deepEqual(leads, [])
  assert.deepEqual(Object.fromEntries(drops), {
    operation_anon_2xx: 1,
    no_denial_witness: 1,
    operation_prove_attempted: 1,
    operation_already_confirmed: 1,
  })
})

test('explore intake persists every qualifying operation (no pre-persistence lead cap)', () => {
  const rows = [
    ...restricted('member_a'),
    ...[1, 2, 3].flatMap(n => [
      ex('member_a', 200, `/api/r${n}`),
      ex('member_b', 403, `/api/r${n}`),
    ]),
  ]
  const { leads, drops } = selectUnprovedExploreLeads({
    rows: wireSummariesOf(rows),
    attempted: [],
    confirmed: [],
  })
  assert.deepEqual(
    leads.map(l => l.operationKey),
    ['GET /api/r1', 'GET /api/r2', 'GET /api/r3'],
  )
  // Only the admin route (served to the admin alone, no sibling refusal of the admin) lacks a witness.
  assert.deepEqual(Object.fromEntries(drops), { no_denial_witness: 1 })
})
