/**
 * Stage-2 CF-06 (Rung 1, `$0`, no mocks): the Tier 2 lead selector, the KIS capture and the thin wire over sealed
 * facts. Each recall unlock is paired with the clean twin that must stay dropped:
 *   1. a host setup gap is `inconclusive` and poisons nothing; the same kernel code over supplied evidence still refutes;
 *   2. a GraphQL / RPC refutation speaks for its own object, never for a sibling on the endpoint;
 *   3. every explore hit of a persona is kept, so a public first hit never hides a restricted later one;
 *   4. an attempt the kernel never judged leaves its operation open to the explore intake; a refuted one closes it;
 *   5. two oracles on one operation are two leads;
 *   6. a canary-less RBAC read passes the same peer-denial gate as an explore read.
 */
import { WIRE_ONLY } from './helpers/review-offer.ts'
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  selectUnprovedExploreLeads,
  type ExploreExchangeRow,
} from '../src/server/verify/leads/explore-lead-admission.ts'
import {
  createWireLeadAccumulator,
  selectWireLeads,
  type SealedKisRow,
} from '../src/server/verify/leads/lead-admission.ts'
import {
  tenancySetupGapOf,
  type TenancyRejectEvidence,
} from '../src/server/verify/leads/reject-codes/tenancy.ts'
import { classifyKernelRejectCode } from '../src/server/verify/leads/reject-lattice.ts'
import { thinWireEffectOf } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import {
  captureTenancyCanarySnapshot,
  type KernelInputSnapshotV1,
  type KisCanary,
  type KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { rankedAbove } from './helpers/wire-dominance.ts'

const ORIGIN = 'http://app-a.test'
/** An admissible (`premise_gap`) and a refuting reject code. */
const ADMIT = 'missing_role_restriction_premise'
const REFUTE = 'actor_role_not_below_required'

const fact = (
  exchangeId: string,
  actorPersona: string | null,
  status: number,
  extra: Partial<KisFact> = {},
): KisFact => ({
  exchangeId,
  seq: null,
  origin: ORIGIN,
  method: 'GET',
  path: '/api/reports/7',
  requestHeaders: {},
  status,
  actorPersona,
  actorTenant: actorPersona === null ? null : 'tenant-a',
  actorRole: actorPersona === null ? null : 'member',
  isAnonymous: actorPersona === null,
  ...extra,
})

const json = (body: unknown): Partial<KisFact> => ({
  responseBody: JSON.stringify(body),
  responseJson: body,
})

const post = (path: string, body: unknown): Partial<KisFact> => ({
  method: 'POST',
  path,
  requestHeaders: { 'content-type': 'application/json' },
  requestBody: JSON.stringify(body),
})

const capsule = (
  facts: readonly KisFact[],
  reasonCode: string,
  over: Partial<Omit<KernelInputSnapshotV1, 'claims'>> & {
    readonly claims?: Partial<KernelInputSnapshotV1['claims']>
  } = {},
): KernelInputSnapshotV1 =>
  ({
    schemaVersion: 1,
    oracle: 'access_control',
    opId: null,
    outcome: 'rejected',
    reasonCode,
    failedStage: null,
    facts,
    personas: [],
    canaries: [],
    policyPremise: null,
    verdict: { confirmed: false, reasonCode, rejectedBy: reasonCode, reason: reasonCode },
    ...over,
    claims: {
      probe: facts[0]!.exchangeId,
      anonControls: [],
      controls: [],
      transcript: null,
      ...over.claims,
    },
  }) as KernelInputSnapshotV1

const select = (rows: readonly SealedKisRow[]) => selectWireLeads({ rows, confirmed: [] })

describe('S2-R2: a host setup gap is inconclusive, never a refutation', () => {
  const evidence = (over: Partial<TenancyRejectEvidence>): TenancyRejectEvidence => ({
    rejectedBy: null,
    subReason: null,
    mutationCanarySupplied: true,
    afterReadSupplied: true,
    probeBodyBinary: false,
    ...over,
  })

  test('every gap code is registered inconclusive; the same kernel code over supplied evidence is no gap', () => {
    const gaps: readonly [Partial<TenancyRejectEvidence>, string][] = [
      [{ rejectedBy: 'mutation_canary_missing_or_weak' }, 'missing_mutation_canary'],
      [{ rejectedBy: 'missing_or_invalid_after_readback' }, 'missing_after_readback'],
      [{ rejectedBy: 'canary_absent_from_probe_data' }, 'canary_absence_unobservable'],
    ]
    const absent = {
      mutationCanarySupplied: false,
      afterReadSupplied: false,
      probeBodyBinary: true,
    }
    for (const [e, gap] of gaps) {
      assert.equal(tenancySetupGapOf(evidence({ ...e, ...absent })), gap)
      assert.equal(classifyKernelRejectCode(gap), 'inconclusive')
      assert.equal(tenancySetupGapOf(evidence(e)), null)
      assert.equal(classifyKernelRejectCode(e.rejectedBy!), 'refuted')
    }
  })

  const write = post('/api/notes/7', { text: 'x' })
  const attempt = (id: string, code: string, claims: Partial<KernelInputSnapshotV1['claims']>) => ({
    id,
    snapshot: capsule([fact(`${id}-p`, 'member_a', 200, write)], code, {
      oracle: 'tenancy_canary',
      claims: { mode: 'write', ...claims },
    }),
  })
  const legit = attempt('legit', 'same_tenant_not_cross_tenant', {})

  test('a sealed setup gap never poisons a later lead on the same object', () => {
    for (const code of ['mutation_canary_missing_or_weak', 'missing_or_invalid_after_readback']) {
      const { leads, refutingCapsules } = select([attempt('gap', code, {}), legit])
      assert.deepEqual(
        leads.map(l => l.kisSnapshotId),
        ['legit'],
        code,
      )
      assert.equal(refutingCapsules, 0, code)
    }
  })

  test('a weak supplied canary drops its own attempt, never the sound one beside it', () => {
    const weak = attempt('weak', 'mutation_canary_missing_or_weak', { mutationCanary: 'x' })
    const { leads, drops } = select([weak, legit])
    assert.deepEqual(
      leads.map(l => l.kisSnapshotId),
      ['legit'],
    )
    assert.equal(drops.get('reject_class_not_admissible'), 1)
  })

  test('the capture seals the typed kernel subReason, and a small-int reject refutes nothing, proven or not', () => {
    const probeExchange = {
      ...fact('fk-p', 'member_a', 200, write),
      seq: 1,
      actorPersona: 'member_a',
      actorTenant: 'tenant-a',
    }
    const captured = (subReason: 'small_int_fk' | 'small_int_fk_unproven') =>
      captureTenancyCanarySnapshot(
        { mode: 'secondary_fk_write', victimCanary: '7', probeExchange } as never,
        {
          confirmed: false,
          rejectedBy: 'baseline_id_invalid',
          reason: 'small int',
          operationKey: null,
          subReason,
        } as never,
      )
    const unproven = captured('small_int_fk_unproven')
    assert.equal(unproven.failedStage, 'small_int_fk_unproven')
    assert.equal(unproven.reasonCode, 'baseline_id_invalid', 'the kernel code itself is unchanged')
    assert.equal(select([{ id: 'u', snapshot: unproven }]).refutingCapsules, 0)
    assert.equal(select([{ id: 's', snapshot: captured('small_int_fk') }]).refutingCapsules, 0)
  })
})

describe('S2-R3: a multiplexed refutation speaks for its own object', () => {
  const gql = (id: number) =>
    post('/graphql', { query: `query I { invoice(id: ${id}) { total } }` })
  const gqlVar = (id: number) =>
    post('/graphql', {
      query: 'query I($id: ID!) { invoice(id: $id) { total } }',
      variables: { id },
    })
  const rpc = (id: number) =>
    post('/rpc', { jsonrpc: '2.0', id: 1, method: 'invoice.get', params: { id } })
  const row = (id: string, code: string, request: Partial<KisFact>): SealedKisRow => ({
    id,
    snapshot: capsule([fact(`${id}-p`, 'member_a', 200, request)], code),
  })

  test('refuting object 1 keeps object 2, and still suppresses object 1', () => {
    for (const request of [gql, gqlVar, rpc]) {
      const { leads, drops } = select([
        row('no', REFUTE, request(1)),
        row('same', ADMIT, request(1)),
        row('sibling', ADMIT, request(2)),
      ])
      assert.deepEqual(
        leads.map(l => l.kisSnapshotId),
        ['sibling'],
      )
      assert.equal(drops.get('operation_kernel_refuted'), 1)
    }
  })

  test('distinct objects ride one lead as alternates; an exact replay is a duplicate', () => {
    const { leads, drops } = select([
      row('a', ADMIT, gql(1)),
      row('b', ADMIT, gql(2)),
      row('a2', ADMIT, gql(1)),
    ])
    assert.deepEqual(
      leads.map(l => [l.kisSnapshotId, l.alternateWitnesses.map(w => w.kisSnapshotId)]),
      [['a', ['b']]],
    )
    assert.equal(drops.get('duplicate_operation'), 1)
  })

  test('TRAP: a retry that differs only by its host mint is the same refuted object', () => {
    const minted = (id: string, code: string, value: string): SealedKisRow => {
      const canary: KisCanary = {
        value,
        purpose: 'attacker_mutation',
        ownerPersona: 'member_a',
        ownerTenant: 'tenant-a',
        mintedInExchangeId: null,
        mintedSeq: null,
      }
      const body = { jsonrpc: '2.0', id: 1, method: 'note.set', params: { id: 1, text: value } }
      const facts = [fact(`${id}-p`, 'member_a', 200, post('/rpc', body))]
      return { id, snapshot: capsule(facts, code, { canaries: [canary] }) }
    }
    const { leads } = select([
      minted('no', REFUTE, 'mint-1111aaaa'),
      minted('retry', ADMIT, 'mint-2222bbbb'),
    ])
    assert.deepEqual(leads, [])
  })

  test('TRAP: a request that cannot be decoded in full is reached by any refutation on its path, and vice versa', () => {
    // An envelope member the protocol does not define: the operation binds, its full object does not decode.
    const partial = post('/graphql', {
      query: 'query I($id: ID!) { invoice(id: $id) { total } }',
      variables: { id: 2 },
      target: 3,
    })
    for (const rows of [
      [row('no', REFUTE, gqlVar(1)), row('partial', ADMIT, partial)],
      [row('no', REFUTE, partial), row('b', ADMIT, gqlVar(2))],
    ]) {
      const { leads, drops } = select(rows)
      assert.deepEqual(leads, [])
      assert.equal(drops.get('operation_kernel_refuted'), 1)
    }
  })
})

let seq = 0
const ex = (personaHandle: string | null, status: number, path: string): ExploreExchangeRow => ({
  id: `bx-${++seq}`,
  origin: ORIGIN,
  finalOrigin: ORIGIN,
  method: 'GET',
  pathAndQuery: path,
  personaHandle,
  status,
})
/** The member is refused where the admin is served: a restricted principal. */
const restricted = () => [
  ex('admin_a', 200, '/api/admin/users'),
  ex('member_a', 403, '/api/admin/users'),
]

describe('S2-R4: every explore hit of a persona is kept', () => {
  test('a public first hit never hides the restricted later one', () => {
    const hit = ex('member_a', 200, '/api/orgs/2/billing')
    const denial = ex('member_b', 403, '/api/orgs/2/billing')
    const { leads } = selectUnprovedExploreLeads({
      rows: [
        ...restricted(),
        ex('member_a', 200, '/api/orgs/1/billing'),
        ex(null, 200, '/api/orgs/1/billing'),
        hit,
        denial,
      ],
      attempted: [],
      confirmed: [],
    })
    assert.deepEqual(
      leads.map(l => l.probeExchangeId),
      [hit.id],
    )
  })

  test('the probe is the hit whose own object a peer was refused, not the first hit', () => {
    const own = ex('member_a', 200, '/api/orgs/1/billing')
    const hit = ex('member_a', 200, '/api/orgs/2/billing')
    const denial = ex('member_b', 403, '/api/orgs/2/billing')
    const { leads } = selectUnprovedExploreLeads({
      rows: [...restricted(), own, hit, denial],
      attempted: [],
      confirmed: [],
    })
    assert.deepEqual(leads[0]!.witnesses[0]!.exchangeIds, [hit.id, denial.id])
  })

  test('TRAP (clean twin): hits that are all public stay dropped', () => {
    const { leads } = selectUnprovedExploreLeads({
      rows: [
        ...restricted(),
        ...[1, 2].flatMap(n => [
          ex('member_a', 200, `/api/orgs/${n}/billing`),
          ex(null, 200, `/api/orgs/${n}/billing`),
          ex('member_b', 403, `/api/orgs/${n}/billing`),
        ]),
      ],
      attempted: [],
      confirmed: [],
    })
    assert.deepEqual(leads, [])
  })
})

test('S2-R5: only a judged attempt closes its operation to the explore intake', () => {
  const leadsAfter = (reasonCode: string, over: Parameters<typeof capsule>[2] = {}): number => {
    const acc = createWireLeadAccumulator()
    const probe = fact('p', 'member_a', 200, { path: '/api/orgs/9/billing' })
    acc.add({ id: 'k', snapshot: capsule([probe], reasonCode, over) })
    return selectUnprovedExploreLeads({
      rows: [
        ...restricted(),
        ex('member_a', 200, '/api/orgs/2/billing'),
        ex('member_b', 403, '/api/orgs/2/billing'),
      ],
      attempted: acc.attemptedOperations(),
      confirmed: [],
    }).leads.length
  }
  // Never judged: a host gap, a missing control, an unregistered code, a defect of the attempt itself.
  for (const code of [
    'missing_mutation_canary',
    'missing_before_readback',
    'no_such_code',
    'same_tenant',
    'sandbox_api_misuse',
  ])
    assert.equal(leadsAfter(code), 1, code)
  // Judged (the target safe, its object tainted, or a lead of its own): the operation stays closed.
  for (const code of [REFUTE, 'canary_provenance_tainted', ADMIT])
    assert.equal(leadsAfter(code), 0, code)
  assert.equal(leadsAfter('', { outcome: 'confirmed', reasonCode: null }), 0, 'confirmed')
})

test('S2-R6: two oracles on one operation are two leads', () => {
  const row = (id: string, oracle: string): SealedKisRow => ({
    id,
    snapshot: capsule([fact(`${id}-p`, 'member_a', 200)], 'same_tenant_not_cross_tenant', {
      oracle,
    }),
  })
  const { leads, drops } = select([row('a', 'access_control'), row('b', 'tenancy_canary')])
  assert.deepEqual(
    leads.map(l => [l.oracle, l.kisSnapshotId]),
    [
      ['access_control', 'a'],
      ['tenancy_canary', 'b'],
    ],
  )
  assert.equal(new Set(leads.map(l => l.leadId)).size, 2)
  assert.equal(drops.size, 0)
})

describe('S2-R10: an explore read passes only beside a peer denial of the same object', () => {
  const ORACLES = ['explore_unproved']
  const served = json({ total: 41, title: 'Q3 forecast' })
  const passes = (
    oracle: string,
    denial: KisFact,
    probe: Partial<KisFact> = served,
    canaries: readonly KisCanary[] = [],
  ): boolean =>
    thinWireEffectOf(
      capsule(
        [
          fact('p', 'member_a', 200, probe),
          denial,
          ...rankedAbove(fact('c', 'member_b', 403), fact('p', 'member_a', 200)),
        ],
        ADMIT,
        { oracle, canaries, claims: { controls: ['c'] } },
      ),
      WIRE_ONLY,
    ).kind === 'live_effect'

  test('a same-tenant peer the wire ranks above the actor, refused the same object, admits; every weaker denial abstains', () => {
    for (const oracle of ORACLES) {
      assert.equal(passes(oracle, fact('c', 'member_b', 403)), true, oracle)
      const weaker: readonly [string, KisFact][] = [
        ['peer served', fact('c', 'member_b', 200, served)],
        ['unranked on the wire', fact('c', 'admin_a', 403, { actorRole: 'admin' })],
        ['lapsed session', fact('c', 'member_b', 401)],
        ['other tenant', fact('c', 'member_x', 403, { actorTenant: 'tenant-x' })],
        ['other object', fact('c', 'member_b', 403, { path: '/api/reports/8' })],
        ['uncited', fact('uncited', 'member_b', 403)],
      ]
      for (const [name, denial] of weaker)
        assert.equal(passes(oracle, denial), false, `${oracle}: ${name}`)
      const empty = { responseBody: '' }
      assert.equal(passes(oracle, fact('c', 'member_b', 403), empty), false, `${oracle}: empty`)
    }
  })

  test('TRAP (clean twin): the owner reading its own seeded object is no leak, though a peer is refused it', () => {
    const own: KisCanary = {
      value: 'seed-77aa88bb',
      purpose: 'victim_seed',
      ownerPersona: 'member_a',
      ownerTenant: 'tenant-a',
      mintedInExchangeId: null,
      mintedSeq: null,
    }
    const body = json({ title: own.value })
    assert.equal(passes('access_control', fact('c', 'member_b', 403), body, [own]), false)
  })

  test('TRAP: a peer refused another inline GraphQL object never restricts the probed one', () => {
    const query = (id: number) =>
      post('/graphql', { query: `query I { invoice(id: ${id}) { total } }` })
    const probe = { ...query(1), ...json({ data: { invoice: { total: 41 } } }) }
    for (const oracle of ORACLES) {
      assert.equal(passes(oracle, fact('c', 'member_b', 403, query(1)), probe), true, oracle)
      assert.equal(passes(oracle, fact('c', 'member_b', 403, query(2)), probe), false, oracle)
    }
  })
})
