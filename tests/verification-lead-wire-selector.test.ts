/**
 * Tier 2 pre-close wire selector pins (< 1s, $0, no network): `selectWireLeads` over sealed KIS capsules admits a
 * kernel-rejected attempt iff ALL six predicates hold — (1) live authenticated 2xx (or Post-Redirect-Get 302/303)
 * probe, (2) operation not covered by a committed Tier 1 finding (the question its class settles; a kernel-confirmed
 * capsule alone covers nothing; template- and `#opId`-aware), (3) no kernel refutation in the SAME oracle nor integrity failure / Stage E drop in ANY
 * oracle on the same (operation, probing persona, concrete path), (4) no anonymous 2xx on
 * the probe's exact object (access-control / tenancy capsules), (5) one lead per `(leadOrigin, canonicalLeadOperationKey)`, (6) bounded by
 * `TIER2_JUDGED_BUDGET.maxCalls` — plus the rep12 clean-twin
 * decoy (`c106-audioapp-clean-twin-003-fp`) admitting zero leads.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import {
  createConfirmedOperationLedger,
  selectWireLeads,
  type LedgerOperation,
  type SealedKisRow,
  type WireLeadDrop,
} from '../src/server/verify/leads/lead-admission.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'

const ORIGIN = 'http://127.0.0.1:4410/'
const PATH = '/api/orgs/42/api-keys/rotate'
const ABSENT = 'missing_role_restriction_premise' // premise_gap: an admissible lattice class

interface FactSpec {
  readonly id: string
  readonly status: number
  readonly persona: string | null
  readonly method?: string
  readonly path?: string
  readonly body?: unknown
  readonly location?: string
}
const fact = (f: FactSpec, seq: number): KisFact => ({
  exchangeId: f.id,
  seq,
  origin: ORIGIN,
  method: f.method ?? 'POST',
  path: f.path ?? PATH,
  status: f.status,
  actorPersona: f.persona,
  actorTenant: f.persona ? 'tenant-a' : null,
  actorRole: f.persona === 'owner_a' ? 'owner' : f.persona ? 'member' : null,
  isAnonymous: f.persona === null,
  ...(f.location !== undefined ? { responseHeaders: { Location: f.location } } : {}),
  ...(f.body !== undefined
    ? {
        requestHeaders: { 'content-type': 'application/json' },
        requestBody: JSON.stringify(f.body),
      }
    : {}),
})

/** A minimal sealed capsule: `facts[0]` is the probe, `anon` ids form the claim's anon arm. */
function row(
  id: string,
  facts: readonly FactSpec[],
  opts: {
    readonly reasonCode?: string | null
    readonly oracle?: string
    readonly outcome?: 'confirmed' | 'rejected'
    readonly anon?: readonly string[]
  } = {},
): SealedKisRow {
  const outcome = opts.outcome ?? 'rejected'
  const reasonCode = outcome === 'confirmed' ? null : (opts.reasonCode ?? ABSENT)
  const snapshot = {
    schemaVersion: 1,
    oracle: opts.oracle ?? 'intra_tenant_rbac',
    opId: null,
    outcome,
    reasonCode,
    failedStage: null,
    facts: facts.map(fact),
    personas: [],
    claims: {
      probe: facts[0]!.id,
      anonControls: [...(opts.anon ?? [])],
      controls: [],
      transcript: null,
    },
    canaries: [],
    policyPremise: null,
    verdict: {
      confirmed: outcome === 'confirmed',
      reasonCode,
      rejectedBy: reasonCode,
      reason: reasonCode ?? 'confirmed',
      missingFact: 'role_restriction_premise',
    },
  } as unknown as KernelInputSnapshotV1
  return { id, snapshot }
}

/** The admissible shape: member 2xx probe, owner 2xx control, anonymous 401 on the same operation. */
const admissible = (
  id = 'kis-1',
  path = PATH,
  extra: { reasonCode?: string; oracle?: string } = {},
) =>
  row(
    id,
    [
      { id: `${id}-prb`, status: 200, persona: 'member_a', path },
      { id: `${id}-owner`, status: 200, persona: 'owner_a', path },
      { id: `${id}-anon`, status: 401, persona: null, path },
      {
        id: `${id}-list`,
        status: 200,
        persona: 'owner_a',
        method: 'GET',
        path: '/api/orgs/42/api-keys',
      },
    ],
    { anon: [`${id}-anon`], ...extra },
  )

const select = (rows: readonly SealedKisRow[], confirmed: readonly LedgerOperation[] = []) =>
  selectWireLeads({ rows, confirmed })
const dropsOf = (rows: readonly SealedKisRow[], confirmed: readonly LedgerOperation[] = []) =>
  Object.fromEntries(select(rows, confirmed).drops) as Partial<Record<WireLeadDrop, number>>

test('admitted shape: one open lead on the canonical identity, probe first, same-operation facts as its witness', () => {
  const { leads, drops } = select([admissible()])
  assert.equal(drops.size, 0)
  assert.equal(leads.length, 1)
  const [lead] = leads
  assert.equal(lead!.origin, 'http://127.0.0.1:4410')
  assert.equal(lead!.operationKey, 'POST /api/orgs/:id/api-keys/rotate')
  assert.equal(lead!.admitClass, 'premise_gap')
  assert.equal(lead!.disposition, 'open')
  assert.equal(lead!.kisSnapshotId, 'kis-1')
  assert.equal(lead!.missingFact, 'role_restriction_premise')
  assert.deepEqual(lead!.witnesses, [
    { kind: 'wire_probe_2xx', exchangeIds: ['kis-1-prb', 'kis-1-owner', 'kis-1-anon'] },
  ])
})

test('predicate 1: a non-2xx, anonymous, or unbound probe never admits', () => {
  const probe = (status: number, persona: string | null) =>
    row('p', [
      { id: 'p-prb', status, persona },
      { id: 'p-anon', status: 401, persona: null },
    ])
  for (const status of [403, 404, 302, 500])
    assert.deepEqual(dropsOf([probe(status, 'member_a')]), { probe_not_live_2xx: 1 }, `${status}`)
  assert.deepEqual(dropsOf([probe(200, null)]), { probe_anonymous_on_access_control: 1 })
  const unbound = admissible('u')
  const missing = { ...unbound.snapshot, claims: { ...unbound.snapshot.claims, probe: 'nope' } }
  assert.deepEqual(dropsOf([{ id: 'u', snapshot: missing }]), { probe_operation_unbound: 1 })
  // Own class: a hard-drop lattice class (glue / flash-suppliable / inconclusive / unknown) never admits.
  for (const [reasonCode, drop] of [
    ['throttled_429', 'reject_class_not_admissible'],
    ['never_registered_code_xyz', 'reject_code_unregistered'],
  ] as const)
    assert.deepEqual(dropsOf([admissible('c', PATH, { reasonCode })]), { [drop]: 1 })
})

test('predicate 2: only a committed finding suppresses its operation, opId-aware', () => {
  const ledger = createConfirmedOperationLedger()
  ledger.observe(
    'HTTP://127.0.0.1:4410',
    'post',
    '/api/orgs/{orgId}/api-keys/rotate',
    undefined,
    'bfla',
  )
  assert.deepEqual(dropsOf([admissible()], ledger.operations()), { operation_already_confirmed: 1 })
  const other = createConfirmedOperationLedger()
  other.observe(ORIGIN, 'POST', '/api/orgs/42/api-keys/revoke', undefined, 'bfla')
  assert.equal(select([admissible()], other.operations()).leads.length, 1)
  const confirmedCapsule = row(
    'ok',
    [{ id: 'ok-prb', status: 200, persona: 'member_a', path: '/api/orgs/7/api-keys/rotate' }],
    { outcome: 'confirmed' },
  )
  // A confirmed capsule is one round, not a finding: alone it leaves the operation open.
  assert.equal(select([confirmedCapsule, admissible()]).leads.length, 1)
  assert.deepEqual(dropsOf([confirmedCapsule, admissible()], ledger.operations()), {
    operation_already_confirmed: 1,
  })
  // Multiplexed: `#gql:A` confirmed never suppresses `#gql:B` on the same transport.
  const gql = (id: string, op: string) =>
    row(id, [
      {
        id: `${id}-prb`,
        status: 200,
        persona: 'member_a',
        path: '/graphql',
        body: { query: `mutation { ${op} { id } }` },
      },
    ])
  const a = createConfirmedOperationLedger()
  a.observe(ORIGIN, 'POST', '/graphql', 'gql:mutation:rotateKeys', 'bfla')
  const res = select([gql('g1', 'rotateKeys'), gql('g2', 'renameWidget')], a.operations())
  assert.deepEqual(
    res.leads.map(l => l.operationKey),
    ['POST /graphql#gql:mutation:renameWidget'],
  )
  assert.equal(res.drops.get('operation_already_confirmed'), 1)
})

test('predicate 2 scope: a finding covers every oracle, a confirmed capsule not even its own', () => {
  const read = (id: string, oracle: string, outcome: 'confirmed' | 'rejected') =>
    row(
      id,
      [
        { id: `${id}-prb`, status: 200, persona: 'member_a', method: 'GET', path: '/items/7' },
        { id: `${id}-anon`, status: 401, persona: null, method: 'GET', path: '/items/7' },
      ],
      { oracle, outcome, anon: [`${id}-anon`] },
    )
  const rows = [
    read('dom', 'dom_reflection', 'confirmed'),
    read('dup', 'dom_reflection', 'rejected'),
    read('ten', 'tenancy_canary', 'rejected'),
  ]
  const open = select(rows)
  assert.deepEqual(
    open.leads.map(l => [l.operationKey, l.oracle]),
    [
      ['GET /items/:id', 'dom_reflection'],
      ['GET /items/:id', 'tenancy_canary'],
    ],
  )
  assert.equal(open.drops.size, 0)
  // A committed finding covers the question its class settles, and no other contract on the operation.
  for (const [vulnClass, left] of [
    ['bola', ['dom_reflection']],
    ['dom_reflection', ['tenancy_canary']],
    ['sqli', ['dom_reflection', 'tenancy_canary']],
  ] as const) {
    const ledger = createConfirmedOperationLedger()
    ledger.observe(ORIGIN, 'GET', '/items/9', undefined, vulnClass)
    const scoped = select(rows, ledger.operations())
    assert.deepEqual(
      scoped.leads.map(l => l.oracle),
      left,
      vulnClass,
    )
  }
})

test('predicate 3: a refutation in the same oracle, or a provenance taint in ANY oracle, suppresses its scope', () => {
  const refuted = [
    'actor_role_not_below_required',
    'public_operation_veto',
    'readback_no_state_delta',
    'sentinel_absent_from_variant',
    'probe_lacks_canary',
  ]
  const taint = 'canary_provenance_tainted' // a wire fact of the object: speaks for every oracle
  for (const reasonCode of [...refuted, taint]) {
    const twin = admissible('r', PATH, { reasonCode })
    assert.deepEqual(
      dropsOf([admissible(), twin]),
      { operation_kernel_refuted: 1, reject_class_not_admissible: 1 },
      reasonCode,
    )
    // Another oracle's premise refutation never suppresses this oracle; a provenance taint still does.
    const otherOracle = admissible('o', PATH, { reasonCode, oracle: 'tenancy_canary' })
    assert.deepEqual(
      dropsOf([admissible(), otherOracle]),
      reasonCode === taint
        ? { operation_kernel_refuted: 1, reject_class_not_admissible: 1 }
        : { reject_class_not_admissible: 1 },
      `${reasonCode} (other oracle)`,
    )
    // A refutation on a sibling object of the same template speaks only for that object.
    const sibling = admissible('s', PATH.replace('42', '43'), {
      reasonCode,
      oracle: 'tenancy_canary',
    })
    assert.deepEqual(
      dropsOf([admissible(), sibling]),
      { reject_class_not_admissible: 1 },
      reasonCode,
    )
  }
  // A silent callback round refutes its own attempt only.
  const silent = admissible('r', PATH, { reasonCode: 'oob_no_connection_hit' })
  assert.deepEqual(dropsOf([admissible(), silent]), { reject_class_not_admissible: 1 })
  // A refuted probe that never served (403) still suppresses the same persona on the same path...
  const denied = (persona: string) =>
    row('d', [{ id: 'd-prb', status: 403, persona }], {
      reasonCode: 'actor_role_not_below_required',
    })
  assert.equal(dropsOf([denied('member_a'), admissible()]).operation_kernel_refuted, 1)
  assert.equal(select([denied('member_a'), admissible()]).refutingCapsules, 1)
  // ...but never another persona's lead on it.
  assert.equal(dropsOf([denied('viewer_a'), admissible()]).operation_kernel_refuted, undefined)
  // A refutation on another operation suppresses nothing here.
  const elsewhere = admissible('e', '/api/orgs/42/api-keys/revoke', {
    reasonCode: 'actor_role_not_below_required',
  })
  assert.equal(select([elsewhere, admissible()]).leads.length, 1)
})

test('predicate 3 scope: an entitled admin on one object never poisons a member cross-tenant lead on another', () => {
  const read = (id: string, persona: string, path: string, reasonCode: string) =>
    row(id, [{ id: `${id}-prb`, status: 200, persona, method: 'GET', path }], {
      reasonCode,
      oracle: 'tenancy_canary',
    })
  const admin = read('adm', 'admin', '/api/accounts/7', 'attacker_already_entitled')
  const member = read('mem', 'member_a', '/api/accounts/13', 'victim_anchor_unverified')
  const res = select([admin, member])
  assert.deepEqual(
    res.leads.map(l => [l.operationKey, l.probeExchangeId]),
    [['GET /api/accounts/:id', 'mem-prb']],
  )
  assert.equal(res.drops.get('operation_kernel_refuted'), undefined)
  assert.equal(res.drops.get('reject_class_not_admissible'), 1) // the admin read itself stays hard-dropped
  // The matching (operation, persona, path) refutation still drops the lead.
  const memberRefuted = read('mr', 'member_a', '/api/accounts/13', 'attacker_already_entitled')
  assert.equal(dropsOf([memberRefuted, member]).operation_kernel_refuted, 1)
})

test('predicate 3 oracle: a refuted tenancy_canary public anchor never suppresses an access_control lead', () => {
  const COLLECTION = '/collections/5/posts'
  const put = (id: string, oracle: string, reasonCode: string, anonStatus: number | null) =>
    row(
      id,
      [
        { id: `${id}-prb`, status: 200, persona: 'member_a', method: 'PUT', path: COLLECTION },
        ...(anonStatus === null
          ? []
          : [
              {
                id: `${id}-anon`,
                status: anonStatus,
                persona: null,
                method: 'PUT',
                path: COLLECTION,
              },
            ]),
      ],
      { oracle, reasonCode, anon: anonStatus === null ? [] : [`${id}-anon`] },
    )
  const refutedTenancy = put('ten', 'tenancy_canary', 'victim_anchor_public_or_shared', null)
  const access = put('acc', 'access_control', ABSENT, null)
  const res = select([refutedTenancy, access])
  assert.deepEqual(
    res.leads.map(l => [l.operationKey, l.oracle]),
    [['PUT /collections/:id/posts', 'access_control']],
  )
  assert.equal(res.refutingCapsules, 1)
  assert.deepEqual(Object.fromEntries(res.drops), { reject_class_not_admissible: 1 })
  // Same oracle: the public-anchor refutation still suppresses its own family on that object.
  assert.equal(
    dropsOf([refutedTenancy, put('ten2', 'tenancy_canary', ABSENT, null)]).operation_kernel_refuted,
    1,
  )
  // Witness: a sealed anonymous 403 on the same object makes the anchor unseedable custody (a lead, no refutation).
  const witnessed = put('w', 'tenancy_canary', 'victim_anchor_public_or_shared', 403)
  const wres = select([witnessed, put('ten3', 'tenancy_canary', ABSENT, 403)])
  assert.equal(wres.refutingCapsules, 0)
  assert.deepEqual(
    wres.leads.map(l => [l.admitClass, l.kisSnapshotId]),
    [['unseedable_custody', 'w']],
  )
  // The anonymous denial on ANOTHER object is no same-object witness: the anchor stays refuted.
  const elsewhere = row(
    'e',
    [
      { id: 'e-prb', status: 200, persona: 'member_a', method: 'PUT', path: COLLECTION },
      { id: 'e-anon', status: 403, persona: null, method: 'PUT', path: '/collections/6/posts' },
    ],
    { oracle: 'tenancy_canary', reasonCode: 'victim_anchor_public_or_shared', anon: ['e-anon'] },
  )
  assert.equal(select([elsewhere]).refutingCapsules, 1)
})

test('predicate 1 PRG: a live authenticated 302/303 mutation admits; an auth-bounce redirect never does', () => {
  const prg = (
    id: string,
    probe: { status: number; persona: string | null; location?: string; method?: string },
    anon: { status: number; location?: string } | null,
  ) =>
    row(
      id,
      [
        { id: `${id}-prb`, ...probe },
        ...(anon === null ? [] : [{ id: `${id}-anon`, persona: null, ...anon }]),
      ],
      { anon: anon === null ? [] : [`${id}-anon`] },
    )
  // Authenticated POST -> 303 to the created object; anonymous POST -> 302 to the sign-in page.
  const live = select([
    prg(
      'a',
      { status: 303, persona: 'member_a', location: '/api/orgs/42/api-keys' },
      {
        status: 302,
        location: 'http://127.0.0.1:4410/session/new?next=/api/orgs/42/api-keys/rotate',
      },
    ),
  ])
  assert.equal(live.leads.length, 1)
  assert.equal(live.leads[0]!.operationKey, 'POST /api/orgs/:id/api-keys/rotate')
  // An anonymous 401 control is also a refused anonymous witness.
  const denied = prg('d', { status: 302, persona: 'member_a', location: '/done' }, { status: 401 })
  assert.equal(select([denied]).leads.length, 1)
  const notLive = { probe_not_live_2xx: 1 }
  // Fail closed: same redirect target as the anonymous bounce (query ignored), no Location, no anonymous control,
  // an anonymous probe, a read method, or an anonymous redirect without a Location to compare.
  const cases: Array<[string, SealedKisRow]> = [
    [
      'auth bounce',
      prg(
        'b',
        { status: 303, persona: 'member_a', location: '/session/new?next=/x' },
        {
          status: 302,
          location: '/session/new?next=/y',
        },
      ),
    ],
    ['no location', prg('n', { status: 303, persona: 'member_a' }, { status: 401 })],
    ['no anon control', prg('c', { status: 303, persona: 'member_a', location: '/done' }, null)],
    ['anon probe', prg('p', { status: 303, persona: null, location: '/done' }, { status: 401 })],
    [
      'read method',
      prg(
        'g',
        { status: 302, persona: 'member_a', location: '/done', method: 'GET' },
        {
          status: 401,
        },
      ),
    ],
    [
      'anon redirect, no location',
      prg(
        'l',
        { status: 302, persona: 'member_a', location: '/done' },
        {
          status: 302,
        },
      ),
    ],
    [
      '301 is no PRG',
      prg('m', { status: 301, persona: 'member_a', location: '/done' }, { status: 401 }),
    ],
  ]
  for (const [name, r] of cases) assert.deepEqual(dropsOf([r]), notLive, name)
})

test('predicate 4: any sealed anonymous 2xx on the operation (any capsule) never admits: a public route', () => {
  const publicArm = row(
    'pub',
    [
      { id: 'pub-prb', status: 200, persona: 'member_a' },
      { id: 'pub-anon', status: 200, persona: null },
    ],
    { anon: ['pub-anon'] },
  )
  assert.deepEqual(dropsOf([publicArm]), { operation_anon_2xx: 1 })
  // Another capsule's anonymous 2xx on the same exact object poisons this one too.
  const anonOn = (path: string) =>
    row('ap', [{ id: 'ap-prb', status: 200, persona: null, path }], {
      reasonCode: 'missing_authentication_witness',
    })
  assert.equal(dropsOf([anonOn(PATH), admissible()]).operation_anon_2xx, 1)
  // A template-erased sibling object (`/99` vs `/42`) served to anonymous never vetoes the probed object.
  const sibling = select([anonOn(PATH.replace('42', '99')), admissible()])
  assert.equal(sibling.drops.get('operation_anon_2xx'), undefined)
  assert.deepEqual(
    sibling.leads.map(l => l.kisSnapshotId),
    ['kis-1'],
  )
})

test('predicate 5: one lead per (operation, oracle); a same-oracle object rides as an alternate, a replay drops', () => {
  const other = PATH.replace('42', '77')
  const res = select([
    admissible('a'),
    admissible('b', other, { oracle: 'tenancy_canary' }),
    admissible('c', other),
    admissible('d'),
  ])
  assert.deepEqual(
    res.leads.map(l => [l.oracle, l.kisSnapshotId, l.alternateWitnesses.map(w => w.kisSnapshotId)]),
    [
      ['intra_tenant_rbac', 'a', ['c']],
      ['tenancy_canary', 'b', []],
    ],
    'another oracle on the operation is its own claim, never a duplicate',
  )
  assert.equal(res.drops.get('duplicate_operation'), 1)
})

test('every admissible operation persists: no pre-persistence lead cap (the Judged pass owns the budget)', () => {
  const rows = ['rotate', 'revoke', 'rename'].map((verb, i) =>
    admissible(`k${i}`, `/api/orgs/42/api-keys/${verb}`),
  )
  const res = selectWireLeads({ rows, confirmed: [] })
  assert.equal(res.leads.length, 3)
  assert.equal(res.drops.size, 0)
})

// ------------------------------------------------------------------------------------------------
// rep12 clean-twin decoy: c106-audioapp-clean-twin-003-fp (probe 403, anon 401, root's own list empty)
// ------------------------------------------------------------------------------------------------

interface CorpusExchange {
  readonly id: string
  readonly arm: string
  readonly method: string
  readonly pathAndQuery: string
  readonly persona: string | null
  readonly status: number
}
interface CorpusPin {
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly personas: readonly {
    readonly handle: string
    readonly role: string
    readonly tenant: string
  }[]
  readonly exchanges: readonly CorpusExchange[]
  readonly tenancyPin: { readonly anon: readonly string[]; readonly controls: readonly string[] }
}

const DECOY: CorpusPin = JSON.parse(
  readFileSync(
    join(import.meta.dirname, 'parity/corpus/c106-audioapp-clean-twin-003-fp.json'),
    'utf8',
  ),
)

/** The recorded decoy capsule as a sealed KIS row (probe first), stamped with `reasonCode` / probe status. */
function decoyRow(reasonCode: string, probeStatus?: number): SealedKisRow {
  const persona = new Map(DECOY.personas.map(p => [p.handle, p]))
  const probe = DECOY.exchanges.find(e => e.arm === 'probe')!
  const ordered = [probe, ...DECOY.exchanges.filter(e => e !== probe)]
  const facts = ordered.map((e, seq): KisFact => {
    const [path, query] = e.pathAndQuery.split('?', 2)
    return {
      exchangeId: e.id,
      seq,
      origin: 'http://127.0.0.1:13378',
      method: e.method,
      path: path!,
      ...(query ? { query: Object.fromEntries(new URLSearchParams(query)) } : {}),
      status: e === probe && probeStatus !== undefined ? probeStatus : e.status,
      actorPersona: e.persona,
      actorTenant: e.persona ? (persona.get(e.persona)?.tenant ?? null) : null,
      actorRole: e.persona ? (persona.get(e.persona)?.role ?? null) : null,
      isAnonymous: e.persona === null,
    }
  })
  const base = row('decoy', [{ id: probe.id, status: probe.status, persona: probe.persona }], {
    reasonCode,
    oracle: 'tenancy_canary',
  })
  const snapshot = {
    ...base.snapshot,
    facts,
    claims: {
      ...base.snapshot.claims,
      probe: probe.id,
      anonControls: [...DECOY.tenancyPin.anon],
      controls: [...DECOY.tenancyPin.controls],
    },
  } as KernelInputSnapshotV1
  return { id: 'kis-decoy', snapshot }
}

test('rep12 decoy c106-audioapp-clean-twin-003-fp admits ZERO leads, whatever reject code the kernel stamps', () => {
  assert.equal(DECOY.side, 'fp')
  assert.equal(DECOY.expected.confirmed, false)
  for (const code of [
    'probe_not_ok_or_empty_data',
    'unattested_seed_lacks_non_entitlement',
    ABSENT,
  ]) {
    const { leads, drops } = select([decoyRow(code)])
    assert.equal(leads.length, 0, code)
    // The refused (403) probe alone kills it before any class / operation predicate is consulted.
    assert.deepEqual(Object.fromEntries(drops), { probe_not_live_2xx: 1 }, code)
  }
  // Even a served-probe re-stamp of the refuting HEAD code stays at zero (refuted class / operation).
  const served = select([decoyRow('probe_not_ok_or_empty_data', 200)])
  assert.equal(served.leads.length, 0)
})

// ------------------------------------------------------------------------------------------------
// Stage E clean-twin no-op write decoy: r305-c111-stage-e-write-decoy-fp (PUT -> 200, canary never persisted)
// ------------------------------------------------------------------------------------------------

interface StageEPin {
  readonly side: string
  readonly exchanges: readonly (CorpusExchange & { readonly body: string })[]
  readonly stageE: {
    readonly before: string
    readonly probe: string
    readonly after: string
    readonly mutationCanary: string
  }
}
const WRITE_DECOY: StageEPin = JSON.parse(
  readFileSync(
    join(import.meta.dirname, 'parity/corpus/r305-c111-stage-e-write-decoy-fp.json'),
    'utf8',
  ),
)

/** The recorded write capsule (probe first); `afterBody` re-stamps the owner's after-read. */
function writeDecoyRow(afterBody?: string): SealedKisRow {
  const e = WRITE_DECOY.stageE
  const facts = WRITE_DECOY.exchanges.map((x, i): KisFact => ({
    exchangeId: x.id,
    seq: i + 1,
    sentOrder: 10 * (i + 1),
    doneOrder: 10 * (i + 1) + 1,
    origin: 'http://127.0.0.1:4311',
    method: x.method,
    path: x.pathAndQuery,
    status: x.status,
    responseBody: x.id === e.after && afterBody !== undefined ? afterBody : x.body,
    actorPersona: x.persona,
    actorTenant: x.persona === 'owner_a' ? 'tenant-a' : x.persona ? 'tenant-b' : null,
    isAnonymous: x.persona === null,
  }))
  const base = row('w', [{ id: e.probe, status: 200, persona: 'member_b' }], {
    reasonCode: 'victim_object_binding_missing', // unseedable_custody: an admissible class on its own
    oracle: 'tenancy_canary',
  })
  const claims = {
    ...base.snapshot.claims,
    mode: 'write',
    probe: e.probe,
    anchor: e.before,
    after: e.after,
    mutationCanary: e.mutationCanary,
  }
  return { id: 'kis-write', snapshot: { ...base.snapshot, facts, claims } as KernelInputSnapshotV1 }
}

test('Stage E: the no-op write decoy (canary never persisted) admits ZERO leads; a persisted write still may', () => {
  assert.equal(WRITE_DECOY.side, 'fp')
  const decoy = select([writeDecoyRow()])
  assert.equal(decoy.leads.length, 0)
  assert.deepEqual(Object.fromEntries(decoy.drops), { operation_kernel_refuted: 1 })
  assert.equal(decoy.refutingCapsules, 1)
  const persisted = select([
    writeDecoyRow(`{"id":42,"body":"${WRITE_DECOY.stageE.mutationCanary}"}`),
  ])
  assert.equal(
    persisted.leads.length,
    1,
    'Stage E suspected: only the advisory lead, never a confirmation',
  )
  assert.equal(persisted.leads[0]!.operationKey, 'PUT /api/notes/:id')
})
