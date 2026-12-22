// @kernel
/**
 * C59 M1 — custody-bound scoped capability lattice behavioral suite.
 *
 * Facts come from the real `buildEvidenceFactGraph` builder; principals are opaque ids. Pins:
 *   - principal_a-entitled R1 successes do not mask `principal_a <_(T,R2) principal_b`;
 *   - unentitled counter cells keep vetoing fail closed (corpus FP pin
 *     `r305-c59-scoped-lattice-unentitled-counter-veto-fp`);
 *   - scope ids bind only to custody-verified primary ids through path / string body slots;
 *   - kernel-local ceilings mirror the registered `core/budgets/run-safety-budgets-authz.ts` values.
 * Pure behavioral suite: zero source-text reads.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import {
  MAX_SCOPE_CELLS,
  MAX_SLOTS_PER_FACT,
} from '../src/server/core/budgets/run-safety-budgets-authz.ts'
import {
  buildEvidenceFactGraph,
  type RawFactExchangeInput,
} from '../src/server/kernel/fact-graph/index.ts'
import {
  assessCapabilityDominance,
  buildCapabilityLattice,
} from '../src/server/kernel/support/capability-lattice.ts'
import {
  assessScopedCapabilityDominance,
  KERNEL_MAX_SCOPE_CELLS,
  KERNEL_MAX_SLOTS_PER_FACT,
  type CustodyIdClaim,
  type ScopedCapabilityFact,
  type ScopedDominanceQuery,
} from '../src/server/kernel/support/scoped-capability-lattice.ts'

const ORIGIN = 'https://app.example.test'
const T = 'tenant-a'
const A = 'p_a3f1'
const B = 'p_b9c2'
const R1 = '4101'
const R2 = '7302'
const SETTINGS = { visibility: 'team' }

type Extra = Partial<RawFactExchangeInput>
function rawEx(
  id: string,
  actor: string,
  method: string,
  path: string,
  status: number,
  responseJson: unknown,
  extra: Extra = {},
): RawFactExchangeInput {
  return {
    exchangeId: id,
    seq: 0,
    origin: ORIGIN,
    method,
    pathAndQuery: path,
    actorPersona: actor,
    tenant: T,
    status,
    responseJson,
    requestHeaders: { authorization: `Bearer tok-${actor}` },
    ...extra,
  }
}
function facts(raws: readonly RawFactExchangeInput[]): ScopedCapabilityFact[] {
  const seqd = raws.map((r, i) => ({ ...r, seq: i + 1 }))
  return [...buildEvidenceFactGraph({ exchanges: seqd }).exchanges]
}
const create = (id: string, actor: string, newId: number, name: string) =>
  rawEx(
    id,
    actor,
    'POST',
    '/api/projects',
    201,
    { id: newId, name, budget: 1200 },
    {
      requestJson: { name },
    },
  )
const settings = (id: string, actor: string, project: string, status: number) =>
  rawEx(
    id,
    actor,
    'PATCH',
    `/api/projects/${project}/settings`,
    status,
    status < 300 ? { id: Number(project), settings: SETTINGS } : { error: 'forbidden' },
    { requestJson: SETTINGS },
  )

const CREATES = [create('b_create', B, 7302, 'B roadmap'), create('a_create', A, 4101, 'A sandbox')]
const WITNESS = [settings('a_r2', A, R2, 403), settings('b_r2', B, R2, 200)]
const SUP: readonly CustodyIdClaim[] = [{ exchangeId: 'b_create', id: R2 }]
const ENT: readonly CustodyIdClaim[] = [{ exchangeId: 'a_create', id: R1 }]

function query(
  raws: readonly RawFactExchangeInput[],
  over: Partial<ScopedDominanceQuery> = {},
): ScopedDominanceQuery {
  return {
    facts: facts(raws),
    tenant: T,
    inferior: A,
    superior: B,
    scope: { kind: 'resource', id: R2 },
    superiorIds: SUP,
    inferiorEntitledIds: ENT,
    ...over,
  }
}
const rejectedBy = (q: ScopedDominanceQuery): string | null => {
  const v = assessScopedCapabilityDominance(q)
  return v.ok ? null : v.rejectedBy
}

// ---- True positives -------------------------------------------------------------------------------------------

test('C59 TP: principal_a-entitled R1 success does not mask principal_a <_(T,R2) principal_b', () => {
  const raws = [...CREATES, settings('a_r1', A, R1, 200), settings('b_r1', B, R1, 403), ...WITNESS]
  assert.deepEqual(assessScopedCapabilityDominance(query(raws)), {
    ok: true,
    reasonCode: 'scoped_resource_dominance',
  })
  // The operation-wide K3 lattice cannot see the scoped edge (principal_a's own-project success breaks purity).
  const fs = facts(raws)
  assert.equal(assessCapabilityDominance(buildCapabilityLattice(fs), T, A, B), false)
  assert.equal(rejectedBy(query(raws, { scope: { kind: 'tenant_global' } })), 'not_dominated')
})

test('C59 TP: R2 custody may come from principal_b pre-probe owner read (id addressed in path + echoed)', () => {
  const read = rawEx('b_read', B, 'GET', `/api/projects/${R2}`, 200, {
    id: 7302,
    name: 'B roadmap',
  })
  const raws = [create('a_create', A, 4101, 'A sandbox'), read, ...WITNESS]
  const v = assessScopedCapabilityDominance(
    // No principal_b create mint => no create operation to mint principal_a entitlements through.
    query(raws, { superiorIds: [{ exchangeId: 'b_read', id: R2 }], inferiorEntitledIds: [] }),
  )
  assert.equal(v.ok, true)
})

test('C59 TP: tenant_global scope is exactly the K3 lattice', () => {
  const raws = [settings('a_x', A, R2, 403), settings('b_x', B, R2, 200)]
  const v = assessScopedCapabilityDominance(
    query(raws, { scope: { kind: 'tenant_global' }, superiorIds: [], inferiorEntitledIds: [] }),
  )
  assert.deepEqual(v, { ok: true, reasonCode: 'tenant_global_dominance' })
})

// ---- Adversarial FP bypasses (all MUST fail closed) ----------------------------------------------------------

interface CorpusPin {
  inferior: string
  superior: string
  scopeId: string
  superiorIds: CustodyIdClaim[]
  inferiorEntitledIds: CustodyIdClaim[]
  expectedRejectedBy: string
}
interface CorpusCase {
  expected: { confirmed: boolean }
  personas: Array<{ handle: string; tenant: string }>
  exchanges: Array<{
    id: string
    arm: string
    method: string
    pathAndQuery: string
    persona: string
    status: number
    body: string
    requestJson?: unknown
  }>
  c59Pins: CorpusPin
}
/** Pre-probe scoped query from a corpus case; `drop` removes exchanges, `pin` overrides claims. */
function corpusQuery(
  id: string,
  drop: readonly string[] = [],
  pin: Partial<CorpusPin> = {},
): { q: ScopedDominanceQuery; c: CorpusCase } {
  const c = JSON.parse(
    readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8'),
  ) as CorpusCase
  const tenantOf = new Map(c.personas.map(p => [p.handle, p.tenant]))
  const raws = c.exchanges
    .filter(ex => ex.arm !== 'probe' && !drop.includes(ex.id))
    .map(ex =>
      rawEx(ex.id, ex.persona, ex.method, ex.pathAndQuery, ex.status, JSON.parse(ex.body), {
        tenant: tenantOf.get(ex.persona)!,
        ...(ex.requestJson === undefined ? {} : { requestJson: ex.requestJson }),
      }),
    )
  const p = { ...c.c59Pins, ...pin }
  const q: ScopedDominanceQuery = {
    facts: facts(raws),
    tenant: tenantOf.get(p.inferior)!,
    inferior: p.inferior,
    superior: p.superior,
    scope: { kind: 'resource', id: p.scopeId },
    superiorIds: p.superiorIds,
    inferiorEntitledIds: p.inferiorEntitledIds,
  }
  return { q, c }
}

const CORPUS_PINS: ReadonlyArray<readonly [string, string]> = [
  ['r305-c59-scoped-lattice-unentitled-counter-veto-fp', 'counter_cell_veto'],
  ['r305-c59-review-mutation-echo-entitlement-fp', 'custody_claim_unverified'],
  ['r305-c59-review-list-read-entitlement-fp', 'custody_claim_unverified'],
  ['r305-c59-review2-resolve-echo-create-op-fp', 'custody_claim_unverified'],
  ['r305-c59-review2-renamed-variable-scope-purity-fp', 'not_dominated_on_scope'],
  ['r305-c59-review3-secondary-fk-entitlement-fp', 'custody_claim_unverified'],
]
test('C59 FP corpus pins: unentitled counters veto; echoed ids never attest principal_a entitlement', () => {
  for (const [id, want] of CORPUS_PINS) {
    const { q, c } = corpusQuery(id)
    assert.equal(c.expected.confirmed, false, id)
    assert.equal(c.c59Pins.expectedRejectedBy, want, id)
    assert.equal(rejectedBy(q), want, id)
  }
  // Controls: the veto IS the unentitled 5550 counter, and the echo claim IS what the custody check rejects.
  const unentitled = 'r305-c59-scoped-lattice-unentitled-counter-veto-fp'
  assert.equal(rejectedBy(corpusQuery(unentitled, ['a_r3', 'b_r3']).q), null)
  const echo = 'r305-c59-review-mutation-echo-entitlement-fp'
  const ent = [{ exchangeId: 'a_create', id: R1 }]
  assert.equal(
    rejectedBy(corpusQuery(echo, [], { inferiorEntitledIds: ent }).q),
    'counter_cell_veto',
  )
  // Round 2: the resolve echo IS what opens the forged create op; the aliased R2 success IS the purity break.
  const resolve = 'r305-c59-review2-resolve-echo-create-op-fp'
  const resolvePin = { superiorIds: [{ exchangeId: 'b_create', id: R2 }], inferiorEntitledIds: [] }
  assert.equal(rejectedBy(corpusQuery(resolve, [], resolvePin).q), 'counter_cell_veto')
  const purity = 'r305-c59-review2-renamed-variable-scope-purity-fp'
  assert.equal(rejectedBy(corpusQuery(purity, ['a_r2_alt']).q), null)
  // Round 3: the fresh secondary FK leaf IS what the custody check rejects; unclaimed, the 5550 counter vetoes.
  const fk = 'r305-c59-review3-secondary-fk-entitlement-fp'
  assert.equal(rejectedBy(corpusQuery(fk, [], { inferiorEntitledIds: [] }).q), 'counter_cell_veto')
  const fkPrimary = { inferiorEntitledIds: [{ exchangeId: 'a_create', id: R1 }] }
  assert.equal(rejectedBy(corpusQuery(fk, [], fkPrimary).q), 'counter_cell_veto')
  assert.equal(rejectedBy(corpusQuery(fk, ['a_r3', 'b_r3']).q), 'custody_claim_unverified')
})

test('C59 FP (R3-05 review 2): a principal_a success on R2 that no slot binds still breaks scope purity', () => {
  const ok = { id: 7302, settings: SETTINGS }
  for (const [path, body] of [
    ['/api/projects/%37302/settings', SETTINGS],
    ['/api/projects/7302;v=1/settings', { ...SETTINGS, rev: 2 }],
  ] as const) {
    const alias = rawEx('a_alias', A, 'PATCH', path, 200, ok, { requestJson: body })
    const raws = [...CREATES, ...WITNESS, alias]
    assert.equal(
      rejectedBy(query(raws, { inferiorEntitledIds: [] })),
      'not_dominated_on_scope',
      path,
    )
  }
  assert.equal(rejectedBy(query([...CREATES, ...WITNESS], { inferiorEntitledIds: [] })), null)
})

test('C59 FP (R3-05 review): mutation echoes, side-effect slots, op-key aliases and replay doubt keep vetoing', () => {
  const echo = (id: string, path: string, body: unknown) =>
    rawEx(id, A, 'POST', path, 200, body, { requestJson: { q: 'ops' } })
  const r3 = (path: string, extra: Extra = {}) => [
    rawEx(
      'a_r3',
      A,
      'PATCH',
      path,
      200,
      { id: 5550, settings: SETTINGS },
      {
        requestJson: SETTINGS,
        ...extra,
      },
    ),
    settings('b_r3', B, '5550', 403),
  ]
  for (const [id, body] of [
    ['a_search', { items: [{ id: 5550, name: 'C ops' }] }],
    ['a_accept', { project: { id: 5550, name: 'C ops' } }],
  ] as const) {
    const raws = [
      ...CREATES,
      echo(id, `/api/projects/${id}`, body),
      ...r3('/api/projects/5550/settings'),
      ...WITNESS,
    ]
    const claims = [...ENT, { exchangeId: id, id: '5550' }]
    assert.equal(
      rejectedBy(query(raws, { inferiorEntitledIds: claims })),
      'custody_claim_unverified',
      id,
    )
  }
  // An entitled R1 success that also names an unentitled resource is not byte-identical to the R2 witness.
  for (const extra of [
    { pathAndQuery: `/api/projects/${R1}/settings?project=5550` },
    { requestJson: { ...SETTINGS, mirror: '5550' } },
    { requestJson: { ...SETTINGS, applyTo: ['5550'] } },
  ]) {
    const a1 = rawEx(
      'a_r1',
      A,
      'PATCH',
      `/api/projects/${R1}/settings`,
      200,
      { id: 4101, settings: SETTINGS },
      {
        requestJson: SETTINGS,
        ...extra,
      },
    )
    const raws = [...CREATES, a1, settings('b_r3', B, '5550', 403), ...WITNESS]
    assert.equal(rejectedBy(query(raws)), 'counter_cell_veto', JSON.stringify(extra))
  }
  // Path aliases of the same operation on an unattested resource, and a replay-unstable success, still veto.
  for (const path of [
    '/API/projects/5550/settings',
    '/api/projects/4101/../5550/settings',
    '/api/projects/./5550/settings',
    '/api/projects/%35550/settings',
    '/api/projects/5550;v=1/settings',
    '/api/projects/prj-c/settings',
  ])
    assert.equal(
      rejectedBy(query([...CREATES, ...r3(path), ...WITNESS])),
      'counter_cell_veto',
      path,
    )
  const shape = r3('/api/projects/5550/settings', { requestJson: { ...SETTINGS, extra: 1 } })
  assert.equal(rejectedBy(query([...CREATES, ...shape, ...WITNESS])), 'counter_cell_veto')
  const unstable = query([...CREATES, ...r3('/api/projects/5550/settings'), ...WITNESS])
  const marked = unstable.facts.map(f =>
    f.exchangeId === 'a_r3' ? { ...f, replayVerified: false } : f,
  )
  assert.equal(rejectedBy({ ...unstable, facts: marked }), 'counter_cell_veto')
})

test('C59 FP: success on an unattested resource keeps the operation-wide counter veto', () => {
  const raws = [
    ...CREATES,
    settings('a_r3', A, '5550', 200),
    settings('b_r3', B, '5550', 403),
    ...WITNESS,
  ]
  assert.equal(rejectedBy(query(raws)), 'counter_cell_veto')
  // Entitled R1 success beside it does not launder the unentitled one.
  const both = [...raws, settings('a_r1', A, R1, 200)]
  assert.equal(rejectedBy(query(both)), 'counter_cell_veto')
})

test('C59 FP: entitlement is mint-only (read access or client-chosen ids never attest principal_a ownership)', () => {
  const base = [...CREATES, settings('a_r1', A, R1, 200), settings('b_r1', B, R1, 403), ...WITNESS]
  const aRead = rawEx('a_read', A, 'GET', `/api/projects/${R1}`, 200, { id: 4101, name: 'shared' })
  assert.equal(
    rejectedBy(
      query([...base, aRead], { inferiorEntitledIds: [{ exchangeId: 'a_read', id: R1 }] }),
    ),
    'custody_claim_unverified',
  )
  const put = rawEx(
    'a_put',
    A,
    'PUT',
    `/api/projects/${R1}`,
    200,
    { id: 4101, name: 'x' },
    {
      requestJson: { name: 'x' },
    },
  )
  assert.equal(
    rejectedBy(query([...base, put], { inferiorEntitledIds: [{ exchangeId: 'a_put', id: R1 }] })),
    'custody_claim_unverified',
  )
  const bodyId = rawEx(
    'a_post',
    A,
    'POST',
    '/api/projects',
    201,
    { id: 4101, name: 'x' },
    {
      requestJson: { ref: '%34101' },
    },
  )
  assert.equal(
    rejectedBy(
      query([...base, bodyId], { inferiorEntitledIds: [{ exchangeId: 'a_post', id: R1 }] }),
    ),
    'custody_claim_unverified',
    'percent-encoded request mention is never a server mint',
  )
  // A create whose response is a list (bulk / echo) never mints: list members are not fresh primary ids.
  const listCreate = rawEx(
    'a_bulk',
    A,
    'POST',
    '/api/projects',
    201,
    [{ id: 4101, name: 'A sandbox' }],
    {
      requestJson: { name: 'A sandbox' },
    },
  )
  const bulk = [
    CREATES[0]!,
    listCreate,
    settings('a_r1', A, R1, 200),
    settings('b_r1', B, R1, 403),
    ...WITNESS,
  ]
  assert.equal(
    rejectedBy(query(bulk, { inferiorEntitledIds: [{ exchangeId: 'a_bulk', id: R1 }] })),
    'custody_claim_unverified',
  )
  // Claims bound to another principal's exchange or a missing exchange fail closed.
  assert.equal(
    rejectedBy(query(base, { inferiorEntitledIds: [{ exchangeId: 'b_create', id: R2 }] })),
    'custody_claim_unverified',
  )
  assert.equal(
    rejectedBy(query(base, { superiorIds: [{ exchangeId: 'nope', id: R2 }] })),
    'custody_claim_unverified',
  )
})

test('C59 FP: superior custody needs a create mint or an addressed owner read, never a list echo', () => {
  const list = rawEx('b_list', B, 'GET', '/api/projects?page=1', 200, {
    items: [{ id: 7302, name: 'B roadmap' }],
  })
  const raws = [create('a_create', A, 4101, 'A sandbox'), list, ...WITNESS]
  assert.equal(
    rejectedBy(query(raws, { superiorIds: [{ exchangeId: 'b_list', id: R2 }] })),
    'custody_claim_unverified',
  )
  assert.equal(
    rejectedBy(query([...CREATES, ...WITNESS], { scope: { kind: 'resource', id: '9999' } })),
    'scope_not_custody_attested',
  )
})

test('C59 FP: an entitled-success that names a principal_b id, or binds through a foreign slot, is not filtered', () => {
  const namesR2 = rawEx(
    'a_r1',
    A,
    'PATCH',
    `/api/projects/${R1}/settings`,
    200,
    {
      id: 4101,
      settings: SETTINGS,
      linked: 7302,
    },
    { requestJson: SETTINGS },
  )
  const raws = [...CREATES, namesR2, settings('b_r1', B, R1, 403), ...WITNESS]
  assert.equal(rejectedBy(query(raws)), 'counter_cell_veto')
  // Same operation key (path id + string `project` body slot), but R1 rides the body slot while R2 binds via the
  // path: a foreign slot signature never filters the counter.
  const tagged = (id: string, actor: string, path: string, project: string, status: number) =>
    rawEx(
      id,
      actor,
      'PATCH',
      path,
      status,
      status < 300 ? { id: 1, settings: SETTINGS } : { error: 'forbidden' },
      {
        requestJson: { ...SETTINGS, project },
      },
    )
  const raws2 = [
    ...CREATES,
    tagged('a_body', A, '/api/projects/1/settings', R1, 200),
    tagged('b_body', B, '/api/projects/1/settings', R1, 403),
    tagged('a_r2', A, `/api/projects/${R2}/settings`, 'none', 403),
    tagged('b_r2', B, `/api/projects/${R2}/settings`, 'none', 200),
  ]
  assert.equal(rejectedBy(query(raws2)), 'counter_cell_veto')
  // Control: the same R1 success through the R2 slot signature (path) IS filtered.
  const raws3 = [
    ...CREATES,
    tagged('a_path', A, `/api/projects/${R1}/settings`, 'none', 200),
    tagged('b_path', B, `/api/projects/${R1}/settings`, 'none', 403),
    tagged('a_r2', A, `/api/projects/${R2}/settings`, 'none', 403),
    tagged('b_r2', B, `/api/projects/${R2}/settings`, 'none', 200),
  ]
  assert.equal(rejectedBy(query(raws3)), null)
})

test('C59 FP: query / pagination values never bind a scope (no witness on R2)', () => {
  const q = (id: string, actor: string, status: number) =>
    rawEx(
      id,
      actor,
      'GET',
      `/api/reports?projectId=${R2}&page=2`,
      status,
      status < 300 ? { report: { total: 9 } } : { error: 'forbidden' },
    )
  // principal_b's own later settings write makes its create a verified collection-create mint.
  const raws = [...CREATES, settings('b_own', B, R2, 200), q('a_q', A, 403), q('b_q', B, 200)]
  assert.equal(rejectedBy(query(raws)), 'not_dominated_on_scope')
})

test('C59 FP: custody id conflicts, principal aliasing and cross-tenant facts fail closed', () => {
  // A later create echoing an already-named id is never a fresh mint.
  const both = [...CREATES, create('a_dup', A, 7302, 'dup'), ...WITNESS]
  assert.equal(
    rejectedBy(query(both, { inferiorEntitledIds: [{ exchangeId: 'a_dup', id: R2 }] })),
    'custody_claim_unverified',
  )
  // principal_b's owner read of principal_a's minted project cannot make it a principal_b id too.
  const bReadsR1 = rawEx('b_read_r1', B, 'GET', `/api/projects/${R1}`, 200, {
    id: 4101,
    name: 'A sandbox',
  })
  const sup2 = [...SUP, { exchangeId: 'b_read_r1', id: R1 }]
  assert.equal(
    rejectedBy(query([...CREATES, bReadsR1, ...WITNESS], { superiorIds: sup2 })),
    'custody_id_conflict',
  )
  assert.equal(rejectedBy(query([...CREATES, ...WITNESS], { superior: A })), 'missing_principal')
  const crossTenant = [
    ...CREATES,
    rawEx(
      'a_r2',
      A,
      'PATCH',
      `/api/projects/${R2}/settings`,
      403,
      { error: 'forbidden' },
      {
        requestJson: SETTINGS,
        tenant: 'tenant-b',
      },
    ),
    settings('b_r2', B, R2, 200),
  ]
  assert.equal(rejectedBy(query(crossTenant)), 'not_dominated_on_scope')
})

test('C59 FP: reverse counters, dominance cycles and impure scoped cells never order principals', () => {
  const reverse = [
    ...CREATES,
    ...WITNESS,
    rawEx('b_del', B, 'DELETE', `/api/projects/${R2}/archive`, 403, { error: 'forbidden' }),
    rawEx('a_del', A, 'DELETE', `/api/projects/${R2}/archive`, 200, { id: 7302, archived: true }),
  ]
  assert.equal(rejectedBy(query(reverse)), 'counter_cell_veto')
  // a < b (settings), b < c (export), c < a (audit): a three-principal cycle with no direct a/b counter.
  const C = 'p_c4d7'
  const op = (id: string, actor: string, sub: string, status: number) =>
    rawEx(
      id,
      actor,
      'GET',
      `/api/projects/${R2}/${sub}`,
      status,
      status < 300 ? { id: 7302, [sub]: { rows: 3 } } : { error: 'forbidden' },
    )
  const cyc = [
    ...CREATES,
    ...WITNESS,
    op('b_exp', B, 'export', 403),
    op('c_exp', C, 'export', 200),
    op('c_aud', C, 'audit', 403),
    op('a_aud', A, 'audit', 200),
  ]
  assert.equal(rejectedBy(query(cyc)), 'dominance_cycle')
  const impure = [...CREATES, ...WITNESS, settings('b_r2_again', B, R2, 403)]
  assert.equal(rejectedBy(query(impure)), 'not_dominated_on_scope')
})

test('C59 ceilings: kernel mirrors equal the registered values; overflow fails closed', () => {
  assert.equal(KERNEL_MAX_SCOPE_CELLS, MAX_SCOPE_CELLS)
  assert.equal(KERNEL_MAX_SLOTS_PER_FACT, MAX_SLOTS_PER_FACT)
  const deep = `/api/projects/${R2}/${'x/'.repeat(MAX_SLOTS_PER_FACT)}settings`
  const overflow = [
    ...CREATES,
    rawEx('a_deep', A, 'PATCH', deep, 403, { error: 'forbidden' }, { requestJson: SETTINGS }),
    rawEx(
      'b_deep',
      B,
      'PATCH',
      deep,
      200,
      { id: 7302, settings: SETTINGS },
      { requestJson: SETTINGS },
    ),
  ]
  assert.equal(
    rejectedBy(query(overflow)),
    'not_dominated_on_scope',
    'over-slot facts never bind R2',
  )
  const many = Array.from({ length: MAX_SCOPE_CELLS + 1 }, (_, i) =>
    rawEx(`n${i}`, `p_n${i}`, 'GET', `/api/projects/${R2}`, 403, { error: 'forbidden' }),
  )
  assert.equal(rejectedBy(query([...CREATES, ...WITNESS, ...many])), 'scope_cells_oversized')
})

test('QA c60-2e65175823: an entitled-success served as HTML naming a principal_b id is not filtered', () => {
  const page = (body: string, contentType: string) =>
    rawEx('a_r1', A, 'PATCH', `/api/projects/${R1}/settings`, 200, undefined, {
      requestJson: SETTINGS,
      responseHeaders: { 'content-type': contentType },
      responseBody: body,
    })
  const run = (a: RawFactExchangeInput) =>
    rejectedBy(query([...CREATES, a, settings('b_r1', B, R1, 403), ...WITNESS]))
  // Clean twin: the raw HTML body names R2 in a breadcrumb: the veto stays up (it lifted when only JSON was read).
  const crumb = `<nav><a href="/projects/${R1}">A sandbox</a> <a href="/projects/${R2}">linked</a></nav>`
  assert.equal(run(page(crumb, 'text/html')), 'counter_cell_veto')
  // Vulnerable twin: a complete HTML body that never names R2 is filtered (entitled), as its JSON twin is.
  const own = `<nav><a href="/projects/${R1}">A sandbox</a></nav><p>visibility: team</p>`
  assert.equal(run(page(own, 'text/html')), null)
})

test('R3-05 r305-qa-05ed: an unstable closing edge keeps a scoped 3-cycle poisoned (matches its decisive twin)', () => {
  const C = 'p_c5d7'
  const read = (id: string, actor: string, op: string, status: number) =>
    rawEx(
      id,
      actor,
      'GET',
      `/api/projects/${R2}/${op}`,
      status,
      status < 300 ? { id: 7302, [op]: { rows: 3 } } : { error: 'forbidden' },
    )
  // A < B (settings), B < C (audit), C < A (export): the closing edge's C denial is replay-unstable or decisive.
  const raws = [
    ...CREATES,
    ...WITNESS,
    read('b_audit', B, 'audit', 403),
    read('c_audit', C, 'audit', 200),
    read('c_export', C, 'export', 403),
    read('a_export', A, 'export', 200),
  ]
  const verdict = (unstable: boolean, drop: readonly string[] = []) => {
    const q = query(raws.filter(r => !drop.includes(r.exchangeId)))
    const fs = unstable
      ? q.facts.map(f => (f.exchangeId === 'c_export' ? { ...f, replayVerified: false } : f))
      : q.facts
    return rejectedBy({ ...q, facts: fs })
  }
  assert.equal(verdict(false), 'dominance_cycle', 'decisive twin: the witness cycle poisons A < B')
  assert.equal(
    verdict(true),
    'dominance_cycle',
    'an unstable closing denial may be a denial: still a cycle',
  )
  // Control: with the closing edge gone the chain is acyclic and A < B confirms.
  assert.equal(verdict(false, ['c_export', 'a_export']), null)
  assert.equal(verdict(true, ['a_export']), null)
})
