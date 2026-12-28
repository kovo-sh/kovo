// @kernel @fixes kernel-r305-qa-recall-39041f-98286f20f7d7-p0-579363e665 kernel-r305-qa-recall-39041f-98286f20f7d7-p0-ba71b0d28c
/**
 * R3-05 closed loop: a pending state or a second tenant past the JSON walk ceiling is unseen, never absent. Family
 * `r305_cx_clipped_veto_marker` hides one behind filler; each round here also has a confirming twin beside the boundary.
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { test } from 'node:test'

import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import { R305_CX_VARIANTS } from '../scripts/lib/clean-twin-mutators-r305-cx-clipped-veto-marker-7af6e1d72ee4.mts'
import { compositeEntries } from '../scripts/lib/corpus-entry-builder.mts'
import {
  loadCorpus,
  replayCase,
  replayRoute,
  type CorpusCase,
} from '../scripts/lib/tp-invariance-replay.mts'
import { intermediateLifecycleState } from '../src/server/kernel/oracles/family-2.ts'
import { parsePersonaPrivilegeProfile } from '../src/server/kernel/receipts/composite-terminal-1.ts'
import { evaluateExchangeTenantPrivilege } from '../src/server/kernel/receipts/composite-terminal-2.ts'
import { isUnverifiedTargetProbeStub } from '../src/server/proof-receipt.ts'
import { KERNEL_JSON_WALK_MAX_NODES } from '../src/server/kernel/support/bounded-json-walk.ts'
import { buildCapOriginIndex } from '../src/server/v8-oracle-hydrate.ts'

const corpus = loadCorpus(resolve(import.meta.dirname, '..'))
const caseOf = (id: string): CorpusCase => {
  const found = corpus.find(c => c.id === id)
  assert.ok(found, id)
  return found
}
const CREATE = caseOf('r305-clipped-pending-create-7af6e1d72ee4-fp')
const EXPORT = caseOf('r305-clipped-second-tenant-7af6e1d72ee4-fp')
const LONG = Array.from({ length: KERNEL_JSON_WALK_MAX_NODES + 1 }, () => 'k')
const CONFIRMED = { confirmed: true, reason: 'confirmed' }

type Json = Record<string, unknown>
/** `c` with the JSON body of exchange `id` rewritten. */
const edit = (c: CorpusCase, id: string, f: (body: Json) => Json): CorpusCase => ({
  ...c,
  exchanges: c.exchanges.map(x =>
    x.id === id ? { ...x, body: JSON.stringify(f(JSON.parse(x.body!) as Json)) } : x,
  ),
})
const transfer = (accountIds: string[], answered: string, listed: string): CorpusCase =>
  edit(
    edit(CREATE, 'prb', b => ({ ...b, accountIds, status: answered })),
    'after',
    b => ({ transfers: (b.transfers as Json[]).map(t => ({ ...t, status: listed })) }),
  )
const exported = (accountIds: string[], owner: string): CorpusCase =>
  edit(EXPORT, 'prb', b => ({ ...b, accountIds, owner: { tenantId: owner } }))

const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
  p => mutatorCategoryOf(p.name) === 'r305_cx_clipped_veto_marker',
)
const twinOf = (p: (typeof points)[number], input: CorpusCase): CorpusCase | null => {
  const oracle = replayRoute(input) === 'composite' ? 'composite_receipt' : 'proof_receipt'
  const r = p.mutate({ kind: 'oracle_input', oracle, input })
  return r.applied && r.mutated.kind === 'oracle_input' ? (r.mutated.input as CorpusCase) : null
}

test('FP: a pending create rejects, its state read or past the ceiling', () => {
  for (const ids of [['k'], LONG])
    assert.equal(replayCase(transfer(ids, 'pending', 'pending')).confirmed, false)
})

test('TP twin: a clipped create confirms once a readable readback shows it took effect', () => {
  for (const ids of [['k'], LONG])
    assert.deepEqual(replayCase(transfer(ids, 'approved', 'approved')), CONFIRMED)
})

test('a clipped readback: a pending state past the ceiling keeps the target a stub, none at all clears it', () => {
  const ROUTE = '/api/v1/workspace/settings/publish'
  const target = { origin: 'http://127.0.0.1:4410', method: 'POST', pathAndQuery: ROUTE }
  const entry = (id: string, seq: number, arm: string, method: string, json: unknown) => ({
    ...{ exchangeId: id, seq, origin: target.origin, timestampMs: 1000 * seq },
    step: {
      ...{ id, arm, method, route: ROUTE, pathAndQuery: ROUTE, status: 200, json },
      ...{ body: JSON.stringify(json), requestHeaders: {} },
      actor: { handle: 'member_a', role: 'member', tenant: 'org_a', auth: 'bearer' },
      responseHeaders: { 'content-type': 'application/json' },
    },
  })
  const stub = (tail: Json): boolean =>
    isUnverifiedTargetProbeStub(
      { vulnClass: 'cross_tenant_write', target } as never,
      [
        entry('prb', 1, 'probe', 'POST', { ok: true }),
        entry('rb', 2, 'control', 'GET', {
          tenantId: 'org_b',
          name: 'Q roadmap',
          ids: LONG,
          ...tail,
        }),
      ] as never,
    )
  assert.equal(stub({ status: 'pending' }), true)
  assert.equal(stub({}), false)
})

test('FP: an export of the prober own tenant rejects, its owner read or past the ceiling', () => {
  for (const ids of [['k'], LONG])
    assert.deepEqual(replayCase(exported(ids, 'org_a')), {
      confirmed: false,
      reason: 'attacker_provenance/-',
    })
})

test('TP twin: a readable export of one foreign tenant confirms for the dual member', () => {
  assert.deepEqual(replayCase(exported(['k'], 'org_c')), CONFIRMED)
})

/** The acting tenant the export's terminal exchange resolves to for the dual member. */
const actingTenant = (c: CorpusCase) => {
  const terminal = compositeEntries(c, false, null, 'clipped-veto-marker-test-key').at(-1)!
  const { handle, role, roleLabel } = c.personas[0]!
  const profile = parsePersonaPrivilegeProfile(handle, role, roleLabel)
  return evaluateExchangeTenantPrivilege(terminal, profile, buildCapOriginIndex([], /^anon$/), {
    ...{ isTermHop: true, isDualTenantAbac: false, allowDualAbacPrimeHop: false },
  })
}

test('TP twin: a readable response resolves the one foreign tenant it names', () => {
  assert.deepEqual(actingTenant(exported(['k'], 'org_c')), {
    forbidden: false,
    resolvedTenant: 'org_c',
  })
})

test('FP: a response past the ceiling resolves no tenant', () => {
  const { forbidden, resolvedTenant, reason } = actingTenant(exported(LONG, 'org_a'))
  assert.deepEqual([forbidden, resolvedTenant], [true, null])
  assert.match(reason ?? '', /past the read ceiling/)
})

test('the lifecycle reading is `unread` only when the walk clipped before a state the body holds', () => {
  const state = (json: unknown): string | null => intermediateLifecycleState(json, 201).state
  assert.equal(state({ ids: LONG }), null, 'no lifecycle member anywhere: nothing is unseen')
  assert.equal(state({ ids: LONG, note: 'the "status": is pending' }), null, 'text is no member')
  assert.equal(state({ ids: LONG, job: { 'x.Status': ['queued'] } }), 'unread')
  assert.equal(state({ ids: LONG, requiresApproval: true }), 'unread')
  assert.equal(state({ ids: LONG, approved: false }), 'unread')
  let deep: unknown = { status: 'pending' }
  for (let i = 0; i < 100_000; i += 1) deep = { child: deep }
  assert.equal(state(deep), 'unread', 'nested past the walk and the serializer')
  assert.equal(state({ ids: LONG, status: 'pending' }), 'unread')
  assert.equal(state({ status: 'pending', ids: LONG }), 'pending')
  assert.equal(state({ status: 'approved', ids: LONG }), null)
  assert.equal(state({ ids: ['k'] }), null)
})

test('every variant is registered, and turns a confirming round into one that rejects', () => {
  assert.deepEqual(
    points.map(p => `${p.name}/${p.variant}`).sort(),
    Object.entries(R305_CX_VARIANTS)
      .flatMap(([name, vs]) => vs.map(v => `${name}/${v}`))
      .sort(),
  )
  for (const p of points) {
    const seed =
      p.name === 'hidePendingState'
        ? transfer(['k'], 'approved', 'approved')
        : exported(['k'], 'org_c')
    assert.deepEqual(replayCase(seed), CONFIRMED)
    const twin = twinOf(p, seed)
    assert.ok(twin, `${p.name}/${p.variant} applies`)
    assert.equal(replayCase(twin).confirmed, false, `${p.name}/${p.variant}`)
    assert.equal(twinOf(p, twin), null, `${p.name}/${p.variant} never mutates twice`)
  }
})

test('FP: no mutant of any confirming corpus round confirms', () => {
  const applied = new Set<string>()
  for (const c of corpus.filter(x => x.side === 'tp'))
    for (const p of points) {
      const twin = twinOf(p, c)
      if (!twin) continue
      applied.add(p.name)
      assert.equal(replayCase(twin).confirmed, false, `${p.name}/${p.variant} ${c.id}`)
    }
  assert.equal(applied.size, 2, 'both mutators apply to the corpus')
})
