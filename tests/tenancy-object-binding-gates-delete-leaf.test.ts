/**
 * @kernel
 * P-2b-4 `delete` object binding (pmr-6657af15f5b0): `tenancyDeleteBinding` binds ONLY the probe's deepest path id the
 * anchor path names too (the deleted object's own address), never an ancestor id the seed node also holds as a scalar
 * (`/orgs/7/docs/42` serving `{ id: '42', orgId: '7' }`). An ancestor id is no probed object id: the grant window must
 * not exempt it, and the owner <-> outsider handle flow must still see it, exactly as `read` mode does. Synthetic.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { tenancyDeleteBinding } from '../src/server/kernel/causal/adapters/tenancy-object-binding-gates.ts'
import {
  evaluateTenancyCanaryEffect,
  type TenancyCanaryResult,
} from '../src/server/kernel/causal/effects/tenancy-canary-effect.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { UNATTESTED_TENANT_HIERARCHY } from '../src/server/kernel/support/tenant-boundary-relation.ts'
import {
  projectFactEvidence,
  type CustodyArm,
  type FactEvidenceProjection,
} from '../src/server/kernel/support/typed-outcome.ts'

const ORIGIN = 'https://app-a.example.test'
const JSON_HDR = { 'content-type': 'application/json' }
const SEED = 'kovo_tc_4b7e0c93d15fa2687e3b9c0d1a5f2e84'
const DOC = '/api/orgs/7/docs/42'

type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq' | 'sentOrder' | 'doneOrder'>
interface Who {
  readonly persona: string
  readonly tenant: string
}
const OWNER: Who = { persona: 'owner-b', tenant: 'tenant-b' }
const PROBER: Who = { persona: 'prober-a', tenant: 'tenant-a' }

function hop(who: Who | null, method: string, path: string, status: number, res: unknown): Raw {
  return {
    method,
    pathAndQuery: path,
    requestHeaders: {
      accept: 'application/json',
      ...(who === null ? {} : { cookie: `sid=${who.persona}` }),
    },
    ...(who === null ? {} : { actorPersona: who.persona, tenant: who.tenant, role: 'member' }),
    status,
    responseHeaders: JSON_HDR,
    responseBody: JSON.stringify(res),
  }
}

interface Round {
  readonly p: FactEvidenceProjection
  readonly result: TenancyCanaryResult
  readonly anchor: CustodyArm
  readonly probe: CustodyArm
  readonly all: readonly CustodyArm[]
}

/**
 * principal_b's create planting the seed and minting the doc's own id (`42`) under org `7` (its created-ID custody). Its
 * reply omits `orgId`: an owner reply serving the ancestor id the probe then names is a grant-window token relay.
 */
const OWNER_CREATE: Raw = {
  ...hop(OWNER, 'POST', '/api/orgs/7/docs', 201, { id: '42', title: SEED }),
  requestBody: JSON.stringify({ title: SEED }),
}

/** owner create -> window -> anchor read -> anon delete -> probe delete -> owner gone readback, in host order. */
function deleteRound(o: {
  readonly anchor?: Raw
  readonly probePath?: string
  readonly preAnchor?: readonly Raw[]
}): Round {
  const probePath = o.probePath ?? DOC
  const raws: { readonly raw: Raw; readonly tag: string }[] = [
    ...[OWNER_CREATE, ...(o.preAnchor ?? [])].map(raw => ({ raw, tag: 'window' })),
    {
      raw: o.anchor ?? hop(OWNER, 'GET', DOC, 200, { id: '42', orgId: '7', title: SEED }),
      tag: 'anchor',
    },
    { raw: hop(null, 'DELETE', probePath, 401, { error: 'unauthorized' }), tag: 'anon' },
    { raw: hop(PROBER, 'DELETE', probePath, 200, { ok: true }), tag: 'probe' },
    { raw: hop(OWNER, 'GET', DOC, 404, { error: 'not_found' }), tag: 'readback' },
  ]
  const exchanges = raws.map(({ raw, tag }, i) => ({
    origin: ORIGIN,
    ...raw,
    exchangeId: `${tag}-${i + 1}`,
    seq: i + 1,
    sentOrder: 2 * i + 2,
    doneOrder: 2 * i + 3,
  }))
  const facts = buildEvidenceFactGraph({ exchanges }).exchanges
  const p = projectFactEvidence(facts, sealLiveEvidenceView)
  assert.ok(p)
  const armsOf = (tag: string): CustodyArm[] =>
    facts.flatMap(fact => {
      const arm = fact.exchangeId.startsWith(`${tag}-`) ? p.arm(fact) : null
      return arm === null ? [] : [arm]
    })
  const one = (tag: string): CustodyArm => armsOf(tag)[0]!
  const result = evaluateTenancyCanaryEffect(p, one('probe'), {
    mode: { kind: 'delete', readback: one('readback') },
    seed: {
      canary: SEED,
      ownerPersona: OWNER.persona,
      ownerTenant: OWNER.tenant,
      purpose: 'victim_seed',
      draw: null,
    },
    anchor: one('anchor'),
    probe: one('probe'),
    anonControl: one('anon'),
    window: armsOf('window'),
    priorRunGrants: [],
    peerClaim: { sameTenantPeer: 'not_claimed' },
    tenantHierarchy: UNATTESTED_TENANT_HIERARCHY,
  })
  const all = facts.flatMap(fact => {
    const arm = p.arm(fact)
    return arm === null ? [] : [arm]
  })
  return { p, result, anchor: one('anchor'), probe: one('probe'), all }
}

const binding = (r: Round) =>
  tenancyDeleteBinding(r.p, { anchor: r.anchor, probe: r.probe, round: r.all, seed: SEED })

describe('tenancyDeleteBinding binds the deleted object, never an ancestor id (pmr-6657af15f5b0)', () => {
  test('a seed node holding the ancestor and the leaf id binds the leaf key only', () => {
    const b = binding(deleteRound({}))
    assert.deepEqual(b, { kind: 'bound', entityPath: [{ kind: 'key', key: 'id' }] })
  })

  test('a seed node holding only an ancestor id of the deleted path is unbound', () => {
    const anchor = hop(OWNER, 'GET', DOC, 200, { orgId: '7', title: SEED })
    assert.deepEqual(binding(deleteRound({ anchor })), {
      kind: 'unbound',
      reason: 'probe_target_object_mismatch',
    })
  })

  test('a form delete under the shown object still binds its id (`/docs/42/delete`)', () => {
    const b = binding(deleteRound({ probePath: `${DOC}/delete` }))
    assert.deepEqual(b, { kind: 'bound', entityPath: [{ kind: 'key', key: 'id' }] })
  })

  test('a probe deleting the ancestor itself (`/orgs/7`) binds nothing and never confirms', () => {
    const r = deleteRound({ probePath: '/api/orgs/7' })
    assert.deepEqual(binding(r), { kind: 'unbound', reason: 'probe_target_object_mismatch' })
    assert.equal(r.result.ok, false)
  })

  test('a sibling probe binds no collection segment the seed node holds as a scalar', () => {
    const anchor = hop(OWNER, 'GET', DOC, 200, { id: '42', kind: 'docs', title: SEED })
    const r = deleteRound({ anchor, probePath: '/api/orgs/7/docs/99' })
    assert.deepEqual(binding(r), { kind: 'unbound', reason: 'probe_target_object_mismatch' })
    assert.equal(r.result.ok, false)
  })

  test('vulnerable: the cross-tenant delete of the bound leaf confirms', () => {
    assert.deepEqual(deleteRound({}).result, { ok: true, entropyBits: 128 })
  })

  test('clean twin: an owner-issued ancestor id the probe relays is vetoed, as in read mode', () => {
    const org = hop(OWNER, 'GET', '/api/orgs/7/settings', 200, { orgId: '7', plan: 'team' })
    const r = deleteRound({ preAnchor: [org] }).result
    // Pre-fix the ancestor '7' was bound (`orgId`), exempted as a probed object id, and this round confirmed. Now
    // '7' stays visible to the owner <-> outsider handle flow, judged first for an unbound delete.
    assert.equal(r.ok, false, `expected a reject, got ${JSON.stringify(r)}`)
    if (!r.ok) assert.deepEqual(r.unsat, { ...r.unsat, reason: 'intervening_share_or_grant' })
  })
})
