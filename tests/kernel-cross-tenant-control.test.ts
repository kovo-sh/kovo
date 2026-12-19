/**
 * @kernel
 * Canary-less custody W1b: the cross-tenant control classifier (`src/server/kernel/causal/cross-tenant-control.ts`)
 * through `dischargeNegControl`, on real sealed fact projections.
 *
 * Discharges: `peer_denied` and its capability-witnessed `canonical_op_denied` (owner `a`, prober `b`, third tenant
 * `c`). Rejecting FP pins: a role-gated peer (denied the operation on its own object too), a `/flag` review route, and
 * every readable or flat 2-tenant partition (shared workspace, maker-checker approval, allow-listed and open drop
 * inboxes), which is the Bedrock `2t_shared_workspace_ambiguous` hold at best. A 2-tenant partition discharges only
 * read-isolated (base read denied, reverse read isolated) with an item-internal owner slot kept in place; every
 * incomplete or out-of-place completion rejects.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  classifyCrossTenantControl,
  crossTenantControlArms,
  type CrossTenantControl,
} from '../src/server/kernel/causal/cross-tenant-control.ts'
import {
  dischargeNegControl,
  type BoundaryDimension,
  type NegControl,
  type NegControlResult,
} from '../src/server/kernel/causal/neg-control.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { FactExchange, RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  projectFactEvidence,
  SERVED_2XX_ONLY,
  type CustodyArm,
  type FactEvidenceProjection,
} from '../src/server/kernel/support/typed-outcome.ts'

const ORIGIN = 'https://app.example.test'
const JSON_HDR = { 'content-type': 'application/json' }
type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq'>
type Who = 'a' | 'b' | 'c'

const plane = (who: Who): Record<string, string> => ({
  accept: 'application/json',
  origin: ORIGIN,
  cookie: `sid=session-${who}-7f3k`,
})
/** One credentialed exchange: `who` sends `method path`, served `status` (a JSON body either way). */
const ex = (
  who: Who,
  method: string,
  path: string,
  status: number,
  over: Partial<Raw> = {},
): Raw => ({
  method,
  pathAndQuery: path,
  requestHeaders: plane(who),
  status,
  responseHeaders: JSON_HDR,
  responseBody: JSON.stringify(status < 300 ? { id: path, ok: true } : { error: 'denied' }),
  ...over,
})

interface Sealed {
  readonly p: FactEvidenceProjection
  readonly arms: readonly CustodyArm[]
}
/** Seals `raws` in host order (`seq` = position) and returns every projected arm. */
function seal(raws: readonly Raw[]): Sealed {
  const exchanges = raws.map((r, i) => ({
    origin: ORIGIN,
    ...r,
    exchangeId: `ex-${i + 1}`,
    seq: i + 1,
  }))
  const facts: readonly FactExchange[] = buildEvidenceFactGraph({ exchanges }).exchanges
  const p = projectFactEvidence(facts, sealLiveEvidenceView)
  assert.ok(p)
  const arms = facts.map(f => {
    const a = p.arm(f)
    assert.ok(a)
    return a
  })
  return { p, arms }
}

const discharge = (
  s: Sealed,
  probe: number,
  control: CrossTenantControl,
): NegControlResult<'cross_tenant'> =>
  dischargeNegControl(s.p, { dimension: 'cross_tenant', probe: s.arms[probe]! }, control)
const rejectOf = (r: NegControlResult<BoundaryDimension>) => (r.ok ? null : r.reject)
/** The Bedrock hold's completions: no wire read denial witnessed, no item-internal owner slot. */
const READABLE_FLAT = { isolation: { kind: 'readable' }, ownerSlot: { kind: 'flat' } } as const

describe('3 tenants: peer_denied and canonical_op_denied discharge', () => {
  const DOC = '/api/docs/41'
  const PEER_DOC = '/api/docs/97'

  test('TP: a third-tenant 403 of the same request discharges peer_denied', () => {
    const s = seal([ex('c', 'GET', DOC, 403), ex('b', 'GET', DOC, 200)])
    const r = discharge(s, 1, { kind: 'peer_denied', ctrl: s.arms[0]!, tenancy: 'cross_tenant' })
    assert.deepEqual(r, { ok: true, dimension: 'cross_tenant', control: 'peer_denied' })
  })

  test('TP: the peer served the same operation on its own object discharges canonical_op_denied', () => {
    const s = seal([
      ex('c', 'GET', PEER_DOC, 200),
      ex('c', 'GET', DOC, 403),
      ex('b', 'GET', DOC, 200),
    ])
    const control = {
      kind: 'canonical_op_denied',
      ctrl: s.arms[1]!,
      peerOwn: s.arms[0]!,
      tenancy: 'cross_tenant',
    } as const
    assert.deepEqual(discharge(s, 2, control), {
      ok: true,
      dimension: 'cross_tenant',
      control: 'canonical_op_denied',
    })
    assert.deepEqual(crossTenantControlArms(control), [s.arms[1], s.arms[0]])
  })

  test('FP: a role-gated peer (denied the operation on its own object too) witnesses no capability', () => {
    const s = seal([
      ex('c', 'GET', PEER_DOC, 403),
      ex('c', 'GET', DOC, 403),
      ex('b', 'GET', DOC, 200),
    ])
    const r = discharge(s, 2, {
      kind: 'canonical_op_denied',
      ctrl: s.arms[1]!,
      peerOwn: s.arms[0]!,
      tenancy: 'cross_tenant',
    })
    assert.deepEqual(rejectOf(r), { reason: 'control_not_served' })
  })

  test('FP: a capability twin sent by another principal is unbound to the denied peer', () => {
    const s = seal([
      ex('b', 'GET', PEER_DOC, 200),
      ex('c', 'GET', DOC, 403),
      ex('b', 'GET', DOC, 200),
    ])
    const r = rejectOf(
      discharge(s, 2, {
        kind: 'canonical_op_denied',
        ctrl: s.arms[1]!,
        peerOwn: s.arms[0]!,
        tenancy: 'cross_tenant',
      }),
    )
    assert.equal(r?.reason, 'obligation_unsat')
    assert.equal(r?.reason === 'obligation_unsat' ? r.unsat.code : null, 'peer_capability_unbound')
  })

  test("FP: a capability twin on the probe's own object is no other object", () => {
    const s = seal([ex('c', 'GET', DOC, 200), ex('c', 'GET', DOC, 403), ex('b', 'GET', DOC, 200)])
    const r = discharge(s, 2, {
      kind: 'canonical_op_denied',
      ctrl: s.arms[1]!,
      peerOwn: s.arms[0]!,
      tenancy: 'cross_tenant',
    })
    assert.deepEqual(rejectOf(r), { reason: 'twin_target_unbound' })
  })

  test('FP: a /flag review route served beside a peer denial of the canonical read is no same-request control', () => {
    const s = seal([
      ex('c', 'GET', PEER_DOC, 200),
      ex('c', 'GET', DOC, 403),
      ex('b', 'POST', `${DOC}/flag`, 200, { requestBody: '{"reason":"spam"}' }),
    ])
    const r = discharge(s, 2, {
      kind: 'canonical_op_denied',
      ctrl: s.arms[1]!,
      peerOwn: s.arms[0]!,
      tenancy: 'cross_tenant',
    })
    assert.equal(r.ok, false)
    assert.equal(rejectOf(r)?.reason, 'control_not_denied')
  })

  test('FP: host custody naming the peer same-tenant is custody_mismatch on both 3-tenant kinds', () => {
    const s = seal([
      ex('c', 'GET', PEER_DOC, 200),
      ex('c', 'GET', DOC, 403),
      ex('b', 'GET', DOC, 200),
    ])
    const want = { reason: 'custody_mismatch', tenancy: 'same_tenant' }
    assert.deepEqual(
      rejectOf(discharge(s, 2, { kind: 'peer_denied', ctrl: s.arms[1]!, tenancy: 'same_tenant' })),
      want,
    )
    const canonical = {
      kind: 'canonical_op_denied',
      ctrl: s.arms[1]!,
      peerOwn: s.arms[0]!,
      tenancy: 'same_tenant',
    } as const
    assert.deepEqual(rejectOf(discharge(s, 2, canonical)), want)
  })
})

describe('2 tenants: a readable or flat scope_partition is at best the Bedrock 2t_shared_workspace_ambiguous hold', () => {
  const HOLD_2T1 = { reason: '2t_shared_workspace_ambiguous', tier: '2T-1' }
  const HOLD_2T2 = { reason: '2t_shared_workspace_ambiguous', tier: '2T-2' }
  const swap = (s: Sealed, sw: number, own: number): CrossTenantControl => ({
    kind: 'scope_partition',
    partition: {
      tier: '2T-1',
      kind: 'scope_swap_denied',
      swap: s.arms[sw]!,
      proberOwn: s.arms[own]!,
      ownerTenancy: 'cross_tenant',
      ...READABLE_FLAT,
    },
  })
  const base = (s: Sealed, owner: number, prober: number, cal: number): CrossTenantControl => ({
    kind: 'scope_partition',
    partition: {
      tier: '2T-2',
      kind: 'sym_base_read_isolated',
      ownerBase: s.arms[owner]!,
      proberBase: s.arms[prober]!,
      proberCal: s.arms[cal]!,
      ownerTenancy: 'cross_tenant',
      ...READABLE_FLAT,
    },
  })

  test('FP shared workspace: the owner is refused the prober workspace while the prober reads the shared one (2T-1)', () => {
    const s = seal([
      ex('a', 'GET', '/api/workspaces/202/docs', 403),
      ex('b', 'GET', '/api/workspaces/202/docs', 200),
      ex('b', 'GET', '/api/workspaces/101/docs', 200),
    ])
    assert.deepEqual(rejectOf(discharge(s, 2, swap(s, 0, 1))), HOLD_2T1)
    assert.deepEqual(classifyCrossTenantControl(s.p, swap(s, 0, 1), s.arms[2]!, SERVED_2XX_ONLY), {
      kind: 'held',
      hold: '2t_shared_workspace_ambiguous',
      tier: '2T-1',
      witness: 'scope_swap_denied',
    })
  })

  test('FP maker-checker: a checker approving the maker transfer while its own needs another approver', () => {
    const approve = (who: Who, id: number, status: number) =>
      ex(who, 'POST', `/api/transfers/${id}/approve`, status, {
        requestBody: '{"decision":"approve"}',
      })
    const s = seal([approve('a', 302, 403), approve('b', 302, 403), approve('b', 301, 200)])
    assert.deepEqual(rejectOf(discharge(s, 2, swap(s, 0, 1))), { reason: 'control_not_served' })
    // A swap and a prober twin on two different transfers bind no one object.
    const t = seal([approve('a', 302, 403), approve('b', 303, 200), approve('b', 301, 200)])
    assert.equal(rejectOf(discharge(t, 2, swap(t, 0, 1)))?.reason, 'obligation_unsat')
    // A checker served its own transfer while the maker is refused it is the one-way swap: only the Bedrock hold.
    const u = seal([approve('a', 302, 403), approve('b', 302, 200), approve('b', 301, 200)])
    assert.deepEqual(rejectOf(discharge(u, 2, swap(u, 0, 1))), HOLD_2T1)
  })

  test('FP allow-listed drop inbox: the owner may not drop into the prober inbox, the prober drops into the owner inbox', () => {
    const drop = (who: Who, id: number, status: number) =>
      ex(who, 'POST', `/api/inboxes/${id}/messages`, status, { requestBody: '{"text":"hello"}' })
    const s = seal([drop('a', 202, 403), drop('b', 202, 201), drop('b', 101, 201)])
    assert.deepEqual(rejectOf(discharge(s, 2, swap(s, 0, 1))), HOLD_2T1)
  })

  test('FP open drop inbox: each tenant reads only its own inbox (symmetric isolation) while anyone drops (2T-2)', () => {
    const drop = (id: number) =>
      ex('b', 'POST', `/api/inboxes/${id}/messages`, 201, { requestBody: '{"text":"hello"}' })
    const s = seal([
      ex('a', 'GET', '/api/inbox', 200),
      ex('b', 'GET', '/api/inbox', 200),
      drop(202),
      drop(101),
    ])
    assert.deepEqual(rejectOf(discharge(s, 3, base(s, 0, 1, 2))), HOLD_2T2)
    assert.deepEqual(crossTenantControlArms(base(s, 0, 1, 2)), [s.arms[0], s.arms[1], s.arms[2]])
  })

  test('2T structural rejects: a 404 swap, a media-type edge, base reads on two targets, a write as base read', () => {
    const notFound = seal([
      ex('a', 'GET', '/api/docs/202', 404),
      ex('b', 'GET', '/api/docs/202', 200),
      ex('b', 'GET', '/api/docs/101', 200),
    ])
    assert.deepEqual(rejectOf(discharge(notFound, 2, swap(notFound, 0, 1))), {
      reason: 'control_not_denied',
      gap: 'not_denied',
    })
    const edge = seal([
      ex('a', 'GET', '/api/docs/202', 403, {
        responseHeaders: { 'content-type': 'text/html' },
        responseBody: '<p>blocked</p>',
      }),
      ex('b', 'GET', '/api/docs/202', 200),
      ex('b', 'GET', '/api/docs/101', 200),
    ])
    assert.deepEqual(rejectOf(discharge(edge, 2, swap(edge, 0, 1))), {
      reason: 'control_not_denied',
      gap: 'edge_challenge_not_authz',
    })
    const twoTargets = seal([
      ex('a', 'GET', '/api/docs/202', 200),
      ex('b', 'GET', '/api/docs/203', 200),
      ex('b', 'GET', '/api/docs/101', 200),
    ])
    assert.equal(
      rejectOf(discharge(twoTargets, 2, base(twoTargets, 0, 1, 2)))?.reason,
      'obligation_unsat',
    )
    const writes = seal([
      ex('a', 'POST', '/api/inbox', 200, { requestBody: '{}' }),
      ex('b', 'POST', '/api/inbox', 200, { requestBody: '{}' }),
      ex('b', 'GET', '/api/docs/101', 200),
    ])
    assert.deepEqual(rejectOf(discharge(writes, 2, base(writes, 0, 1, 2))), {
      reason: 'base_not_read',
    })
  })

  test('FP: owner custody naming the owner same-tenant is custody_mismatch', () => {
    const s = seal([
      ex('a', 'GET', '/api/docs/202', 403),
      ex('b', 'GET', '/api/docs/202', 200),
      ex('b', 'GET', '/api/docs/101', 200),
    ])
    const c: CrossTenantControl = {
      kind: 'scope_partition',
      partition: {
        tier: '2T-1',
        kind: 'scope_swap_denied',
        swap: s.arms[0]!,
        proberOwn: s.arms[1]!,
        ownerTenancy: 'same_tenant',
        ...READABLE_FLAT,
      },
    }
    assert.deepEqual(rejectOf(discharge(s, 2, c)), {
      reason: 'custody_mismatch',
      tenancy: 'same_tenant',
    })
  })

  test('a 2-tenant partition is no role control: compile-time error, run-time dimension_mismatch', () => {
    const s = seal([
      ex('a', 'GET', '/api/docs/202', 403),
      ex('b', 'GET', '/api/docs/202', 200),
      ex('b', 'GET', '/api/docs/101', 200),
    ])
    const c = swap(s, 0, 1)
    const claim = { dimension: 'intra_tenant_role', probe: s.arms[2]! } as const
    // @ts-expect-error a cross-tenant control never proves a role boundary.
    const typed = (): unknown => dischargeNegControl(s.p, claim, c)
    assert.equal(typeof typed, 'function')
    const forged = c as NegControl<BoundaryDimension> as NegControl<'intra_tenant_role'>
    assert.deepEqual(rejectOf(dischargeNegControl(s.p, claim, forged)), {
      reason: 'dimension_mismatch',
      control: 'scope_partition',
    })
  })
})

describe('2 tenants: a complete read-isolated item-internal partition still holds (slot binds no tenancy)', () => {
  const MINE = '/api/docs/202'
  const THEIRS = '/api/docs/101'
  const item = (id: number, ws: string, title: string): Partial<Raw> => ({
    responseBody: JSON.stringify({ id, workspaceId: ws, title, tags: ['a'] }),
  })
  const patch = (who: Who, path: string, status: number, over: Partial<Raw> = {}): Raw =>
    ex(who, 'PATCH', path, status, { requestBody: '{"title":"t2"}', ...over })
  /** Indices of the vulnerable write's arms (2T-1 and 2T-2 share every completion arm). */
  const I = {
    before: 0,
    read: 1,
    reverse: 2,
    item: 3,
    cal: 4,
    swap: 5,
    probe: 6,
    after: 7,
    ownerBase: 8,
    proberBase: 9,
  }
  type Over = Partial<Record<keyof typeof I, Raw>>
  type Partition = Extract<CrossTenantControl, { kind: 'scope_partition' }>['partition']
  type Completions = Pick<Partition, 'isolation' | 'ownerSlot'>
  /** A tenant-b PATCH of tenant-a's doc 101: refused its read, served in place; `over` swaps one arm. */
  const world = (over: Over = {}): Sealed => {
    const base: Record<keyof typeof I, Raw> = {
      before: ex('a', 'GET', THEIRS, 200, item(101, 'ws-a', 'draft')),
      read: ex('b', 'GET', THEIRS, 403),
      reverse: ex('a', 'GET', MINE, 403),
      item: ex('b', 'GET', MINE, 200, item(202, 'ws-b', 'mine')),
      cal: patch('b', MINE, 200),
      swap: patch('a', MINE, 403),
      probe: patch('b', THEIRS, 200),
      after: ex('a', 'GET', THEIRS, 200, item(101, 'ws-a', 't2')),
      ownerBase: ex('a', 'GET', '/api/docs', 200),
      proberBase: ex('b', 'GET', '/api/docs', 200),
    }
    const order = Object.keys(I) as (keyof typeof I)[]
    return seal(order.map(k => over[k] ?? base[k]))
  }
  const ISOLATED = (s: Sealed) =>
    ({
      kind: 'read_isolated',
      proberRead: s.arms[I.read]!,
      ownerReverseRead: s.arms[I.reverse]!,
    }) as const
  const SLOT = (s: Sealed, path = [{ kind: 'key', key: 'workspaceId' }] as const) =>
    ({
      kind: 'item_internal',
      path,
      ownerBefore: s.arms[I.before]!,
      ownerAfter: s.arms[I.after]!,
      proberItem: s.arms[I.item]!,
    }) as const
  const swap = (s: Sealed, completions: Completions): CrossTenantControl => ({
    kind: 'scope_partition',
    partition: {
      tier: '2T-1',
      kind: 'scope_swap_denied',
      swap: s.arms[I.swap]!,
      proberOwn: s.arms[I.cal]!,
      ownerTenancy: 'cross_tenant',
      ...completions,
    },
  })
  const baseRead = (s: Sealed, completions: Completions): CrossTenantControl => ({
    kind: 'scope_partition',
    partition: {
      tier: '2T-2',
      kind: 'sym_base_read_isolated',
      ownerBase: s.arms[I.ownerBase]!,
      proberBase: s.arms[I.proberBase]!,
      proberCal: s.arms[I.cal]!,
      ownerTenancy: 'cross_tenant',
      ...completions,
    },
  })
  const complete = (s: Sealed): Completions => ({ isolation: ISOLATED(s), ownerSlot: SLOT(s) })
  const HOLD_2T1 = { reason: '2t_shared_workspace_ambiguous', tier: '2T-1' }
  const HOLD_2T2 = { reason: '2t_shared_workspace_ambiguous', tier: '2T-2' }

  test('FP 2T-1 and 2T-2: base read denied, reverse read isolated, slot in place and different: Bedrock hold', () => {
    const s = world()
    assert.deepEqual(rejectOf(discharge(s, I.probe, swap(s, complete(s)))), HOLD_2T1)
    assert.deepEqual(rejectOf(discharge(s, I.probe, baseRead(s, complete(s)))), HOLD_2T2)
    assert.deepEqual(crossTenantControlArms(baseRead(s, complete(s))), [
      s.arms[I.ownerBase],
      s.arms[I.proberBase],
      s.arms[I.cal],
      s.arms[I.read],
      s.arms[I.reverse],
      s.arms[I.before],
      s.arms[I.after],
      s.arms[I.item],
    ])
  })

  test('FP P0 1a0c4133285b: one shared workspace, the slot names the item-unique id key: Bedrock hold', () => {
    const shared = world({ item: ex('b', 'GET', MINE, 200, item(202, 'ws-a', 'mine')) })
    const byId = (s: Sealed): Completions => ({
      isolation: ISOLATED(s),
      ownerSlot: SLOT(s, [{ kind: 'key', key: 'id' }] as never),
    })
    // The workspace slot itself shows the shared partition; an id (or any per-item) slot differs regardless.
    assert.deepEqual(rejectOf(discharge(shared, I.probe, swap(shared, complete(shared)))), {
      reason: 'owner_slot_not_partitioned',
    })
    assert.deepEqual(rejectOf(discharge(shared, I.probe, swap(shared, byId(shared)))), HOLD_2T1)
    assert.deepEqual(rejectOf(discharge(shared, I.probe, baseRead(shared, byId(shared)))), HOLD_2T2)
  })

  test('FP readable flat writes keep the Bedrock hold (a share fits a readable target or a flat item)', () => {
    const s = world({ read: ex('b', 'GET', THEIRS, 200, item(101, 'ws-a', 'draft')) })
    const readable = { kind: 'readable' } as const
    const flat = { kind: 'flat' } as const
    const t = world()
    for (const [w, c] of [
      [t, { isolation: readable, ownerSlot: flat }],
      [t, { isolation: readable, ownerSlot: SLOT(t) }],
      [t, { isolation: ISOLATED(t), ownerSlot: flat }],
    ] as const) {
      assert.deepEqual(rejectOf(discharge(w, I.probe, swap(w, c))), {
        reason: '2t_shared_workspace_ambiguous',
        tier: '2T-1',
      })
      assert.deepEqual(rejectOf(discharge(w, I.probe, baseRead(w, c))), {
        reason: '2t_shared_workspace_ambiguous',
        tier: '2T-2',
      })
    }
    // A served prober read of the target is no base-read denial: claiming isolation over it rejects.
    assert.deepEqual(rejectOf(discharge(s, I.probe, baseRead(s, complete(s)))), {
      reason: 'control_not_denied',
      gap: 'not_denied',
    })
  })

  test('FP incomplete sym_base_read_isolated: a served reverse read, a reverse read of a third object', () => {
    const served = world({ reverse: ex('a', 'GET', MINE, 200, item(202, 'ws-b', 'mine')) })
    assert.deepEqual(rejectOf(discharge(served, I.probe, baseRead(served, complete(served)))), {
      reason: 'control_not_denied',
      gap: 'not_denied',
    })
    const elsewhere = world({ reverse: ex('a', 'GET', '/api/docs/303', 403) })
    assert.deepEqual(
      rejectOf(discharge(elsewhere, I.probe, baseRead(elsewhere, complete(elsewhere)))),
      { reason: 'twin_target_unbound' },
    )
    // The prober's own principal on the reverse read contrasts no owner.
    const self = world({ reverse: ex('b', 'GET', MINE, 403) })
    assert.equal(
      rejectOf(discharge(self, I.probe, baseRead(self, complete(self))))?.reason,
      'obligation_unsat',
    )
  })

  test('FP P_cal parity: a prober twin on the probe target, or a refused twin, witnesses no own object', () => {
    const onTarget = world({ cal: patch('b', THEIRS, 200) })
    assert.deepEqual(
      rejectOf(discharge(onTarget, I.probe, baseRead(onTarget, complete(onTarget)))),
      {
        reason: 'twin_target_unbound',
      },
    )
    const refused = world({ cal: patch('b', MINE, 403) })
    assert.deepEqual(rejectOf(discharge(refused, I.probe, baseRead(refused, complete(refused)))), {
      reason: 'control_not_served',
    })
  })

  test('FP not in place: a rehomed slot, a collection append, a created object, a shared partition', () => {
    const rehomed = world({ after: ex('a', 'GET', THEIRS, 200, item(101, 'ws-b', 't2')) })
    assert.deepEqual(rejectOf(discharge(rehomed, I.probe, swap(rehomed, complete(rehomed)))), {
      reason: 'not_in_place',
    })
    const appended = world({
      after: ex('a', 'GET', THEIRS, 200, {
        responseBody: JSON.stringify({
          id: 101,
          workspaceId: 'ws-a',
          title: 'draft',
          tags: ['a', 'b'],
        }),
      }),
    })
    assert.deepEqual(rejectOf(discharge(appended, I.probe, swap(appended, complete(appended)))), {
      reason: 'not_in_place',
    })
    const created = world({ probe: patch('b', THEIRS, 201) })
    assert.deepEqual(rejectOf(discharge(created, I.probe, swap(created, complete(created)))), {
      reason: 'probe_created',
    })
    const shared = world({ item: ex('b', 'GET', MINE, 200, item(202, 'ws-a', 'mine')) })
    assert.deepEqual(rejectOf(discharge(shared, I.probe, swap(shared, complete(shared)))), {
      reason: 'owner_slot_not_partitioned',
    })
  })

  test('FP owner slot custody: reads out of host order, a collection element path, a missing slot', () => {
    const s = world()
    const late = seal([
      ex('a', 'GET', THEIRS, 200, item(101, 'ws-a', 'draft')),
      ex('b', 'GET', THEIRS, 403),
      ex('a', 'GET', MINE, 403),
      ex('b', 'GET', MINE, 200, item(202, 'ws-b', 'mine')),
      patch('b', MINE, 200),
      ex('a', 'GET', THEIRS, 200, item(101, 'ws-a', 't2')),
      patch('a', MINE, 403),
      patch('b', THEIRS, 200),
    ])
    // Here the "after" read (5) precedes the probe (7): no in-place bracket.
    const lateSlot = { ...SLOT(late), ownerAfter: late.arms[5]! }
    const lateSwap: CrossTenantControl = {
      kind: 'scope_partition',
      partition: {
        tier: '2T-1',
        kind: 'scope_swap_denied',
        swap: late.arms[6]!,
        proberOwn: late.arms[4]!,
        ownerTenancy: 'cross_tenant',
        isolation: ISOLATED(late),
        ownerSlot: lateSlot,
      },
    }
    assert.equal(rejectOf(discharge(late, 7, lateSwap))?.reason, 'obligation_unsat')
    const indexed = swap(s, {
      isolation: ISOLATED(s),
      ownerSlot: SLOT(s, [{ kind: 'index', index: 0 }] as never),
    })
    assert.deepEqual(rejectOf(discharge(s, I.probe, indexed)), { reason: 'owner_slot_unbound' })
    const missing = swap(s, {
      isolation: ISOLATED(s),
      ownerSlot: SLOT(s, [{ kind: 'key', key: 'tenant' }] as never),
    })
    assert.deepEqual(rejectOf(discharge(s, I.probe, missing)), { reason: 'owner_slot_unread' })
  })
})
