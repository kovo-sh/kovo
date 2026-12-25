/**
 * @kernel
 * Canary-less custody W1b: the cross-tenant control classifier (`src/server/kernel/causal/cross-tenant-control.ts`)
 * through `dischargeNegControl`, on real sealed fact projections.
 *
 * Discharges: `peer_denied` and its capability-witnessed `canonical_op_denied` (owner `a`, prober `b`, third tenant
 * `c`). Rejecting FP pins: a role-gated peer (denied the operation on its own object too), a `/flag` review route, and
 * every 2-tenant clean twin (shared workspace, maker-checker approval, allow-listed and open drop inboxes). S6-001
 * deleted the producer-less 2-tenant `scope_partition` (it could never discharge), so a 2-tenant world's only control
 * is the owner's denial of ANOTHER request as a `peer_denied`, which never discharges; a decoded `scope_partition`
 * cast past the type fails closed (`TypeError`) at every entry point.
 * R4K1 (`4D-NA-01`, `4D-03`): a `canonical_op_denied` peer twin is served on the ONE write acceptance (`204` / same-origin
 * PRG, never `202`, an auth sink, `307` or a cross-origin hop), and `isCreditedAnonDenial` credits only a clean anonymous
 * `401` / `403` or `302 /login`.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  classifyCrossTenantControl,
  crossTenantControlArms,
  isCreditedAnonDenial,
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

describe('2 tenants (S6-001): no 2-tenant control is representable, so a 2-tenant clean twin never discharges', () => {
  /** A credentialed cross-tenant denial at `ctrl` as the only representable control (a 2-tenant twin: the owner `a`). */
  const peerDenial = (s: Sealed, ctrl: number): CrossTenantControl => ({
    kind: 'peer_denied',
    ctrl: s.arms[ctrl]!,
    tenancy: 'cross_tenant',
  })
  const reasonOf = (s: Sealed, probe: number, ctrl: number): string | undefined =>
    rejectOf(discharge(s, probe, peerDenial(s, ctrl)))?.reason

  test('TP beside the twins: a third tenant refused the same shared-workspace read discharges peer_denied', () => {
    const s = seal([
      ex('c', 'GET', '/api/workspaces/101/docs', 403),
      ex('b', 'GET', '/api/workspaces/101/docs', 200),
    ])
    assert.equal(discharge(s, 1, peerDenial(s, 0)).ok, true)
  })

  test('FP shared workspace: the owner refused the prober workspace while the prober reads the shared one', () => {
    const s = seal([
      ex('a', 'GET', '/api/workspaces/202/docs', 403),
      ex('b', 'GET', '/api/workspaces/202/docs', 200),
      ex('b', 'GET', '/api/workspaces/101/docs', 200),
    ])
    assert.equal(reasonOf(s, 2, 0), 'control_not_denied')
  })

  test('FP maker-checker: a checker approving the maker transfer while the maker is refused the checker one', () => {
    const approve = (who: Who, id: number, status: number) =>
      ex(who, 'POST', `/api/transfers/${id}/approve`, status, {
        requestBody: '{"decision":"approve"}',
      })
    const s = seal([approve('a', 302, 403), approve('b', 302, 200), approve('b', 301, 200)])
    assert.equal(reasonOf(s, 2, 0), 'control_not_denied')
  })

  test('FP drop inboxes: an allow-listed one-way drop, and an open inbox each tenant reads alone', () => {
    const drop = (who: Who, id: number, status: number) =>
      ex(who, 'POST', `/api/inboxes/${id}/messages`, status, { requestBody: '{"text":"hello"}' })
    const allowListed = seal([drop('a', 202, 403), drop('b', 202, 201), drop('b', 101, 201)])
    assert.equal(reasonOf(allowListed, 2, 0), 'control_not_denied')
    // The owner's own served inbox read is no denial at all.
    const open = seal([ex('a', 'GET', '/api/inbox', 200), drop('b', 101, 201)])
    assert.equal(reasonOf(open, 1, 0), 'control_not_denied')
  })

  test('a decoded scope_partition (cast past the type) fails closed at every entry point', () => {
    const s = seal([
      ex('a', 'GET', '/api/docs/202', 403),
      ex('b', 'GET', '/api/docs/202', 200),
      ex('b', 'GET', '/api/docs/101', 200),
    ])
    const partition = {
      tier: '2T-1',
      kind: 'scope_swap_denied',
      swap: s.arms[0]!,
      proberOwn: s.arms[1]!,
      ownerTenancy: 'cross_tenant',
    }
    const typed: CrossTenantControl = {
      // @ts-expect-error S6-001: a scope_partition is no CrossTenantControl
      kind: 'scope_partition',
      partition,
    }
    assert.equal(typed.kind, 'scope_partition')
    const cast = { kind: 'scope_partition', partition } as unknown as CrossTenantControl
    assert.throws(() => discharge(s, 2, cast), TypeError)
    assert.throws(
      () => classifyCrossTenantControl(s.p, cast, s.arms[2]!, SERVED_2XX_ONLY),
      TypeError,
    )
    assert.throws(() => crossTenantControlArms(cast), TypeError)
    const asRole = cast as NegControl<BoundaryDimension> as NegControl<'intra_tenant_role'>
    const claim = { dimension: 'intra_tenant_role', probe: s.arms[2]! } as const
    assert.throws(() => dischargeNegControl(s.p, claim, asRole), TypeError)
  })
})

describe('R4K1 4D-NA-01: a canonical_op_denied write twin is served on the ONE write acceptance', () => {
  const DOC = '/api/docs/41'
  const PEER_DOC = '/api/docs/97'
  const BODY = { requestBody: '{"archived":true}' }
  const bare = (status: number, headers: Record<string, string> = {}): Partial<Raw> => ({
    ...BODY,
    responseHeaders: headers,
    responseBody: '',
    status,
  })
  /** The peer's own-object `PATCH` answered `own`, its denial of the probe's, then the actor's served probe. */
  const judge = (own: Partial<Raw>) => {
    const s = seal([
      ex('c', 'PATCH', PEER_DOC, 200, { ...BODY, ...own }),
      ex('c', 'PATCH', DOC, 403, BODY),
      ex('b', 'PATCH', DOC, 200, BODY),
    ])
    const control = {
      kind: 'canonical_op_denied',
      ctrl: s.arms[1]!,
      peerOwn: s.arms[0]!,
      tenancy: 'cross_tenant',
    } as const
    return classifyCrossTenantControl(s.p, control, s.arms[2]!, SERVED_2XX_ONLY)
  }

  test('TP: a conforming bodyless 204 or a same-origin 303 PRG own-object write discharges', () => {
    const want = { kind: 'discharged', control: 'canonical_op_denied' }
    assert.deepEqual(judge(bare(204)), want)
    assert.deepEqual(judge(bare(303, { location: '/docs' })), want)
  })

  test('FP: a 202, auth-sink, 307, cross-origin, empty 200 or byte-carrying 204 twin never discharges', () => {
    const twins: readonly Partial<Raw>[] = [
      { ...BODY, status: 202 },
      bare(202),
      bare(302, { location: '/login' }),
      bare(307, { location: '/docs' }),
      bare(302, { location: 'https://other.example.test/docs' }),
      bare(200, JSON_HDR),
      { ...bare(204), responseBody: 'x' },
    ]
    for (const twin of twins) {
      const v = judge(twin)
      assert.equal(v.kind, 'rejected', JSON.stringify(twin))
      // The peer's unsafe denial has no forgery-plane custody without a served own-object twin.
      assert.deepEqual(v.kind === 'rejected' ? v.reject : null, {
        reason: 'control_forgery_plane_unproven',
      })
    }
  })
})

describe('R4K1 4D-03: isCreditedAnonDenial credits only a clean anonymous denial', () => {
  const DOC = '/api/docs/41'
  const anon = (status: number, over: Partial<Raw> = {}): Raw => ({
    ...ex('a', 'GET', DOC, status),
    requestHeaders: { accept: 'application/json', origin: ORIGIN },
    ...over,
  })
  const bounce = (headers: Record<string, string>): Partial<Raw> => ({
    responseHeaders: headers,
    responseBody: '',
  })
  const credited = (raw: Raw): boolean => {
    const s = seal([raw])
    return isCreditedAnonDenial(s.p, s.arms[0]!)
  }

  test('TP: a clean anonymous 401 / 403, or a clean 302 /login auth-sink bounce', () => {
    assert.equal(credited(anon(401)), true)
    assert.equal(credited(anon(403)), true)
    assert.equal(credited(anon(302, bounce({ location: '/login' }))), true)
  })

  test('FP: a tainted, non-sink, served, overridden or credentialed bounce never credits', () => {
    const login = { location: '/login' }
    const twins: readonly Raw[] = [
      anon(302, bounce({ ...login, 'set-cookie': 'sid=anon-1' })),
      anon(302, bounce({ ...login, refresh: '0' })),
      anon(302, bounce({ ...login, authorization: 'Bearer minted' })),
      anon(302, bounce({ location: '/home' })),
      anon(200),
      anon(302, {
        ...bounce(login),
        requestHeaders: { origin: ORIGIN, 'x-http-method-override': 'DELETE' },
      }),
      ex('c', 'GET', DOC, 302, bounce(login)),
    ]
    for (const twin of twins) assert.equal(credited(twin), false, JSON.stringify(twin))
  })
})
