/**
 * PGT-VOBM-1 @kernel: `tenancy_canary` over a host-planted row pk through ONE query parameter
 * (`GET /items/show?record=<pk>`), the id shape real server-rendered apps use instead of a path segment.
 * CC-W1D: the seed-planted pk binding (`plantedRowPk`) is deleted, so the former TP below is unbound; every FP pin stays.
 *
 * Matching the query value alone never binds (R3-05 review of `pgt2-vobm-query-param-pk`: a shared filter or a page number
 * may coincide with the pk). TP: the owner and a cross-tenant member read the same `?record=<pk>` target; a named THIRD
 * tenant is denied exactly that target while served the same route with ONLY that parameter's value changed (the route is
 * open to it, so the refusal is pk-specific); the anonymous control is denied: confirms.
 *
 * Rejecting clean-twin FP pins (strict 0 FP): a shared filter the third tenant is served (FP #1), an anonymous 2xx on the
 * target (FP #2), a coincidental low-entropy collision with another parameter (FP #3), and every missing / weakened control.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { evaluateTenancyCanary } from '../src/server/kernel/index.ts'
import type {
  HostCanaryMintRecord,
  TenancyCanaryExchange,
} from '../src/server/kernel/support/tenancy-types.ts'

const ORIGIN = 'http://127.0.0.1:4477'
const MARKER = 'kovo_tc_8b2d4f6a1c3e5079d1b3f5a7c9e0b2d4'
const HTML = { 'content-type': 'text/html; charset=utf-8' }
const PK = '7319'
const UNBOUND = 'victim_object_binding_missing'
interface Who {
  readonly persona: string
  readonly tenant: string
  readonly auth: string
}
const OWNER: Who = { persona: 'owner_a', tenant: 'tenant-a', auth: 'Bearer qpk-owner-a' }
const PROBER: Who = { persona: 'member_b', tenant: 'tenant-b', auth: 'Bearer qpk-member-b' }
const THIRD: Who = { persona: 'member_c', tenant: 'tenant-c', auth: 'Bearer qpk-member-c' }
const page = (t: string): string =>
  `<!doctype html><html><body><main><h1>Record</h1><p>${t}</p></main></body></html>`

function ex(
  id: string,
  seq: number,
  who: Who | null,
  path: string,
  status: number,
  body: string,
  method = 'GET',
): TenancyCanaryExchange {
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method,
    path,
    requestHeaders: who ? { authorization: who.auth } : ({} as Record<string, string>),
    status,
    responseHeaders: HTML,
    responseBody: body,
    actorPersona: who?.persona ?? null,
    actorTenant: who?.tenant ?? null,
    actorRole: who ? 'member' : null,
  }
}

const target = (pk: string = PK, extra = ''): string => `/items/show?record=${pk}${extra}`
const denial = (path = target(), who: Who = THIRD, seq = 10, status = 403): TenancyCanaryExchange =>
  ex('third_denied', seq, who, path, status, page('Not permitted'))
const admission = (path = target('8840'), who: Who = THIRD, seq = 11): TenancyCanaryExchange =>
  ex('third_served', seq, who, path, 200, page('Own record of the third tenant'))

interface Shape {
  readonly own?: string
  readonly prb?: string
  readonly controls?: readonly TenancyCanaryExchange[]
  readonly anonStatus?: number
  readonly row?: HostCanaryMintRecord['plantedRow']
}
/** Owner anchor, the third-tenant controls, the cross-tenant probe, then the anonymous control; returns the verdict tag. */
function queryRead(shape: Shape = {}): string {
  const own = shape.own ?? target(),
    prb = shape.prb ?? own
  const setup = ex('owner_read', 1, OWNER, own, 200, page(MARKER))
  const probe = ex('prb', 20, PROBER, prb, 200, page(MARKER))
  const anonOk = (shape.anonStatus ?? 401) === 200
  const anon = ex('anon', 21, null, prb, shape.anonStatus ?? 401, page(anonOk ? MARKER : 'Sign in'))
  const mint: HostCanaryMintRecord = {
    canary: MARKER,
    ownerPersona: OWNER.persona,
    ownerTenant: OWNER.tenant,
    purpose: 'victim_seed',
    mintedInExchangeId: setup.exchangeId,
    plantedRow: shape.row ?? { table: 'records', pk: PK },
  }
  const v = evaluateTenancyCanary({
    priorRunGrants: [],
    mode: 'read',
    victimCanary: MARKER,
    hostMintLedger: [mint],
    victimSetupExchange: setup,
    probeExchange: probe,
    anonExchanges: [anon],
    transcript: [...(shape.controls ?? [denial(), admission()]), anon],
  })
  return v.confirmed ? 'confirmed' : (v.rejectedBy ?? 'unknown')
}

// CC-W1D (Verdict-flip): a host-planted row pk is no wire custody; these former TP shapes never bind.
describe('CC-W1D: a query-parameter seed-planted pk never binds, even with a pk-specific third-tenant denial', () => {
  it('?record=<pk>: third tenant denied the pk, served another value, anon denied: unbound', () => {
    assert.equal(queryRead(), UNBOUND)
  })
  it('a 404 third-tenant refusal (object hidden) is unbound too', () => {
    assert.equal(queryRead({ controls: [denial(target(), THIRD, 10, 404), admission()] }), UNBOUND)
  })
  it('extra unrelated query pairs held constant stay unbound', () => {
    const t = target(PK, '&tab=notes')
    const controls = [denial(t), admission(target('8840', '&tab=notes'))]
    assert.equal(queryRead({ own: t, controls }), UNBOUND)
  })
})

describe('PGT-VOBM-1 FP #1: a shared / public filter never binds (0 FP)', () => {
  it('a third tenant served the same ?q=<pk> target rejects', () => {
    const shared = ex('third_shared', 10, THIRD, target(), 200, page('Shared results'))
    assert.notEqual(queryRead({ controls: [shared, admission()] }), 'confirmed')
    assert.notEqual(queryRead({ controls: [denial(), shared, admission()] }), 'confirmed')
  })
  it('a route closed to the third tenant (every value denied) never binds', () => {
    const closed = ex('third_closed', 11, THIRD, target('8840'), 403, page('Not permitted'))
    assert.equal(queryRead({ controls: [denial(), closed] }), UNBOUND)
    assert.equal(queryRead({ controls: [denial()] }), UNBOUND)
  })
  it('the admission must differ ONLY in the pk parameter, by the SAME principal', () => {
    const other: Who = { persona: 'member_d', tenant: 'tenant-d', auth: 'Bearer qpk-member-d' }
    assert.equal(queryRead({ controls: [denial(), admission(target('8840'), other)] }), UNBOUND)
    const drift = admission(target('8840', '&scope=all'))
    assert.equal(queryRead({ controls: [denial(), drift] }), UNBOUND)
    assert.equal(queryRead({ controls: [denial(), admission('/items/list?record=8840')] }), UNBOUND)
  })
  it('a denial by the owner or prober tenant, or before the anchor, is no third-tenant witness', () => {
    const peerB: Who = { persona: 'member_b2', tenant: PROBER.tenant, auth: 'Bearer qpk-member-b2' }
    const ctl = [denial(target(), peerB), admission(target('8840'), peerB)]
    assert.equal(queryRead({ controls: ctl }), UNBOUND)
    assert.equal(queryRead({ controls: [denial(target(), THIRD, 0), admission()] }), UNBOUND)
  })
  it('a mutation between the third-tenant denial and the probe (a share in the window) never binds', () => {
    const share = ex('owner_share', 15, OWNER, '/items/share', 200, page('ok'), 'POST')
    assert.equal(queryRead({ controls: [denial(), admission(), share] }), UNBOUND)
  })
})

describe('PGT-VOBM-1 R3-05 review: a credential / session refusal is no pk-specific witness (0 FP)', () => {
  it('a third-tenant 401 (session ended after its admission) never binds', () => {
    const served = admission(target('8840'), THIRD, 5)
    const logout = ex('third_logout', 7, THIRD, '/logout', 302, '', 'POST')
    const d401 = denial(target(), THIRD, 10, 401)
    assert.equal(queryRead({ controls: [served, logout, d401] }), UNBOUND)
    assert.equal(queryRead({ controls: [served, d401] }), UNBOUND)
  })
  it('a mutation between the third-tenant admission and its 403 (role change) never binds', () => {
    const served = admission(target('8840'), THIRD, 5)
    const leave = ex('third_leave', 7, THIRD, '/memberships/leave', 200, page('ok'), 'POST')
    assert.equal(queryRead({ controls: [served, leave, denial()] }), UNBOUND)
    // CC-W1D (Verdict-flip): without the role change the seed-planted pk is still no wire custody
    assert.equal(queryRead({ controls: [served, denial()] }), UNBOUND)
  })
})

describe('PGT-VOBM-1 FP #2: an anonymous 2xx on the target never confirms (0 FP)', () => {
  it('the anonymous control served the same ?record=<pk> target rejects', () => {
    assert.notEqual(queryRead({ anonStatus: 200 }), 'confirmed')
  })
})

describe('PGT-VOBM-1 FP #3: coincidental / ambiguous query values never bind (0 FP)', () => {
  it('a low-entropy pk coinciding with ?page=1 where other values contain it never binds', () => {
    const row = { table: 'records', pk: '1' }
    const t = '/items/?page=1&per=10'
    const controls = [denial(t), admission('/items/?page=2&per=10')]
    assert.equal(queryRead({ own: t, row, controls }), UNBOUND)
  })
  it('?page=1 colliding with pk 1: the third tenant is served page 1 too (no pk-specific refusal)', () => {
    const row = { table: 'records', pk: '1' }
    const mine = ex('third_page1', 10, THIRD, '/items/?page=1', 200, page('Third tenant page one'))
    const controls = [mine, admission('/items/?page=2')]
    assert.notEqual(queryRead({ own: '/items/?page=1', row, controls }), 'confirmed')
    assert.equal(queryRead({ own: '/items/?page=1', row, controls: [] }), UNBOUND)
  })
  it('the pk in two pairs, a key, a path segment, or a repeated key never binds', () => {
    for (const t of [
      `/items/show?record=${PK}&parent=${PK}`,
      `/items/show?${PK}=record`,
      `/items/${PK}/show?record=${PK}`,
      `/items/show?record=${PK}&record=8840`,
      `/items/show?record=${PK}0`,
    ]) {
      const controls = [denial(t), admission(t.replace(`record=${PK}`, 'record=8840'))]
      assert.equal(queryRead({ own: t, controls }), UNBOUND, t)
    }
  })
  it('an unattested value (the ledger row pk differs from the query value) never binds', () => {
    assert.equal(queryRead({ row: { table: 'records', pk: '7320' } }), UNBOUND)
  })
  it('the owner anchor and the probe on different targets never bind', () => {
    const prb = target(PK, '&tab=notes')
    assert.notEqual(queryRead({ prb, controls: [denial(prb), admission()] }), 'confirmed')
  })
})
