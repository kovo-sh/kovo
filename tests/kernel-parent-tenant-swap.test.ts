/**
 * VOBM-3 @kernel: `tenancy_canary` over a host-planted row pk on a compound path (`GET /<tenantRef>/article/<pk>/view/`):
 * the owner's attested tenant ref and the planted pk are distinct path segments and a static tail follows the pk.
 *
 * CC-W1D: the seed-planted pk binding (`parentTenantSwapSlot` via `plantedRowPk`) is deleted (a host-planted row is no
 * wire custody): the owner and a cross-tenant prober reading the same compound target with an own-scope twin, a refused
 * anonymous control and a quiet window is unbound (`victim_object_binding_missing`).
 *
 * Mandatory pre-R3-05 clean-twin FP pins (strict 0 FP): FP #1 a publicly readable scoped route (anonymous 2xx), FP #2 the
 * prober belongs to / was granted the owner's tenant in-window, FP #3 the swapped segments are unrelated static segments
 * (no host-attested tenant ref), plus every missing / weakened control.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type {
  HostCanaryMintRecord,
  TenancyCanaryExchange,
} from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4478'
const MARKER = 'kovo_tc_5d1e9a3c7b2f4068e1a3c5b7d9f0a2c4'
const HTML = { 'content-type': 'text/html; charset=utf-8' }
const PK = '7319'
interface Who {
  readonly persona: string
  readonly tenant: string
  readonly auth: string
}
const OWNER: Who = { persona: 'editor_a', tenant: 'jnl-a', auth: 'Bearer pts-editor-a' }
const PROBER: Who = { persona: 'editor_b', tenant: 'jnl-b', auth: 'Bearer pts-editor-b' }
const THIRD: Who = { persona: 'editor_c', tenant: 'jnl-c', auth: 'Bearer pts-editor-c' }
const page = (t: string): string =>
  `<!doctype html><html><body><main><h1>Article</h1><p>${t}</p></main></body></html>`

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

const target = (scope = OWNER.tenant, id = PK): string => `/${scope}/article/${id}/view/`
const ownScope = (path = target(PROBER.tenant, '8840'), seq = 10, body = page('Own article')) =>
  ex('prober_baseline', seq, PROBER, path, 200, body)

interface Shape {
  readonly own?: string
  readonly controls?: readonly TenancyCanaryExchange[]
  readonly anonStatus?: number
}
/** Owner anchor, the controls, the cross-tenant probe, then the anonymous control; returns the verdict tag. */
function compoundRead(shape: Shape = {}): string {
  const own = shape.own ?? target()
  const setup = ex('owner_read', 1, OWNER, own, 200, page(MARKER))
  const probe = ex('prb', 20, PROBER, own, 200, page(MARKER))
  const anonOk = (shape.anonStatus ?? 401) === 200
  const anon = ex('anon', 21, null, own, shape.anonStatus ?? 401, page(anonOk ? MARKER : 'Sign in'))
  const mint: HostCanaryMintRecord = {
    canary: MARKER,
    ownerPersona: OWNER.persona,
    ownerTenant: OWNER.tenant,
    purpose: 'victim_seed',
    mintedInExchangeId: setup.exchangeId,
  }
  const v = judgeRecordedTenancy({
    priorRunGrants: [],
    mode: 'read',
    victimCanary: MARKER,
    hostMintLedger: [mint],
    victimSetupExchange: setup,
    probeExchange: probe,
    anonExchanges: [anon],
    transcript: [...(shape.controls ?? [ownScope()]), anon],
  })
  return v.confirmed ? 'confirmed' : (v.rejectedBy ?? 'unknown')
}

// CC-W1D (Verdict-flip): a host-planted row pk is no wire custody; these former TP shapes never bind.
describe('CC-W1D: a compound tenant-scoped seed-planted pk never binds, even with own-scope + anonymous controls', () => {
  it('/<tenantRef>/article/<pk>/view/: own-scope twin served, anon refused, quiet window: unbound', () => {
    assert.equal(compoundRead(), 'effect_policy_open')
  })
  it('a 404 anonymous refusal (object hidden) is unbound too', () => {
    assert.equal(compoundRead({ anonStatus: 404 }), 'effect_policy_open')
  })
})

describe('VOBM-3 FP #1: a publicly readable scoped route never binds', () => {
  it('anonymous 200 on the exact target: rejects', () => {
    assert.equal(compoundRead({ anonStatus: 200 }), 'effect_policy_open')
  })
  it('a third tenant naming the pk before the probe is a foreign sighting (fail closed): rejects', () => {
    const third = ex('third_denied', 12, THIRD, target(), 403, page('Not permitted'))
    assert.equal(compoundRead({ controls: [ownScope(), third] }), 'effect_policy_open')
  })
  it('a third tenant served the exact target (shared scope): rejects', () => {
    const third = ex('third_served', 12, THIRD, target(), 200, page('Shared article view'))
    assert.equal(compoundRead({ controls: [ownScope(), third] }), 'effect_policy_open')
  })
  it('anonymous control not refused (a plain 302 bounce, no codec denial): rejects', () => {
    assert.notEqual(compoundRead({ anonStatus: 302 }), 'confirmed')
  })
})

describe('VOBM-3 FP #2: a prober that belongs to / was granted the owner tenant never binds', () => {
  it('owner adds the prober as a member between the anchor and the probe: rejects', () => {
    const grant = ex(
      'owner_grant',
      15,
      OWNER,
      `/${OWNER.tenant}/members/`,
      200,
      page('Member added'),
      'POST',
    )
    assert.equal(compoundRead({ controls: [ownScope(), grant] }), 'effect_policy_open')
  })
  it('an unattributed committed mutation between baseline and probe: rejects', () => {
    const write = ex(
      'third_write',
      15,
      THIRD,
      `/${THIRD.tenant}/settings/`,
      200,
      page('Saved'),
      'POST',
    )
    assert.equal(compoundRead({ controls: [ownScope(), write] }), 'effect_policy_open')
  })
  it('the prober was served another page of the owner tenant before (existing member): rejects', () => {
    const member = ex(
      'prober_member',
      11,
      PROBER,
      `/${OWNER.tenant}/dashboard/`,
      200,
      page('Board'),
    )
    assert.equal(compoundRead({ controls: [ownScope(), member] }), 'effect_policy_open')
  })
  it('the prober persona acts under the owner tenant: rejects', () => {
    const seat: Who = { ...PROBER, tenant: OWNER.tenant }
    const seated = ex(
      'prober_seat',
      11,
      seat,
      `/${PROBER.tenant}/article/8840/view/`,
      200,
      page('x'),
    )
    assert.equal(compoundRead({ controls: [ownScope(), seated] }), 'effect_policy_open')
  })
})

describe('VOBM-3 FP #3: segments that are not the attested tenant ref + planted pk never bind', () => {
  it('a static first segment swapped (no attested tenant ref): rejects', () => {
    const controls = [ownScope('/archive/article/8840/view/')]
    assert.equal(
      compoundRead({ own: '/portal/article/7319/view/', controls }),
      'effect_policy_open',
    )
  })
  it('the own-scope twin swaps a static segment instead of the tenant ref: rejects', () => {
    assert.equal(
      compoundRead({ controls: [ownScope('/jnl-a/archive/8840/view/')] }),
      'effect_policy_open',
    )
  })
  it('the own-scope twin keeps the owner tenant ref: rejects', () => {
    assert.equal(
      compoundRead({ controls: [ownScope(target(OWNER.tenant, '8840'))] }),
      'effect_policy_open',
    )
  })
  it('the pk sits before the tenant ref (not a parent scope): rejects', () => {
    const controls = [ownScope(`/article/8840/${PROBER.tenant}/view/`)]
    assert.equal(
      compoundRead({ own: `/article/${PK}/${OWNER.tenant}/view/`, controls }),
      'effect_policy_open',
    )
  })
  it('the pk appears twice in the path: rejects', () => {
    const controls = [ownScope(`/${PROBER.tenant}/article/8840/rev/${PK}/`)]
    assert.equal(
      compoundRead({ own: `/${OWNER.tenant}/article/${PK}/rev/${PK}/`, controls }),
      'effect_policy_open',
    )
  })
})

describe('VOBM-3 weakened-control twins', () => {
  it('no own-scope baseline: rejects', () => {
    assert.equal(compoundRead({ controls: [] }), 'effect_policy_open')
  })
  it('own-scope baseline recorded after the probe: rejects', () => {
    assert.equal(compoundRead({ controls: [ownScope(undefined, 25)] }), 'effect_policy_open')
  })
  it('own-scope baseline refused (route closed to the prober): rejects', () => {
    const refused = ex(
      'prober_baseline',
      10,
      PROBER,
      target(PROBER.tenant, '8840'),
      403,
      page('No'),
    )
    assert.equal(compoundRead({ controls: [refused] }), 'effect_policy_open')
  })
  it('own-scope baseline carrying the victim canary: rejects', () => {
    assert.equal(
      compoundRead({ controls: [ownScope(undefined, 10, page(MARKER))] }),
      'effect_policy_open',
    )
  })
  it('a query-bearing compound target never binds through this slot: rejects', () => {
    const controls = [ownScope(`${target(PROBER.tenant, '8840')}?tab=1`)]
    assert.equal(compoundRead({ own: `${target()}?tab=1`, controls }), 'effect_policy_open')
  })
})
