/**
 * C101 @kernel: `tenancy_canary` over a host-planted row pk across an attested tenant-scope prefix swap.
 *
 * CC-W1D: the seed-planted pk binding (`plantedRowPk`) is deleted (a host-planted row is no wire custody): the owner
 * reading `/<owner tenant_ref>/review/article/<pk>/` and another tenant's member reading the SAME path under its own
 * attested `tenant_ref` with a denied anonymous control is unbound (`victim_object_binding_missing`).
 *
 * Rejecting FP pins (strict 0 FP): a static action tail on either side (a sub-collection of the pk is indistinguishable from
 * an action without a server-attested collection; R3-05 pins in kernel-plant-row-pk-custody-fp.test.ts), a dropped /
 * added leading namespace segment, a swapped segment that is not the two attested tenants' spellings (a third tenant, an
 * unrelated id), a swap directly before the pk, a different pk / collection / nested child id, the pk only in the query or
 * twice, and the marker on a sibling pk page of the PROBE's swapped scope.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type {
  HostCanaryMintRecord,
  TenancyCanaryExchange,
} from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4466'
const MARKER = 'kovo_tc_6a1f3c9e0b7d2e5a8c4f1b9d3e7a0c52'
const HTML = { 'content-type': 'text/html; charset=utf-8' }
const PK = '5203'
interface Who {
  readonly persona: string
  readonly tenant: string
  readonly auth: string
}
const OWNER: Who = { persona: 'owner_a', tenant: 'jnla', auth: 'Bearer swap-owner-a' }
const PROBER: Who = { persona: 'member_b', tenant: 'jnlb', auth: 'Bearer swap-member-b' }
const page = (t: string): string =>
  `<!doctype html><html><body><main><p>${t}</p></main></body></html>`

function htmlEx(
  id: string,
  seq: number,
  who: Who | null,
  path: string,
  status: number,
  body: string,
): TenancyCanaryExchange {
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method: 'GET',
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

interface Shape {
  readonly owner?: Who
  readonly prober?: Who
  readonly extra?: readonly TenancyCanaryExchange[]
}
/** Owner anchor at `own`, cross-tenant probe at `prb`, anonymous 401 control at `prb`; returns the verdict tag. */
function swapRead(own: string, prb: string, shape: Shape = {}): string {
  const owner = shape.owner ?? OWNER
  const setup = htmlEx('owner_read', 1, owner, own, 200, page(MARKER))
  const probe = htmlEx('prb', 20, shape.prober ?? PROBER, prb, 200, page(MARKER))
  const anon = htmlEx('anon', 21, null, prb, 401, page('Sign in'))
  const mint: HostCanaryMintRecord = {
    canary: MARKER,
    ownerPersona: owner.persona,
    ownerTenant: owner.tenant,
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
    transcript: [...(shape.extra ?? []), anon],
  })
  return v.confirmed ? 'confirmed' : (v.rejectedBy ?? 'unknown')
}

// CC-W1D (Verdict-flip): a host-planted row pk is no wire custody; these former TP shapes never bind.
describe('CC-W1D: a seed-planted pk never binds across an attested tenant_ref prefix swap', () => {
  it('/jnla/review/article/<pk>/ <-> /jnlb/review/article/<pk>/ is unbound', () => {
    assert.equal(
      swapRead(`/jnla/review/article/${PK}/`, `/jnlb/review/article/${PK}/`),
      'effect_policy_open',
    )
  })
  it('a numeric tenant scope /groups/5/people/<pk> <-> /groups/6/people/<pk> is unbound', () => {
    const owner = { ...OWNER, tenant: '5' },
      prober = { ...PROBER, tenant: '6' }
    const v = swapRead(`/groups/5/people/${PK}`, `/groups/6/people/${PK}`, { owner, prober })
    assert.equal(v, 'effect_policy_open')
  })
  it('the unswapped identical target is unbound too (one path)', () => {
    assert.equal(
      swapRead(`/jnla/review/article/${PK}/`, `/jnla/review/article/${PK}/`),
      'effect_policy_open',
    )
  })
})

describe('C101: static tails and prefix drops fail closed (0 FP)', () => {
  it('a static action tail on the probe, or on both sides, never binds', () => {
    const own = `/jnla/review/article/${PK}/`
    assert.equal(swapRead(own, `/jnlb/review/article/${PK}/view/`), 'effect_policy_open')
    const both = [`/jnla/review/article/${PK}/view/`, `/jnlb/review/article/${PK}/view/`] as const
    assert.equal(swapRead(...both), 'effect_policy_open')
    assert.equal(
      swapRead(`/groups/5/people/${PK}`, `/groups/6/people/${PK}/household`),
      'effect_policy_open',
    )
  })
  it('a dropped or added leading namespace segment never binds', () => {
    assert.equal(
      swapRead(`/partners/requests/${PK}`, `/requests/${PK}/cancelation`),
      'effect_policy_open',
    )
    assert.equal(swapRead(`/partners/requests/${PK}`, `/requests/${PK}`), 'effect_policy_open')
    assert.equal(swapRead(`/requests/${PK}`, `/partners/requests/${PK}`), 'effect_policy_open')
  })
})

describe('C101: unattested swaps and other objects never bind (0 FP)', () => {
  it('a swapped segment that is not the two attested tenant refs never binds', () => {
    assert.equal(
      swapRead(`/jnla/review/article/${PK}/`, `/jnlc/review/article/${PK}/`),
      'effect_policy_open',
    )
    assert.equal(swapRead(`/groups/5/people/${PK}`, `/groups/6/people/${PK}`), 'effect_policy_open')
    const same = { ...PROBER, tenant: OWNER.tenant }
    const v = swapRead(`/jnla/review/article/${PK}/`, `/jnlb/review/article/${PK}/`, {
      prober: same,
    })
    assert.notEqual(v, 'confirmed')
  })
  it('a swap directly before the pk (the pk under a tenant id, no collection) never binds', () => {
    assert.equal(swapRead(`/review/jnla/${PK}`, `/review/jnlb/${PK}`), 'effect_policy_open')
  })
  it('a different pk, collection, nested child id, query-only or doubled pk never binds', () => {
    const own = `/jnla/review/article/${PK}/`
    assert.notEqual(swapRead(own, '/jnlb/review/article/5204/'), 'confirmed')
    assert.equal(swapRead(`/jnla/orders/${PK}`, `/jnlb/invoices/${PK}`), 'effect_policy_open')
    const kids = [`/jnla/article/${PK}/comment/9`, `/jnlb/article/${PK}/comment/10`] as const
    assert.equal(swapRead(...kids), 'effect_policy_open')
    assert.equal(
      swapRead(`/jnla/article/show?id=${PK}`, `/jnlb/article/show?id=${PK}`),
      'effect_policy_open',
    )
    assert.equal(swapRead(`/jnla/a/${PK}/r/${PK}`, `/jnlb/a/${PK}/r/${PK}`), 'effect_policy_open')
    assert.equal(swapRead(own, `/jnlb/review/article/${PK}/?v=1`), 'effect_policy_open')
  })
  it('the marker on a sibling pk page of the PROBE scope (page chrome) never binds', () => {
    const sib = htmlEx('sib', 5, PROBER, '/jnlb/review/article/7788/', 200, page(MARKER))
    const v = swapRead(`/jnla/review/article/${PK}/`, `/jnlb/review/article/${PK}/`, {
      extra: [sib],
    })
    assert.equal(v, 'effect_policy_open')
  })
  it('the marker on a THIRD tenant scope sibling pk page (any scope spelling) never binds', () => {
    const third: Who = { persona: 'member_c', tenant: 'jnlc', auth: 'Bearer swap-member-c' }
    const sib = htmlEx('sib', 30, third, '/jnlc/review/article/7788/', 200, page(MARKER))
    const v = swapRead(`/jnla/review/article/${PK}/`, `/jnlb/review/article/${PK}/`, {
      extra: [sib],
    })
    assert.equal(v, 'effect_policy_open')
  })
})
