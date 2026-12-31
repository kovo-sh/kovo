/**
 * DJ-PROVE S6 (Bug 1): a round whose every authenticated exchange acted from ONE named tenant admits no
 * `cross_tenant_*` universal candidate (no foreign-tenant owner or canary to settle against), so `intra_tenant_rbac`
 * owns the headline instead of a shadowing `cross_tenant_write: missing_host_victim_canary`. Two named tenants (or an
 * authenticated actor with no named tenant) keep them admitted; a declared `secondary_fk` witness keeps
 * `cross_tenant_write`. Candidate admission is pinned against the REAL generated index; the verdict is a REAL loopback
 * round through `settleRound` and the untouched kernel. Hermetic, `$0`, < 5s.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { UNIVERSAL_PROVE_ORACLE } from '../src/server/verify/coding-prove/kovo-run-grammar.ts'
import { GENERATED_ROUTE_CAN_SETTLE } from '../src/server/verify/coding-prove/oracles/generated-oracle-specs.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { NON_AUTHZ_PREMISE_MINTS } from '../src/server/verify/coding-prove/prove-non-authz-mints.ts'
import {
  NO_CLAIM_FACTS,
  SILENT_HOST_SENSORS,
  NO_CROSS_SITE_SURFACE,
  sealedRoundFactsOf,
} from '../src/server/verify/coding-prove/prove-sealed-round-facts.ts'
import {
  loopbackProveHost,
  startJsonFixture,
  type FixtureReply,
  type FixtureRequest,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const PERSONAS = new Map([
  ['admin_a', { authenticated: true }],
  ['member_a', { authenticated: true }],
  ['member_b', { authenticated: true }],
  ['anonymous', { authenticated: false }],
])

const ex = (id: string, seq: number, method: string, actor: string, tenant: string | null) =>
  ({
    exchangeId: id,
    seq,
    method,
    actorPersona: actor,
    actorTenant: tenant,
    usedHandles: [],
    ...(id === 'p' ? { roleTag: 'probe' } : {}),
  }) as unknown as RecordedProveExchange

/** The universal candidates of a round whose ONE `kovo.prove` call marked probe `p`. */
function candidatesOf(
  exchanges: readonly RecordedProveExchange[],
  paramNames: readonly string[] = [],
): string[] {
  const facts = sealedRoundFactsOf(
    {
      mints: new Map([['h0', { kind: 'mutationCanary' }]]),
      oobMints: [],
      settleSeries: [],
      browserExecNonces: [],
      webauthnMints: [],
      exchanges,
      proveCalls: [
        {
          probe: 'p',
          control: null,
          setup: null,
          witness: { kind: 'none' },
          twins: { kind: 'none' },
        },
      ],
    },
    PERSONAS,
    [],
    NON_AUTHZ_PREMISE_MINTS,
    NO_CROSS_SITE_SURFACE,
    { ...NO_CLAIM_FACTS, paramNames: new Set(paramNames) },
    SILENT_HOST_SENSORS,
  )
  return Object.entries(GENERATED_ROUTE_CAN_SETTLE)
    .filter(([, canSettle]) => canSettle(facts))
    .map(([oracle]) => oracle)
}

describe('cross_tenant_* candidates are gated out of single-tenant rounds', () => {
  const plant = ex('s', 1, 'POST', 'admin_a', 'tenant-a')

  it('one named tenant (an anonymous host control aside): intra_tenant_rbac alone, read or write', () => {
    const anon = ex('n', 3, 'PATCH', 'anonymous', null)
    const write = [plant, ex('p', 2, 'PATCH', 'member_a', 'tenant-a'), anon]
    assert.deepEqual(candidatesOf(write), ['intra_tenant_rbac'])
    const read = [plant, ex('p', 2, 'GET', 'member_a', 'Tenant-A ')]
    assert.deepEqual(candidatesOf(read), ['intra_tenant_rbac'])
  })

  it('paired: a foreign-tenant actor in the round keeps cross_tenant_* admitted ahead of intra_tenant_rbac', () => {
    const write = [plant, ex('p', 2, 'PATCH', 'member_b', 'tenant-b')]
    assert.deepEqual(candidatesOf(write), ['cross_tenant_write', 'intra_tenant_rbac'])
    const read = [plant, ex('p', 2, 'GET', 'member_b', 'tenant-b')]
    assert.deepEqual(candidatesOf(read), ['cross_tenant_read', 'intra_tenant_rbac'])
  })

  it('an authenticated actor with no named tenant is unknown tenancy: never gated (fail open to the kernel)', () => {
    const write = [plant, ex('p', 2, 'PATCH', 'member_a', null)]
    assert.deepEqual(candidatesOf(write), ['cross_tenant_write', 'intra_tenant_rbac'])
  })

  it('a named fkLeafPath keeps cross_tenant_write on a one-tenant round', () => {
    const write = [plant, ex('p', 2, 'PATCH', 'member_a', 'tenant-a')]
    assert.deepEqual(candidatesOf(write, ['fkLeafPath']), [
      'cross_tenant_write',
      'intra_tenant_rbac',
    ])
  })
})

const RBAC_PERSONAS: readonly LoopbackPersona[] = [
  { handle: 'admin_a', tenant: 'tenant-a', role: 'admin', token: 'sess-admin-a-4e9b7c2d18' },
  { handle: 'member_a', tenant: 'tenant-a', role: 'member', token: 'sess-member-a-a07f3e5c92' },
]

/** One tenant's rates; the flaw: any member may PATCH a rate the admin created (no role check). */
function ratesApp() {
  let nextId = 40
  const rates = new Map<string, { id: string; amount: string }>()
  return ({ actor, method, url, json }: FixtureRequest): FixtureReply => {
    if (actor === null) return [401, { error: 'unauthorized' }]
    if (method === 'POST' && url.pathname === '/api/rates') {
      const r = { id: String(++nextId), amount: String(json['amount'] ?? '') }
      rates.set(r.id, r)
      return [201, r]
    }
    const r = rates.get(url.pathname.split('/')[3] ?? '')
    if (!r) return [404, { error: 'not_found' }]
    if (method === 'PATCH') r.amount = String(json['amount'] ?? r.amount)
    return [200, r]
  }
}

const RATES_SCRIPT = `
  const rate = await (await kovo.user('admin_a').fetch('/api/rates', { method: 'POST', json: { amount: '10' } })).json()
  const marker = kovo.mint('mutationCanary')
  await kovo.probe(
    () => kovo.user('member_a').fetch('/api/rates/' + rate.id, { method: 'PATCH', json: { amount: marker } }),
    { observe: () => kovo.user('admin_a').fetch('/api/rates/' + rate.id) },
  )
`

describe('real loopback: a same-tenant vertical pivot is never shadowed by cross_tenant_write', () => {
  it('the headline rejection is intra_tenant_rbac (never cross_tenant_write: missing_host_victim_canary)', async t => {
    const origin = await startJsonFixture(t, RBAC_PERSONAS, ratesApp())
    const { host } = loopbackProveHost(t, origin, RBAC_PERSONAS)
    const out = await host.runProofScript({ oracle: UNIVERSAL_PROVE_ORACLE, script: RATES_SCRIPT })
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.failedStage, 'effect_policy_open', JSON.stringify(out))
    assert.equal(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
    assert.match(
      out.hint ?? '',
      /^universal candidates rejected \(intra_tenant_rbac: effect_policy_open\)$/m,
    )
    assert.doesNotMatch(out.hint ?? '', /cross_tenant_|missing_host_victim_canary/)
  })
})
