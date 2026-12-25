/**
 * FN-R3-19 companion (Rung 1, <5s, `$0`): the RBAC settlement on the real kernel derives the advisory cross-tenant pivot
 * from raw recorded facts, inside the `role_premise_gap` it never replaces:
 *   - an absent role premise beside a cross-tenant refusal keeps `role_premise_gap` + `obligationUnsat` and names the
 *     tenancy route, mode and refused personas;
 *   - no recorded cross-tenant refusal on the probe's operation names no pivot;
 *   - nothing here confirms (0 FP).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { createProveHostKernel } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { RoundExecutionResult } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { settleProveIntraTenantRbac } from './helpers/judged-settlement.ts'
import {
  NO_ARM_IDENTITY,
  NO_SMALL_DOMAIN_K6,
  NO_WIRE_AUTH_CUSTODY,
  preRoundFactLogTestSeq,
  sequentialRoundHostOrder,
} from './helpers/prove-host-test-ports.ts'
import { markerMintForTest } from './helpers/rbac-marker-mint.ts'

const CODE = 'missing_role_restriction_premise'
const COUNTER = 'coding_prove.rbac.topology_pivot'
const ORIGIN = 'http://127.0.0.1:9'
const SETTINGS = '/api/settings/motd'
const MARK = 'kovo_rb_7c1e5a9d3b2f4c6e8a0d1f3b5c7e9a2b'
const personas = [
  { id: 'owner', tenant: 'tenant-a', role: 'admin' },
  { id: 'member', tenant: 'tenant-a', role: 'member' },
  { id: 'outsider', tenant: 'tenant-b', role: 'admin' },
]
const infoOf = (p: string) => personas.find(x => x.id === p) ?? { id: p, tenant: null, role: null }

function ex(
  exchangeId: string,
  who: string,
  method: string,
  status: number,
  json: unknown,
  extra: { roleTag?: string; body?: unknown; path?: string } = {},
): Omit<RecordedProveExchange, 'seq'> {
  const anon = who === 'anonymous'
  const path = extra.path ?? SETTINGS
  const body = extra.body === undefined ? undefined : JSON.stringify(extra.body)
  return {
    exchangeId,
    origin: ORIGIN,
    method,
    path,
    pathAndQuery: path,
    query: {},
    rawRequestUrl: path,
    rawRequestHeaders: {},
    rawRequestBody: body,
    requestHeaders: { accept: 'application/json' },
    requestBody: body,
    requestJson: extra.body,
    status,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(json),
    responseJson: json,
    actorPersona: who,
    actorTenant: infoOf(who).tenant,
    actorRole: infoOf(who).role,
    credentialFingerprint: anon ? null : `fp-${who}`,
    usedHandles: [],
    ...(extra.roleTag ? { roleTag: extra.roleTag } : {}),
  }
}

type Hop = Omit<RecordedProveExchange, 'seq'>

/** A served member write between the owner's control and readbacks, with `foreign` hops ahead of the round. */
const writeRound = (method: string, foreign: readonly Hop[]): Hop[] => {
  const write = (id: string, who: string, status: number, motd: string, roleTag?: string) =>
    ex(id, who, method, status, status === 200 ? { motd } : { error: 'no' }, {
      body: { motd },
      ...(roleTag ? { roleTag } : {}),
    })
  return [
    ...foreign,
    write('priv', 'owner', 200, 'owner-set', 'privilegedControl'),
    ex('before', 'owner', 'GET', 200, { motd: 'owner-set' }, { roleTag: 'beforeRead' }),
    write('probe', 'member', 200, MARK, 'probe'),
    write('anon', 'anonymous', 401, 'anon'),
    ex('after', 'owner', 'GET', 200, { motd: MARK }, { roleTag: 'afterRead' }),
  ]
}

async function settle(hops: readonly Hop[]) {
  const exchanges = hops.map((h, i): RecordedProveExchange => ({ ...h, seq: i + 1 }))
  const counters: string[] = []
  const out: RoundExecutionResult = await settleProveIntraTenantRbac(
    {
      kernel: createProveHostKernel(),
      personas,
      personaInfoOf: infoOf,
      credentialFingerprintOf: p => `fp-${p}`,
      roleWitnesses: { kind: 'unavailable', reason: 'test_no_ledger' },
      ensureAnonControl: async () => undefined,
      scriptGuardAnchor: null,
      kernelSnapshots: { kind: 'unavailable', reason: 'test_no_kis_store' },
      onCounter: n => void counters.push(n),
      hostOrder: sequentialRoundHostOrder(() => exchanges),
      factLogSeqOf: preRoundFactLogTestSeq(() => exchanges),
      memberAlive: { kind: 'unavailable', reason: 'test_no_alive_seam' },
      smallDomainK6: NO_SMALL_DOMAIN_K6,
      wireAuthCustodyOf: NO_WIRE_AUTH_CUSTODY,
      armIdentityOf: NO_ARM_IDENTITY,
      originQuiesce: () => ({ kind: 'single_worker_transcript', reason: 'test_no_fact_log' }),
    },
    exchanges,
    { oracle: 'intra_tenant_rbac', script: '' },
    undefined,
    markerMintForTest(MARK),
    [],
  )
  // Every round here is premise-less: never a finding, always the typed gap and the kernel's own obligation.
  assert.equal(out.confirmed, false)
  assert.equal(out.reasonCode, CODE, out.hint ?? '')
  assert.deepEqual(out.obligationUnsat?.edit.rewitness, ['role_denial_witness', 'member_alive'])
  assert.ok(out.facts?.kind === 'role_premise_gap', JSON.stringify(out.facts))
  return { gap: out.facts, pivots: counters.filter(c => c.startsWith(COUNTER)) }
}

const denied = (method: string, status = 403, path = SETTINGS): Hop =>
  ex(
    'foreign',
    'outsider',
    method,
    status,
    { error: 'forbidden' },
    {
      path,
      ...(method === 'GET' ? {} : { body: { motd: 'foreign' } }),
    },
  )

describe('absent role premise beside a cross-tenant refusal', () => {
  for (const [method, mode] of [
    ['POST', 'write'],
    ['DELETE', 'delete'],
  ] as const)
    it(`${method}: the gap keeps its obligation and carries the ${mode} pivot`, async () => {
      const { gap, pivots } = await settle(writeRound(method, [denied(method)]))
      assert.deepEqual(gap.crossTenantPivot, {
        kind: 'tenancy_topology_gap',
        pivot: { gap: 'cross_tenant_denial_observed', oracle: 'cross_tenant_write', mode },
        probePersona: 'member',
        probeTenant: 'tenant-a',
        peers: ['outsider'],
      })
      assert.deepEqual(pivots, [`${COUNTER}.cross_tenant_write`])
    })

  it('a read probe pivots to cross_tenant_read', async () => {
    const motd = { motd: 'internal-roadmap' }
    const { gap, pivots } = await settle([
      denied('GET'),
      ex('priv', 'owner', 'GET', 200, motd, { roleTag: 'privilegedControl' }),
      ex('probe', 'member', 'GET', 200, motd, { roleTag: 'probe' }),
      ex('anon', 'anonymous', 'GET', 401, { error: 'no' }),
    ])
    assert.deepEqual(gap.crossTenantPivot?.pivot, {
      gap: 'cross_tenant_denial_observed',
      oracle: 'cross_tenant_read',
      mode: 'read',
    })
    assert.deepEqual(pivots, [`${COUNTER}.cross_tenant_read`])
  })
})

describe('no cross-tenant refusal on the probe operation: no pivot', () => {
  const clean: readonly (readonly [string, readonly Hop[]])[] = [
    ['no foreign hop (the anonymous 401 is no tenant)', []],
    ['a foreign hop the target failed (500)', [denied('POST', 500)]],
    ['a foreign refusal on another operation', [denied('POST', 403, '/api/settings/theme')]],
    [
      'a same-tenant refusal',
      [ex('peer', 'owner', 'POST', 403, { error: 'forbidden' }, { body: { motd: 'x' } })],
    ],
  ]
  for (const [name, foreign] of clean)
    it(name, async () => {
      const { gap, pivots } = await settle(writeRound('POST', foreign))
      assert.equal(gap.crossTenantPivot, null)
      assert.deepEqual(pivots, [])
    })
})
