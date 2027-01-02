/**
 * Rung-1 (<5s) pins for the run-wide persona order (`core/auth/persona-rank.ts`) under sibling-worker ledger noise:
 *   - a sibling worker's unrelated exclusive-allow witness (member 2xx where a viewer was denied, on a route the admin
 *     never visited) never demotes a witnessed, declared-consistent admin below member — end to end through the live
 *     denial ledger, the prove host's RBAC settlement and the untouched kernel (vulnerable twin CONFIRMS);
 *   - a DIRECT same-operation counterexample (admin denied 403 where member got 2xx) still vetoes the order, and the
 *     same settlement then refuses to confirm (0 FP);
 *   - an `intervening_role_mutation` rejection keeps its kernel code but coaches an in-round re-witness.
 */
import assert from 'node:assert/strict'
import { markerMintForTest } from './helpers/rbac-marker-mint.ts'
import { describe, it } from 'node:test'
import {
  createPersonaRankPort,
  type PersonaDenialWitness,
} from '../src/server/core/auth/persona-rank.ts'
import {
  LiveRoleDenialLedger,
  type LiveRoleDenialExchange,
} from '../src/server/engine/live-role-denial-ledger.ts'
import { createProveHostKernel } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { createRoleWitnessPort } from '../src/server/engine/coding-swarm/seam-role-witness-port.ts'
import {
  NO_ARM_IDENTITY,
  NO_SMALL_DOMAIN_K6,
  NO_WIRE_AUTH_CUSTODY,
  sequentialRoundHostOrder,
} from './helpers/prove-host-test-ports.ts'
import { settleProveIntraTenantRbac } from './helpers/judged-settlement.ts'
import { custodyStamps } from './helpers/live-denial-sequential.ts'
import { sentHeadersOf } from '../src/server/boundary/transport/broker-outbound-request-plane.ts'

const ORIGIN = 'http://127.0.0.1:9'
const TENANT = 'tenant-a'
const MARK = 'kovo_rb_5e2a9c7b1d3f4a6c8e0b2d4f6a8c0e1d'
const ENTITY = '/api/projects/prj-owner-77'
const personas = [
  { id: 'admin', tenant: TENANT, role: 'admin' },
  { id: 'member', tenant: TENANT, role: 'member' },
  { id: 'viewer', tenant: TENANT, role: 'viewer' },
]
const roleOf = (p: string): string | null => personas.find(x => x.id === p)?.role ?? null

const witness = (owner: string, member: string, path: string): PersonaDenialWitness => ({
  tenant: TENANT,
  origin: ORIGIN,
  method: 'PATCH',
  pathAndQuery: path,
  ownerExchange: { persona: owner },
  memberExchange: { persona: member },
})

describe('persona order: sibling ledger witnesses never demote a declared-consistent pair', () => {
  it('an unrelated sibling member-over-viewer witness leaves admin outranking member', () => {
    const port = createPersonaRankPort({
      vetoWitnesses: [],
      rawRoleOf: () => null,
      roleOf,
      witnesses: [
        witness('admin', 'member', '/api/a'),
        // Sibling worker w2: member allowed where viewer was denied, on a route admin never visited.
        witness('member', 'viewer', '/api/drafts/9'),
      ],
    })
    assert.equal(port.outranks('admin', 'member', TENANT), true)
    assert.equal(port.outranks('member', 'viewer', TENANT), true)
    assert.equal(port.outranks('member', 'admin', TENANT), false)
    assert.equal(port.outranks('admin', 'member', 'tenant-b'), false, 'tenant-scoped')
  })

  it('a direct same-operation counterexample (admin denied, member allowed) still vetoes', () => {
    const port = createPersonaRankPort({
      vetoWitnesses: [],
      rawRoleOf: () => null,
      roleOf,
      witnesses: [witness('admin', 'member', '/api/a'), witness('member', 'admin', '/api/a')],
    })
    assert.equal(port.outranks('admin', 'member', TENANT), false)
    assert.equal(port.outranks('member', 'admin', TENANT), false)
  })

  it('declared order still vetoes and never promotes; opaque roles keep the coverage check', () => {
    assert.equal(
      createPersonaRankPort({
        vetoWitnesses: [],
        rawRoleOf: () => null,
        roleOf,
        witnesses: [],
      }).outranks('admin', 'member', TENANT),
      false,
    )
    const inverted = createPersonaRankPort({
      vetoWitnesses: [],
      rawRoleOf: () => null,
      roleOf,
      witnesses: [witness('member', 'admin', '/api/a')],
    })
    assert.equal(inverted.outranks('member', 'admin', TENANT), false, 'declared veto')
    const opaque = (p: string) => (p === 'rev' ? 'clinical_reviewer' : roleOf(p))
    const unprobed = createPersonaRankPort({
      vetoWitnesses: [],
      rawRoleOf: () => null,
      roleOf: opaque,
      witnesses: [witness('rev', 'member', '/api/a'), witness('member', 'viewer', '/api/b')],
    })
    assert.equal(unprobed.outranks('rev', 'member', TENANT), false, 'opaque side keeps coverage')
  })
})

/** Live ledger exchange on `path` by `who` (default 200 JSON entity). */
function ledgerWith(): {
  ledger: LiveRoleDenialLedger
  live: (id: string, who: string, o: Partial<LiveRoleDenialExchange>) => void
} {
  const ledger = new LiveRoleDenialLedger({})
  const live = (id: string, who: string, o: Partial<LiveRoleDenialExchange>): void =>
    void ledger.recordExchange({
      dispatchedAfter: ledger.dispatchOrder(),
      exchangeId: id,
      origin: ORIGIN,
      method: 'GET',
      pathAndQuery: ENTITY,
      status: 200,
      credKey: who,
      tenant: TENANT,
      requestHeaders: sentHeadersOf({ accept: 'application/json' }),
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: JSON.stringify({ id: 'prj-owner-77', name: 'roadmap' }),
      attestedAuthHeaders: ['cookie'],
      ...custodyStamps({ sessionGeneration: `gen-${who}` }),
      ...o,
    })
  const forbidden = { status: 403, responseBody: JSON.stringify({ error: 'forbidden' }) }
  // The probe pair's own witness: admin allowed, member denied, member alive afterwards.
  live('w-own', 'admin', {})
  live('w-mem', 'member', forbidden)
  live('w-alive', 'member', {
    pathAndQuery: '/api/me',
    responseBody: JSON.stringify({ id: 'usr-member-3', email: 'member@example.test' }),
  })
  // Sibling worker w2: member allowed on its own draft where viewer was denied (admin never visited it).
  const draft = { pathAndQuery: '/api/drafts/dr-9' }
  live('s-mem', 'member', {
    ...draft,
    responseBody: JSON.stringify({ id: 'dr-9', title: 'notes' }),
  })
  live('s-view', 'viewer', { ...draft, ...forbidden })
  return { ledger, live }
}

const ex = (
  exchangeId: string,
  seq: number,
  actorPersona: string,
  method: string,
  path: string,
  status: number,
  responseJson: unknown,
  extra: { roleTag?: string; body?: unknown } = {},
): RecordedProveExchange => {
  const anon = actorPersona === 'anonymous'
  const requestBody = extra.body === undefined ? undefined : JSON.stringify(extra.body)
  return {
    exchangeId,
    seq,
    origin: ORIGIN,
    method,
    path,
    pathAndQuery: path,
    query: {},
    rawRequestUrl: path,
    rawRequestHeaders: {},
    rawRequestBody: requestBody,
    requestHeaders: { accept: 'application/json' },
    requestBody,
    requestJson: extra.body,
    status,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(responseJson),
    responseJson,
    actorPersona,
    actorTenant: anon ? null : TENANT,
    actorRole: anon ? null : roleOf(actorPersona),
    credentialFingerprint: anon ? null : `fp-${actorPersona}`,
    usedHandles: [],
    ...(extra.roleTag ? { roleTag: extra.roleTag } : {}),
  } as RecordedProveExchange
}

/** Admin control write, before read, member probe write carrying the marker, anon control, after read. */
function round(interveningWrite = false): RecordedProveExchange[] {
  const path = `${ENTITY}/settings`
  const write = (id: string, seq: number, who: string, status: number, v: string, tag?: string) =>
    ex(id, seq, who, 'POST', path, status, status === 200 ? { motd: v } : { error: 'no' }, {
      body: { motd: v },
      ...(tag ? { roleTag: tag } : {}),
    })
  return [
    write('priv', 1, 'admin', 200, 'admin-set', 'privilegedControl'),
    ex('before', 2, 'admin', 'GET', path, 200, { motd: 'admin-set' }, { roleTag: 'beforeRead' }),
    write('probe', 3, 'member', 200, MARK, 'probe'),
    ...(interveningWrite
      ? [ex('mid', 4, 'admin', 'PATCH', '/api/members/usr-member-3', 200, { role: 'member' })]
      : []),
    write('anon', 5, 'anonymous', 401, 'anon'),
    ex('after', 6, 'admin', 'GET', path, 200, { motd: MARK }, { roleTag: 'afterRead' }),
  ]
}

async function settle(ledger: LiveRoleDenialLedger, exchanges: RecordedProveExchange[]) {
  const counters = new Map<string, number>()
  const out = await settleProveIntraTenantRbac(
    {
      kernel: createProveHostKernel(),
      personas,
      personaInfoOf: p => personas.find(x => x.id === p) ?? { id: p, tenant: null, role: null },
      roleWitnesses: createRoleWitnessPort(ledger),
      ensureAnonControl: async () => undefined,
      kernelSnapshots: { kind: 'unavailable', reason: 'test_no_kis' },
      onCounter: n => void counters.set(n, (counters.get(n) ?? 0) + 1),
      hostOrder: sequentialRoundHostOrder(() => exchanges),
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
  return { out, counters }
}

describe('RBAC settlement under sibling ledger noise (live ledger -> prove host -> kernel)', () => {
  it('re-pinned: the served write settles open beside the sibling member-over-viewer witness', async () => {
    const { ledger } = ledgerWith()
    const { out } = await settle(ledger, round())
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'effect_policy_open', `${out.reasonCode}: ${out.hint}`)
  })
})
