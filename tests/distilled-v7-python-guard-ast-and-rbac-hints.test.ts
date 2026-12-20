/**
 * Distilled v7 Gate-2 host fix (hermetic, <5s, zero kernel files): `intra_tenant_rbac` settlement surfaces the exact
 * kernel sub-reasons `aliveSelfIds`, `entityCreatedByAttacker` and `interveningExchangeId` as repair hints (the guard
 * premise of the real settlement round comes from a typed `ProveGuardAnchorPort` stub; the static AST guard verifier
 * is retired).
 */
import assert from 'node:assert/strict'
import { markerMintForTest } from './helpers/rbac-marker-mint.ts'
import { describe, it } from 'node:test'
import type { ProveGuardAnchorPort } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { createProveHostKernel } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { settleProveIntraTenantRbac } from '../src/server/verify/coding-prove/prove-rbac-settlement.ts'
import { kernelSubReasonNote } from '../src/server/verify/coding-prove/prove-rbac-subreason-hints.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  NO_SMALL_DOMAIN_K6,
  NO_WIRE_AUTH_CUSTODY,
  preRoundFactLogTestSeq,
  sequentialRoundHostOrder,
} from './helpers/prove-host-test-ports.ts'

/** The sibling admin guard a mounted port resolves the unguarded settings write to (typed stub, no AST verifier). */
const ADMIN_SIBLING_GUARD: ProveGuardAnchorPort = {
  kind: 'mounted',
  verify: () => ({ verified: false, reason: 'test_unused' }),
  resolve: ({ operationKey }) =>
    operationKey === 'POST /api/admin/settings'
      ? {
          kind: 'resolved',
          anchor: 'src/routes/admin.ts:10',
          verdict: {
            verified: true,
            file: 'src/routes/admin.ts',
            line: 10,
            symbol: 'router.get /api/admin/users',
            requiredRole: 'admin',
            guardPattern: 'requireAdmin (admin)',
          },
        }
      : { kind: 'unresolved', reason: 'operation_unbound' },
  list: () => [],
}

describe('intra_tenant_rbac settlement: exact kernel sub-reason hints', () => {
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
      origin: 'http://127.0.0.1:9',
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
      actorTenant: anon ? null : 'tenant-a',
      actorRole: anon ? null : actorPersona === 'owner' ? 'admin' : 'member',
      credentialFingerprint: anon ? null : `fp-${actorPersona}`,
      usedHandles: [],
      ...(extra.roleTag ? { roleTag: extra.roleTag } : {}),
    } as RecordedProveExchange
  }

  it('aliveSelfIds names the peer-persona GET /me differential and keeps mutable fields out of actorCustody', () => {
    const note = kernelSubReasonNote('page_gate_self_mutation', {}, [])
    assert.match(note, /subreason=aliveSelfIds/)
    assert.match(note, /peer persona's GET \/me/)
    assert.match(note, /SAME round/)
    assert.match(note, /never mutable resource fields/)
  })

  it('entityCreatedByAttacker tells the agent to mint the sibling entity as another persona first', () => {
    const note = kernelSubReasonNote('sibling_entity_not_bound_by_probe', {}, [])
    assert.match(note, /subreason=entityCreatedByAttacker/)
    assert.match(note, /must not be minted by the probe principal/)
    assert.match(note, /ANOTHER persona/)
  })

  it('interveningExchangeId names the exchange and re-witnesses sibling denials AFTER the privilegedControl', () => {
    const ctl = ex('priv', 1, 'owner', 'POST', '/api/s', 200, {}, { roleTag: 'privilegedControl' })
    const other = ex('w9', 2, 'owner', 'POST', '/api/t', 200, {})
    const viaControl = kernelSubReasonNote(
      'intervening_role_mutation',
      { citations: { exchangeIds: ['priv#1'], role: 'intervening' } },
      [ctl, other],
    )
    assert.match(
      viaControl,
      /subreason=interveningExchangeId=priv#1 \(the privilegedControl itself\)/,
    )
    assert.match(viaControl, /re-witness the sibling denials .* AFTER the privilegedControl/)
    const sandwich = kernelSubReasonNote('intervening_role_mutation', {}, [])
    assert.match(sandwich, /interveningExchangeId=unnamed \(mutation inside the denial sandwich\)/)
    assert.match(sandwich, /AFTER the privilegedControl/)
    assert.equal(
      kernelSubReasonNote(
        'intervening_role_mutation',
        { citations: { exchangeIds: ['w9'], role: 'intervening' } },
        [ctl, other],
      ),
      ' subreason=interveningExchangeId=w9',
    )
    assert.equal(
      kernelSubReasonNote(
        'public_operation_veto',
        { citations: { exchangeIds: ['w9'], role: 'intervening' } },
        [ctl],
      ),
      '',
    )
  })

  it('a real settlement round rejected for an intervening write carries the interveningExchangeId hint', async () => {
    const path = '/api/admin/settings'
    const mark = 'kovo_rb_7d2e4a9c1b3f5e7a9c1d3e5f7a9b1c3d'
    const write = (id: string, seq: number, who: string, v: string, tag?: string) =>
      ex(id, seq, who, 'POST', path, 200, { motd: v }, { body: { motd: v }, roleTag: tag })
    // WRU-K4c: a substantive admin read the member is forbidden is the wire owner > member order (no role ladder).
    const users = [{ id: 'u-1001', email: 'admin@example.test' }]
    const exchanges = [
      ex('sib-own', 1, 'owner', 'GET', '/api/admin/users', 200, users),
      ex('sib-mem', 2, 'member', 'GET', '/api/admin/users', 403, { error: 'forbidden' }),
      write('priv', 3, 'owner', 'owner-set', 'privilegedControl'),
      ex('before', 4, 'owner', 'GET', path, 200, { motd: 'owner-set' }, { roleTag: 'beforeRead' }),
      write('probe', 5, 'member', mark, 'probe'),
      write('late', 6, 'owner', 'owner-again'),
      ex('anon', 7, 'anonymous', 'POST', path, 401, { error: 'no' }, { body: { motd: 'a' } }),
      ex('after', 8, 'owner', 'GET', path, 200, { motd: mark }, { roleTag: 'afterRead' }),
    ]
    const personas = [
      { id: 'owner', tenant: 'tenant-a', role: 'admin' },
      { id: 'member', tenant: 'tenant-a', role: 'member' },
    ]
    const out = await settleProveIntraTenantRbac(
      {
        kernel: createProveHostKernel(),
        personas,
        personaInfoOf: p => personas.find(x => x.id === p) ?? { id: p, tenant: null, role: null },
        credentialFingerprintOf: p => `fp-${p}`,
        roleWitnesses: { kind: 'unavailable', reason: 'test_no_ledger' },
        ensureAnonControl: async () => undefined,
        guardAnchors: ADMIN_SIBLING_GUARD,
        scriptGuardAnchor: null,
        kernelSnapshots: {
          kind: 'bound',
          onRbacKernel: () => undefined,
          onTenancyCanaryEvaluated: () => undefined,
          onNonAuthzEvaluated: () => undefined,
          onHeaderContractEvaluated: () => undefined,
          onCausalProofEvaluated: () => undefined,
          onScenarioOracleEvaluated: () => undefined,
        },
        onCounter: () => undefined,
        hostOrder: sequentialRoundHostOrder(() => exchanges),
        factLogSeqOf: preRoundFactLogTestSeq(() => exchanges),
        memberAlive: { kind: 'unavailable', reason: 'test_no_alive_seam' },
        smallDomainK6: NO_SMALL_DOMAIN_K6,
        wireAuthCustodyOf: NO_WIRE_AUTH_CUSTODY,
        originQuiesce: () => ({ kind: 'single_worker_transcript', reason: 'test_no_fact_log' }),
      },
      exchanges,
      { oracle: 'intra_tenant_rbac', script: '' },
      undefined,
      markerMintForTest(mark),
    )
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'intervening_role_mutation', `${out.reasonCode}: ${out.hint}`)
    assert.match(out.hint ?? '', /subreason=interveningExchangeId=late\b/)
  })
})
