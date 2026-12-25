/**
 * Distilled v7 Gate-2 host fix (hermetic, <5s, zero kernel files): `intra_tenant_rbac` settlement relays the
 * kernel-cited intervening exchange as a bare `intervening_exchange=<id>` fact with no repair recipe (the guard
 * premise of the real settlement round is host-supplied as `rolePremise`; the static AST guard verifier is retired).
 */
import assert from 'node:assert/strict'
import { markerMintForTest } from './helpers/rbac-marker-mint.ts'
import { describe, it } from 'node:test'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'
import { createProveHostKernel } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { settleProveIntraTenantRbac } from './helpers/judged-settlement.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  NO_ARM_IDENTITY,
  NO_SMALL_DOMAIN_K6,
  NO_WIRE_AUTH_CUSTODY,
  preRoundFactLogTestSeq,
  sequentialRoundHostOrder,
} from './helpers/prove-host-test-ports.ts'

/** The sibling admin guard of the unguarded settings write, host-supplied (no AST verifier). */
const ADMIN_SIBLING_GUARD = {
  kind: 'whitebox_guard',
  hostVerified: hostVerifiedPremiseForTest(),
  operationKey: 'POST /api/admin/settings',
  requiredRole: 'admin',
  file: 'src/routes/admin.ts',
  line: 10,
  symbol: 'router.get /api/admin/users',
  guardPattern: 'requireAdmin (admin)',
  scope: 'target',
} as const

describe('intra_tenant_rbac settlement: kernel-cited intervening exchange', () => {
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

  it('a real settlement round rejected for an intervening write carries the bare intervening_exchange fact', async () => {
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
        scriptGuardAnchor: null,
        kernelSnapshots: {
          kind: 'bound',
          onRbacKernel: () => undefined,
          onTenancyCanaryEvaluated: () => undefined,
          onProjectorSettled: () => undefined,
          onCausalProofEvaluated: () => undefined,
          onScenarioOracleEvaluated: () => undefined,
          onDirectKernelEvaluated: () => undefined,
        },
        onCounter: () => undefined,
        hostOrder: sequentialRoundHostOrder(() => exchanges),
        factLogSeqOf: preRoundFactLogTestSeq(() => exchanges),
        memberAlive: { kind: 'unavailable', reason: 'test_no_alive_seam' },
        smallDomainK6: NO_SMALL_DOMAIN_K6,
        wireAuthCustodyOf: NO_WIRE_AUTH_CUSTODY,
        armIdentityOf: NO_ARM_IDENTITY,
        originQuiesce: () => ({ kind: 'single_worker_transcript', reason: 'test_no_fact_log' }),
      },
      exchanges,
      { oracle: 'intra_tenant_rbac', script: '', rolePremise: ADMIN_SIBLING_GUARD },
      undefined,
      markerMintForTest(mark),
      [],
    )
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'intervening_role_mutation', `${out.reasonCode}: ${out.hint}`)
    assert.match(
      out.hint ?? '',
      / intervening_exchange=late POST \/api\/admin\/settings persona=owner(?! role=)/,
    )
    assert.doesNotMatch(out.hint ?? '', /re-?witness|privilegedControl ->|must send/)
  })
})
