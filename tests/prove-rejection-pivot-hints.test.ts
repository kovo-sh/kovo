/**
 * Rung-1 (<5s, `$0`) pins for the tenant-wide `intra_tenant_rbac` rejection diagnostic. A probe the target itself refused
 * (HTTP 401 / 403 or a typed structured denial) of an operation the control opened settles as the target's denial and
 * leads its hint with the raw `probe_outcome=` facts. Any other unserved probe carries no policy question and no
 * intent-review cell (no observed allow). A 2xx unguarded probe is an open role policy: it never confirms.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { createKernel } from '../src/server/kernel/index.ts'
import { settleProveIntraTenantRbac } from './helpers/judged-settlement.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  NO_ARM_IDENTITY,
  NO_SMALL_DOMAIN_K6,
  NO_WIRE_AUTH_CUSTODY,
  boundRoleWitnessTestPort,
} from './helpers/prove-host-test-ports.ts'

describe('intra_tenant_rbac: a target-denied probe is the target denying, a served one is an open policy', () => {
  const PERSONAS = [
    { id: 'lead', tenant: 'tenant-a', role: 'owner' },
    { id: 'reader', tenant: 'tenant-a', role: 'viewer' },
  ]
  const mk = (
    id: string,
    persona: string,
    seq: number,
    response: { readonly status: number; readonly body: unknown },
    request: { readonly path: string; readonly body: unknown } = {
      path: '/api/settings/7',
      body: { name: 'n' },
    },
    roleTag?: string,
  ): RecordedProveExchange => ({
    exchangeId: id,
    seq,
    origin: 'http://o',
    method: 'POST',
    path: request.path,
    pathAndQuery: request.path,
    query: {},
    rawRequestUrl: request.path,
    rawRequestHeaders: { 'content-type': 'application/json' },
    rawRequestBody: JSON.stringify(request.body),
    requestHeaders: { 'content-type': 'application/json' },
    requestBody: JSON.stringify(request.body),
    requestJson: request.body,
    status: response.status,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(response.body),
    responseJson: response.body,
    actorPersona: persona,
    actorTenant: 'tenant-a',
    actorRole: PERSONAS.find(p => p.id === persona)?.role ?? null,
    credentialFingerprint: `fp-${persona}`,
    ...(roleTag ? { roleTag } : {}),
    usedHandles: [],
  })

  async function settle(exchanges: RecordedProveExchange[]) {
    const calls = { anon: 0 }
    const out = await settleProveIntraTenantRbac(
      {
        kernel: createKernel(),
        personas: PERSONAS,
        personaInfoOf: p => PERSONAS.find(x => x.id === p) ?? { id: p, tenant: null, role: null },
        roleWitnesses: boundRoleWitnessTestPort(() => []),
        ensureAnonControl: async () => {
          calls.anon += 1
        },
        kernelSnapshots: { kind: 'unavailable', reason: 'test_no_kis_store' },
        onCounter: () => undefined,
        hostOrder: () => ({ sentOrder: null, doneOrder: null }),
        smallDomainK6: NO_SMALL_DOMAIN_K6,
        wireAuthCustodyOf: NO_WIRE_AUTH_CUSTODY,
        armIdentityOf: NO_ARM_IDENTITY,
        originQuiesce: () => ({ kind: 'single_worker_transcript', reason: 'test_no_fact_log' }),
      },
      exchanges,
      { oracle: 'intra_tenant_rbac', script: '' },
      undefined,
      undefined,
      [],
    )
    return { out, calls }
  }
  const ownerOk = { status: 200, body: { id: 7, name: 'n' } }

  test('a 403 of an operation the control opened settles as the target denying, no open policy', async () => {
    const { out, calls } = await settle([
      mk('x1', 'lead', 1, ownerOk, undefined, 'privilegedControl'),
      mk('x2', 'reader', 2, { status: 403, body: { error: 'forbidden' } }, undefined, 'probe'),
    ])
    assert.equal(out.confirmed, false)
    assert.notEqual(out.failedStage, 'probe_denied_by_target')
    assert.equal(out.reasonCode, 'probe_not_ok_or_empty_data')
    assert.match(
      out.hint ?? '',
      // P40 S3: the target's own denial leads the hint.
      /^probe_denied: probe_outcome=denied probe=POST \/api\/settings\/:id status=403 typedDenial=false; /,
    )
    assert.notEqual(out.facts?.kind, 'role_premise_gap')
    assert.equal(out.intentReview, undefined)
    assert.equal(calls.anon, 1)
  })

  test('a typed structured denial (2xx envelope) is no observed allow', async () => {
    const gql = {
      path: '/graphql',
      body: { query: 'mutation { renameSetting(id: 7, name: "n") { id } }' },
    }
    const denied = {
      status: 200,
      body: { data: null, errors: [{ message: 'no', extensions: { code: 'FORBIDDEN' } }] },
    }
    const { out } = await settle([
      mk('x1', 'lead', 1, { status: 200, body: { data: { renameSetting: { id: 7 } } } }, gql),
      mk('x2', 'reader', 2, denied, gql, 'probe'),
    ])
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.match(out.hint ?? '', /status=200 typedDenial=true/)
    assert.notEqual(out.reasonCode, 'effect_policy_open')
    assert.equal(out.intentReview, undefined)
  })

  test('clean twin: a 2xx unguarded probe is an open policy, never a confirmation (0 FP)', async () => {
    const { out, calls } = await settle([
      mk('x1', 'lead', 1, ownerOk),
      mk('x2', 'reader', 2, ownerOk, undefined, 'probe'),
    ])
    assert.equal(out.confirmed, false)
    assert.notEqual(out.failedStage, 'probe_denied_by_target')
    assert.equal(out.reasonCode, 'effect_policy_open')
    assert.equal(calls.anon, 1)
  })

  test('a 404 probe is not an auth denial: no role restriction was observed', async () => {
    const { out } = await settle([
      mk('x1', 'lead', 1, ownerOk),
      mk('x2', 'reader', 2, { status: 404, body: { error: 'not_found' } }, undefined, 'probe'),
    ])
    assert.notEqual(out.failedStage, 'probe_denied_by_target')
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'missing_role_restriction_premise')
    assert.equal(out.facts?.kind === 'role_premise_gap' && out.facts.probeServed, false)
  })
})
