/**
 * Rung-1 (<5s, `$0`) pins for a universal prove-host rejection diagnostic: an `intra_tenant_rbac` probe the target
 * itself denied (HTTP 401 / 403 or a typed structured denial) settles as `probe_not_ok` +
 * `failedStage: probe_denied_by_target` BEFORE the anonymous-control replay, the live premise resolution, and the
 * premise-gap re-check; a 2xx unguarded probe still reaches the kernel and never confirms.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { createPremiseGapBridge } from '../src/server/engine/coding-swarm/prove-premise-gap.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import { settleProveIntraTenantRbac } from '../src/server/verify/coding-prove/prove-rbac-settlement.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'

describe('intra_tenant_rbac: probe_denied_by_target settles before any premise work', () => {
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
    const calls = { anon: 0, witnesses: 0, kernel: 0 }
    const real = createKernel()
    const kernel = {
      ...real,
      evaluateIntraTenantRbac: (i: Parameters<typeof real.evaluateIntraTenantRbac>[0]) => {
        calls.kernel += 1
        return real.evaluateIntraTenantRbac(i)
      },
    }
    const out = await settleProveIntraTenantRbac(
      {
        kernel,
        personas: PERSONAS,
        personaInfoOf: p => PERSONAS.find(x => x.id === p) ?? { id: p, tenant: null, role: null },
        credentialFingerprintOf: p => `fp-${p}`,
        roleWitnesses: {
          kind: 'bound',
          witnesses: () => {
            calls.witnesses += 1
            return []
          },
        },
        ensureAnonControl: async () => {
          calls.anon += 1
        },
        guardAnchors: { kind: 'unavailable', reason: 'test_no_source_repo' },
      },
      exchanges,
      { oracle: 'intra_tenant_rbac', script: '' },
      undefined,
      undefined,
    )
    return { out, calls }
  }
  const ownerOk = { status: 200, body: { id: 7, name: 'n' } }

  test('a 403 lower-role probe settles as probe_denied_by_target with zero replays or premise lookups', async () => {
    const { out, calls } = await settle([
      mk('x1', 'lead', 1, ownerOk),
      mk('x2', 'reader', 2, { status: 403, body: { error: 'forbidden' } }, undefined, 'probe'),
    ])
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'probe_not_ok')
    assert.equal(out.failedStage, 'probe_denied_by_target')
    assert.match(
      out.hint ?? '',
      /probe=POST \/api\/settings\/:id status=403\. probe_denied_by_target/,
    )
    assert.doesNotMatch(out.hint ?? '', /missing_role_restriction_premise/)
    // The only premise-order read is the relative privilege order; no live premise resolution / replay / kernel.
    assert.deepEqual(calls, { anon: 0, witnesses: 1, kernel: 0 })
  })

  test('a typed structured denial (2xx envelope) is surfaced the same way', async () => {
    const gql = {
      path: '/graphql',
      body: { query: 'mutation { renameSetting(id: 7, name: "n") { id } }' },
    }
    const denied = {
      status: 200,
      body: { data: null, errors: [{ message: 'no', extensions: { code: 'FORBIDDEN' } }] },
    }
    const { out, calls } = await settle([
      mk('x1', 'lead', 1, { status: 200, body: { data: { renameSetting: { id: 7 } } } }, gql),
      mk('x2', 'reader', 2, denied, gql, 'probe'),
    ])
    assert.equal(out.failedStage, 'probe_denied_by_target', JSON.stringify(out))
    assert.match(out.hint ?? '', /answered 200 with a typed denial error/)
    assert.equal(calls.anon + calls.kernel, 0)
  })

  test('clean twin: a 2xx unguarded probe still reaches the kernel, which never infers a premise (0 FP)', async () => {
    const { out, calls } = await settle([
      mk('x1', 'lead', 1, ownerOk),
      mk('x2', 'reader', 2, ownerOk, undefined, 'probe'),
    ])
    assert.equal(out.confirmed, false)
    assert.notEqual(out.failedStage, 'probe_denied_by_target')
    assert.equal(out.reasonCode, 'missing_role_restriction_premise')
    assert.deepEqual([calls.anon, calls.kernel], [1, 1])
  })

  test('a 404 probe is not an auth denial: settlement proceeds to the kernel', async () => {
    const { out, calls } = await settle([
      mk('x1', 'lead', 1, ownerOk),
      mk('x2', 'reader', 2, { status: 404, body: { error: 'not_found' } }, undefined, 'probe'),
    ])
    assert.notEqual(out.failedStage, 'probe_denied_by_target')
    assert.equal(calls.kernel, 1)
  })

  test('the premise-gap bridge never re-checks a probe_denied_by_target rejection', async () => {
    let rechecks = 0
    const bridge = createPremiseGapBridge({
      runId: 'r',
      recheck: async () => {
        rechecks += 1
        throw new Error('premise-gap re-check must not run for a denied probe')
      },
      bump: () => undefined,
    })
    const probe = { exchangeId: 'x2', origin: 'http://o', method: 'POST', path: '/api/settings/7' }
    bridge.observe({
      oracle: 'intra_tenant_rbac_bfla',
      mode: null,
      round: 1,
      reasonCode: 'probe_not_ok',
      failedStage: 'probe_denied_by_target',
      probe,
      exchangeIds: ['x1', 'x2'],
    })
    const outcome = {
      confirmed: false,
      oracle: 'intra_tenant_rbac_bfla',
      round: 1 as const,
      reasonCode: 'probe_not_ok',
    }
    assert.equal(
      bridge.settle({ oracle: 'intra_tenant_rbac_bfla', script: '' }, outcome, 'x2'),
      null,
    )
    assert.equal(rechecks, 0)
    bridge.dispose()
  })
})
