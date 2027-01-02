/**
 * The rejected tenancy round result carries only fields a downstream reader consumes. The kernel's small-integer FK
 * sub-reason has no host reader since the legacy next-move coaching was deleted, so the round result must not relay
 * it (no hollow transport field); the machine code and the byte-identical kernel reason still travel.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { tenancyVerdictResult } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4452'
const MUTATION = 'kovo_tc_0b1c2d3e4f5a69788796a5b4c3d2e1f0'
const JSON_HDR = { 'content-type': 'application/json' }
const OWNER = { persona: 'principal_b', tenant: 'tenant-b', role: 'member', auth: 'Bearer seed-b' }
const PROBER = { persona: 'principal_a', tenant: 'tenant-a', role: 'member', auth: 'Bearer seed-a' }
type Actor = typeof OWNER | null

function ex(
  id: string,
  seq: number,
  actor: Actor,
  method: string,
  path: string,
  status: number,
  body: unknown,
  requestBody?: unknown,
): TenancyCanaryExchange {
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method,
    path,
    requestHeaders: {
      ...(actor ? { authorization: actor.auth } : {}),
      ...(requestBody === undefined ? {} : JSON_HDR),
    },
    ...(requestBody === undefined ? {} : { requestBody: JSON.stringify(requestBody) }),
    status,
    responseHeaders: JSON_HDR,
    responseBody: JSON.stringify(body),
    responseJson: body,
    actorPersona: actor?.persona ?? null,
    actorTenant: actor?.tenant ?? null,
    actorRole: actor?.role ?? null,
  }
}

describe('tenancyVerdictResult: rejected round result fields', () => {
  it('a small-integer FK reject relays its machine code and reason but no unread sub-reason', () => {
    const owner = (id: string, seq: number, method: string, path: string, body: unknown) =>
      ex(id, seq, OWNER, method, path, method === 'POST' ? 201 : 200, body)
    const probePath = '/api/tasks'
    const verdict = judgeRecordedTenancy({
      mode: 'secondary_fk_write',
      victimCanary: '42',
      mutationCanary: MUTATION,
      secondaryFkField: 'project_id',
      hostMintLedger: [
        {
          canary: '42',
          ownerPersona: OWNER.persona,
          ownerTenant: OWNER.tenant,
          purpose: 'victim_baseline_id',
          mintedInExchangeId: 'setup',
        },
        {
          canary: MUTATION,
          ownerPersona: PROBER.persona,
          ownerTenant: PROBER.tenant,
          purpose: 'attacker_mutation',
        },
      ],
      victimSetupExchange: owner('setup', 1, 'POST', '/api/projects', { id: 42 }),
      beforeReadExchange: ex('before', 2, null, 'GET', '/api/projects/42/tasks', 200, []),
      probeExchange: ex(
        'probe',
        3,
        PROBER,
        'POST',
        probePath,
        201,
        { id: 7 },
        { project_id: 42, title: MUTATION },
      ),
      afterReadExchange: owner('after', 4, 'GET', '/api/projects/42/tasks', [{ id: 7 }]),
      anonExchanges: [],
      controlExchanges: [],
      transcript: [],
      priorRunGrants: [],
    })
    assert.equal(verdict.confirmed, false)
    assert.equal(verdict.rejectedBy, 'effect_policy_open')

    const r = tenancyVerdictResult(verdict, { path: probePath, exchangeId: 'probe' }, [])
    assert.equal(r.confirmed, false)
    assert.equal(r.hint, verdict.reason)
    assert.equal(r.reasonCode, r.failedStage)
    assert.equal(r.reasonCode, verdict.rejectedBy)
    assert.deepEqual(Object.keys(r).sort(), [
      'confirmed',
      'failedStage',
      'hint',
      'pathTemplate',
      'reasonCode',
    ])
  })
})
