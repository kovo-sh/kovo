/**
 * Hermetic (<5s) host-side alignment pins:
 *
 *   - secondary_fk_write: a canonical small-int victim FK id passes the host pre-check into the kernel (whose own
 *     fail-closed in-run small-int proof settles it), while a non-canonical numeric / generic id is still refused
 *     before the kernel as the inconclusive `fk_leaf_value_unanchored`.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { planSecondaryFkSettlement } from '../src/server/verify/coding-prove/prove-secondary-fk-settlement.ts'
import { hopCustody } from './helpers/prior-grant-custody.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const OWNER = { actorPersona: 'org_a', actorTenant: 'tenant-a', credentialFingerprint: 'fp-a' }
const PROBER = { actorPersona: 'org_b', actorTenant: 'tenant-b', credentialFingerprint: 'fp-b' }

function exchange(over: Partial<RecordedProveExchange> & { seq: number }): RecordedProveExchange {
  const path = over.path ?? '/'
  return {
    exchangeId: `x${over.seq}`,
    origin: 'http://127.0.0.1:1',
    method: 'GET',
    path,
    pathAndQuery: path,
    query: {},
    rawRequestUrl: path,
    rawRequestHeaders: {},
    rawRequestBody: undefined,
    requestHeaders: {},
    requestBody: undefined,
    requestJson: undefined,
    status: 200,
    responseHeaders: {},
    responseBody: '',
    responseJson: undefined,
    actorRole: 'admin',
    usedHandles: [],
    ...OWNER,
    ...over,
  }
}

const json = (v: unknown) => ({
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: JSON.stringify(v),
  responseJson: v,
})

function plan(id: string | number) {
  const setup = exchange({
    seq: 1,
    method: 'POST',
    path: '/api/projects',
    roleTag: 'victimSetup',
    ...json({ id }),
  })
  const probe = exchange({
    seq: 2,
    method: 'POST',
    path: '/api/tasks',
    roleTag: 'probe',
    ...PROBER,
    requestJson: { project_id: id },
  })
  return planSecondaryFkSettlement({
    credentialCustodyOf: hopCustody,
    exchanges: [setup, probe],
    canaries: [],
    adopted: [],
    fkLeafPath: ['project_id'],
  })
}

describe('secondary_fk_write: small-int FK ids reach the kernel proof', () => {
  it('a canonical small-int FK id passes the host pre-check and the kernel settles it (fail closed here)', () => {
    for (const id of [42, '42', 7]) {
      const r = plan(id)
      assert.ok('probe' in r, JSON.stringify(r))
      const input = r.kernelInput([], { kind: 'single_worker_transcript', reason: 'unit' })
      assert.equal(input.victimCanary, String(id))
      const verdict = judgeRecordedTenancy(input)
      assert.equal(verdict.confirmed, false, JSON.stringify(verdict))
      // The kernel's small-int leg ran: its own id-shape gate never refused the id.
      assert.notEqual(verdict.rejectedBy, 'baseline_id_invalid', JSON.stringify(verdict))
    }
  })

  it('non-canonical numeric and generic ids are still refused before the kernel (inconclusive)', () => {
    for (const [id, rule] of [
      ['042', 'numeric_id_ineligible'],
      ['abc', ''],
    ] as const) {
      const r = plan(id)
      assert.ok(!('probe' in r), JSON.stringify(r))
      assert.equal(r.reasonCode, 'fk_leaf_value_unanchored')
      assert.match(r.hint, /secondary_fk_id_ineligible/)
      assert.match(r.hint, new RegExp(rule))
      assert.doesNotMatch(r.hint, new RegExp(`\\b${id}\\b`))
    }
  })
})
