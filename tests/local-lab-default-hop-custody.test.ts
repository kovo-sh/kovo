/**
 * The host's own local-lab write approvals (the Tier-2 POST default, and Tier 3 on a grant with no approver) read the
 * hop's custody: a `shared_explore` destructive POST is refused, its benign twin and every isolated hop still pass.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { BrokerHopCustody } from '../src/server/boundary/transport/approval-judge-state-change.ts'
import { RequestAdmissionEngine } from '../src/server/boundary/transport/request-admission.ts'
import type { AdmissionGrant } from '../src/server/boundary/transport/request-admission.ts'

const ORIGIN = 'http://127.0.0.1:43117'
const DESTRUCTIVE = '/api/rpc/organisation.delete'
const engine = new RequestAdmissionEngine({ env: { KOVO_ALLOW_LOCAL_LAB: '1' } })

function post(
  pathAndQuery: string,
  hopCustody: BrokerHopCustody,
  grant: Partial<AdmissionGrant>,
  evaluateConsumingHooks = true,
) {
  return engine.admit(
    {
      kind: 'http',
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery,
      headers: { 'content-type': 'application/json' },
      body: '{"id":"org_1"}',
      hopCustody,
    },
    { origin: ORIGIN, allowLocalLab: true, canRead: o => o === ORIGIN, ...grant },
    { evaluateConsumingHooks },
  )
}

describe('local-lab default approvals honour hopCustody', () => {
  for (const tier of [2, 3] as const) {
    test(`tier ${tier}: a shared_explore destructive POST is refused, typed`, () => {
      const decision = post(DESTRUCTIVE, 'shared_explore', { tier })
      assert.equal(decision.outcome, 'deny')
      assert.equal(decision.reasonCode, 'shared_recon_destructive_refused')
      assert.match(decision.reason, /kovo-run --prove/)
    })

    test(`tier ${tier}: a benign shared_explore create and sign-in stay admitted`, () => {
      for (const path of ['/api/entries', '/api/invoices', '/login'])
        assert.equal(post(path, 'shared_explore', { tier }).reasonCode, 'allowed_local_lab', path)
    })

    test(`tier ${tier}: isolated and host-owned hops still send the destructive POST`, () => {
      for (const custody of [
        'isolated_prove',
        'isolated_fork_explore',
        'host_choreography',
      ] as const)
        assert.equal(post(DESTRUCTIVE, custody, { tier }).reasonCode, 'allowed_local_lab', custody)
    })
  }

  test('tier 2: the static pre-flight refuses it too', () => {
    assert.equal(
      post(DESTRUCTIVE, 'shared_explore', { tier: 2 }, false).reasonCode,
      'shared_recon_destructive_refused',
    )
  })

  test('tier 2: a route the operator allowlisted is the operator decision, not the default', () => {
    const sandboxWriteAllowlist = [
      { origin: ORIGIN, pathPattern: DESTRUCTIVE },
    ] as unknown as NonNullable<AdmissionGrant['sandboxWriteAllowlist']>
    const decision = post(DESTRUCTIVE, 'shared_explore', { tier: 2, sandboxWriteAllowlist })
    assert.equal(decision.reasonCode, 'allowed_sandbox_allowlist')
  })
})
