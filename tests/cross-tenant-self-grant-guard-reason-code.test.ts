/**
 * The host cross-tenant membership-grant guard's refusal keeps its typed reason and diagnostic through the seam
 * bridge's structured broker refusal instead of erasing to a bare `BROKER_DENIED: <origin>`. The refusal policy is
 * unchanged: the closed refusal code stays `BROKER_DENIED` and the guard still throws on the self-grant.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { BrokerDenied } from '../src/server/boundary/transport/broker-types.ts'
import {
  readBrokerRefusalCode,
  SeamBrokerRefusal,
} from '../src/server/engine/coding-swarm/broker-refusal.ts'
import { proveSendFailureOf } from '../src/server/verify/coding-prove/prove-transport-error.ts'
import {
  assertNoCrossTenantSelfGrant,
  buildSelfGrantGuardIndex,
  CROSS_PERSONA_MEMBERSHIP_GRANT_BLOCKED,
  CrossTenantSelfGrantBlocked,
} from '../src/server/verify/cross-tenant-self-grant-guard.ts'

const ORIGIN = 'http://app.test:8080'

function blockedSelfGrant(): CrossTenantSelfGrantBlocked {
  const index = buildSelfGrantGuardIndex([
    { handle: 'tenant_one_owner', tenantId: 'tenant-1', email: 'owner1@one.example.com' },
    { handle: 'tenant_two_owner', tenantId: 'tenant-2', email: 'owner2@two.example.com' },
  ])
  const req = {
    personaHandle: 'tenant_one_owner',
    method: 'POST',
    url: `${ORIGIN}/api/org/invites`,
    bodyText: JSON.stringify({ loginOrEmail: 'owner2@two.example.com', role: 'Admin' }),
  }
  try {
    assertNoCrossTenantSelfGrant(index, req)
  } catch (err) {
    if (err instanceof CrossTenantSelfGrantBlocked) return err
    throw err
  }
  assert.fail('the cross-tenant membership grant must still be refused on the host')
}

/** The seam bridge's `BrokerDenied` classification (`classifyRefusal`): reasonCode forwarded, cause attached. */
const bridgeRefusalOf = (err: BrokerDenied): SeamBrokerRefusal =>
  new SeamBrokerRefusal('BROKER_DENIED', ORIGIN, err.reasonCode ?? null, err)

test('CrossTenantSelfGrantBlocked exposes the typed CROSS_PERSONA_MEMBERSHIP_GRANT_BLOCKED reasonCode', () => {
  const err = blockedSelfGrant()
  assert.ok(err instanceof BrokerDenied, 'still a broker denial (refusal policy unchanged)')
  assert.equal(err.reasonCode, 'CROSS_PERSONA_MEMBERSHIP_GRANT_BLOCKED')
  assert.equal(err.code, CROSS_PERSONA_MEMBERSHIP_GRANT_BLOCKED)
  assert.match(err.message, /persona "tenant_one_owner" of tenant tenant-1/)
  assert.match(err.message, /scan persona "tenant_two_owner" of tenant tenant-2/)
})

test('the seam broker refusal preserves the guard reasonCode and diagnostic, closed code stays BROKER_DENIED', () => {
  const err = blockedSelfGrant()
  const refusal = bridgeRefusalOf(err)
  assert.equal(readBrokerRefusalCode(refusal), 'BROKER_DENIED')
  assert.equal(refusal.reasonCode, 'CROSS_PERSONA_MEMBERSHIP_GRANT_BLOCKED')
  assert.ok(
    refusal.message.startsWith(
      `BROKER_DENIED (CROSS_PERSONA_MEMBERSHIP_GRANT_BLOCKED): ${ORIGIN} — `,
    ),
    refusal.message,
  )
  assert.ok(refusal.message.endsWith(err.message), 'the guard diagnostic is carried verbatim')
  assert.equal(refusal.cause, err)

  const scriptVisible = proveSendFailureOf(refusal, 'http')
  assert.equal(scriptVisible.reasonCode, 'BROKER_DENIED')
  assert.ok(scriptVisible.message.includes('CROSS_PERSONA_MEMBERSHIP_GRANT_BLOCKED'))
  assert.ok(scriptVisible.message.includes('may not invite/add scan persona "tenant_two_owner"'))
})

test('other broker denials keep their terse refusal message; an explicit detail still wins', () => {
  const generic = bridgeRefusalOf(
    new BrokerDenied('prod_readonly: mutating request not approved', 'prod_readonly'),
  )
  assert.equal(generic.message, `BROKER_DENIED (prod_readonly): ${ORIGIN}`)
  const explicit = new SeamBrokerRefusal(
    'BROKER_DENIED',
    ORIGIN,
    null,
    blockedSelfGrant(),
    'explicit',
  )
  assert.equal(explicit.message, `BROKER_DENIED: ${ORIGIN} — explicit`)
})
