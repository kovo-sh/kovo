import assert from 'node:assert/strict'
import test from 'node:test'
import {
  BrokerApprovalRequired,
  BrokerCircuitOpen,
  BrokerDenied,
} from '../src/server/boundary/transport/broker.ts'
import { EgressDeniedError } from '../src/server/boundary/egress/gateway.ts'
import { KillSwitchTrippedError } from '../src/server/core/kill-switch/kill-switch-state.ts'
import { exchangeErrorCode } from '../src/server/verify/rpc/verify-rpc-exchange.ts'

test('exchange error code: typed policy refusals are denied (scope, Tier-3 approval, egress, kill switch)', () => {
  const killed = new KillSwitchTrippedError({
    active: true,
    reason: 'operator halt',
    trippedBy: 'op',
    trippedAt: 1,
    tenantId: null,
    generation: 1,
  })
  for (const err of [
    new BrokerDenied('Origin is outside the authorized scope.', 'out_of_scope'),
    new BrokerApprovalRequired('https://app.example.test', 'POST', '/api/items'),
    new EgressDeniedError('kill_switch_active', 'egress halted'),
    new EgressDeniedError('loopback_blocked', 'loopback blocked'),
    killed,
  ]) {
    assert.equal(exchangeErrorCode(err), 'denied', err.message)
  }
})

test('exchange error code: message text never upgrades an untyped failure to denied', () => {
  for (const err of [
    new Error(
      'upstream header parse error: access denied by proxy (forbidden scope, tier 3, kill switch)',
    ),
    new TypeError('Invalid character in header content ["x-scope"]'),
    new EgressDeniedError('response_too_large', 'response exceeded the denied-size budget'),
    new BrokerCircuitOpen('https://app.example.test', 'origin outside healthy window'),
    'denied',
    undefined,
  ]) {
    assert.equal(exchangeErrorCode(err), 'failed', String(err))
  }
})
