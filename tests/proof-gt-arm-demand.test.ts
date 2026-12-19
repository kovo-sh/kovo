import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  auditSnapshotArmDemands,
  renderArmDemandLine,
} from '../scripts/lib/proof-gt-arm-demand.mts'

test('arm demand groups cases by the production auto-armer arm and its anonymous-control gate', () => {
  const coverage = auditSnapshotArmDemands([
    { oracleId: 'tenancy_canary', isDecoy: false, confirmed: true },
    { oracleId: 'tenancy_canary', isDecoy: false, confirmed: false },
    { oracleId: 'tenancy_canary', isDecoy: true, confirmed: false },
    { oracleId: 'xss_stored', isDecoy: false, confirmed: false },
    { oracleId: 'not_a_declared_oracle', isDecoy: false, confirmed: false },
  ])
  assert.equal(coverage.informational, true)
  assert.deepEqual(Object.keys(coverage.arms), ['browser_exec', 'tenancy', 'unrouted'])
  assert.deepEqual(coverage.arms.tenancy, {
    findings: 2,
    confirmedFindings: 1,
    rejectedFindings: 1,
    decoys: 1,
    anonControlArmed: 3,
  })
  // A browser-execution kernel consumes no host anonymous control (declined by its mode contracts).
  assert.equal(coverage.arms.browser_exec!.anonControlArmed, 0)
  assert.deepEqual(coverage.unroutedOracles, ['not_a_declared_oracle'])
  assert.equal(coverage.planCounters['coding_prove.auto_armer.plan_resolved'], 5)
  assert.equal(
    renderArmDemandLine(coverage),
    'armDemand (informational, findings/twins): browser_exec=1/0 tenancy=2/1 unrouted=1/0 ' +
      'unroutedOracles=not_a_declared_oracle',
  )
})

test('an empty replay renders an empty demand line', () => {
  const coverage = auditSnapshotArmDemands([])
  assert.deepEqual(coverage.arms, {})
  assert.equal(
    renderArmDemandLine(coverage),
    'armDemand (informational, findings/twins): - unroutedOracles=-',
  )
})
