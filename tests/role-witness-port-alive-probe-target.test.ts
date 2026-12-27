/**
 * The seam's role-witness port (`createRoleWitnessPort`): `bound` exposes the live role-denial ledger's attested
 * custody-anchored alive probe target per `(credKey, origin)` as a REQUIRED member beside its denial witnesses, and a
 * seam without a ledger is explicitly `unavailable`. `check-port-optionality` stays green (no optional port member).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { test } from 'node:test'

import { createRoleWitnessPort } from '../src/server/engine/coding-swarm/seam-role-witness-port.ts'

test('a seam without a live ledger is explicitly unavailable', () => {
  assert.deepEqual(createRoleWitnessPort(null), {
    kind: 'unavailable',
    reason: 'seam_live_role_denial_ledger_absent',
  })
})

test('check-port-optionality exits 0 with the required aliveProbeTarget member', () => {
  const r = spawnSync(process.execPath, ['scripts/check-port-optionality.mts'], {
    encoding: 'utf8',
    timeout: 20_000,
  })
  assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`)
})
