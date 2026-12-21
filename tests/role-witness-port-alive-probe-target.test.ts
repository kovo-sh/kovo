/**
 * The seam's role-witness port (`createRoleWitnessPort`): `bound` exposes the live role-denial ledger's attested
 * custody-anchored alive probe target per `(credKey, origin)` as a REQUIRED member beside its denial witnesses, and a
 * seam without a ledger is explicitly `unavailable`. `check-port-optionality` stays green (no optional port member).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { test } from 'node:test'

import { createRoleWitnessPort } from '../src/server/engine/coding-swarm/seam-role-witness-port.ts'
import { LiveRoleDenialLedger } from '../src/server/engine/live-role-denial-ledger.ts'
import {
  recordSequential,
  type SequentialDenialExchange,
} from './helpers/live-denial-sequential.ts'

const ORIGIN = 'http://app.local'
const JSON_HDR = { 'content-type': 'application/json' }
const SETTINGS = JSON.stringify({ app: { root_url: ORIGIN } })
let n = 0
const ex = (
  credKey: string,
  over: Partial<SequentialDenialExchange>,
): SequentialDenialExchange => ({
  exchangeId: `ex_${(n += 1)}`,
  origin: ORIGIN,
  method: 'GET',
  pathAndQuery: '/api/profile',
  status: 200,
  credKey,
  tenant: 'main',
  requestHeaders: { accept: 'application/json', cookie: `session=${credKey}-opaque` },
  responseHeaders: JSON_HDR,
  ...over,
})
const profile = (credKey: string, id: number, username: string) =>
  ex(credKey, {
    responseBody: JSON.stringify({ data: { id, username, email: `${username}@example.test` } }),
  })

/** Owner write 200 + member 403 on the same request, then the member's own and a peer's profile reads. */
function attestedLedger(): LiveRoleDenialLedger {
  const ledger = new LiveRoleDenialLedger({ custodyOf: () => [] })
  const put = { method: 'PUT', pathAndQuery: '/api/settings', requestBody: SETTINGS }
  recordSequential(ledger, ex('admin', { ...put, responseBody: JSON.stringify({ data: {} }) }))
  recordSequential(
    ledger,
    ex('viewer', { ...put, status: 403, responseBody: JSON.stringify({ message: 'denied' }) }),
  )
  recordSequential(ledger, profile('viewer', 51, 'kovo_viewer'))
  recordSequential(ledger, profile('role_admin', 52, 'kovo_roleadmin'))
  return ledger
}

test('bound port returns the ledger-attested alive probe target for (credKey, origin)', () => {
  const ledger = attestedLedger()
  const port = createRoleWitnessPort(ledger)
  assert.equal(port.kind, 'bound')
  if (port.kind !== 'bound') return
  assert.equal(ledger.aliveProbeTarget('viewer', ORIGIN), '/api/profile')
  assert.equal(port.aliveProbeTarget('viewer', ORIGIN), '/api/profile')
  // Same normalization as the ledger: trailing slash / case on the origin, whitespace on the key.
  assert.equal(port.aliveProbeTarget(' viewer ', 'HTTP://APP.LOCAL/'), '/api/profile')
  // A principal with no anchored read of its own falls back to the origin's already-observed anchored GET target
  // (sent once as that principal; the kernel judges its custody). Another origin observed nothing: `null`.
  assert.equal(port.aliveProbeTarget('nobody', ORIGIN), '/api/profile')
  assert.equal(port.aliveProbeTarget('viewer', 'http://other.local'), null)
  assert.deepEqual(port.witnesses({ origin: ORIGIN }), ledger.witnesses({ origin: ORIGIN }))
})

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
