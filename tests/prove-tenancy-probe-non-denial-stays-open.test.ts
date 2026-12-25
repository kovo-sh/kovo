/**
 * Rung-1 (<5s) pin: a tenancy round whose probe answered a `5xx`, a throttle, a validation refusal or a dead-session
 * `401` observed no access decision, so its obligation stays on the owed frontier; a `403` / `404` still settles
 * `enforced_control`. Real loopback rounds through the untouched kernel, fed to a real `HostCoverageLedger`. The status
 * table is shared with the RBAC settlement's (`resource-rbac-probe-non-denial-fail-open.test.ts`).
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import { HostCoverageLedger } from '../src/server/core/coverage/host-coverage-ledger.ts'
import type { CoverageObligationSignature } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { proveDispositionOf } from '../src/server/engine/coding-swarm/prove-rejection-disposition.ts'
import {
  PROBE_REFUSAL_DECIDES_NOTHING,
  PROBE_REFUSAL_IS_DENIAL,
} from './helpers/probe-refusal-status-table.ts'
import {
  loopbackProveHost,
  startJsonFixture,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORACLE = 'cross_tenant_read'
const PERSONAS: readonly LoopbackPersona[] = [
  { handle: 'owner', tenant: 'tenant-a', role: 'member', token: 'owner-session-51c7e09ab3' },
  { handle: 'peer', tenant: 'tenant-b', role: 'member', token: 'peer-session-8e24d1f60c' },
]

const SCRIPT = `
  const canary = kovo.mint('victimCanary')
  const created = await kovo.http('owner', { method: 'POST', url: '/api/records', json: { note: canary } })
  const rec = await created.json()
  const read = who => kovo.http(who, { method: 'GET', url: '/api/records/' + rec.id })
  await kovo.prove({ setup: created, control: () => read('owner'), probe: () => read('peer') })
`
/** The same round, then a read the target serves the prober's same credential. */
const SCRIPT_SESSION_ALIVE = `${SCRIPT}
  await kovo.http('peer', { method: 'GET', url: '/api/me' })
`

/** Owner reads answer `200`; every foreign record read answers `probeStatus`. */
async function settle(t: Pick<TestContext, 'after'>, probeStatus: number, script = SCRIPT) {
  const notes = new Map<string, string>()
  const origin = await startJsonFixture(t, PERSONAS, ({ actor, method, url, json }) => {
    if (actor === null) return [401, { error: 'unauthorized' }]
    if (url.pathname === '/api/me') return [200, { id: `usr_${actor}` }]
    if (method === 'POST') {
      const id = String(501 + notes.size)
      notes.set(id, String(json['note']))
      return [201, { id, note: notes.get(id) }]
    }
    const id = url.pathname.split('/')[3] ?? ''
    if (actor !== 'owner') return [probeStatus, { error: 'refused' }]
    return notes.has(id) ? [200, { id, note: notes.get(id) }] : [404, { error: 'not_found' }]
  })
  const { host } = loopbackProveHost(t, origin, PERSONAS)
  const out = await host.runProofScript({ oracle: ORACLE, script })
  const ledger = new HostCoverageLedger({
    actors: PERSONAS.map(p => ({ role: p.handle, authenticated: true })),
    oracleFamiliesFor: () => [ORACLE],
    whiteBox: false,
  })
  t.after(() => ledger.dispose())
  const signature: CoverageObligationSignature = {
    origin,
    method: 'GET',
    pathTemplate: '/api/records/{id}',
    actorRole: 'peer',
    oracleFamily: ORACLE,
    paramOrBodyShapeHash: 'shape-empty',
  }
  const settled = ledger.recordProveAttempt(signature, out)
  const dump = JSON.stringify(out)
  assert.equal(out.confirmed, false, dump)
  assert.equal(out.reasonCode, 'probe_not_ok_or_empty_data', dump)
  return { out, outcome: settled?.outcome, owed: ledger.frontier().pending.length, dump }
}

describe('tenancy: a probe refusal retires the obligation only when it decided access', () => {
  for (const status of PROBE_REFUSAL_DECIDES_NOTHING)
    test(`a ${status} probe stays open and owed`, async t => {
      const { out, outcome, owed, dump } = await settle(t, status)
      assert.equal(out.decisive?.probe?.accessDecision, 'unobserved', dump)
      assert.equal(outcome, 'open', dump)
      assert.equal(owed, 1, dump)
      assert.equal(proveDispositionOf({ oracle: ORACLE }, out).kind, 'kernel_open', dump)
    })

  for (const status of [...PROBE_REFUSAL_IS_DENIAL, 404])
    test(`a ${status} probe settles enforced_control`, async t => {
      const { outcome, owed, dump } = await settle(t, status)
      assert.equal(outcome, 'enforced_control', dump)
      assert.equal(owed, 0, dump)
    })

  test('a 401 probe whose session is served a later read is a denial', async t => {
    const { outcome, dump } = await settle(t, 401, SCRIPT_SESSION_ALIVE)
    assert.equal(outcome, 'enforced_control', dump)
  })
})
