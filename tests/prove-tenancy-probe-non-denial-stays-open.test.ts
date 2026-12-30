/**
 * Rung-1 (<5s) pin: a tenancy round whose probe answered a `5xx`, a throttle, a validation refusal or a dead-session
 * `401` observed no access decision, so the operation it probed stays unsettled; a `403` / `404` still settles
 * `enforced_control`. Real loopback rounds through the untouched kernel, recorded by the production verdict recorder on a real `RunSurfaceLedger`. The status
 * table is shared with the RBAC settlement's (`resource-rbac-probe-non-denial-fail-open.test.ts`).
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import { surfaceOutcomeOf } from '../src/server/core/coverage/surface-ledger-types.ts'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import { proveDispositionOf } from '../src/server/engine/coding-swarm/prove-rejection-disposition.ts'
import { recordProveVerdict } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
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
  const rec = await kovo.setup(async () =>
    (await kovo.user('owner').fetch('/api/records', { method: 'POST', json: { note: canary } })).json())
  const read = who => kovo.user(who).fetch('/api/records/' + rec.id)
  await kovo.control(() => read('owner'))
  await kovo.probe(() => read('peer'))
`
/** The same round, then a read the target serves the prober's same credential. */
const SCRIPT_SESSION_ALIVE = `${SCRIPT}
  await kovo.user('peer').fetch('/api/me')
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
  const ledger = new RunSurfaceLedger()
  const factLog = new HostFactLog()
  factLog.recordExchange({
    ...{ exchangeId: 'probe', origin, method: 'GET', actor: 'peer' },
    ...{ pathAndQuery: '/api/records/501', status: 403 },
  })
  recordProveVerdict({ ledger, factLog, servedIdParamsOf: () => [], bump: () => {} }, out, 'probe')
  const proofs = ledger.snapshot().operations.flatMap(o => o.proofs)
  const dump = JSON.stringify(out)
  assert.equal(out.confirmed, false, dump)
  assert.equal(out.reasonCode, 'probe_not_ok_or_empty_data', dump)
  return { out, outcome: proofs[0] && surfaceOutcomeOf(proofs[0].verdict), dump }
}

describe('tenancy: a probe refusal settles the operation only when it decided access', () => {
  for (const status of PROBE_REFUSAL_DECIDES_NOTHING)
    test(`a ${status} probe stays open`, async t => {
      const { out, outcome, dump } = await settle(t, status)
      assert.equal(out.decisive?.probe?.accessDecision, 'unobserved', dump)
      assert.equal(outcome, 'open', dump)
      assert.equal(proveDispositionOf({ oracle: ORACLE }, out).kind, 'kernel_open', dump)
    })

  for (const status of [...PROBE_REFUSAL_IS_DENIAL, 404])
    test(`a ${status} probe settles enforced_control`, async t => {
      const { outcome, dump } = await settle(t, status)
      assert.equal(outcome, 'enforced_control', dump)
    })

  test('a 401 probe whose session is served a later read is a denial', async t => {
    const { outcome, dump } = await settle(t, 401, SCRIPT_SESSION_ALIVE)
    assert.equal(outcome, 'enforced_control', dump)
  })
})
