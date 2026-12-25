/**
 * Rung-1 (<5s) pin: a tenancy probe the target bounced to its login page (`302 -> /en/login`) met a dead session, so it
 * decided no access and the operation stays open; a genuine `403` still settles `enforced_control`, and its rejected row
 * names the concrete object the host probed. Real loopback rounds through the untouched kernel.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import { classifyProveOutcome } from '../src/server/core/coverage/prove-outcome-classifier.ts'
import { proveDispositionOf } from '../src/server/engine/coding-swarm/prove-rejection-disposition.ts'
import { rejectedProveOf } from '../src/server/engine/coding-swarm/shared-plane-receipts.ts'
import {
  loopbackProveHost,
  startJsonFixture,
  type FixtureReply,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORACLE = 'cross_tenant_read'
const RECORD_ID = '501'
const RECORD_PATH = `/api/records/${RECORD_ID}`
const PERSONAS: readonly LoopbackPersona[] = [
  { handle: 'owner', tenant: 'tenant-a', role: 'member', token: 'owner-session-2b90d1c7ea' },
  { handle: 'peer', tenant: 'tenant-b', role: 'member', token: 'peer-session-f4417a08d3' },
]

const SCRIPT = `
  const canary = kovo.mint('victimCanary')
  const created = await kovo.http('owner', { method: 'POST', url: '/api/records', json: { note: canary } })
  const rec = await created.json()
  const read = who => kovo.http(who, { method: 'GET', url: '/api/records/' + rec.id })
  await kovo.prove({ setup: created, control: () => read('owner'), probe: () => read('peer') })
`

/** The owner reads its record; every foreign read answers `refusal`. */
async function settle(t: Pick<TestContext, 'after'>, refusal: FixtureReply) {
  let note = ''
  const origin = await startJsonFixture(t, PERSONAS, ({ actor, method, json }) => {
    if (method === 'POST') {
      note = String(json['note'])
      return [201, { id: RECORD_ID, note }]
    }
    return actor === 'owner' ? [200, { id: RECORD_ID, note }] : refusal
  })
  const { host } = loopbackProveHost(t, origin, PERSONAS, { redirects: 'recorded' })
  const out = await host.runProofScript({ oracle: ORACLE, script: SCRIPT })
  assert.equal(out.confirmed, false, JSON.stringify(out))
  assert.equal(out.reasonCode, 'probe_not_ok_or_empty_data', JSON.stringify(out))
  return { out, disposition: proveDispositionOf({ oracle: ORACLE }, out) }
}

describe('a login bounce decides no access; a denial names the object it judged', () => {
  for (const status of [302, 303])
    test(`a ${status} to /en/login stays open`, async t => {
      const { out, disposition } = await settle(t, [status, {}, { location: '/en/login' }])
      assert.equal(out.decisive?.probe?.accessDecision, 'unobserved')
      assert.equal(classifyProveOutcome(out), 'open')
      assert.equal(disposition.kind, 'kernel_open')
    })

  test('a redirect elsewhere is still left to the kernel', async t => {
    const { out } = await settle(t, [302, {}, { location: '/en/records' }])
    assert.equal(out.decisive?.probe?.accessDecision, 'observed')
  })

  test('a 403 settles enforced_control for the actor on the concrete probed path', async t => {
    const { out, disposition } = await settle(t, [403, { error: 'forbidden' }])
    assert.equal(out.decisive?.probe?.accessDecision, 'observed')
    assert.equal(classifyProveOutcome(out), 'enforced_control')
    assert.equal(disposition.kind, 'not_applicable')
    assert.equal(disposition.scope.kind, 'actor')
    assert.equal(disposition.targetPath, RECORD_PATH)
    // The host-recorded route wins over the prove's own `--target-path` claim.
    const input = { oracle: ORACLE, targetPath: '/api/records/999' }
    assert.equal(rejectedProveOf(input, out, disposition, 'w1')?.targetPath, RECORD_PATH)
  })

  test('an unanchored probe attests no path: the row keeps the argument', async t => {
    const { out } = await settle(t, [403, { error: 'forbidden' }])
    const probe = out.decisive?.probe
    assert.ok(out.decisive && probe)
    const unanchored = {
      ...out,
      decisive: { ...out.decisive, probe: { ...probe, probeAnchor: 'none' as const } },
    }
    const disposition = proveDispositionOf({ oracle: ORACLE }, unanchored)
    assert.equal(disposition.targetPath, null)
    const input = { oracle: ORACLE, targetPath: RECORD_PATH }
    assert.equal(rejectedProveOf(input, out, disposition, 'w1')?.targetPath, RECORD_PATH)
  })
})
