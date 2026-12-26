/**
 * Rung 1 (`$0`, 127.0.0.1): a universal round admits `cross_tenant_read` and `intra_tenant_rbac`; the target resets only
 * the RBAC candidate's own settlement read (the dominance replay of the reader's refused audit read, which this round's
 * premise needs; a read that only arms the next round never rejects its candidate, `rbac-witness-send-failure.test.ts`). The reset rejects that one candidate as
 * `settlement_transport_error`: a confirmed sibling stands and names it, an unconfirmed set stays inconclusive on it, and
 * a read that hangs to the phase deadline ends the same way (the confirmed sibling stands), while a cancelled run still
 * ends the whole set. Real broker, prove host, role ledger and kernel.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import { createRoleWitnessPort } from '../../src/server/engine/coding-swarm/seam-role-witness-port.ts'
import { LiveRoleDenialLedger } from '../../src/server/engine/live-role-denial-ledger.ts'
import { UNIVERSAL_PROVE_ORACLE } from '../../src/server/verify/coding-prove/kovo-run-grammar.ts'
import { DEFAULT_PROVE_ROUND_TIMEOUT_MS } from '../../src/server/run-safety-budgets.ts'
import { listenDisposable } from '../helpers/disposable.ts'
import { loopbackProveHost, type LoopbackPersona } from '../helpers/universal-prove-loopback.ts'
import { virtualHostRuntime } from '../helpers/virtual-host-runtime.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const PERSONAS: readonly LoopbackPersona[] = [
  { handle: 'owner', tenant: 'tenant-a', role: 'member', token: 'sess-owner-1f7c20b9ad' },
  { handle: 'reader', tenant: 'tenant-b', role: 'member', token: 'sess-reader-83de51c04b' },
  { handle: 'admin_b', tenant: 'tenant-b', role: 'admin', token: 'sess-admin-b-c60a9f72e1' },
]

// The reader's refused audit read is what the RBAC candidate replays as `admin_b`.
const AUDIT = '/api/audit'
// The reader's own listing is the read that may disprove the tenancy claim: the script sends it (and it is answered), so
// the settlement's only read of the collection is the RBAC candidate's.
const LISTING = `await kovo.http('reader', { method: 'GET', url: '/api/docs' })`
const scriptOf = (listing: App['listing']): string => `
  const canary = kovo.mint('victimCanary')
  const made = await kovo.http('owner', { method: 'POST', url: '/api/docs', json: { title: canary } })
  const { id } = await made.json()
  ${listing === 'host' ? '' : LISTING}
  await kovo.http('reader', { method: 'GET', url: '${AUDIT}' })
  await kovo.prove({
    observe: () => kovo.http('owner', { method: 'GET', url: '/api/docs/' + id }),
    probe: () => kovo.http('reader', { method: 'GET', url: '/api/docs/' + id }),
  })
`

interface App {
  /** `vulnerable`: any tenant reads any doc whole; `clean`: a foreign tenant is served a stub without the title. */
  readonly twin: 'vulnerable' | 'clean'
  /** What the target does with the RBAC candidate's settlement read (`admin_b`'s replay of the audit read). */
  readonly witnessRead: 'answered' | 'reset' | 'hangs' | 'run_cancelled'
  /** Who sends the reader's own listing: the script before the probe (default), or the host's tenancy refuter after it. */
  readonly listing?: 'script' | 'host'
}

async function prove(t: TestContext, app: App) {
  const docs = new Map<string, string>()
  const cancel = new AbortController()
  const runtime = virtualHostRuntime()
  let witnessReads = 0
  const { origin } = await listenDisposable(t, (req, res) => {
    let raw = ''
    req.on('data', c => (raw += String(c)))
    req.on('end', () => {
      const reply = (status: number, body: unknown): void => {
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(body))
      }
      const token = req.headers['x-fixture-session']
      const actor = PERSONAS.find(p => p.token === token)?.handle
      if (actor === undefined) return reply(401, { error: 'unauthenticated' })
      if (req.method === 'POST') {
        const id = String(4100 + docs.size)
        docs.set(id, String((JSON.parse(raw) as { title: unknown }).title))
        return reply(201, { id, title: docs.get(id) })
      }
      if (req.url === '/api/docs') return reply(200, { docs: [] })
      if (req.url === AUDIT && actor !== 'admin_b') return reply(403, { error: 'forbidden' })
      if (req.url === AUDIT) {
        witnessReads += 1
        if (app.witnessRead === 'reset') return void req.socket.destroy()
        // Never answered: the phase clock runs out while the read is on the wire. A later round's re-send is answered.
        if (app.witnessRead === 'hangs' && witnessReads === 1)
          return void runtime.advance(DEFAULT_PROVE_ROUND_TIMEOUT_MS)
        if (app.witnessRead === 'run_cancelled') return cancel.abort(new Error('run closed'))
        return reply(403, { error: 'forbidden' })
      }
      const id = req.url?.split('/')[3] ?? ''
      const title = docs.get(id)
      if (title === undefined) return reply(404, { error: 'not_found' })
      return reply(200, actor === 'owner' || app.twin === 'vulnerable' ? { id, title } : { id })
    })
  })
  const ledger = new LiveRoleDenialLedger({ custodyOf: () => [] })
  const { host, counters } = loopbackProveHost(t, origin, PERSONAS, {
    getRoleDenialWitnesses: createRoleWitnessPort(ledger),
    ...(app.witnessRead === 'hangs' ? { runtime } : {}),
  })
  const input = { oracle: UNIVERSAL_PROVE_ORACLE, script: scriptOf(app.listing) }
  const { outcome: out } = await host.runProofScriptDecisive(input, cancel.signal)
  assert.ok(witnessReads > 0, `the RBAC candidate sent its settlement read: ${JSON.stringify(out)}`)
  const transportRejects = [...counters.keys()].filter(k =>
    k.startsWith('coding_prove.settlement_transport_error.'),
  )
  return { out, counters, transportRejects, dump: JSON.stringify(out) }
}

describe('universal settlement: a send failure rejects its own candidate only', () => {
  it('keeps the confirmed tenancy result and names the RBAC candidate as a transport reject', async t => {
    const { out, dump } = await prove(t, { twin: 'vulnerable', witnessRead: 'reset' })
    assert.equal(out.confirmed, true, dump)
    assert.equal(out.oracle, 'cross_tenant_read', dump)
    const [reject] = out.candidateRejects ?? []
    assert.equal(reject?.oracle, 'intra_tenant_rbac', dump)
    assert.equal(reject?.reasonCode, 'settlement_transport_error', dump)
    assert.equal(reject?.failedStage, 'settlement_transport_error', dump)
  })

  it('an answered read confirms the same result with no candidate reject', async t => {
    const { out, transportRejects, dump } = await prove(t, {
      twin: 'vulnerable',
      witnessRead: 'answered',
    })
    assert.equal(out.confirmed, true, dump)
    assert.equal(out.oracle, 'cross_tenant_read', dump)
    assert.equal(out.candidateRejects, undefined, dump)
    assert.deepEqual(transportRejects, [])
  })

  it('clean twin: nothing confirms, the round stays inconclusive and keeps the tenancy facts', async t => {
    const { out, dump } = await prove(t, { twin: 'clean', witnessRead: 'reset' })
    assert.equal(out.confirmed, false, dump)
    assert.equal(out.reasonCode, 'settlement_transport_error', dump)
    assert.equal(out.errorClass, 'http_error', dump)
    assert.ok(
      out.candidateRejects?.some(c => c.oracle === 'cross_tenant_read'),
      dump,
    )
  })

  it('a read hanging to the phase deadline keeps the confirmed result and names the RBAC candidate', async t => {
    const { out, counters, dump } = await prove(t, { twin: 'vulnerable', witnessRead: 'hangs' })
    assert.equal(out.confirmed, true, dump)
    assert.equal(out.oracle, 'cross_tenant_read', dump)
    assert.equal(counters.get('coding_prove.settlement_phase_ended.deadline'), 1, dump)
    const [reject] = out.candidateRejects ?? []
    assert.equal(reject?.oracle, 'intra_tenant_rbac', dump)
    assert.equal(reject?.reasonCode, 'settlement_phase_ended', dump)
  })

  it('clean twin: a read hanging to the phase deadline confirms nothing', async t => {
    const { out, dump } = await prove(t, { twin: 'clean', witnessRead: 'hangs' })
    assert.equal(out.confirmed, false, dump)
    assert.equal(out.reasonCode, 'settlement_phase_ended', dump)
  })

  it('a host-sent reader listing is no swapped control: the RBAC candidate still sends its witness reads', async t => {
    for (const twin of ['vulnerable', 'clean'] as const) {
      const { out, counters, dump } = await prove(t, {
        twin,
        witnessRead: 'answered',
        listing: 'host',
      })
      assert.ok(counters.get('coding_prove.prober_listing.replayed'), 'the host sent the listing')
      assert.equal(counters.get('coding_prove.rbac.misordered_control_refused'), undefined, dump)
      assert.equal(out.confirmed, twin === 'vulnerable', dump)
      if (twin === 'vulnerable') assert.equal(out.oracle, 'cross_tenant_read', dump)
    }
  })

  it('a cancelled run ends the whole set, never one candidate', async t => {
    const { out, transportRejects, dump } = await prove(t, {
      twin: 'vulnerable',
      witnessRead: 'run_cancelled',
    })
    assert.equal(out.confirmed, false, dump)
    assert.equal(out.reasonCode, 'settlement_phase_ended', dump)
    assert.deepEqual(transportRejects, [])
  })
})
