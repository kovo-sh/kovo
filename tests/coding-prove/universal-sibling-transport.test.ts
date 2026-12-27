/**
 * Rung 1 (`$0`, 127.0.0.1): a universal round admits `cross_tenant_read` and `intra_tenant_rbac`. The reader's own listing
 * the host sends is no swapped privileged control, and the RBAC candidate's open policy never unseats the
 * tenancy sibling. Real broker, prove host, role ledger and kernel.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import { createRoleWitnessPort } from '../../src/server/engine/coding-swarm/seam-role-witness-port.ts'
import { LiveRoleDenialLedger } from '../../src/server/engine/live-role-denial-ledger.ts'
import { UNIVERSAL_PROVE_ORACLE } from '../../src/server/verify/coding-prove/kovo-run-grammar.ts'
import { listenDisposable } from '../helpers/disposable.ts'
import { loopbackProveHost, type LoopbackPersona } from '../helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const PERSONAS: readonly LoopbackPersona[] = [
  { handle: 'owner', tenant: 'tenant-a', role: 'member', token: 'sess-owner-1f7c20b9ad' },
  { handle: 'reader', tenant: 'tenant-b', role: 'member', token: 'sess-reader-83de51c04b' },
  { handle: 'admin_b', tenant: 'tenant-b', role: 'admin', token: 'sess-admin-b-c60a9f72e1' },
]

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
  /** Who sends the reader's own listing: the script before the probe (default), or the host's tenancy refuter after it. */
  readonly listing?: 'script' | 'host'
}

async function prove(t: TestContext, app: App) {
  const docs = new Map<string, string>()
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
      if (req.url === AUDIT) return reply(200, { entries: [] })
      const id = req.url?.split('/')[3] ?? ''
      const title = docs.get(id)
      if (title === undefined) return reply(404, { error: 'not_found' })
      return reply(200, actor === 'owner' || app.twin === 'vulnerable' ? { id, title } : { id })
    })
  })
  const ledger = new LiveRoleDenialLedger({})
  const { host, counters } = loopbackProveHost(t, origin, PERSONAS, {
    getRoleDenialWitnesses: createRoleWitnessPort(ledger),
  })
  const input = { oracle: UNIVERSAL_PROVE_ORACLE, script: scriptOf(app.listing) }
  const { outcome: out } = await host.runProofScriptDecisive(input)
  return { out, counters, dump: JSON.stringify(out) }
}

describe('universal settlement beside an open role policy', () => {
  it('a host-sent reader listing is no swapped control: the open tenancy read is what the round reports', async t => {
    for (const twin of ['vulnerable', 'clean'] as const) {
      const { out, counters, dump } = await prove(t, {
        twin,
        listing: 'host',
      })
      assert.ok(counters.get('coding_prove.prober_listing.replayed'), 'the host sent the listing')
      assert.equal(counters.get('coding_prove.rbac.misordered_control_refused'), undefined, dump)
      assert.equal(out.confirmed, false, dump)
      if (twin === 'vulnerable') assert.equal(out.reasonCode, 'effect_policy_open', dump)
      assert.equal(out.oracle, 'cross_tenant_read', dump)
    }
  })
})
