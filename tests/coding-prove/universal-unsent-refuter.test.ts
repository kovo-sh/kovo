/**
 * Rung 1 (`$0`, 127.0.0.1): a universal round admits `cross_tenant_read` and `compute_expr` (the probed read also evaluates
 * its `label`), and the target drops the prober's own listing, the read that may disprove the tenancy claim. The confirmed
 * sibling stands and names the tenancy claim as unjudged (`refuter_unsent`); an answered listing lets the kernel reject that
 * claim, and a judged claim is never listed. Real broker, prove host and kernel.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import { UNIVERSAL_PROVE_ORACLE } from '../../src/server/verify/coding-prove/kovo-run-grammar.ts'
import {
  loopbackProveHost,
  startJsonFixture,
  type FixtureReply,
  type FixtureRequest,
  type LoopbackPersona,
} from '../helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const PERSONAS: readonly LoopbackPersona[] = [
  { handle: 'owner', tenant: 'tenant-a', role: 'member', token: 'sess-owner-3d90c1be72' },
  { handle: 'reader', tenant: 'tenant-b', role: 'member', token: 'sess-reader-a81f54e60c' },
]

const SCRIPT = `
  const canary = kovo.mint('victimCanary')
  const m = kovo.mint('mathChallenge')
  const made = await kovo.http('owner', { method: 'POST', url: '/api/docs', json: { title: canary } })
  const { id } = await made.json()
  const read = (who, label) =>
    kovo.http(who, { method: 'GET', url: '/api/docs/' + id + '?label=' + encodeURIComponent(label) })
  await kovo.prove({
    setup: made,
    control: () => read('reader', m.benign),
    probe: () => read('reader', m.expr),
  })
`

const product = (s: string): string =>
  s.replace(/\{\{(\d+)\*(\d+)\}\}/g, (_m, a: string, b: string) => String(BigInt(a) * BigInt(b)))

/** Every signed-in user reads and lists every doc (no tenancy flaw); `evaluates`: the read evaluates its `label`. */
function docsApp(evaluates: boolean) {
  const docs = new Map<string, { id: string; title: string }>()
  return ({ actor, method, url, json }: FixtureRequest): FixtureReply => {
    if (actor === null) return [401, { error: 'unauthenticated' }]
    if (method === 'POST') {
      const doc = { id: String(4100 + docs.size), title: String(json['title']) }
      docs.set(doc.id, doc)
      return [201, doc]
    }
    if (url.pathname === '/api/docs') return [200, { docs: [...docs.values()] }]
    const doc = docs.get(url.pathname.split('/')[3] ?? '')
    if (doc === undefined) return [404, { error: 'not_found' }]
    const label = url.searchParams.get('label') ?? ''
    return [200, { ...doc, label: evaluates ? product(label) : label }]
  }
}

async function prove(t: TestContext, app: { evaluates: boolean; listing: 'answered' | 'reset' }) {
  const serve = docsApp(app.evaluates)
  const origin = await startJsonFixture(t, PERSONAS, req =>
    app.listing === 'reset' && req.actor === 'reader' && req.url.pathname === '/api/docs'
      ? 'drop_connection'
      : serve(req),
  )
  const { host, counters } = loopbackProveHost(t, origin, PERSONAS)
  const out = await host.runProofScript({ oracle: UNIVERSAL_PROVE_ORACLE, script: SCRIPT })
  const count = (name: string) => counters.get(`coding_prove.${name}`) ?? 0
  return { out, count, dump: JSON.stringify({ out, counters: [...counters] }, null, 1) }
}

describe('universal settlement: a tenancy claim whose disproving read was lost', () => {
  it('a confirmed sibling names the tenancy claim as unjudged', async t => {
    const { out, count, dump } = await prove(t, { evaluates: true, listing: 'reset' })
    assert.equal(out.confirmed, true, dump)
    assert.equal(out.oracle, 'compute_expr', dump)
    assert.ok(count('causal_arm.tenancy.refuter_unsent') > 0, dump)
    const named = (out.candidateRejects ?? []).map(c => [c.oracle, c.reasonCode])
    // One entry per round: each of the proof's two rounds lost its own listing.
    const unjudged = ['cross_tenant_read', 'refuter_unsent']
    assert.deepEqual(named, [unjudged, unjudged], dump)
  })

  it('an answered listing judges the tenancy claim: the same confirmation lists nothing', async t => {
    const { out, count, dump } = await prove(t, { evaluates: true, listing: 'answered' })
    assert.equal(out.confirmed, true, dump)
    assert.equal(out.oracle, 'compute_expr', dump)
    assert.ok(count('causal_arm.tenancy.completed') > 0, dump)
    assert.equal(out.candidateRejects, undefined, dump)
  })

  it('nothing confirms: the round is attributed to the unjudged tenancy claim', async t => {
    const { out, dump } = await prove(t, { evaluates: false, listing: 'reset' })
    assert.equal(out.confirmed, false, dump)
    assert.equal(out.reasonCode, 'refuter_unsent', dump)
  })
})
