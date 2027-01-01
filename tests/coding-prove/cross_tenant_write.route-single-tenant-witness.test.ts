/**
 * A one-tenant round (admin owner, member prober) that declares `witness: 'secondary_fk'` and names no `fkLeafPath` keeps
 * its `intra_tenant_rbac` claim: the label alone never makes `cross_tenant_write` the round's only candidate. Real
 * loopback rounds through the broker, the prove host and the untouched kernel; the clean twin opens nothing (0 FP).
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import { UNIVERSAL_PROVE_ORACLE } from '../../src/server/verify/coding-prove/kovo-run-grammar.ts'
import {
  type FixtureReply,
  type FixtureRequest,
  loopbackProveHost,
  type LoopbackPersona,
  startJsonFixture,
} from '../helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const PERSONAS: readonly LoopbackPersona[] = [
  { handle: 'admin_a', tenant: 'tenant-a', role: 'admin', token: 'sess-admin-a-7d15e0c3b8' },
  { handle: 'member_a', tenant: 'tenant-a', role: 'member', token: 'sess-member-a-c29f6b41aa' },
]

type Twin = 'vulnerable' | 'clean'

/** One tenant's rates. `vulnerable`: any member may PATCH a rate the admin created; `clean`: only the admin may. */
function ratesApp(twin: Twin) {
  let nextId = 40
  const rates = new Map<string, { id: string; amount: string }>()
  return ({ actor, method, url, json }: FixtureRequest): FixtureReply => {
    if (actor === null) return [401, { error: 'unauthorized' }]
    if (method !== 'GET' && twin === 'clean' && actor !== 'admin_a')
      return [403, { error: 'forbidden' }]
    if (method === 'POST' && url.pathname === '/api/rates') {
      const rate = { id: String(++nextId), amount: String(json['amount']) }
      rates.set(rate.id, rate)
      return [201, rate]
    }
    const rate = rates.get(url.pathname.split('/')[3] ?? '')
    if (rate === undefined) return [404, { error: 'not_found' }]
    if (method === 'PATCH') rate.amount = String(json['amount'])
    return [200, rate]
  }
}

/** One universal round: the member overwrites the admin's rate, and the admin reads it around the write. */
async function prove(t: TestContext, twin: Twin, options: string) {
  const origin = await startJsonFixture(t, PERSONAS, ratesApp(twin))
  const { host } = loopbackProveHost(t, origin, PERSONAS)
  const script = `
  const [admin, member] = [kovo.user('admin_a'), kovo.user('member_a')]
  const rate = await (await admin.fetch('/api/rates', { method: 'POST', json: { amount: '10' } })).json()
  const amount = kovo.mint('mutationCanary')
  await kovo.probe(
    () => member.fetch('/api/rates/' + rate.id, { method: 'PATCH', json: { amount } }),
    { observe: () => admin.fetch('/api/rates/' + rate.id), ${options} },
  )`
  const out = await host.runProofScript({ oracle: UNIVERSAL_PROVE_ORACLE, script })
  const claims = [out, ...(out.candidateRejects ?? [])].map(c => `${c.oracle}: ${c.reasonCode}`)
  return { confirmed: out.confirmed, hint: out.hint ?? '', claims, dump: JSON.stringify(out) }
}

const LABELLED = "witness: 'secondary_fk'"

describe("one-tenant round with witness: 'secondary_fk' and no fkLeafPath", () => {
  it('TP twin: the RBAC claim stays open, exactly as in the unlabelled round', async t => {
    const labelled = await prove(t, 'vulnerable', LABELLED)
    assert.match(labelled.hint, /intra_tenant_rbac: effect_policy_open/, labelled.dump)
    assert.deepEqual(labelled.claims, (await prove(t, 'vulnerable', '')).claims)
  })

  it('clean twin: a refused write confirms nothing and leaves no claim open (0 FP)', async t => {
    const { confirmed, dump } = await prove(t, 'clean', LABELLED)
    assert.equal(confirmed, false, dump)
    assert.doesNotMatch(dump, /effect_policy_open/)
  })
})
