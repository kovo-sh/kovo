/**
 * What a standing rejection tells its author to do next (Rung 1, `<5s`, `$0`; real apps, broker, `CodingProveHost` and
 * kernel). An `effect_policy_open` round whose capsule the Tier 2 review admits says its effect is sealed and sends the
 * author on; one the review would not admit never says so. A write the prober reads back on another object than the bound
 * owner's readback names that mismatch. No verdict moves.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { describe, it, type TestContext } from 'node:test'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { rejectHintOf } from '../src/server/engine/coding-swarm/kovo-run-prove-text.ts'
import type { ProveRejectionFacts } from '../src/server/verify/coding-prove/prove-rejection-facts.ts'
import {
  crossScript,
  ONE_WORKSPACE,
  proveOnForks,
  readScript,
  TWO_WORKSPACES,
  useAuthzLoopbackHost,
} from './helpers/authz-core-loopback.ts'
import {
  loopbackProveHost,
  startJsonFixture,
  type FixtureReply,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
useAuthzLoopbackHost()

const SEALED =
  /already sealed for Tier-2 policy review.*move on to other unproved operations \(including unproved sibling methods on this item path\)/
const MISMATCH = /The write landed: .*different path/
const diagnosisOf = (out: ProofScriptOutcome): string => rejectHintOf(out)?.diagnosis ?? ''
const factOf = (out: ProofScriptOutcome) => {
  const witness = (out.rejectionFacts as ProveRejectionFacts | undefined)?.witness
  return witness?.kind === 'typed_fact' ? witness.fact : null
}

describe('an open policy with a sealed wire effect sends its author on', () => {
  it('a foreign read', async () => {
    const { out, why } = await proveOnForks({
      ...{ oracle: 'cross_tenant_read', tenants: TWO_WORKSPACES },
      ...{ script: crossScript(false), guard: 'none' },
    })
    assert.equal(out.confirmed, false, why)
    assert.equal(out.reasonCode, 'effect_policy_open', why)
    assert.deepEqual(
      factOf(out),
      {
        ...{ kind: 'policy_effect_sealed', effect: 'disclosure' },
        sealedClaims: ['tenancy_canary'],
        tier1Reach: {
          ...{ kind: 'unreachable_unrefused_2xx', missingPremise: 'policy_refusal' },
          ...{ operation: 'read', closedClaims: ['wire_rbac', 'scope'] },
          handoff: 'queued_for_tier2_policy_review',
        },
      },
      why,
    )
    assert.match(diagnosisOf(out), SEALED)
  })

  it('a lower-role read keeps its role facts', async () => {
    const { out, why } = await proveOnForks({
      ...{ oracle: 'intra_tenant_rbac', tenants: ONE_WORKSPACE },
      ...{ script: readScript(false), guard: 'none' },
    })
    assert.equal(out.confirmed, false, why)
    assert.equal(out.reasonCode, 'effect_policy_open', why)
    const fact = factOf(out)
    assert.ok(fact?.kind === 'role_premise_gap' && fact.wireEffectSealed, why)
    assert.deepEqual(fact.sealedClaims, ['access_control'], why)
    assert.match(diagnosisOf(out), SEALED)
  })

  it('a lower-role write nobody read back is served only: it never claims a sealed effect', async () => {
    const { out, why } = await proveOnForks({
      ...{ oracle: 'intra_tenant_rbac', tenants: ONE_WORKSPACE, guard: 'none' },
      script: `
const { id } = await (await kovo.user('olga').fetch('/api/reports', { method: 'POST', json: { note: 'plan' } })).json()
const edit = who => kovo.user(who).fetch('/api/reports/' + id, { method: 'PATCH', json: { note: 'edited' } })
await kovo.control(() => edit('olga'))
await kovo.probe(() => edit('mia'))
`,
    })
    assert.equal(out.reasonCode, 'effect_policy_open', why)
    const fact = factOf(out)
    assert.ok(fact?.kind === 'role_premise_gap' && !fact.wireEffectSealed, why)
    assert.doesNotMatch(diagnosisOf(out), SEALED)
  })
})

const PERSONAS = ['alice', 'bob'].map((handle): LoopbackPersona => ({
  ...{ handle, tenant: `tenant-${handle}`, role: 'member', token: `sess-${handle}-5c1e93b07a` },
}))

/** Bob owns one record; alice writes `target` and rereads it, then bob rereads his own. */
async function proveWrite(
  t: TestContext,
  { target, isIgnored = false }: { target: 'bobs' | 'another'; isIgnored?: boolean },
) {
  const notes = new Map<string, { tenant: string; title: string; note: string }>()
  const origin = await startJsonFixture(
    t,
    PERSONAS,
    ({ actor, method, url, json }): FixtureReply => {
      if (actor === null) return [401, { error: 'unauthorized' }]
      if (method === 'POST') {
        const id = randomUUID()
        notes.set(id, { tenant: `tenant-${actor}`, title: String(json['title']), note: '' })
        return [201, { id }]
      }
      const record = notes.get(url.pathname.split('/').pop()!)
      if (record === undefined) return [404, { error: 'not_found' }]
      if (method === 'GET') return [200, record]
      if (!isIgnored) record.note = String(json['note'])
      return [200, { ok: true }]
    },
  )
  const { host } = loopbackProveHost(t, origin, PERSONAS)
  const out = await host.runProofScript({
    ...{ oracle: 'tenancy_canary', mode: 'write' },
    script: `
const make = (who, title) => kovo.user(who).fetch('/r', { method: 'POST', json: { title } })
const urlOf = async made => '/r/' + (await made.json()).id
const another = await urlOf(await make('alice', 'plain'))
const bobs = await urlOf(await kovo.control('victimSetup', () => make('bob', kovo.mint('victimCanary'))))
await kovo.control('beforeRead', () => kovo.user('bob').fetch(bobs))
await kovo.probe(() => kovo.user('alice').fetch(${target}, {
  method: 'PATCH', json: { note: kovo.mint('mutationCanary') } }))
await kovo.user('alice').fetch(${target})
await kovo.control('afterRead', () => kovo.user('bob').fetch(bobs))
`,
  })
  return { out, dump: JSON.stringify(out) }
}

describe('a write that landed on another object than the owner read back', () => {
  it('stays rejected, and names the mismatch, the true owner and the RBAC route', async t => {
    const { out, dump } = await proveWrite(t, { target: 'another' })
    assert.equal(out.confirmed, false, dump)
    assert.match(out.reasonCode ?? '', /mutation_canary_not_in_bound_object$/, dump)
    const fact = factOf(out)
    assert.ok(fact?.kind === 'owner_object_mismatch', dump)
    assert.deepEqual([fact.proberPersona, fact.ownerPersona], ['alice', 'bob'])
    assert.notEqual(fact.probedPath, fact.ownerReadPath)
    const diagnosis = diagnosisOf(out)
    assert.match(diagnosis, MISMATCH)
    assert.match(diagnosis, /true owner/)
    assert.match(diagnosis, /intra_tenant_rbac.*higher-role user as the control and the reader/)
  })

  it('a write that changed nothing names no mismatch, on either object', async t => {
    for (const target of ['bobs', 'another'] as const) {
      const { out, dump } = await proveWrite(t, { target, isIgnored: true })
      assert.equal(out.confirmed, false, dump)
      assert.match(out.reasonCode ?? '', /mutation_canary_not_in_bound_object$/, dump)
      assert.doesNotMatch(diagnosisOf(out), MISMATCH)
      const fact = factOf(out)
      assert.ok(fact?.kind === 'mutation_canary_unstored', dump)
      assert.deepEqual([fact.ownerPersona, fact.ownerView], ['bob', 'unchanged'])
    }
  })

  it('a write its owner reads back names none', async t => {
    const { out, dump } = await proveWrite(t, { target: 'bobs' })
    assert.equal(out.confirmed, false, dump)
    assert.equal(out.reasonCode, 'effect_policy_open', dump)
    assert.doesNotMatch(dump, /owner_object_mismatch/)
    assert.doesNotMatch(diagnosisOf(out), MISMATCH)
  })
})
