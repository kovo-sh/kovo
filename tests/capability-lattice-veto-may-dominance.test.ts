// @kernel
/**
 * P0 kernel-r305-cap-lattice-veto-a1d5437f23d9-p0-f059c642b8: the tenant-lattice dominance relation is credit polarity
 * (ambiguity only shrinks it), so a veto consumer that reads it as a refutation (`latticeRoleOrder` reverse dominance)
 * loses the refutation when a bystander's two ambiguous readings close a veto cycle through the holder and poison it.
 * The veto relation must read a may-dominance superset: every decisive resolution of the ambiguous readings, and
 * removing them, refutes, so the ambiguous lattice must refute too. Facts come from the real `buildEvidenceFactGraph`;
 * the clean-twin Family K mutator (`injectRequiredRoleHolderBelowActor`) replays the class through the real oracle.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import { PARAMETERIZED_MUTATOR_VARIANTS } from '../scripts/lib/clean-twin-mutator.mts'
import type { FuzzSubject } from '../scripts/lib/clean-twin-subject.mts'
import {
  buildEvidenceFactGraph,
  type RawFactExchangeInput,
} from '../src/server/kernel/fact-graph/index.ts'
import {
  assessCapabilityCounter,
  assessCapabilityDominance,
  buildCapabilityLattice,
  classifyCapabilityOutcome,
  type CapabilityFact,
} from '../src/server/kernel/support/capability-lattice.ts'
import { latticeRoleOrder } from '../src/server/kernel/support/lattice-role-order.ts'
import {
  evaluateIntraTenantRbac,
  type IntraTenantRbacExchange,
  type IntraTenantRbacInput,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { resolveIntraRbacPin } from './helpers/parity-intra-rbac-pin.ts'

const T1 = 'tenant-a'
let seq = 0
function rest(actor: string, path: string, served: boolean): RawFactExchangeInput {
  seq += 1
  return {
    exchangeId: `ex-${seq}`,
    seq,
    origin: 'https://app.example.test',
    method: 'GET',
    pathAndQuery: path,
    actorPersona: actor,
    tenant: T1,
    status: served ? 200 : 403,
    responseBody: served ? `{"item":{"id":"i1","path":"${path}"}}` : '{"error":"forbidden"}',
    requestBody: '',
    requestHeaders: { authorization: `Bearer tok-${actor}` },
    responseHeaders: { 'content-type': 'application/json' },
  }
}
const facts = (raws: readonly RawFactExchangeInput[]): CapabilityFact[] => [
  ...buildEvidenceFactGraph({ exchanges: raws }).exchanges,
]
const unstable = (f: CapabilityFact): CapabilityFact => ({ ...f, replayVerified: false })

const ADMIN = 'r_ad01',
  MID = 'r_md02',
  MEMBER = 'r_mb03',
  BYSTANDER = 'r_by04'

/**
 * ADMIN < MID (op a) and MID < MEMBER (op b): a transitive required-role holder below the actor. The bystander reads
 * op c (ADMIN served) and op d (ADMIN denied); `c` / `d` set each bystander reading (`null` drops it, `'u'` unstable).
 */
function lattice(c: boolean | 'u' | null, d: boolean | 'u' | null) {
  seq = 0
  const raws = [
    rest(ADMIN, '/api/a', false),
    rest(MID, '/api/a', true),
    rest(MID, '/api/b', false),
    rest(MEMBER, '/api/b', true),
    rest(ADMIN, '/api/c', true),
    rest(ADMIN, '/api/d', false),
  ]
  const amb = new Set<string>()
  for (const [path, v] of [
    ['/api/c', c],
    ['/api/d', d],
  ] as const) {
    if (v === null) continue
    const raw = rest(BYSTANDER, path, v === true)
    if (v === 'u') amb.add(raw.exchangeId)
    raws.push(raw)
  }
  const fs = facts(raws).map(f => (amb.has(f.exchangeId) ? unstable(f) : f))
  for (const f of fs)
    if (amb.has(f.exchangeId)) assert.equal(classifyCapabilityOutcome(f), 'unstable')
  return buildCapabilityLattice(fs)
}

test('every decisive resolution of the bystander readings, and dropping them, refutes MEMBER below ADMIN', () => {
  const readings = [true, false, null] as const
  for (const c of readings)
    for (const d of readings) {
      const order = latticeRoleOrder(lattice(c, d), T1, MEMBER, [ADMIN])
      assert.equal(order.kind, 'refuted', `bystander c=${String(c)} d=${String(d)}`)
    }
})

test('P0 f059c642b8: two ambiguous bystander readings closing a veto cycle never delete the reverse refutation', () => {
  const lat = lattice('u', 'u')
  // Credit polarity: the ambiguous veto cycle ADMIN <-> BYSTANDER poisons ADMIN, so no credited edge survives.
  assert.equal(assessCapabilityDominance(lat, T1, ADMIN, MEMBER), false)
  // Veto polarity: ADMIN may still sit below MEMBER, so MEMBER below ADMIN stays contradicted.
  assert.equal(assessCapabilityCounter(lat, T1, MEMBER, ADMIN), true)
  assert.equal(latticeRoleOrder(lat, T1, MEMBER, [ADMIN]).kind, 'refuted')
  for (const one of [
    ['u', true],
    ['u', false],
    [true, 'u'],
    [false, 'u'],
  ] as const)
    assert.equal(latticeRoleOrder(lattice(one[0], one[1]), T1, MEMBER, [ADMIN]).kind, 'refuted')
})

test('R3-05 review: a decisive bystander credit cycle through the holder never deletes the reverse refutation', () => {
  const X = 'r_cx05',
    Y = 'r_cy06'
  const build = (cycle: boolean) => {
    seq = 0
    const raws = [
      rest(ADMIN, '/api/a', false),
      rest(MID, '/api/a', true),
      rest(MID, '/api/b', false),
      rest(MEMBER, '/api/b', true),
    ]
    // ADMIN < X < Y < ADMIN: decisive, and no cell touches MEMBER.
    if (cycle)
      raws.push(
        rest(ADMIN, '/api/p', false),
        rest(X, '/api/p', true),
        rest(X, '/api/q', false),
        rest(Y, '/api/q', true),
        rest(Y, '/api/r', false),
        rest(ADMIN, '/api/r', true),
      )
    return buildCapabilityLattice(facts(raws))
  }
  assert.equal(latticeRoleOrder(build(false), T1, MEMBER, [ADMIN]).kind, 'refuted')
  const lat = build(true)
  // Credit polarity: the decisive cycle poisons ADMIN.
  assert.equal(assessCapabilityDominance(lat, T1, ADMIN, MEMBER), false)
  // Veto polarity: ADMIN still sits below MEMBER on the chain, so MEMBER below ADMIN stays contradicted.
  assert.equal(assessCapabilityCounter(lat, T1, MEMBER, ADMIN), true)
  assert.equal(latticeRoleOrder(lat, T1, MEMBER, [ADMIN]).kind, 'refuted')
})

test('clean twin: without the MID < MEMBER link no reverse path exists and the pair stays silent', () => {
  seq = 0
  const raws = [rest(ADMIN, '/api/a', false), rest(MID, '/api/a', true)]
  raws.push(rest(BYSTANDER, '/api/c', true), rest(ADMIN, '/api/c', true))
  raws.push(rest(BYSTANDER, '/api/d', true), rest(ADMIN, '/api/d', false))
  const fs = facts(raws).map(f => (f.canonicalActor?.toLowerCase() === BYSTANDER ? unstable(f) : f))
  const lat = buildCapabilityLattice(fs)
  assert.equal(assessCapabilityCounter(lat, T1, MEMBER, ADMIN), false)
  assert.equal(latticeRoleOrder(lat, T1, MEMBER, [ADMIN]).kind, 'silent')
})

function rng(seed: number): () => number {
  let s = seed >>> 0
  return () => {
    s = (s + 0x6d2b79f5) >>> 0
    let t = s
    t = Math.imul(t ^ (t >>> 15), t | 1)
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61)
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296
  }
}

test('P0 f059c642b8 metamorphic: turning decisive facts unstable never lifts a latticeRoleOrder refutation', () => {
  const actors = ['r_v1', 'r_v2', 'r_v3', 'r_v4']
  const refuted = (fs: readonly CapabilityFact[]): Set<string> => {
    const lat = buildCapabilityLattice(fs),
      out = new Set<string>()
    for (const a of actors)
      for (const h of actors)
        if (a !== h && latticeRoleOrder(lat, T1, a, [h]).kind === 'refuted') out.add(`${a}>${h}`)
    return out
  }
  let baseRefutations = 0,
    lifted = 0
  for (let seed = 1; seed <= 200; seed += 1) {
    const r = rng(0x0f059c64 + seed)
    const raws: RawFactExchangeInput[] = []
    seq = 0
    for (let op = 0; op < 2 + Math.floor(r() * 4); op += 1)
      for (const a of actors) if (r() < 0.6) raws.push(rest(a, `/api/v${op}`, r() < 0.5))
    const fs = facts(raws)
    const base = refuted(fs)
    baseRefutations += base.size
    // One and two facts turned unstable: a pair is the minimal shape that closes an ambiguous veto cycle.
    for (let i = 0; i < fs.length; i += 1)
      for (let j = i; j < fs.length; j += 1) {
        const amb = refuted(fs.map((f, k) => (k === i || k === j ? unstable(f) : f)))
        const lost = [...base].filter(e => !amb.has(e))
        if (lost.length > 0) lifted += 1
        assert.deepEqual(
          lost,
          [],
          `seed ${seed}: unstable facts ${i},${j} lifted ${lost.join(', ')}`,
        )
      }
  }
  assert.ok(baseRefutations > 0, 'the seeded lattices must exercise refutations')
  assert.equal(lifted, 0)
})

// ---- Family K clean-twin mutator over the real intra-tenant RBAC oracle -------------------------------------------

interface CorpusExchange {
  readonly id: string
  readonly arm: string
  readonly method: string
  readonly pathAndQuery: string
  readonly persona: string | null
  readonly status: number
  readonly body?: string
  readonly requestJson?: unknown
  readonly requestHeaders?: Record<string, string>
  readonly responseHeaders?: Record<string, string>
}
interface CorpusPersona {
  readonly handle: string
  readonly role: string
  readonly tenant: string
  readonly headerName: string
  readonly headerValue: string
}
const TP_CASE = 'tests/parity/corpus/v10-intra-tenant-rbac-probe-marker-bind-tp.json'

/** The recorded owner-guarded member PUT TP as the oracle input the parity pin feeds `evaluateIntraTenantRbac`. */
function rbacTpSubject(): FuzzSubject {
  const c = JSON.parse(readFileSync(TP_CASE, 'utf8')) as {
    id: string
    personas: CorpusPersona[]
    exchanges: CorpusExchange[]
    intraRbacPin: unknown
  }
  const pin = resolveIntraRbacPin(c)
  const xs: IntraTenantRbacExchange[] = c.exchanges.map((e, idx) => {
    const p = c.personas.find(x => x.handle === e.persona)
    return {
      exchangeId: e.id,
      seq: idx + 1,
      origin: 'http://127.0.0.1:4410',
      method: e.method,
      path: e.pathAndQuery,
      query: {},
      requestHeaders: { ...(p ? { [p.headerName]: p.headerValue } : {}), ...e.requestHeaders },
      ...(e.requestJson !== undefined ? { requestBody: e.requestJson } : {}),
      status: e.status,
      responseHeaders: e.responseHeaders ?? {},
      ...(e.body !== undefined ? { responseBody: e.body, responseJson: JSON.parse(e.body) } : {}),
      actorPersona: p?.handle ?? null,
      actorTenant: p?.tenant ?? null,
      actorRole: p?.role ?? null,
    }
  })
  const by = (id: string | undefined) => xs.find(x => x.exchangeId === id)!
  const probe = xs[c.exchanges.findIndex(e => e.arm === 'probe')]!
  const input: IntraTenantRbacInput = {
    probeExchange: probe,
    premise: pin.premise!,
    targetTenant: pin.targetTenant!,
    privilegedControlExchange: by(pin.privilegedControl),
    beforeReadExchange: by(pin.before),
    afterReadExchange: by(pin.after),
    readbackMarker: pin.readbackMarker!,
    controlExchanges: (pin.controls ?? []).map(by),
    anonExchanges: (pin.anon ?? []).map(by),
    transcript: xs.filter(x => x !== probe),
  }
  return { kind: 'oracle_input', oracle: 'intra_tenant_rbac', input }
}
const rbacVerdict = (s: FuzzSubject) =>
  evaluateIntraTenantRbac((s as { input: IntraTenantRbacInput }).input)

test('Family K: the RBAC TP confirms; every injectRequiredRoleHolderBelowActor variant rejects', () => {
  const tp = rbacTpSubject()
  assert.equal(rbacVerdict(tp).confirmed, true, 'baseline TP must confirm')
  const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
    v => v.name === 'injectRequiredRoleHolderBelowActor',
  )
  assert.deepEqual(
    points.map(v => v.variant),
    ['decisive_chain', 'ambiguous_bystander_cycle'],
  )
  for (const v of points) {
    const r = v.mutate(tp)
    assert.ok(r.applied, `${v.variant}: ${r.applied ? '' : r.reason}`)
    const verdict = rbacVerdict(r.mutated)
    assert.equal(verdict.confirmed, false, `${v.variant} must reject`)
    assert.equal(verdict.rejectedBy, 'actor_role_not_below_required', v.variant)
  }
})
