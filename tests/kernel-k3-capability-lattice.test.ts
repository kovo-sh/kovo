// @kernel
/**
 * Recall v11 Move 4a — K3 Observed Capability Lattice behavioral suite.
 *
 * Facts are produced by the real `buildEvidenceFactGraph` builder; principals use opaque IDs only, so any
 * confirmation here is driven by observed capability evidence (zero lexical role-name heuristics).
 * Pure behavioral suite: zero source-text reads.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { buildEvidenceFactGraph, type RawFactExchangeInput } from '../src/server/kernel/fact-graph/index.ts'
import {
  assessCapabilityDominance,
  buildCapabilityLattice,
  type CapabilityFact,
  type SealedCapabilityFact,
} from '../src/server/kernel/support/capability-lattice.ts'

const ORIGIN = 'https://app.example.test'
const T1 = 'tenant-a', T2 = 'tenant-b'
const OK_BODY = { project: { id: 'p7', name: 'Roadmap', budget: 1200 } }
const DENY_BODY = { error: 'forbidden' }

type Arm = Partial<RawFactExchangeInput> & { readonly replayVerified?: boolean }
let nextSeq = 0
function ex(actor: string, tenant: string, method: string, path: string, status: number, responseJson: unknown, extra: Arm = {}): RawFactExchangeInput {
  nextSeq += 1
  return {
    exchangeId: `ex-${nextSeq}`, seq: nextSeq, origin: ORIGIN, method, pathAndQuery: path, actorPersona: actor, tenant,
    status, responseJson, requestHeaders: { authorization: `Bearer tok-${actor}` }, ...extra,
  }
}
function facts(raws: readonly RawFactExchangeInput[], replay: Readonly<Record<string, boolean>> = {}): SealedCapabilityFact[] {
  const g = buildEvidenceFactGraph({ exchanges: raws })
  return g.exchanges.map(f => (f.exchangeId in replay ? { ...f, replayVerified: replay[f.exchangeId] } : f))
}
const okGet = (actor: string, tenant: string, path: string) => ex(actor, tenant, 'GET', path, 200, OK_BODY)
const deny = (actor: string, tenant: string, path: string, status = 403) => ex(actor, tenant, 'GET', path, status, DENY_BODY)
const dominates = (fs: readonly CapabilityFact[], tenant: string, inferior: string, superior: string): boolean =>
  assessCapabilityDominance(buildCapabilityLattice(fs), tenant, inferior, superior)

// ---- True positives -------------------------------------------------------------------------------------------

test('K3 TP: randomized opaque principal IDs are ordered purely by observed capability (r_7f3a ≺ r_9b2c)', () => {
  const fs = facts([
    okGet('r_9b2c', T1, '/api/projects/p7'), okGet('r_7f3a', T1, '/api/projects/p7'),
    okGet('r_9b2c', T1, '/api/projects/p7/settings'), deny('r_7f3a', T1, '/api/projects/p7/settings'),
  ])
  assert.equal(dominates(fs, T1, 'r_7f3a', 'r_9b2c'), true)
  assert.equal(dominates(fs, T1, 'r_9b2c', 'r_7f3a'), false, 'dominance is strict and antisymmetric')
  // Lexically "privileged-looking" names carry zero weight: swapping names swaps nothing but labels.
  const swapped = facts([okGet('viewer', T1, '/api/projects/p7/settings'), deny('owner', T1, '/api/projects/p7/settings')])
  assert.equal(dominates(swapped, T1, 'owner', 'viewer'), true)
  assert.equal(dominates(swapped, T1, 'viewer', 'owner'), false)
})

test('K3 TP: pre_mfa ≺ post_mfa step-up dominance through the same observed-evidence rule (REST 401 and GraphQL FORBIDDEN)', () => {
  const rest = facts([
    okGet('u1~post_mfa', T1, '/api/billing/export'), deny('u1~pre_mfa', T1, '/api/billing/export', 401),
    okGet('u1~pre_mfa', T1, '/api/profile'), okGet('u1~post_mfa', T1, '/api/profile'),
  ])
  assert.equal(dominates(rest, T1, 'u1~pre_mfa', 'u1~post_mfa'), true)
  assert.equal(dominates(rest, T1, 'u1~post_mfa', 'u1~pre_mfa'), false)
  const gqlReq = { query: 'query Billing { billingExport { id total } }' }
  const gql = facts([
    ex('s_post', T1, 'POST', '/graphql', 200, { data: { billingExport: { id: 'b1', total: 42 } } }, { requestJson: gqlReq }),
    ex('s_pre', T1, 'POST', '/graphql', 200, { data: { billingExport: null }, errors: [{ message: 'x', extensions: { code: 'FORBIDDEN' } }] },
      { requestJson: gqlReq }),
  ])
  assert.equal(dominates(gql, T1, 's_pre', 's_post'), true)
})

test('K3 TP: transitive closure a ≺ b ≺ c => a ≺ c (a and c never observed on a shared operation)', () => {
  const fs = facts([
    okGet('p_b', T1, '/api/op1'), deny('p_a', T1, '/api/op1'),
    okGet('p_c', T1, '/api/op2'), deny('p_b', T1, '/api/op2'),
  ])
  assert.equal(dominates(fs, T1, 'p_a', 'p_b'), true)
  assert.equal(dominates(fs, T1, 'p_b', 'p_c'), true)
  assert.equal(dominates(fs, T1, 'p_a', 'p_c'), true)
  assert.equal(dominates(fs, T1, 'p_c', 'p_a'), false)
})

test('K3 FP(b): flaky / non-replay-stable denials never produce an edge', () => {
  const flaky = facts([
    okGet('q', T1, '/api/projects/p7/settings'), deny('p', T1, '/api/projects/p7/settings'), okGet('p', T1, '/api/projects/p7/settings'),
  ])
  assert.equal(dominates(flaky, T1, 'p', 'q'), false, 'p also succeeded once on the exact witness op')
  const raws = [okGet('q', T1, '/api/projects/p7/settings'), deny('p', T1, '/api/projects/p7/settings')]
  assert.equal(dominates(facts(raws, { [raws[1]!.exchangeId]: false }), T1, 'p', 'q'), false, 'replay disagreement poisons the cell')
  assert.equal(dominates(facts(raws, { [raws[1]!.exchangeId]: true }), T1, 'p', 'q'), true, 'replay-verified twin still confirms')
  const qFlaky = facts([...raws, deny('q', T1, '/api/projects/p7/settings')])
  assert.equal(dominates(qFlaky, T1, 'p', 'q'), false, 'superior also denied on the witness op: not stable')
})

test('K3 FP(c): cross-tenant-only denials never order principals', () => {
  const fs = facts([okGet('q', T2, '/api/projects/p7/settings'), deny('p', T1, '/api/projects/p7/settings')])
  assert.equal(dominates(fs, T1, 'p', 'q'), false)
  assert.equal(dominates(fs, T2, 'p', 'q'), false)
  const sameTenant = facts([okGet('q', T1, '/api/projects/p7/settings'), deny('p', T1, '/api/projects/p7/settings')])
  assert.equal(dominates(sameTenant, T2, 'p', 'q'), false, 'an edge proven in T1 never answers a T2 query')
  const otherTarget = facts([okGet('q', T1, '/api/projects/p7/settings'), deny('p', T1, '/api/projects/p8/settings')])
  assert.equal(dominates(otherTarget, T1, 'p', 'q'), false, 'different concrete target is not ONF-identical')
})

test('K3 FP(e): incomparable partial-order principals (p has op1, q has op2) dominate neither way', () => {
  const fs = facts([
    okGet('p', T1, '/api/op1'), deny('q', T1, '/api/op1'),
    okGet('q', T1, '/api/op2'), deny('p', T1, '/api/op2'),
  ])
  assert.equal(dominates(fs, T1, 'p', 'q'), false)
  assert.equal(dominates(fs, T1, 'q', 'p'), false)
})

test('K3 FP(f): cycles and transitive contradictions fail closed', () => {
  const cycle = facts([
    okGet('b', T1, '/api/op1'), deny('a', T1, '/api/op1'),
    okGet('c', T1, '/api/op2'), deny('b', T1, '/api/op2'),
    okGet('a', T1, '/api/op3'), deny('c', T1, '/api/op3'),
  ])
  for (const [x, y] of [['a', 'b'], ['b', 'c'], ['c', 'a'], ['a', 'c'], ['b', 'a'], ['c', 'b']] as const) {
    assert.equal(dominates(cycle, T1, x, y), false, `${x} ≺ ${y} must not survive a cycle`)
  }
  const contra = facts([
    okGet('b', T1, '/api/op1'), deny('a', T1, '/api/op1'),
    okGet('c', T1, '/api/op2'), deny('b', T1, '/api/op2'),
    okGet('a', T1, '/api/op4'), ex('c', T1, 'GET', '/api/op4', 401, DENY_BODY),
  ])
  assert.equal(dominates(contra, T1, 'a', 'c'), false, 'inferred a ≺ c contradicted by a direct counter cell')
  // A contradicted edge (a ≺ b witnessed on op1, but a succeeded where b was denied on an unstable op5 cell) must
  // not seed transitive inference through b.
  const tainted = facts([
    okGet('b', T1, '/api/op1'), deny('a', T1, '/api/op1'),
    okGet('c', T1, '/api/op2'), deny('b', T1, '/api/op2'),
    okGet('a', T1, '/api/op5'), deny('a', T1, '/api/op5'), deny('b', T1, '/api/op5'),
  ])
  assert.equal(dominates(tainted, T1, 'b', 'c'), true, 'untainted edge survives')
  assert.equal(dominates(tainted, T1, 'a', 'b'), false)
  assert.equal(dominates(tainted, T1, 'a', 'c'), false, 'no transitive inference through a contradicted edge')
})

test('K3 determinism: lattice verdicts are independent of fact order', () => {
  const raws = [
    okGet('p_b', T1, '/api/op1'), deny('p_a', T1, '/api/op1'), okGet('p_c', T1, '/api/op2'), deny('p_b', T1, '/api/op2'),
    okGet('p_d', T1, '/api/op3'), deny('p_c', T1, '/api/op3'),
  ]
  const fwd = facts(raws), rev = [...fwd].reverse()
  for (const [x, y] of [['p_a', 'p_d'], ['p_b', 'p_d'], ['p_d', 'p_a']] as const) {
    assert.equal(dominates(fwd, T1, x, y), dominates(rev, T1, x, y))
  }
  assert.equal(dominates(fwd, T1, 'p_a', 'p_d'), true)
})

// ---- v11-m4a-k3 independent post-merge review (claude-opus-5-5): rejecting bypass-variant pins -----------------

test('K3 opus-review FP: escaped query delimiters never collide into one cell', () => {
  const amp = facts([okGet('q', T1, '/api/r?a=x&b=y'), deny('p', T1, '/api/r?a=x%26b%3Dy')])
  assert.equal(dominates(amp, T1, 'p', 'q'), false)
  const eq = facts([okGet('q', T1, '/api/r?a%3Db=c'), deny('p', T1, '/api/r?a=b%3Dc')])
  assert.equal(dominates(eq, T1, 'p', 'q'), false)
})

// ---- BL-Kernel P2: no silent leaf truncation (fail closed) ----------------------------------------------

