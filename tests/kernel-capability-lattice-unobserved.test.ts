// @kernel
/**
 * K3 capability lattice: typed `unobserved` overflow, opaque-role premise gaps and the write lower-role control veto.
 *
 *   1. Past the kernel-owned MAX_LATTICE_FACTS (4096) / MAX_LATTICE_PRINCIPALS (64) ceilings the lattice is a typed
 *      `unobserved` result (never an empty observed lattice that vetoes nothing); every reader hard-rejects it.
 *   2. An opaque role the lattice leaves silent is `uncalibrated_opaque_capability` (premise gap, retryable); only
 *      positive evidence (same role, a dominated holder, calibrated ranks, a counter cell) is the refuted
 *      `actor_role_not_below_required`.
 *   3. A write probe is vetoed when an explicit control by a same-tenant actor NOT proven at or above the required role
 *      was served 2xx on the probed operation.
 * Oracle cases replay `tests/parity/corpus/r305-capability-lattice-overflow-and-write-lower-role-fp.json`.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  buildEvidenceFactGraph,
  type RawFactExchangeInput,
} from '../src/server/kernel/fact-graph/index.ts'
import {
  assessCapabilityCounter,
  assessCapabilityDominance,
  buildCapabilityLattice,
  unobservedCapabilityLattice,
  type CapabilityFact,
} from '../src/server/kernel/support/capability-lattice.ts'

const ORIGIN = 'https://app.example.test'
const LATTICE_FACTS = 4096
const LATTICE_PRINCIPALS = 64

// ---- Lattice primitive --------------------------------------------------------------------------------------

let nextSeq = 0
function raw(
  actor: string,
  tenant: string,
  method: string,
  path: string,
  status: number,
  responseJson: unknown,
  extra: Partial<RawFactExchangeInput> = {},
): RawFactExchangeInput {
  nextSeq += 1
  return {
    exchangeId: `ex-${nextSeq}`,
    seq: nextSeq,
    origin: ORIGIN,
    method,
    pathAndQuery: path,
    actorPersona: actor,
    tenant,
    status,
    responseJson,
    requestHeaders: { authorization: `Bearer tok-${actor}` },
    ...extra,
  }
}
const okGet = (actor: string, tenant: string, path: string) =>
  raw(actor, tenant, 'GET', path, 200, { project: { id: 'p7', name: 'Roadmap' } })
const deny = (actor: string, tenant: string, path: string) =>
  raw(actor, tenant, 'GET', path, 403, { error: 'forbidden' })
const facts = (raws: readonly RawFactExchangeInput[]) =>
  buildEvidenceFactGraph({ exchanges: raws }).exchanges
/** p ≺ q witness on one settings read (p denied, q served). */
const witness = (p: string, q: string, tenant: string) => [
  okGet(q, tenant, '/api/projects/p7/settings'),
  deny(p, tenant, '/api/projects/p7/settings'),
]
/** `n` extra principals, each with one observed denial on an unrelated read. */
const crowd = (n: number, tenant: string) =>
  Array.from({ length: n }, (_, i) => deny(`px${i}`, tenant, '/api/orgs/audit'))

test('lattice facts past the ceiling are typed unobserved, never an empty observed lattice', () => {
  const pair = witness('r_7f3a', 'r_9b2c', 'tenant-a')
  const filler = (n: number) =>
    Array.from({ length: n }, (_, i) => okGet('r_9b2c', 'tenant-a', `/api/projects/f${i}`))
  const atCeiling = buildCapabilityLattice(facts([...pair, ...filler(LATTICE_FACTS - pair.length)]))
  assert.equal(atCeiling.kind, 'observed')
  assert.equal(unobservedCapabilityLattice(atCeiling, 'tenant-a'), null)
  assert.equal(assessCapabilityDominance(atCeiling, 'tenant-a', 'r_7f3a', 'r_9b2c'), true)
  const over = buildCapabilityLattice(facts([...pair, ...filler(LATTICE_FACTS - pair.length + 1)]))
  assert.equal(over.kind, 'unobserved')
  assert.equal(unobservedCapabilityLattice(over, 'tenant-a'), 'lattice_facts_oversized')
  assert.equal(unobservedCapabilityLattice(over, 'tenant-b'), 'lattice_facts_oversized')
  assert.equal(assessCapabilityDominance(over, 'tenant-a', 'r_7f3a', 'r_9b2c'), false)
})

test('a tenant past the principal ceiling is unobserved; other tenants keep their observed order', () => {
  const lat = buildCapabilityLattice(
    facts([
      ...witness('r_7f3a', 'r_9b2c', 'tenant-a'),
      ...crowd(LATTICE_PRINCIPALS - 1, 'tenant-a'),
      ...witness('r_7f3a', 'r_9b2c', 'tenant-b'),
    ]),
  )
  assert.equal(lat.kind, 'observed')
  assert.equal(unobservedCapabilityLattice(lat, 'tenant-a'), 'lattice_principals_oversized')
  assert.equal(assessCapabilityDominance(lat, 'tenant-a', 'r_7f3a', 'r_9b2c'), false)
  assert.equal(unobservedCapabilityLattice(lat, 'Tenant-B'), null)
  assert.equal(assessCapabilityDominance(lat, 'tenant-b', 'r_7f3a', 'r_9b2c'), true)
  assert.equal(
    unobservedCapabilityLattice(lat, 'tenant-z'),
    null,
    'absent tenant: observed, no edges',
  )
  const atCeiling = buildCapabilityLattice(
    facts([
      ...witness('r_7f3a', 'r_9b2c', 'tenant-a'),
      ...crowd(LATTICE_PRINCIPALS - 2, 'tenant-a'),
    ]),
  )
  assert.equal(unobservedCapabilityLattice(atCeiling, 'tenant-a'), null)
  assert.equal(assessCapabilityDominance(atCeiling, 'tenant-a', 'r_7f3a', 'r_9b2c'), true)
})

test('counter cells are positive evidence against an order; silent and unobserved lattices carry none', () => {
  const crossing = facts([
    ...witness('r_7f3a', 'r_9b2c', 'tenant-a'),
    okGet('r_7f3a', 'tenant-a', '/api/projects/p7/tags'),
    deny('r_9b2c', 'tenant-a', '/api/projects/p7/tags'),
  ])
  const lat = buildCapabilityLattice(crossing)
  assert.equal(assessCapabilityDominance(lat, 'tenant-a', 'r_7f3a', 'r_9b2c'), false)
  assert.equal(assessCapabilityCounter(lat, 'tenant-a', 'r_7f3a', 'r_9b2c'), true)
  assert.equal(assessCapabilityCounter(lat, 'tenant-a', 'r_9b2c', 'r_7f3a'), true)
  assert.equal(assessCapabilityCounter(lat, 'tenant-b', 'r_7f3a', 'r_9b2c'), false)
  const silent = buildCapabilityLattice(facts([okGet('r_7f3a', 'tenant-a', '/api/projects/p7')]))
  assert.equal(assessCapabilityCounter(silent, 'tenant-a', 'r_7f3a', 'r_9b2c'), false)
  const over = buildCapabilityLattice([
    ...crossing,
    ...facts(crowd(LATTICE_PRINCIPALS, 'tenant-a')),
  ] as CapabilityFact[])
  assert.equal(assessCapabilityCounter(over, 'tenant-a', 'r_7f3a', 'r_9b2c'), false)
})

// ---- intra_tenant_rbac oracle over the R3-05 corpus pin --------------------------------------------------------
