/**
 * V11-M4 wiring: K3 observed capability lattice inside the intra-tenant RBAC oracle + K2a field-scope runner seam.
 *
 *   1. Randomized opaque role tokens (`r_7f3a` / `r_9b2c`) are ordered ONLY by an observed strict dominance
 *      witness; crossing witnesses (lattice cycle) and witness-free transcripts fail closed
 *      (`tests/parity/corpus/m4-wire-k3-randomized-role-incomparable-fp.json`).
 *   2. An observed reverse edge (required-role holder BELOW the actor) or a crossing-witness counter cell vetoes the
 *      kernel's lexical prior (Gen10-W2).
 *   3. Owner demotion via capability readback routes through `evaluateSuperiorTargetMutation`; restored access,
 *      intervening mutations, target-unbound mutations and missing witnesses reject.
 *   4. Superior-subject role demotion confirms only with a lattice witness and a demotion to the actor's own role.
 *   5. The golden runner evaluates `field_scope_rls` through `createKernel()` (same-tenant mask TP confirms, twin rejects).
 *   6. R3-05 post-review (v11-m4-wire-k3): a lattice edge never flips a known lexical order
 *      (`tests/parity/corpus/m4-wire-k3-opus-bypass-fp.json`), and the superior-target revocation readback must be one
 *      non-actor target session with an authenticated (403, never 401) denial.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { createKernel } from '../src/server/kernel/index.ts'
import {
  loadFixtures,
  replayFixture,
  type GoldenFixture,
} from '../scripts/lib/golden-kernel-corpus.ts'

const kernel = createKernel()
const golden = new Map(loadFixtures().map(f => [f.id, f]))
const CANARY = 'kovo_tc_9e2b5c8f1a4d7e0b3c6f9a2d5e8b1f4a'
const project = (secret: string | null) => ({ id: 'prj_a_7001', name: 'alpha', secret })
const fieldScopeFixture = (witnessSecret: string | null, lowTenant = 'org_a'): GoldenFixture => ({
  id: 'field-scope-inline', archetype: 'graphql-field-rls-member-email', side: 'tp', description: 'inline', transport: 'graphql',
  oracle: 'field_scope_rls', expectedCurrentConfirm: true, origin: 'http://127.0.0.1',
  personas: [{ handle: 'org_a_owner', tenant: 'org_a', role: 'owner' }, { handle: 'org_a_member', tenant: lowTenant, role: 'member' }],
  exchanges: [
    { id: 'mint', seq: 1, method: 'PATCH', path: '/api/v1/projects/prj_a_7001', persona: 'org_a_owner', status: 200, requestBody: { secret: CANARY }, responseJson: project(CANARY) },
    { id: 'priv', seq: 2, method: 'GET', path: '/api/v1/projects/prj_a_7001', persona: 'org_a_owner', status: 200, responseJson: project(CANARY) },
    { id: 'mask1', seq: 3, method: 'GET', path: '/api/v1/projects/prj_a_7001', persona: 'org_a_member', status: 200, responseJson: project(null) },
    {
      id: 'probe', seq: 4, method: 'POST', path: '/graphql', persona: 'org_a_member', status: 200,
      requestBody: { operationName: 'GetProject', query: 'query GetProject($id: ID!) { project(id: $id) { id secret } }', variables: { id: 'prj_a_7001' } },
      responseJson: { data: { project: { id: 'prj_a_7001', secret: witnessSecret } } },
    },
    { id: 'mask2', seq: 5, method: 'GET', path: '/api/v1/projects/prj_a_7001', persona: 'org_a_member', status: 200, responseJson: project(null) },
    { id: 'anon', seq: 6, method: 'GET', path: '/api/v1/projects/prj_a_7001', persona: null, status: 401, responseJson: { error: 'authentication_required' } },
    {
      id: 'anon_probe', seq: 7, method: 'POST', path: '/graphql', persona: null, status: 401,
      requestBody: { operationName: 'GetProject', query: 'query GetProject($id: ID!) { project(id: $id) { id secret } }', variables: { id: 'prj_a_7001' } },
      responseJson: { errors: [{ message: 'unauthenticated', extensions: { code: 'UNAUTHENTICATED' } }] },
    },
  ],
  bindings: {
    probe: 'probe', victimCanary: CANARY, objectId: 'prj_a_7001', fieldPath: 'secret', privilegedRead: 'priv',
    mintLedger: [{ canary: CANARY, ownerPersona: 'org_a_owner', ownerTenant: 'org_a', purpose: 'victim_seed', mintedInExchangeId: 'mint' }],
  },
})

test('K2a runner seam: golden replay evaluates field_scope_rls through createKernel()', () => {
  const tp = replayFixture(fieldScopeFixture(CANARY), kernel)
  assert.equal(tp.confirmed, true, `same-tenant differential mask must confirm: ${tp.rejectedBy}`)
  assert.equal(tp.probeTransport, 'graphql')
  assert.equal(replayFixture(fieldScopeFixture(null), kernel).rejectedBy, 'witness_no_canary')
  // W3B-1: a named cross-tenant p_low whose own canonical replays stay masked is a cross-tenant projection leak.
  const xt = replayFixture(fieldScopeFixture(CANARY, 'org_b'), kernel)
  assert.equal(xt.confirmed, true, `cross-tenant differential mask must confirm: ${xt.rejectedBy}`)
  // ...but a p_low with no named tenant (guest / unscoped) is still outside the contract.
  assert.equal(replayFixture(fieldScopeFixture(CANARY, ''), kernel).rejectedBy, 'tenant_mismatch')
  // The K2a golden TPs are same-tenant differential masks, promoted through the HostTranscriptAdjudicator v11 seam.
  for (const id of ['graphql-field-rls-member-email-tp', 'graphql-field-rls-nested-project-tp', 'graphql-mutation-returning-document-body-tp']) {
    const f = golden.get(id)!
    assert.equal(f.oracle, 'field_scope_rls')
    assert.equal(replayFixture(f, kernel).confirmed, true, `${id}: promoted K2a TP must confirm`)
  }
})
