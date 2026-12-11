/**
 * BH50 (kernel lane): a state-transition ablation control proves the toHop depends on the fromHop only when it is the
 * same operation (method, non-auth query, decoded operation) as the toHop under the toHop's own principal. A denied
 * write on the same route family, or an anonymous 401 against an authenticated toHop, proves no such dependency.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { CausalEdgeBinding, HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import {
  verifyStateTransitionWitness,
  type StateTransitionWitnessParams,
} from '../src/server/kernel/invariants/state-witness.ts'

type E = HostTranscriptEntry
const ORIGIN = 'https://api.example.test'
function ex(
  id: string,
  arm: 'probe' | 'control',
  method: string,
  status: number,
  path: string,
  ts: number,
  actor: string | null = 'member_a',
): E {
  return {
    exchangeId: id,
    seq: ts,
    origin: ORIGIN,
    timestampMs: ts,
    cleanSession: true,
    entityId: 'prj_1',
    actorPersona: actor,
    step: {
      id,
      arm,
      method,
      status,
      route: path,
      pathAndQuery: path,
      actor: {
        handle: actor,
        role: null,
        tenant: null,
        auth: actor ? 'bearer' : 'unknown',
        sameSite: null,
      },
      json: status < 300 ? { id: 'prj_1' } : { error: 'denied' },
      body: status < 300 ? '{"id":"prj_1"}' : '{"error":"denied"}',
      requestHeaders: actor ? { authorization: `Bearer t-${actor}` } : {},
      responseHeaders: { 'content-type': 'application/json' },
    },
  } as E
}
const STB: Extract<CausalEdgeBinding, { kind: 'state_transition_binding' }> = {
  kind: 'state_transition_binding',
  fromHopId: 'h1',
  toHopId: 'h2',
  entityId: 'prj_1',
  ablationExchangeIds: ['abl'],
}
const params = (entries: E[]): StateTransitionWitnessParams => ({
  edge: STB,
  fromHop: { hopId: 'h1', exchangeIds: ['mut'] },
  toHop: { hopId: 'h2', exchangeIds: ['use'] },
  termHopId: 'h2',
  entriesById: new Map(entries.map(e => [e.exchangeId, e])),
  dagDerivedCaps: new Set(),
  actorOf: e => e.actorPersona ?? e.step.actor.handle ?? null,
  probeTenantOf: () => 'org_a',
  resolveCapActor: () => null,
  isLoginCap: () => false,
  sameCredIdentity: (a, b) => (a.actorPersona ?? null) === (b.actorPersona ?? null),
  sameAccount: () => false,
  normRouteFam: p => (p ?? '').split('?')[0]!.replace(/\/prj_\d+/g, '/:id'),
})
const mut = ex('mut', 'probe', 'POST', 200, '/api/v1/projects/prj_1/invites/accept', 1_000)
const use = ex('use', 'probe', 'GET', 200, '/api/v1/projects/prj_1', 2_000)

test('@kernel BH50 a denied DELETE is no ablation for a GET toHop (operation unbound)', () => {
  const abl = ex('abl', 'control', 'DELETE', 403, '/api/v1/projects/prj_1', 500)
  assert.equal(verifyStateTransitionWitness(params([abl, mut, use])).ok, false)
})

test('@kernel BH50 a query-shifted denial is no ablation for the toHop', () => {
  const abl = ex('abl', 'control', 'GET', 403, '/api/v1/projects/prj_1?view=admin', 500)
  assert.equal(verifyStateTransitionWitness(params([abl, mut, use])).ok, false)
})

test('@kernel BH50 an anonymous 401 is no principal-bound ablation for an authenticated toHop', () => {
  const abl = ex('abl', 'control', 'GET', 401, '/api/v1/projects/prj_1', 500, null)
  assert.equal(verifyStateTransitionWitness(params([abl, mut, use])).ok, false)
})

test('@kernel BH50 clean twin: a same-credential denied GET of the toHop verifies', () => {
  const abl = ex('abl', 'control', 'GET', 403, '/api/v1/projects/prj_1', 500)
  const r = verifyStateTransitionWitness(params([abl, mut, use]))
  assert.equal(r.ok, true, r.ok ? '' : r.reason)
})
