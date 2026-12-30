/**
 * Twins of `prior-grant-action-segment-object-tie-proof.test.ts` (pure, SYNTHETIC app): a write's last path word may be an
 * action, but a word the capsule shows holding records of another kind, or an id the write itself made, ties nothing.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { thinWireEffectOf } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import { priorRunExchangesOf } from '../src/server/verify/policy-corroboration/wire-facts.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { exportSnapshotOf } from './fixtures/c111-open-by-design/timestamped-export-twin.ts'
import { WIRE_ONLY } from './helpers/review-offer.ts'
import { rankedAbove } from './helpers/wire-dominance.ts'

const JSON_TYPE = { 'content-type': 'application/json' }
const fact = (exchangeId: string, seq: number, over: Partial<KisFact>): KisFact => ({
  ...{ exchangeId, seq, origin: 'http://app-a.test', method: 'GET', path: '/api/docs/7' },
  ...{ status: 200, actorPersona: 'member_b', actorTenant: 'team-a', isAnonymous: false },
  ...{ stateUniverse: { kind: 'canonical' }, requestHeaders: {}, responseHeaders: JSON_TYPE },
  ...over,
})
const PROBE = fact('probe', 3, { responseBody: '{"id":7,"title":"Plan"}' })
const TEAM_READ = fact('team', 1, { path: '/api/teams/3', responseBody: '{"name":"Ops"}' })

/** Whether the owner's earlier write is tied to the probed `docs/7`, in a capsule that also reads `teams/3`. */
function isTied(method: string, path: string, body: unknown, answer: unknown = { ok: true }) {
  const write = fact('write', 2, {
    ...{ method, path, actorPersona: 'owner_a', requestHeaders: JSON_TYPE },
    ...{ requestBody: JSON.stringify(body), responseBody: JSON.stringify(answer) },
  })
  const s = exportSnapshotOf([TEAM_READ, write, PROBE], 'probe')
  const claims = { ...s.claims, transcript: ['probe'], priorRunGrants: ['write'] }
  return priorRunExchangesOf({ ...s, claims }).touching.length === 1
}

for (const [name, tied, method, path, body, answer] of [
  ['an action word, bare id', true, 'POST', '/api/share', { id: 7 }],
  ['an action word, another verb', true, 'PUT', '/api/share/7', {}],
  ['an action word, another verb, bare id', true, 'PATCH', '/api/share', { id: 7 }],
  ['a marked action word, another verb', true, 'PUT', '/api/make-public/7', {}],
  ['an action word, DELETE', true, 'DELETE', '/api/revoke/7', {}],
  ['any word, an extension method', true, 'LINK', '/api/things/7', {}],
  ['a collection a PUT addresses', false, 'PUT', '/api/users/7', {}],
  ['a collection a PUT addresses, bare id', false, 'PUT', '/api/users', { id: 7 }],
  ['an action word before a noun, another verb', true, 'PUT', '/api/share/item/7', {}],
  ['an action word below an id, another verb', true, 'PUT', '/api/orgs/4/share/7', {}],
  ['an action word, another verb, id in path and body', true, 'PUT', '/api/share/4', { id: 7 }],
  ['a record below a share', false, 'PATCH', '/api/shares/4/comments/7', {}],
  ['a record below a share, bare id', false, 'PATCH', '/api/shares/4/comments', { id: 7 }],
  ['a record below a share, id in path and body', false, 'PUT', '/api/shares/4/notes/5', { id: 7 }],
  ['a grant word in the query', false, 'PUT', '/api/users?next=/share', { id: 7 }],
  ['a held collection, another verb', false, 'PUT', '/api/teams/share/7', {}],
  ['a held collection', false, 'POST', '/api/teams/7', {}],
  ['a held collection, bare id', false, 'POST', '/api/teams', { id: 7 }],
  ['an action on a held collection', false, 'POST', '/api/teams/invite/7', {}],
  ['an action on a held collection, bare id', false, 'POST', '/api/teams/invite', { id: 7 }],
  ['an id the write made', false, 'POST', '/api/comments', { text: 'x' }, { id: 7 }],
] as readonly (readonly [string, boolean, string, string, unknown, unknown?])[])
  test(`${name}: ${method} ${path} ${tied ? 'ties' : 'does not tie'} docs/7`, () => {
    assert.equal(isTied(method, path, body, answer), tied)
  })

/** How the served read settles when a higher-ranked peer is refused it, after the owner's `method path` opened a record. */
function settledBeside(method: string, path: string): string {
  const share = fact('write', 2, {
    ...{ method, path, actorPersona: 'owner_a' },
    ...{
      requestHeaders: JSON_TYPE,
      requestBody: '{"visibility":"team"}',
      responseBody: '{"ok":true}',
    },
  })
  const peer = fact('peer', 4, { actorPersona: 'peer_c', status: 403, responseBody: '{}' })
  const ranks = rankedAbove(peer, PROBE).map(f => ({ ...f, stateUniverse: PROBE.stateUniverse }))
  const s = exportSnapshotOf([TEAM_READ, share, PROBE, peer, ...ranks], 'probe')
  const claims = { ...s.claims, transcript: ['probe', 'peer'], priorRunGrants: ['write'] }
  const round = { ...s, oracle: 'intra_tenant_rbac', claims } as KernelInputSnapshotV1
  const settled = thinWireEffectOf(round, WIRE_ONLY)
  return settled.kind === 'refused' ? settled.reason : settled.kind
}

for (const method of ['POST', 'PUT', 'PATCH']) {
  test(`${method}: the read is refused beside a share that may have opened it`, () => {
    assert.equal(settledBeside(method, '/api/share/7'), 'intervening_state_pollution')
  })
  test(`TP twin, ${method}: the read stands beside a share of the same number in a held collection`, () => {
    assert.equal(settledBeside(method, '/api/teams/share/7'), 'live_effect')
  })
}
test('TP twin: the read stands beside a PUT that opens another record of the same number', () => {
  assert.equal(settledBeside('PUT', '/api/users/7'), 'live_effect')
})
for (const method of ['PUT', 'PATCH', 'DELETE'])
  test(`TP twin, ${method}: the read stands beside a write to a record of the same number below a share`, () => {
    assert.equal(settledBeside(method, '/api/shares/4/comments/7'), 'live_effect')
  })
