/**
 * Twins of `prior-grant-action-segment-object-tie-proof.test.ts` (pure, SYNTHETIC app): a POST's last path word may be an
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
  // PUT addresses a resource collection directly; only POST may name an action segment.
  ['a collection a PUT addresses', false, 'PUT', '/api/share/7', {}],
  ['a held collection', false, 'POST', '/api/teams/7', {}],
  ['a held collection, bare id', false, 'POST', '/api/teams', { id: 7 }],
  ['an action on a held collection', false, 'POST', '/api/teams/invite/7', {}],
  ['an action on a held collection, bare id', false, 'POST', '/api/teams/invite', { id: 7 }],
  ['an id the write made', false, 'POST', '/api/comments', { text: 'x' }, { id: 7 }],
] as readonly (readonly [string, boolean, string, string, unknown, unknown?])[])
  test(`${name}: ${method} ${path} ${tied ? 'ties' : 'does not tie'} docs/7`, () => {
    assert.equal(isTied(method, path, body, answer), tied)
  })

test('TP twin: a read a higher-ranked peer is refused stands beside a share of the same number in a held collection', () => {
  const share = fact('write', 2, {
    ...{ method: 'POST', path: '/api/teams/share/7', actorPersona: 'owner_a' },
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
  assert.equal(thinWireEffectOf(round, WIRE_ONLY).kind, 'live_effect')
})
