/**
 * Proof (rung 1, `<1s`, pure, SYNTHETIC app): a run-wide share that names the probed record by a small id stays tied to the
 * probe when the last literal word of its route is an action (`POST /api/docs/share {id: 7}`), not a collection. The owner
 * opened record 7 to the team earlier in the run, so the member's later `GET /api/docs/7` was served under that share: the
 * read is polluted, the reviewer's brief must list the share, and a recorded-reads capsule must carry it.
 * The clean twins share another record, or hold the same number under an unrelated name, and must pollute nothing.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { recordedReadsCapsuleOf } from '../src/server/verify/leads/run-wire-rows.ts'
import {
  isGrantOnWire,
  NO_RUN_AUTHORITY,
  SEALED_GRANT_BEFORE_PROBE,
  statePollutionOf,
} from '../src/server/verify/policy-corroboration/state-pollution.ts'
import { thinWireEffectOf } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import { priorRunExchangesOf } from '../src/server/verify/policy-corroboration/wire-facts.ts'
import {
  sanitizeKernelInputSnapshot,
  type KernelInputSnapshotV1,
  type KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { exportSnapshotOf } from './fixtures/c111-open-by-design/timestamped-export-twin.ts'
import { WIRE_ONLY } from './helpers/review-offer.ts'
import { wireSummariesOf } from './helpers/run-wire-summaries.ts'
import { rankedAbove } from './helpers/wire-dominance.ts'

const ORIGIN = 'http://app-a.test'
const JSON_TYPE = { 'content-type': 'application/json' }

const fact = (exchangeId: string, seq: number, over: Partial<KisFact>): KisFact => ({
  ...{ exchangeId, seq, origin: ORIGIN, method: 'GET', path: '/api/docs/7', status: 200 },
  ...{ actorPersona: 'member_b', actorTenant: 'team-a', isAnonymous: false },
  ...{ stateUniverse: { kind: 'canonical' }, requestHeaders: {}, responseHeaders: JSON_TYPE },
  ...over,
})
const PROBE = fact('probe', 2, { responseBody: '{"id":7,"title":"Plan"}' })
/** Owner A's write, whose answer names nothing. */
const ownerPost = (path: string, body: unknown): KisFact =>
  fact('share', 1, {
    ...{ method: 'POST', path, actorPersona: 'owner_a', responseBody: '{"ok":true}' },
    ...{ requestHeaders: JSON_TYPE, requestBody: JSON.stringify(body) },
  })

/** A sealed round of the probe alone, with `share` as its run-wide sibling. */
function sealedBeside(share: KisFact): KernelInputSnapshotV1 {
  const s = exportSnapshotOf([share, PROBE], 'probe')
  const claims = { ...s.claims, transcript: ['probe'], priorRunGrants: ['share'] }
  return sanitizeKernelInputSnapshot({ ...s, claims })
}
/** The same two exchanges, read off the run's own record. */
function recordedBeside(share: KisFact): KernelInputSnapshotV1 {
  const facts = [share, PROBE]
  const rows = wireSummariesOf(
    facts.map(f => ({
      ...{ id: f.exchangeId, origin: ORIGIN, method: f.method, pathAndQuery: f.path },
      ...{ personaHandle: f.actorPersona, status: f.status, forkId: 'canonical' },
    })),
  )
  return recordedReadsCapsuleOf(id => facts.find(f => f.exchangeId === id) ?? null, rows, [PROBE])
}
const readingsOf = (share: KisFact) => ({
  sealed: statePollutionOf(sealedBeside(share), NO_RUN_AUTHORITY)?.code ?? null,
  shown: priorRunExchangesOf(sealedBeside(share)).touching.map(f => f.exchangeId),
  recorded: recordedBeside(share).claims.priorRunGrants ?? [],
})
const TIED = { sealed: SEALED_GRANT_BEFORE_PROBE, shown: ['share'], recorded: ['share'] }
const UNTIED = { sealed: null, shown: [], recorded: [] }
const TEAM = { visibility: 'team' }

describe('an earlier share names the probed record under an action word', () => {
  for (const [name, share] of [
    ['control: under its own collection', ownerPost('/api/docs/7/share', TEAM)],
    ['control: by a named id key', ownerPost('/api/docs/share', { docId: 7, ...TEAM })],
    ['a bare id in the body', ownerPost('/api/docs/share', { id: 7, ...TEAM })],
    ['an id after the action word', ownerPost('/api/docs/share/7', TEAM)],
    ['an id after an action word with no collection', ownerPost('/api/share/7', TEAM)],
  ] as const)
    test(`${name}: ${share.path} ${share.requestBody}`, () => {
      assert.ok(isGrantOnWire(share), 'the kernel reads the write as a grant')
      assert.deepEqual(readingsOf(share), TIED)
    })
})

describe('clean twin: a share of something else pollutes nothing', () => {
  for (const [name, share] of [
    ['another record, bare id', ownerPost('/api/docs/share', { id: 8, ...TEAM })],
    ['another record, path id', ownerPost('/api/docs/share/8', TEAM)],
    ['the same number as a priority', ownerPost('/api/docs/share', { id: 8, priority: 7 })],
    ['the same number in another collection', ownerPost('/api/teams/7/share', TEAM)],
  ] as const)
    test(`${name}: ${share.path} ${share.requestBody}`, () => {
      assert.ok(isGrantOnWire(share), 'the kernel reads the write as a grant')
      assert.deepEqual(readingsOf(share), UNTIED)
    })
})

describe('the settled effect of a read a higher-ranked peer is refused', () => {
  /** The member is served record 7, a peer that outranks it is not; `share` came earlier in the run. */
  function settledBeside(share: KisFact): string {
    const peer = fact('peer', 3, { actorPersona: 'peer_c', status: 403, responseBody: '{}' })
    const ranks = rankedAbove(peer, PROBE).map(f => ({ ...f, stateUniverse: PROBE.stateUniverse }))
    const s = exportSnapshotOf([share, PROBE, peer, ...ranks], 'probe')
    const claims = { ...s.claims, transcript: ['probe', 'peer'], priorRunGrants: ['share'] }
    const round = { ...s, oracle: 'intra_tenant_rbac', claims } as KernelInputSnapshotV1
    const settled = thinWireEffectOf(round, WIRE_ONLY)
    return settled.kind === 'refused' ? settled.reason : settled.kind
  }

  test('clean twin: it stands beside a share of another record', () => {
    assert.equal(settledBeside(ownerPost('/api/docs/share', { id: 8, ...TEAM })), 'live_effect')
  })
  test('control: it is refused beside a share that names the record by an id key', () => {
    const share = ownerPost('/api/docs/share', { docId: 7, ...TEAM })
    assert.equal(settledBeside(share), 'intervening_state_pollution')
  })
  test('it is refused beside a share that names the record by a bare id', () => {
    const share = ownerPost('/api/docs/share', { id: 7, ...TEAM })
    assert.equal(settledBeside(share), 'intervening_state_pollution')
  })
})
