/**
 * A probe whose method or status says it changed nothing (a `GET`, or a write answered `404` / `500`) and after which
 * another principal's object is gone (rung 1, `<5s`, unmocked, SYNTHETIC app-a rounds):
 *   READBACK   the owner's own read of the object turns from `200` to `404`;
 *   DB ROW     the capsule's own four-read bracket shows the owner's row deleted.
 * Each clean twin differs from its accepting round by one recorded fact, and none is ever `served_only`.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { RowOwnerCustody } from '../src/server/host-db-snapshot-log.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import {
  thinWireEffectOf,
  wireEffectOf,
  type SealedEffectSource,
} from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import {
  inlineKernelInputSnapshot,
  readKernelInputSnapshot,
  type KernelInputSnapshotV1,
  type KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { captureCausalProofSnapshot } from '../src/server/verify/replay/kis-extended-capsules.ts'
import { KIS_INLINE_ONLY } from '../src/server/verify/replay/kis-v3-store-codec.ts'
import { exportSnapshotOf } from './fixtures/c111-open-by-design/timestamped-export-twin.ts'
import {
  ACTOR,
  bracketScenario,
  owned,
  OWNER,
  PK,
  recordCells,
  wire,
  type BracketScenario,
} from './helpers/dj-dbop-bracket.ts'
import { WIRE_ONLY } from './helpers/review-offer.ts'

type Over = Partial<KisFact>
const fact = (
  exchangeId: string,
  seq: number,
  who: 'owner' | 'bob',
  method: string,
  path: string,
  over: Over = {},
): KisFact => ({
  ...{ exchangeId, seq, sentOrder: seq * 10, doneOrder: seq * 10 + 1 },
  ...{ origin: 'http://app-a.test', method, path, status: 200 },
  ...{ requestHeaders: { 'content-length': '0' } },
  responseHeaders: { 'content-type': 'application/json' },
  ...{ actorPersona: who, actorTenant: `tenant-${who}`, actorRole: 'member', isAnonymous: false },
  ...over,
})
const json = (body: unknown): Over => ({ responseBody: JSON.stringify(body), responseJson: body })
const answered = (status: number): Over => ({
  status,
  ...json(status < 300 ? { ok: true } : { error: 'missing' }),
})

const kindOf = (s: KernelInputSnapshotV1, effects: SealedEffectSource = WIRE_ONLY): string => {
  const settled = thinWireEffectOf(s, effects)
  if (settled.kind === 'refused') return settled.reason
  if (settled.kind === 'source_only') return settled.witness.kind
  const { effect } = settled
  return effect.kind === 'state_delta' ? `${effect.plane}:${effect.changed.join(',')}` : effect.kind
}
const NOOP: SealedEffectSource = {
  runId: 'run',
  port: {
    kind: 'bound',
    effectForProbe: (_runId, probeExchangeId) => ({
      ...{ kind: 'db_row_noop', probeExchangeId, plane: 'db_row', custody: 'bracketed_clean' },
      ...{ captureIntegrity: 'complete', attestationSha256: 'd'.repeat(64) },
    }),
  },
}

describe("the owner's own read of the object turns from 200 to 404", () => {
  const ID = '3f6c2a1e-8b4d-4c7a-9e2f-1a5b7c9d0e3f'
  const RECORD = `/api/records/${ID}`
  const ITEM = `/api/items/${ID}`
  const before = (over: Over = json({ title: 'plan' })) =>
    fact('before', 2, 'owner', 'GET', RECORD, over)
  const after = (over: Over = answered(404)) => fact('after', 9, 'owner', 'GET', RECORD, over)
  const probe = (status = 404, method = 'GET', path = ITEM) =>
    fact('probe', 5, 'bob', method, path, answered(status))
  const settle = (facts: readonly KisFact[], effects?: SealedEffectSource) =>
    kindOf(exportSnapshotOf(facts, 'probe'), effects)
  const DELETED = 'http_readback:title'
  const REFUSED = 'probe_not_served'

  test('TP: a GET answered 404, 500 or 200, and a delete answered 404 or 500', () => {
    for (const status of [404, 500, 200])
      assert.equal(settle([before(), probe(status), after()]), DELETED, `GET ${status}`)
    for (const status of [404, 500])
      assert.equal(settle([before(), probe(status, 'DELETE', RECORD), after()]), DELETED)
    assert.equal(settle([before(), probe(404, 'GET', `${RECORD}/remove`), after()]), DELETED)
  })
  test('TP: beside a denied control of the same request, and an unrelated read', () => {
    const denied = fact('peer', 3, 'owner', 'GET', ITEM, answered(403))
    const list = fact('list', 4, 'owner', 'GET', '/api/news', json({ items: [] }))
    assert.equal(settle([before(), denied, list, probe(), after()]), DELETED)
  })
  test('CLEAN: a scoped probe that left the record served is refused, never served_only', () => {
    for (const method of ['GET', 'DELETE'])
      for (const status of [403, 404, 500]) {
        const p = probe(status, method)
        const facts = [before(), p, after(json({ title: 'plan' }))]
        assert.equal(settle(facts), REFUSED, `${method} ${status}`)
        assert.equal(wireEffectOf(exportSnapshotOf(facts, 'probe'), p), null)
      }
  })
  test('CLEAN: a record that only changed is no deletion', () => {
    assert.equal(settle([before(), probe(), after(json({ title: 'other' }))]), REFUSED)
  })

  const other = (method: string, path: string, status = 200) =>
    fact('other', 3, 'owner', method, path, answered(status))
  const refused: ReadonlyArray<readonly [string, readonly KisFact[]]> = [
    ['another write in the window', [before(), other('POST', '/api/jobs'), probe(), after()]],
    ['a failed delete of it', [before(), other('DELETE', RECORD, 500), probe(), after()]],
    ["the owner's own run of the probe", [before(), other('GET', ITEM), probe(), after()]],
    ['a record already gone', [before(answered(404)), probe(), after()]],
    [
      'a record served again',
      [
        before(),
        probe(),
        after(),
        { ...before(), exchangeId: 'again', seq: 11, sentOrder: 110, doneOrder: 111 },
      ],
    ],
    [
      'another object',
      [before(), probe(404, 'GET', '/api/items/5b8e1d4c-7a2f-4e6b-9c3d-2f7a1e5b8c4d'), after()],
    ],
    [
      'a small number that names another kind of record',
      [
        { ...before(), path: '/api/records/7' },
        probe(404, 'GET', '/api/items/7'),
        { ...after(), path: '/api/records/7' },
      ],
    ],
    [
      "the caller's own view",
      [before(), probe(), after()].map(f => ({ ...f, actorPersona: 'bob' })),
    ],
    [
      'a run on another fork',
      [before(), { ...probe(), stateUniverse: { kind: 'fork', forkId: 'g' } }, after()],
    ],
  ]
  for (const [name, facts] of refused)
    test(`CLEAN: ${name}`, () => assert.equal(settle(facts), REFUSED))

  test('a record its first reader may use up needs a second read that left it served', () => {
    const p = probe(404, 'GET', RECORD)
    assert.equal(settle([before(), p, after()]), REFUSED)
    const first = fact('first', 1, 'owner', 'GET', RECORD, json({ title: 'plan' }))
    assert.equal(settle([first, before(), p, after()]), DELETED)
  })
  test('CLEAN: a sensor that saw no row change still refutes it', () => {
    assert.equal(settle([before(), probe(200), after()], NOOP), 'db_sensor_confirmed_noop')
    assert.equal(settle([before(), probe(404), after()], NOOP), REFUSED)
  })
  test('CLEAN: a claim that is no access-control question keeps its refusal', () => {
    const s = exportSnapshotOf([before(), probe(), after()], 'probe')
    assert.equal(kindOf({ ...s, oracle: 'business_logic' }), REFUSED)
  })
})

describe("the capsule's own DB bracket shows the owner's row deleted", () => {
  const still = recordCells()
  const GONE = { s0: still, s1: still, s2: 'absent', s3: 'absent' } as const
  const PATH = `/api/items/${PK}/remove`
  function settle(status: number, o: BracketScenario = {}, method = 'GET'): string {
    const probe = wire(ACTOR, method, PATH, status)
    const { req } = bracketScenario({ mode: 'write', target: GONE, probe, ...o })
    const sealed = captureCausalProofSnapshot(req, createKernel().evaluateCausalProof(req))
    const text = JSON.stringify(inlineKernelInputSnapshot(sealed))
    const read = readKernelInputSnapshot(text, KIS_INLINE_ONLY)
    assert.ok(read.ok, JSON.stringify(read))
    return kindOf(read.snapshot)
  }
  const isDeletion = (kind: string): boolean => kind.startsWith('db_row:')

  test('TP: a GET answered 200, 404 or 500, and a delete answered 404', () => {
    for (const status of [200, 404, 500]) assert.ok(isDeletion(settle(status)), `GET ${status}`)
    assert.ok(isDeletion(settle(404, {}, 'DELETE')))
  })
  test('CLEAN: a row that stood still, or that only changed', () => {
    const same = { s0: still, s1: still, s2: still, s3: still }
    for (const status of [403, 404, 500])
      assert.equal(settle(status, { target: same }), 'probe_not_served')
    // The default bracket flips a flag of the row: what a safe read that counts its views does as well.
    assert.equal(settle(404, { target: {} }), 'probe_not_served')
  })
  test("CLEAN: the caller's own row, or one no principal is attested to hold", () => {
    const owners: readonly RowOwnerCustody[] = [owned(ACTOR), { kind: 'no_owner_fk' }]
    for (const owner of owners) assert.equal(settle(404, { owner }), 'probe_not_served')
    assert.ok(isDeletion(settle(404, { owner: owned(OWNER) })))
  })
  test('CLEAN: a row gone before the probe, or back after it', () => {
    assert.equal(settle(404, { target: { ...GONE, s1: 'absent' } }), 'probe_not_served')
    assert.equal(settle(404, { target: { ...GONE, s3: still } }), 'probe_not_served')
  })
})
