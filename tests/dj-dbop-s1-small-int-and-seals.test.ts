/**
 * DJ-DB-OWNERSHIP-PLANE S1: small-integer keys (CE-3) and the signed snapshot seals, end to end through the production
 * sealer (`settleDbRowDiff`). A small key is addressed only through ONE decoded request-target slot and swapped for the
 * peer's key on that slot alone (never a substring `replaceAll`: `1` inside `/v1/` is no key); the snapshot digest
 * covers the grant frontier; the HMAC binds `phase` and `ownershipDigest` while a fact without them signs as before; an
 * unknown catalog value class fails closed instead of throwing; `actorReadsRow` matches a small key by whole token.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  computeDbSnapshotDigest,
  signHostDbRowSnapshotFact,
  verifyHostDbRowSnapshotFact,
  type DbRowValueClass,
} from '../src/server/host-db-snapshot-log.ts'
import {
  ACTOR,
  assertConfirmed,
  bracketScenario,
  CANARY,
  deniedReplay,
  ex,
  FRONTIER,
  KEY,
  PEER,
  peerOwnRun,
  readProbe,
  reasonOf,
  recordCells,
  settle,
  snap,
  wire,
  type BracketScenario,
  type Cells,
} from './helpers/dj-dbop-bracket.ts'

/** A small-integer widget row: `widgets.id = 1` (the owner's), the peer's `widgets.id = 7`. */
const widget = (path: string, extra: Partial<BracketScenario> = {}): BracketScenario => ({
  table: 'widgets',
  pk: '1',
  peerPk: '7',
  probe: readProbe('1', CANARY, path),
  ...extra,
})

describe('CE-3: a small-integer key binds through ONE decoded request-target slot', () => {
  test('paired TP: GET /v1/widgets/1 discloses the owner row; the peer read /v1/widgets/7 discharges', () => {
    assertConfirmed(widget('/v1/widgets/1'))
  })

  test('paired TP: an actor read of /v1/me never reaches row 1 (whole-token actorReadsRow)', () => {
    assertConfirmed(
      widget('/v1/widgets/1', { prior: [wire(ACTOR, 'GET', '/v1/me', 200, { team: 'alpha' })] }),
    )
  })

  test('clean twin: the actor already reached row 1 elsewhere on the run (a listing)', () => {
    // A byte-exact replay of the probe is the judged claim itself (exempt); a listing naming row 1 is a prior reach.
    const prior = [wire(ACTOR, 'GET', '/v1/widgets?ids=1', 200, { items: [{ id: 1 }] })]
    const r = settle(widget('/v1/widgets/1', { prior }))
    assert.equal(reasonOf(r), 'causal_prior_grant_unproven:actor_reads_row')
  })

  test('clean twin: the key rides two slots, a non-terminal segment, or a second whole token', () => {
    const code = 'db_row_diff_small_int_slot_unbound'
    assert.equal(reasonOf(settle(widget('/v1/orgs/1/widgets/1'))), code)
    assert.equal(reasonOf(settle(widget('/v1/widgets/1/preview'))), code)
    assert.equal(reasonOf(settle(widget('/v1/widgets/1?page=1'))), code)
  })

  test('clean twin: a site-wide widget the peer is served (no denial on the exact request)', () => {
    const timeline: BracketScenario['timeline'] = probe => [
      snap('sPre'),
      ex('anon', deniedReplay(null, probe, 401)),
      ex('outsider', wire(PEER, 'GET', probe.pathAndQuery!, 200, { id: 1 })),
      ex('probe', probe),
      snap('sPost'),
    ]
    assert.equal(
      reasonOf(settle(widget('/v1/widgets/1', { timeline }))),
      'db_row_diff_control_not_denied',
    )
  })

  test('clean twin: the replaceAll trap, a peer run of /v7/widgets/7 is another route', () => {
    const trap = (probe: Parameters<typeof peerOwnRun>[0]) =>
      wire(PEER, 'GET', probe.pathAndQuery!.replaceAll('1', '7'), 200, { id: 7 })
    assert.equal(
      reasonOf(settle(widget('/v1/widgets/1', { peerOwn: trap }))),
      'db_row_diff_control_not_denied',
    )
  })

  test('a small-integer write never credits a boolean flip without a mutation canary (G1)', () => {
    const probe = wire(ACTOR, 'PATCH', '/v1/widgets/1', 200, undefined, { exported: true })
    const r = settle({ mode: 'write', table: 'widgets', pk: '1', peerPk: '7', probe })
    assert.equal(reasonOf(r), 'db_row_diff_unattributed_change')
  })
})

describe('signed snapshot seals', () => {
  const rows = bracketScenario().snaps.get('sPre')!.capture
  assert.ok(rows.kind === 'complete')

  test('a frontier-free digest is the rows-only digest; a frontier rides the digest', () => {
    assert.equal(computeDbSnapshotDigest(rows.rows), computeDbSnapshotDigest(rows.rows, undefined))
    assert.notEqual(
      computeDbSnapshotDigest(rows.rows),
      computeDbSnapshotDigest(rows.rows, FRONTIER),
    )
    assert.notEqual(computeDbSnapshotDigest(rows.rows, []), computeDbSnapshotDigest(rows.rows))
  })

  test('a frontier edited after the digest was taken fails closed', () => {
    const forged = (_tag: string, f: ReturnType<typeof signHostDbRowSnapshotFact>) =>
      f.capture.kind !== 'complete'
        ? f
        : signHostDbRowSnapshotFact(
            { ...f, capture: { ...f.capture, links: FRONTIER.slice(1) } },
            KEY,
          )
    assert.equal(
      reasonOf(settle({ frontier: FRONTIER, patch: forged })),
      'db_row_diff_snapshot_digest_mismatch',
    )
  })

  test('the HMAC binds phase and ownershipDigest; a fact without them signs as before', () => {
    const base = bracketScenario({ ownershipDigest: { sPre: null } }).snaps.get('sPre')!
    const signed = signHostDbRowSnapshotFact(
      { ...base, phase: 'sPre', ownershipDigest: 'od-1' },
      KEY,
    )
    assert.equal(verifyHostDbRowSnapshotFact(signed, KEY), true)
    assert.equal(verifyHostDbRowSnapshotFact({ ...signed, phase: 'sPost' }, KEY), false)
    assert.equal(verifyHostDbRowSnapshotFact({ ...signed, ownershipDigest: 'od-2' }, KEY), false)
    const { phase: _p, ownershipDigest: _o, ...stripped } = signed
    assert.equal(
      verifyHostDbRowSnapshotFact({ ...stripped, hostSignature: signed.hostSignature }, KEY),
      false,
    )
    const plain = signHostDbRowSnapshotFact(base, KEY)
    assert.equal(plain.hostSignature, base.hostSignature)
    assert.equal('phase' in plain || 'ownershipDigest' in plain, false)
  })

  test('an unknown catalog value class fails closed instead of throwing', () => {
    const level = (v: string): Cells => ({
      ...recordCells(),
      level: ['interval' as DbRowValueClass, v],
    })
    const probe = wire(
      ACTOR,
      'PATCH',
      '/api/records/3f6c2a1e-8b4d-4c7a-9e2f-1a5b7c9d0e3f',
      200,
      undefined,
      { level: '2' },
    )
    const target = { s0: level('1'), s1: level('1'), s2: level('2'), s3: level('2') }
    assert.equal(
      reasonOf(settle({ mode: 'write', probe, target })),
      'db_row_diff_no_creditable_change',
    )
  })
})
