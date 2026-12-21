// @kernel
/**
 * c60 FP pins (QA 791906465 proofs 3 + 4, prosecutor P1) for the DB row-diff stage's run-level vetoes
 * (`kernel/causal/db-row-diff-run-vetoes.ts`):
 *  - proof 4 (unattested tenant): `victimWrote` / `actorPriorWrite` match an arm to the row's owner or the actor by
 *    principal OR tenant. A credentialed earlier-round arm with no sealed tenant (a co-tenant member's share or
 *    self-enroll) fails closed instead of reading as "not the owner / not the actor"; the host now seals each prior-run
 *    arm's attested tenant (`prove-db-row-bracket.ts`).
 *  - proof 3 (mixed host-order axis): a prior-run arm's stamp is on another counter than the probe's round, so it never
 *    orders the arm after the probe (an earlier round's join stamped high on the run-wide axis still vetoes).
 *  - P1 (calibration key planes): a calibration whose request carries the judged row's key only as a JSON member key
 *    (`{children: {<pk>: ...}}`) is no sound own-row calibration, so it never exempts itself from `actorPriorWrite`.
 * Each clean twin differs from its vetoing / confirming sibling in exactly the defect; paired TPs keep confirming.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  computeDbSnapshotDigest,
  signHostDbRowSnapshotFact,
  type DbRowObservation,
  type DbRowValueClass,
  type HostDbRowSnapshotFact,
} from '../src/server/host-db-snapshot-log.ts'
import type { CrossTenantDeltaRequest } from '../src/server/kernel/causal/adapters/authz-causal-bridge.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import {
  hostPlantedRowCustodyOf,
  liveOwnershipProofOf,
} from '../src/server/kernel/support/tenancy-grant-provenance.ts'

/** The live host's SHA-256 ownership-plane pin (64 lowercase hex) every bracket read names. */
const OWNERSHIP_DIGEST = '5e1f0a9c'.repeat(8)
const KEY = 'djdbdiff-tenantless-prior-test-host-signing-key'
const ORIGIN = 'https://app.example.test'
const PK = '3f6c2a1e-8b4d-4c7a-9e2f-1a5b7c9d0e3f'
const TARGET = `/api/records/${PK}`
type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq' | 'sentOrder' | 'doneOrder'>

interface Who {
  readonly persona: string
  readonly tenant: string
}
const OWNER: Who = { persona: 'owner', tenant: 'tenant-b' }
/** A second principal in the owner's tenant (a co-member who may share the owner's row). */
const OWNER_COTENANT: Who = { persona: 'owner-2', tenant: 'tenant-b' }
const ACTOR: Who = { persona: 'attacker', tenant: 'tenant-a' }
/** A second principal in the actor's tenant (a co-member whose join may enroll the actor's tenant). */
const ACTOR_COTENANT: Who = { persona: 'attacker-2', tenant: 'tenant-a' }
const PEER: Who = { persona: 'peer', tenant: 'tenant-c' }

function wire(who: Who | null, method: string, path: string, status: number, body?: unknown): Raw {
  const json = { 'content-type': 'application/json' }
  return {
    method,
    pathAndQuery: path,
    ...(who === null ? {} : { actorPersona: who.persona, tenant: who.tenant, role: 'member' }),
    requestHeaders: {
      accept: 'application/json',
      origin: ORIGIN,
      ...(who === null ? {} : { cookie: `sid=${who.persona}` }),
      ...(body === undefined ? {} : json),
    },
    ...(body === undefined ? {} : { requestBody: JSON.stringify(body) }),
    status,
    responseHeaders: json,
    responseBody: JSON.stringify(status < 300 ? { ok: true } : { error: 'denied' }),
  }
}
/** The production prior-run projection's shape: the persona rides, the tenant does not. */
function tenantless(raw: Raw): Raw {
  const { tenant: _tenant, ...rest } = raw
  return rest
}

type Cells = Readonly<Record<string, readonly [DbRowValueClass, string]>>
const BASE: Cells = { exported: ['boolean', 'false'], office_id: ['unsigned_int', '2'] }
const FLIPPED: Cells = { ...BASE, exported: ['boolean', 'true'] }
const targetRow = (cells: Cells, pk = PK, who: Who = OWNER): DbRowObservation => ({
  table: 'records',
  pk,
  presence: 'present',
  owner: { kind: 'owned', principal: who.persona, tenant: who.tenant },
  cells: Object.entries(cells).map(([column, [valueClass, v]]) => ({
    column,
    valueClass,
    value: { kind: 'text', spelling: v },
  })),
})
function snapshot(
  tag: string,
  cells: Cells,
  at: number,
  pk = PK,
  who: Who = OWNER,
  len = 5,
  extra: readonly DbRowObservation[] = [],
): HostDbRowSnapshotFact {
  const rows = [targetRow(cells, pk, who), ...extra]
  return signHostDbRowSnapshotFact(
    {
      snapshotId: `snap-${tag}`,
      epochId: 'epoch-1',
      ownershipDigest: OWNERSHIP_DIGEST,
      span: { startOrder: at, endOrder: at + len },
      catalogDigest: 'catalog-1',
      tables: ['records'],
      capture: {
        kind: 'complete',
        rows,
        links: [],
        rowCount: rows.length,
        digest: computeDbSnapshotDigest(rows, []),
      },
    },
    KEY,
  )
}

const OWN_PK = '9d2e4b6a-1c3f-4a8e-b7d5-0e6f2a4c8b1d'
const OWN_TARGET = `/api/records/${OWN_PK}`
/**
 * DJ-DBDIFF S7 / S8: the third-tenant peer's own row (in every bracket snapshot) and its served run of the probe's exact
 * request on it after `s3`: the capability witness the stage's `canonical_op_denied` control requires.
 */
const PEER_PK = '5b8e1d4c-7a2f-4e6b-9c3d-2f7a1e5b8c4d'
const PEER_ROW = [targetRow(BASE, PEER_PK, PEER)]
/** Every host read covers one planted-key list: the judged row, the peer's row and (calibrated) the actor's row. */
const bracketSnap = (tag: string, cells: Cells, at: number, calibrated: boolean) =>
  snapshot(tag, cells, at, PK, OWNER, 5, [
    ...PEER_ROW,
    ...(calibrated ? [targetRow(FLIPPED, OWN_PK, ACTOR)] : []),
  ])

interface Shape {
  /** Earlier-round exchanges (the run-wide prior run). */
  readonly prior?: readonly Raw[]
  /** Each prior arm's host stamps (default: low run-axis ticks). */
  readonly priorAt?: (i: number) => readonly [number, number]
  /** principal_a's own-row calibration exchange, read before / after on the round's counter ahead of `s0`. */
  readonly calibrate?: Raw
}

/**
 * s0, anon + third-tenant peer denied replays, s1, the actor's served PATCH, s2 / s3 flipped, the peer's served own-row
 * run; `prior` = earlier rounds.
 */
function request(o: Shape): CrossTenantDeltaRequest {
  const prior = o.prior ?? []
  const body = { exported: true }
  const round: [string, Raw, number][] = [
    ...(o.calibrate === undefined ? [] : [['calibrate', o.calibrate, 4] as [string, Raw, number]]),
    ['anon', wire(null, 'PATCH', TARGET, 401, body), 20],
    ['outsider', wire(PEER, 'PATCH', TARGET, 403, body), 30],
    ['probe', wire(ACTOR, 'PATCH', TARGET, 200, body), 50],
    ['peerOwn', wire(PEER, 'PATCH', `/api/records/${PEER_PK}`, 200, body), 80],
  ]
  const ledger: RawFactExchangeInput[] = round.map(([id, raw, at], i) => ({
    origin: ORIGIN,
    ...raw,
    exchangeId: id,
    seq: prior.length + i + 1,
    sentOrder: at,
    doneOrder: at + 1,
  }))
  const priorRunExchanges = prior.map((r, i) => {
    const [sentOrder, doneOrder] = o.priorAt?.(i) ?? [i * 2 + 1, i * 2 + 2]
    return { origin: ORIGIN, ...r, exchangeId: `prior-${i + 1}`, seq: i + 1, sentOrder, doneOrder }
  })
  const own = (cells: Cells, at: number) =>
    snapshot(`cal-${at}`, cells, at, OWN_PK, ACTOR, 1, [targetRow(BASE, PK, OWNER), ...PEER_ROW])
  const cal = o.calibrate !== undefined
  return {
    family: 'tenancy_canary',
    ledger,
    probe: 'probe',
    outsider: { exchangeId: 'outsider', tenancy: 'cross_tenant' },
    anon: 'anon',
    victimTenancy: 'cross_tenant',
    anchor: { kind: 'owner_readback' },
    runWide: { priorRunExchanges, freshTenant: { kind: 'unattested' } },
    canaryCustody: { kind: 'standalone' },
    create: 'probe',
    entityPath: [],
    fieldPath: [],
    hostMints: [],
    rounds: [],
    otherWrites: [],
    dbRowDiff: {
      kind: 'db_row_diff',
      targetTable: 'records',
      targetPk: PK,
      s0PreControl: bracketSnap('s0', BASE, 10, cal),
      s1PreProbe: bracketSnap('s1', BASE, 40, cal),
      s2PostProbe: bracketSnap('s2', FLIPPED, 60, cal),
      s3Persist: bracketSnap('s3', FLIPPED, 70, cal),
      controlsInPreWindow: ['anon', 'outsider'],
      probeExchangeId: 'probe',
      ...(o.calibrate === undefined
        ? {}
        : {
            calibration: {
              actorRowTable: 'records',
              actorRowPk: OWN_PK,
              preSnapshot: own(BASE, 1),
              postSnapshot: own(FLIPPED, 6),
              actorExchangeId: 'calibrate',
            },
          }),
      originQuiesce: {
        kind: 'broker_origin_quiesced',
        uncertainEpoch: false,
        foreignMutationsInWindow: 0,
        ownMutatingExchanges: 3,
        epochDelta: 3,
        windowStartOrder: 0,
        windowEndOrder: 100,
      },
      grantPremise: hostPlantedRowCustodyOf({
        table: 'records',
        pk: PK,
        epochId: 'epoch-1',
        ownerFkWalk: 'owned',
        proof: liveOwnershipProofOf([[{ table: 'offices', pk: '2' }]]),
        foreignParent: false,
      }),
    },
  }
}
const settleShape = (o: Shape) => createKernel().evaluateCausalProof(request(o))
const settle = (prior: readonly Raw[]) => settleShape({ prior })
function reasonOf(r: ReturnType<typeof settle>): string {
  assert.equal(r.ok, false)
  if (r.ok) throw new Error('unreachable')
  assert.ok('reason' in r.unsat, 'a db row-diff reject is a primitive miss')
  return r.unsat.reason
}

const SHARE = wire(OWNER_COTENANT, 'POST', `${TARGET}/shares`, 201, { with: 'attacker' })
const JOIN = wire(ACTOR_COTENANT, 'POST', '/api/relations/join', 200, { kind: 'member' })

describe('c60 proof 4: a tenantless earlier-round co-tenant write must fail closed in the DB row-diff vetoes', () => {
  test('paired TP: no earlier-round write confirms the cross-tenant flip', () => {
    assert.equal(settle([]).confirmed, true)
  })

  test('attested sibling: an owner-tenant co-member share carrying its tenant vetoes', () => {
    const r = settle([SHARE])
    assert.equal(r.confirmed, false)
    assert.equal(reasonOf(r), 'db_row_diff_victim_wire_write')
  })

  test('clean twin: the same owner-tenant share with no sealed tenant (production prior-run shape) never confirms', () => {
    const r = settle([tenantless(SHARE)])
    assert.equal(
      r.confirmed,
      false,
      'an unattested-tenant share by an owner co-member credits the flip',
    )
  })

  test('attested sibling: an actor-tenant co-member self-enroll carrying its tenant vetoes', () => {
    const r = settle([JOIN])
    assert.equal(r.confirmed, false)
    assert.equal(reasonOf(r), 'db_row_diff_actor_prior_write')
  })

  test('clean twin: the same actor-tenant self-enroll with no sealed tenant never confirms', () => {
    const r = settle([tenantless(JOIN)])
    assert.equal(
      r.confirmed,
      false,
      'an unattested-tenant self-enroll by an actor co-member credits the flip',
    )
  })
})

describe('c60 proof 3: a prior-run arm never orders after the probe on the round counter', () => {
  /** The run-wide axis stamps an earlier round far above the round's own ticks (the bracket's counter). */
  const highRunAxis = (i: number) => [1000 + i * 2, 1001 + i * 2] as const

  test('clean twin: an earlier-round actor-tenant join stamped high on the run-wide axis vetoes', () => {
    const r = settleShape({ prior: [JOIN], priorAt: highRunAxis })
    assert.equal(r.confirmed, false)
    assert.equal(reasonOf(r), 'db_row_diff_actor_prior_write')
  })

  test('clean twin: the actor principal’s own earlier-round self-enroll stamped high vetoes', () => {
    const own = wire(ACTOR, 'POST', '/api/relations/join', 200, { kind: 'member' })
    const r = settleShape({ prior: [own], priorAt: highRunAxis })
    assert.equal(r.confirmed, false)
    assert.equal(reasonOf(r), 'db_row_diff_actor_prior_write')
  })

  test('paired TP: a refused earlier-round join stamped high never vetoes', () => {
    const refused = wire(ACTOR_COTENANT, 'POST', '/api/relations/join', 403, { kind: 'member' })
    assert.equal(settleShape({ prior: [refused], priorAt: highRunAxis }).confirmed, true)
  })
})

// DJ-DBDIFF S9 intentionally retired the unproduced `calibration` bracket surface (zero host producer): any
// calibration-bearing bracket now fails closed with `db_row_diff_calibration_unsound`.
describe('c60 P1: a retired calibration bracket fails closed (DJ-DBDIFF S9)', () => {
  test('a sound-looking own-row calibration of the probe command fails closed', () => {
    const calibrate = wire(ACTOR, 'PATCH', OWN_TARGET, 200, { exported: true })
    const r = settleShape({ calibrate })
    assert.equal(r.confirmed, false)
    assert.equal(reasonOf(r), 'db_row_diff_calibration_unsound')
  })

  test('a calibration keyed by the judged row (a JSON member key) fails closed', () => {
    const calibrate = wire(ACTOR, 'PATCH', OWN_TARGET, 200, {
      exported: true,
      children: { [PK]: { exported: true } },
    })
    const r = settleShape({ calibrate })
    assert.equal(r.confirmed, false)
    assert.equal(reasonOf(r), 'db_row_diff_calibration_unsound')
  })
})
