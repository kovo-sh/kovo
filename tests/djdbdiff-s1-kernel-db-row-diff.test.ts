/**
 * DJ-DBDIFF S1 (Wave-0 paired acceptance): the pure DB row-diff stage of a cross-tenant write, end to end through
 * `kernel.evaluateCausalProof` (the sealer routes a `CrossTenantDeltaRequest` carrying `dbRowDiff` to
 * `evaluateDbRowDiffStage`), plus the stage itself under the host signing key. Four vulnerable shapes credit at the stage
 * (key-aligned boolean, integer, FK link, delete; S9 retired the unproduced marker / calibration credits); every clean
 * twin rejects with its exact `db_row_diff_*`
 * reason. pmr-9e3a10416070: the kernel route keeps the cross-tenant request's fail-closed premises, so a stage credit
 * without the host's fresh-tenant attestation or its sealed planted-row custody of the judged row (CE-03 / DJ-DBDIFF
 * G3: a pre-run grant on the row), a credit the actor's own served read of the row vetoes, and a request naming no
 * canary custody (Gap 2A Blocker 2) never confirm. Every vulnerable shape confirms through the kernel route under the
 * host's planted-row custody.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  computeDbSnapshotDigest,
  signHostDbRowSnapshotFact,
  verifyHostDbRowSnapshotFact,
  type DbRowObservation,
  type DbRowValueClass,
  type HostDbRowSnapshotFact,
  type RowOwnerCustody,
} from '../src/server/host-db-snapshot-log.ts'
import {
  sealLedger,
  type CrossTenantDeltaRequest,
} from '../src/server/kernel/causal/adapters/authz-causal-bridge.ts'
import { evaluateDbRowDiffStage } from '../src/server/kernel/causal/db-row-diff-stage.ts'
import type {
  DbRowDiffBracket,
  DbRowDiffOriginQuiesce,
} from '../src/server/kernel/causal/db-row-diff-types.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import {
  hostPlantedRowCustodyOf,
  liveOwnershipProofOf,
} from '../src/server/kernel/support/tenancy-grant-provenance.ts'
import { DB_ROW_DIFF_REJECT_CODES } from '../src/server/verify/leads/reject-codes/db-row-diff.ts'
import { ORACLE_REJECT_CODE_REGISTRIES } from '../src/server/verify/leads/reject-codes/registry.ts'

/** The live host's SHA-256 ownership-plane pin (64 lowercase hex) every bracket read names. */
const OWNERSHIP_DIGEST = '5e1f0a9c'.repeat(8)
const KEY = 'djdbdiff-s1-test-host-signing-key'
const ORIGIN = 'https://app.example.test'
/** principal_b's row key: a high-entropy object id (a small serial key never addresses a row). */
const PK = '3f6c2a1e-8b4d-4c7a-9e2f-1a5b7c9d0e3f'
const TARGET = `/api/records/${PK}`
/** principal_a's own row (its calibration target) and its request target. */
const OWN_PK = '9d2e4b6a-1c3f-4a8e-b7d5-0e6f2a4c8b1d'
const OWN_TARGET = `/api/records/${OWN_PK}`
/** The third-tenant peer's own row of the judged table (its served own-row run of the probe's request, `peerOwn`). */
const PEER_PK = '5b8e1d4c-7a2f-4e6b-9c3d-2f7a1e5b8c4d'
const ASSIGNEE_0 = 'usr-3b9d7e1c5a'
const ASSIGNEE_1 = 'usr-8f2a6c4e0d'
type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq' | 'sentOrder' | 'doneOrder'>

interface Who {
  readonly persona: string
  readonly tenant: string
  /** The host-custodied role (default `member`). */
  readonly role?: string
}
const OWNER: Who = { persona: 'owner', tenant: 'tenant-b' }
const ACTOR: Who = { persona: 'attacker', tenant: 'tenant-a' }
const PEER: Who = { persona: 'peer', tenant: 'tenant-c' }

/** One recorded exchange (`who: null`: credential-free). */
function wire(who: Who | null, method: string, path: string, status: number, body?: unknown): Raw {
  const json = { 'content-type': 'application/json' }
  return {
    method,
    pathAndQuery: path,
    ...(who === null
      ? {}
      : { actorPersona: who.persona, tenant: who.tenant, role: who.role ?? 'member' }),
    requestHeaders: {
      accept: 'application/json',
      origin: ORIGIN,
      ...(who === null ? {} : { cookie: `sid=${who.persona}` }),
      ...(body === undefined ? {} : json),
    },
    ...(body === undefined ? {} : { requestBody: JSON.stringify(body) }),
    status,
    ...(status === 204
      ? { responseHeaders: {}, responseBody: '' }
      : {
          responseHeaders: json,
          responseBody: JSON.stringify(status < 300 ? { ok: true } : { error: 'denied' }),
        }),
  }
}

type Cells = Readonly<Record<string, readonly [DbRowValueClass, string | null]>>
const BASE: Cells = {
  exported: ['boolean', 'false'],
  status: ['enum', 'pending'],
  amount: ['signed_int', '100'],
  office_id: ['unsigned_int', '2'],
  assignee_id: ['uuid', ASSIGNEE_0],
  note: ['text', 'hello'],
  updated_at: ['temporal', '2026-01-01T00:00:00Z'],
}
const owned = (w: Who): RowOwnerCustody => ({
  kind: 'owned',
  principal: w.persona,
  tenant: w.tenant,
})
function row(
  table: string,
  pk: string,
  owner: RowOwnerCustody,
  cells: Cells | 'absent',
): DbRowObservation {
  if (cells === 'absent') return { table, pk, presence: 'absent', owner, cells: [] }
  return {
    table,
    pk,
    presence: 'present',
    owner,
    cells: Object.entries(cells).map(([column, [valueClass, v]]) => ({
      column,
      valueClass,
      value: v === null ? { kind: 'null' } : { kind: 'text', spelling: v },
    })),
  }
}

type Snap = 's0' | 's1' | 's2' | 's3' | 'calPre' | 'calPost'
type Entry =
  | { readonly kind: 'snap'; readonly tag: Snap }
  | { readonly kind: 'ex'; readonly tag: string; readonly raw: Raw }
const snap = (tag: Snap): Entry => ({ kind: 'snap', tag })
const ex = (tag: string, raw: Raw): Entry => ({ kind: 'ex', tag, raw })

interface Scenario {
  /** The probe the actor sends (default: PATCH the target with `{ exported: true }`). */
  readonly probe?: Raw
  /** The target row's cells per snapshot (default: BASE everywhere). */
  readonly target?: Partial<Record<'s0' | 's1' | 's2' | 's3', Cells | 'absent'>>
  readonly owner?: RowOwnerCustody
  /** The judged row's owner custody in `s2` / `s3` (default: `owner`): a write moving the row's custody. */
  readonly ownerAfter?: RowOwnerCustody
  /** Extra rows per snapshot (an audit insert, an owner sibling row). */
  readonly extra?: Partial<Record<Snap, readonly DbRowObservation[]>>
  /** The whole host timeline (default: s0, anon / outsider denied replays of the probe, s1, probe, s2, s3). */
  readonly timeline?: (probe: Raw) => readonly Entry[]
  readonly controls?: readonly string[]
  readonly calibration?: { readonly actorPk: string; readonly pre: Cells; readonly post: Cells }
  /** The judged row's key (default: the high-entropy `PK`). */
  readonly pk?: string
  readonly quiesce?: Partial<DbRowDiffOriginQuiesce>
  readonly patch?: (tag: Snap, fact: HostDbRowSnapshotFact) => HostDbRowSnapshotFact
  readonly prior?: readonly Raw[]
  /** The host's sealed planted-row custody of the judged row (default: unattested). */
  readonly planted?: boolean
  /**
   * The third-tenant peer's served own-row run of the probe after `s3` (`peerOwnRun`, default) appended to the
   * timeline, or `null` for none.
   */
  readonly peerOwn?: ((probe: Raw) => Raw) | null
  /** The peer's own row cells in every bracket snapshot (default: BASE). */
  readonly peerRow?: Cells
}

/** The host producer's fail-closed premise (no sealed planted row). */
const UNATTESTED = hostPlantedRowCustodyOf(null)
/** The host producer's row-bound sealed premise: `pk`'s owned planted row under one unshared owner FK parent. */
const plantedRow = (pk: string = PK, epochId = 'epoch-1', table = 'records') =>
  hostPlantedRowCustodyOf({
    table,
    pk,
    epochId,
    ownerFkWalk: 'owned',
    proof: liveOwnershipProofOf([[{ table: 'offices', pk: '2' }]]),
    foreignParent: false,
  })

const patchTarget = (status: number, body?: unknown): Raw =>
  wire(ACTOR, 'PATCH', TARGET, status, body)
/** A denied replay of the probe's own request by `who` (bodyless when the served probe answered bodyless). */
function deniedReplay(who: Who | null, probe: Raw, status: number): Raw {
  const body = typeof probe.requestBody === 'string' ? JSON.parse(probe.requestBody) : undefined
  assert.ok(typeof probe.pathAndQuery === 'string', 'a probe names its request target')
  const denial = wire(who, probe.method, probe.pathAndQuery, status, body)
  return probe.responseBody === '' ? { ...denial, responseHeaders: {}, responseBody: '' } : denial
}
/**
 * The peer's served own-row run of the probe's exact request: the judged row's key swapped for its own row's in the
 * request target and raw body, nothing else (`who`, default the third-tenant peer).
 */
function peerOwnRun(probe: Raw, who: Who = PEER, pk: string = PK): Raw {
  assert.ok(typeof probe.pathAndQuery === 'string', 'a probe names its request target')
  const swap = (t: string): string => t.replaceAll(pk, PEER_PK)
  const body =
    typeof probe.requestBody === 'string' ? JSON.parse(swap(probe.requestBody)) : undefined
  const bodyless = probe.responseBody === ''
  return wire(who, probe.method, swap(probe.pathAndQuery), bodyless ? 204 : 200, body)
}
const DEFAULT_TIMELINE = (probe: Raw): readonly Entry[] => [
  snap('s0'),
  ex('anon', deniedReplay(null, probe, 401)),
  ex('outsider', deniedReplay(PEER, probe, 403)),
  snap('s1'),
  ex('probe', probe),
  snap('s2'),
  snap('s3'),
]

/** Builds the host timeline on one counter, signs every snapshot and returns the cross-tenant request. */
function scenario(o: Scenario = {}): {
  readonly req: CrossTenantDeltaRequest
  readonly bracket: DbRowDiffBracket
} {
  const probe = o.probe ?? patchTarget(200, { exported: true })
  const owner = o.owner ?? owned(OWNER)
  const target = { s0: BASE, s1: BASE, s2: BASE, s3: BASE, ...o.target }
  // Every host read covers one planted-key list: the judged row, the peer's row and the actor's calibrated row.
  const rowsAt = (tag: Snap): DbRowObservation[] => {
    const cal = o.calibration
    const own = [
      row(
        'records',
        o.pk ?? PK,
        (tag === 's2' || tag === 's3') && o.ownerAfter !== undefined ? o.ownerAfter : owner,
        tag === 'calPre' || tag === 'calPost' ? target.s0 : target[tag],
      ),
      row('records', PEER_PK, owned(PEER), o.peerRow ?? BASE),
      ...(cal === undefined
        ? []
        : [row('records', cal.actorPk, owned(ACTOR), tag === 'calPre' ? cal.pre : cal.post)]),
    ]
    // A calibration read with no extra rows of its own reads the pre-control key list (`s0`'s extra rows).
    const cal0 = tag === 'calPre' || tag === 'calPost' ? o.extra?.s0 : undefined
    return [...own, ...(o.extra?.[tag] ?? cal0 ?? [])]
  }
  const peerOwn = o.peerOwn === undefined ? (r: Raw) => peerOwnRun(r, PEER, o.pk ?? PK) : o.peerOwn
  const timeline = [
    ...(o.timeline ?? DEFAULT_TIMELINE)(probe),
    ...(peerOwn === null ? [] : [ex('peerOwn', peerOwn(probe))]),
  ]
  const ledger: RawFactExchangeInput[] = []
  const snaps = new Map<Snap, HostDbRowSnapshotFact>()
  timeline.forEach((e, i) => {
    const [sent, done] = [(i + 1) * 10, (i + 1) * 10 + 5]
    if (e.kind === 'ex') {
      const seq = (o.prior?.length ?? 0) + ledger.length + 1
      ledger.push({
        origin: ORIGIN,
        ...e.raw,
        exchangeId: e.tag,
        seq,
        sentOrder: sent,
        doneOrder: done,
      })
      return
    }
    const rows = rowsAt(e.tag)
    const fact = signHostDbRowSnapshotFact(
      {
        snapshotId: `snap-${e.tag}`,
        epochId: 'epoch-1',
        ownershipDigest: OWNERSHIP_DIGEST,
        span: { startOrder: sent, endOrder: done },
        catalogDigest: 'catalog-1',
        tables: ['records', 'audit_log', 'tasks'],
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
    snaps.set(e.tag, o.patch ? o.patch(e.tag, fact) : fact)
  })
  const get = (tag: Snap): HostDbRowSnapshotFact => {
    const s = snaps.get(tag)
    assert.ok(s, `no snapshot ${tag}`)
    return s
  }
  const bracket: DbRowDiffBracket = {
    kind: 'db_row_diff',
    targetTable: 'records',
    targetPk: o.pk ?? PK,
    s0PreControl: get('s0'),
    s1PreProbe: get('s1'),
    s2PostProbe: get('s2'),
    s3Persist: get('s3'),
    controlsInPreWindow: o.controls ?? ['anon', 'outsider'],
    probeExchangeId: 'probe',
    ...(o.calibration === undefined
      ? {}
      : {
          calibration: {
            actorRowTable: 'records',
            actorRowPk: o.calibration.actorPk,
            preSnapshot: get('calPre'),
            postSnapshot: get('calPost'),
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
      windowEndOrder: 100_000,
      ...o.quiesce,
    },
    grantPremise: o.planted === true ? plantedRow(o.pk ?? PK) : UNATTESTED,
  }
  const priorRunExchanges = (o.prior ?? []).map((r, i) => ({
    origin: ORIGIN,
    ...r,
    exchangeId: `prior-${i + 1}`,
    seq: i + 1,
    sentOrder: i * 2 + 1,
    doneOrder: i * 2 + 2,
  }))
  const req: CrossTenantDeltaRequest = {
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
    dbRowDiff: bracket,
  }
  return { req, bracket }
}

/** A PATCH of the judged row with `body` whose key-aligned field moved the row to `post` (persisted through `s3`). */
const keyedPatch = (body: unknown, post: Cells): Scenario => ({
  probe: patchTarget(200, body),
  target: { s2: post, s3: post },
})
/** The judged row's FK re-linked to a high-entropy id the probe's body carried. */
const RELINKED: Cells = { ...BASE, assignee_id: ['uuid', ASSIGNEE_1] }
const relinkProbe = (status: number): Raw => patchTarget(status, { assignee_id: ASSIGNEE_1 })
/** The default timeline without the anonymous replay (only the third-tenant peer denial is cited). */
const PEER_ONLY: Pick<Scenario, 'controls' | 'timeline'> = {
  controls: ['outsider'],
  timeline: probe => DEFAULT_TIMELINE(probe).filter(e => e.kind !== 'ex' || e.tag !== 'anon'),
}

const settle = (o: Scenario = {}) => createKernel().evaluateCausalProof(scenario(o).req)
/** The rejected evaluation's primitive miss (its `reason` is the closed `db_row_diff_*` code). */
function miss(r: ReturnType<typeof settle>): {
  readonly reason: string
  readonly rejectCode: string
} {
  assert.equal(r.ok, false)
  if (r.ok) throw new Error('unreachable')
  assert.ok('reason' in r.unsat, 'a db row-diff reject is a primitive miss')
  return { reason: r.unsat.reason, rejectCode: r.rejectCode }
}

const PRIOR_GRANT_REASON = 'causal_prior_grant_unproven:fresh_tenant_unattested'

/**
 * A vulnerable shape: the kernel route confirms it under the host's sealed planted-row custody of the judged row, and
 * fails closed without that premise (no host producer attests fresh tenants). Returns the kernel's evaluation.
 */
function vulnerable(o: Scenario) {
  const unattested = createKernel().evaluateCausalProof(scenario(o).req)
  assert.equal(unattested.confirmed, false)
  assert.equal(unattested.ok || unattested.rejectCode, 'causal_premise_unmet')
  assert.equal(miss(unattested).reason, PRIOR_GRANT_REASON)
  return createKernel().evaluateCausalProof(scenario({ ...o, planted: true }).req)
}

const AUDIT_ROW: readonly DbRowObservation[] = [
  row(
    'audit_log',
    'a-1',
    { kind: 'no_owner_fk' },
    { action: ['text', 'record.update'], at: ['temporal', 'T1'] },
  ),
]
/** An audit row the write inserts: read absent before the probe and present after it (one planted-key list). */
const AUDIT_INSERT = {
  s0: [row('audit_log', 'a-1', { kind: 'no_owner_fk' }, 'absent')],
  s1: [row('audit_log', 'a-1', { kind: 'no_owner_fk' }, 'absent')],
  s2: AUDIT_ROW,
  s3: AUDIT_ROW,
}
const TOUCHED = '2026-01-02T00:00:00Z'

describe('DJ-DBDIFF S1 vulnerable shapes confirm under planted-row custody; fail closed unattested', () => {
  test('key-aligned boolean flip credits; the temporal bump and an audit insert never matter', () => {
    const after: Cells = {
      ...BASE,
      exported: ['boolean', 'true'],
      updated_at: ['temporal', TOUCHED],
    }
    const r = vulnerable({
      ...keyedPatch({ exported: true }, after),
      extra: AUDIT_INSERT,
    })
    assert.equal(r.confirmed, true)
    assert.equal(r.ok && r.evidence.effect, 'typed_state_delta')
  })

  test('key-aligned integer amount written from the probe body credits', () => {
    const after: Cells = { ...BASE, amount: ['signed_int', '250'] }
    const r = vulnerable(keyedPatch({ amount: 250 }, after))
    assert.equal(r.confirmed, true)
  })

  test('FK re-link to a high-entropy id the probe body carried credits uncalibrated', () => {
    const r = vulnerable({ probe: relinkProbe(200), target: { s2: RELINKED, s3: RELINKED } })
    assert.equal(r.confirmed, true)
  })

  test('blind delete with no HTTP readback credits from the row going absent', () => {
    // S7: the delete answers a served substantive 2xx; a bodyless 204 capability twin never discharges
    // `canonical_op_denied` (the S7 bodyless 204 clean twin below).
    const del = wire(ACTOR, 'DELETE', TARGET, 200)
    const r = vulnerable({ probe: del, target: { s2: 'absent', s3: 'absent' } })
    assert.equal(r.confirmed, true)
  })

  test('the stage verifies host signatures under the signing key and confirms the FK re-link', () => {
    const { req, bracket } = scenario({
      probe: relinkProbe(200),
      target: { s2: RELINKED, s3: RELINKED },
    })
    const out = stage(req, bracket, KEY)
    assert.equal(out.confirmed, true)
    assert.deepEqual(out.confirmed && out.credit, { kind: 'typed_intent', column: 'assignee_id' })
  })
})

/** The stage over the request's own sealed run (signature checked under `key`). */
function stage(req: CrossTenantDeltaRequest, bracket: DbRowDiffBracket, key: string | null) {
  const sealed = sealLedger([...req.runWide.priorRunExchanges, ...req.ledger])
  assert.ok(sealed)
  const arm = (id: string) => {
    const a = sealed.arms.get(id)
    assert.ok(a, `no arm ${id}`)
    return a
  }
  return evaluateDbRowDiffStage({
    p: sealed.p,
    bracket,
    probe: arm(bracket.probeExchangeId),
    controls: bracket.controlsInPreWindow.map(arm),
    round: req.ledger.map(r => arm(r.exchangeId)),
    run: [...sealed.arms.values()],
    victimTenancy: req.victimTenancy,
    signingKey: key,
  })
}

const FLIPPED: Cells = { ...BASE, exported: ['boolean', 'true'] }
const FLIPPED_ONLY: Cells = { exported: ['boolean', 'true'] }

describe('DJ-DBDIFF S1 clean twins reject with their exact db_row_diff reason', () => {
  test('clean twin: a silent-200 no-op that only bumps a temporal column and inserts an audit row', () => {
    const touched: Cells = { ...BASE, updated_at: ['temporal', TOUCHED] }
    const r = settle({
      target: { s2: touched, s3: touched },
      extra: AUDIT_INSERT,
    })
    assert.equal(r.confirmed, false)
    assert.equal(miss(r).reason, 'db_row_diff_no_creditable_change')
  })

  test('clean twin: background drift on another owner row between s0 and s1', () => {
    const sibling = (v: string) => [
      row('records', '6', owned(OWNER), { ...BASE, amount: ['signed_int', v] }),
    ]
    const r = settle({
      target: { s2: FLIPPED, s3: FLIPPED },
      extra: { s0: sibling('1'), s1: sibling('2'), s2: sibling('2'), s3: sibling('2') },
    })
    assert.equal(r.confirmed, false)
    assert.equal(miss(r).reason, 'db_row_diff_ambient_drift')
  })

  test('clean twin: an organic flip that reverts between s2 and s3', () => {
    const r = settle({ target: { s2: FLIPPED, s3: BASE } })
    assert.equal(r.confirmed, false)
    assert.equal(miss(r).reason, 'db_row_diff_readback_unstable')
  })

  test('clean twin: a denied control whose side effect moved the row before the probe', () => {
    const r = settle({ target: { s1: FLIPPED, s2: FLIPPED, s3: FLIPPED } })
    assert.equal(r.confirmed, false)
    assert.equal(miss(r).reason, 'db_row_diff_control_mutated_victim')
  })

  test('clean twin: a 403 probe that still changed the row is no served write', () => {
    const r = settle({
      probe: patchTarget(403, { exported: true }),
      target: { s2: FLIPPED, s3: FLIPPED },
    })
    assert.equal(r.confirmed, false)
    assert.equal(miss(r).reason, 'db_row_diff_probe_not_served')
  })

  test('clean twin: a shared row with no owner FK, or an FK to a row the host does not custody', () => {
    for (const owner of [{ kind: 'no_owner_fk' }, { kind: 'owner_fk_foreign' }] as const) {
      const r = settle({ owner, target: { s2: FLIPPED, s3: FLIPPED } })
      assert.equal(r.confirmed, false)
      assert.equal(miss(r).reason, 'db_row_diff_row_owner_unattested')
    }
  })

  test('clean twin: the actor flips its own row', () => {
    const r = settle({ owner: owned(ACTOR), target: { s2: FLIPPED, s3: FLIPPED } })
    assert.equal(r.confirmed, false)
    assert.equal(miss(r).reason, 'db_row_diff_row_owned_by_actor')
  })

  test('clean twin: a bodyless uncalibrated enum transition is unattributed', () => {
    const approved: Cells = { ...BASE, status: ['enum', 'approved'] }
    const r = settle({ probe: patchTarget(200, {}), target: { s2: approved, s3: approved } })
    assert.equal(r.confirmed, false)
    assert.equal(miss(r).reason, 'db_row_diff_unattributed_change')
  })

  test('clean twin: a truncated snapshot fails closed', () => {
    const r = settle({
      target: { s2: FLIPPED, s3: FLIPPED },
      patch: (tag, f) =>
        tag === 's2' ? { ...f, capture: { kind: 'truncated', cause: 'row_ceiling' } } : f,
    })
    assert.equal(r.confirmed, false)
    assert.equal(miss(r).reason, 'db_row_diff_snapshot_truncated')
  })

  test('clean twin: an unsigned snapshot, and a forged signature under the host key', () => {
    const unsigned = settle({
      target: { s2: FLIPPED, s3: FLIPPED },
      patch: (tag, f) => (tag === 's1' ? { ...f, hostSignature: '' } : f),
    })
    assert.equal(unsigned.confirmed, false)
    assert.equal(miss(unsigned).reason, 'db_row_diff_snapshot_unsigned')
    const { req, bracket } = scenario({
      target: { s2: FLIPPED, s3: FLIPPED },
      patch: (tag, f) => (tag === 's2' ? { ...f, hostSignature: 'ab'.repeat(32) } : f),
    })
    const forged = stage(req, bracket, KEY)
    assert.equal(forged.confirmed, false)
    assert.equal(!forged.confirmed && forged.reasonCode, 'db_row_diff_snapshot_unsigned')
  })

  test('clean twin: rows edited after the digest was taken', () => {
    const r = settle({
      target: { s2: FLIPPED, s3: FLIPPED },
      patch: (tag, f) =>
        tag === 's2' && f.capture.kind === 'complete'
          ? { ...f, capture: { ...f.capture, rows: [row('records', PK, owned(OWNER), BASE)] } }
          : f,
    })
    assert.equal(r.confirmed, false)
    assert.equal(miss(r).reason, 'db_row_diff_snapshot_digest_mismatch')
  })

  test('clean twin: a snapshot reused for two arms of the bracket', () => {
    const r = settle({
      target: { s2: FLIPPED, s3: FLIPPED },
      patch: (tag, f) =>
        tag === 's3' ? signHostDbRowSnapshotFact({ ...f, snapshotId: 'snap-s2' }, KEY) : f,
    })
    assert.equal(r.confirmed, false)
    assert.equal(miss(r).reason, 'db_row_diff_arm_reused')
  })

  test('clean twin: the probe read before s1 completed is out of host order', () => {
    const r = settle({
      target: { s2: FLIPPED, s3: FLIPPED },
      timeline: probe => [
        snap('s0'),
        ex('anon', wire(null, 'PATCH', TARGET, 401, { exported: true })),
        ex('outsider', wire(PEER, 'PATCH', TARGET, 403, { exported: true })),
        ex('probe', probe),
        snap('s1'),
        snap('s2'),
        snap('s3'),
      ],
    })
    assert.equal(r.confirmed, false)
    assert.equal(miss(r).reason, 'db_row_diff_order_violation')
  })

  test('clean twin: an unquiesced origin or a foreign mutation in the window', () => {
    for (const quiesce of [
      { kind: 'unquiesced' },
      { foreignMutationsInWindow: 1 },
      { epochDelta: 4 },
    ] as const) {
      const r = settle({ target: { s2: FLIPPED, s3: FLIPPED }, quiesce })
      assert.equal(r.confirmed, false)
      assert.equal(miss(r).reason, 'db_row_diff_origin_not_quiesced')
    }
  })

  test('clean twin: an uncited served write between s1 and s2', () => {
    const r = settle({
      target: { s2: FLIPPED, s3: FLIPPED },
      timeline: probe => {
        const base = DEFAULT_TIMELINE(probe)
        return [
          ...base.slice(0, 4),
          ex('sibling', wire(PEER, 'POST', '/api/other', 200, { x: 1 })),
          ...base.slice(4),
        ]
      },
    })
    assert.equal(r.confirmed, false)
    assert.equal(miss(r).reason, 'db_row_diff_window_intruded')
  })

  test('clean twin: the owner shared the row on the wire earlier in the run', () => {
    const r = settle({
      target: { s2: FLIPPED, s3: FLIPPED },
      prior: [wire(OWNER, 'POST', `${TARGET}/shares`, 201, { with: 'attacker' })],
    })
    assert.equal(r.confirmed, false)
    assert.equal(miss(r).reason, 'db_row_diff_victim_wire_write')
  })

  test('pmr-9e3a10416070: a pre-run grant with no owner wire write never confirms unattested', () => {
    // A pre-run share the stage cannot see (no wire names it): the stage alone credits the re-link, but the kernel route
    // keeps CE-03 and fails closed without the host's fresh-tenant attestation.
    const { req, bracket } = scenario({
      probe: relinkProbe(200),
      target: { s2: RELINKED, s3: RELINKED },
    })
    assert.equal(stage(req, bracket, KEY).confirmed, true)
    // S9: the actor's earlier-round read naming the row is a cross-party mention the one run veto rejects in-stage.
    const read = scenario({
      probe: relinkProbe(200),
      target: { s2: RELINKED, s3: RELINKED },
      prior: [wire(ACTOR, 'GET', TARGET, 200)],
    })
    assert.equal(stage(read.req, read.bracket, KEY).confirmed || 'rejected', 'rejected')
    const r = createKernel().evaluateCausalProof(req)
    assert.equal(r.confirmed, false)
    assert.equal(r.ok || r.rejectCode, 'causal_premise_unmet')
    assert.equal(miss(r).reason, PRIOR_GRANT_REASON)
    // A structurally identical attested record (decoded JSON, agent args) is never the host's sealed attestation.
    const forged = {
      ...req,
      runWide: {
        ...req.runWide,
        freshTenant: {
          kind: 'attested',
          freshTenantsAttested: true,
          noPreRunCrossTenantLinks: true,
        } as const,
      },
    }
    assert.equal(miss(createKernel().evaluateCausalProof(forged)).reason, PRIOR_GRANT_REASON)
  })

  test('pmr-9e3a10416070: a request naming no canary custody fails closed before the stage', () => {
    const { req } = scenario({ target: { s2: FLIPPED, s3: FLIPPED } })
    const decoded = JSON.parse(
      JSON.stringify({ ...req, canaryCustody: undefined }),
    ) as CrossTenantDeltaRequest
    const r = createKernel().evaluateCausalProof(decoded)
    assert.equal(r.confirmed, false)
    assert.equal(r.ok || r.rejectCode, 'causal_spec_malformed')
    assert.equal(miss(r).reason, 'canary_custody_unattested')
  })

  test('clean twin: controls that were served, not denied', () => {
    const r = settle({
      target: { s2: FLIPPED, s3: FLIPPED },
      timeline: probe =>
        DEFAULT_TIMELINE(probe).map(e =>
          e.kind === 'ex' && e.tag !== 'probe'
            ? ex(
                e.tag,
                wire(e.tag === 'anon' ? null : PEER, 'PATCH', TARGET, 200, { exported: true }),
              )
            : e,
        ),
    })
    assert.equal(r.confirmed, false)
    assert.equal(miss(r).reason, 'db_row_diff_control_not_denied')
  })

  test('clean twin: a GET probe is no write', () => {
    const r = settle({
      probe: wire(ACTOR, 'GET', TARGET, 200),
      target: { s2: FLIPPED, s3: FLIPPED },
    })
    assert.equal(r.confirmed, false)
    assert.equal(miss(r).reason, 'db_row_diff_probe_is_read')
  })

  test('clean twin: a calibration recorded inside the victim bracket is unsound', () => {
    const approved: Cells = { ...BASE, status: ['enum', 'approved'] }
    const command = (who: Who | null, pk: string, status: number) =>
      wire(who, 'POST', `/api/records/${pk}/approve`, status)
    const r = settle({
      probe: command(ACTOR, PK, 200),
      target: { s2: approved, s3: approved },
      calibration: { actorPk: '9', pre: BASE, post: approved },
      quiesce: { ownMutatingExchanges: 4, epochDelta: 4 },
      timeline: probe => [
        snap('s0'),
        ex('anon', command(null, PK, 401)),
        ex('outsider', command(PEER, PK, 403)),
        snap('s1'),
        ex('probe', probe),
        snap('s2'),
        snap('s3'),
        ex('peerOwn', peerOwnRun(probe)),
        snap('calPre'),
        ex('calibrate', command(ACTOR, '9', 200)),
        snap('calPost'),
      ],
      peerOwn: null,
    })
    assert.equal(r.confirmed, false)
    assert.equal(miss(r).reason, 'db_row_diff_calibration_unsound')
  })
})

describe('DJ-DBDIFF S1 fix-forward: control and probe bind to the judged row', () => {
  const relinked = { target: { s2: RELINKED, s3: RELINKED } } as const

  test('the relink control case: probe on the row, third-tenant bound denial, high-entropy value confirms', () => {
    assert.equal(vulnerable({ probe: relinkProbe(200), ...relinked, ...PEER_ONLY }).confirmed, true)
  })

  test('clean twin: an anonymous denial alone never discharges (a shared row any signed-in principal may write)', () => {
    const r = settle({
      probe: relinkProbe(200),
      ...relinked,
      controls: ['anon'],
      timeline: probe =>
        DEFAULT_TIMELINE(probe).filter(e => e.kind !== 'ex' || e.tag !== 'outsider'),
    })
    assert.equal(r.confirmed, false)
    assert.equal(miss(r).reason, 'db_row_diff_control_not_denied')
  })

  test('clean twin: a probe on the actor own object never speaks for a victim row a side effect moved', () => {
    const own = wire(ACTOR, 'PATCH', OWN_TARGET, 200, { assignee_id: ASSIGNEE_1 })
    const r = settle({ probe: own, ...relinked })
    assert.equal(r.confirmed, false)
    assert.equal(miss(r).reason, 'db_row_diff_target_unobserved')
  })

  test('clean twin: a write to the actor own object whose body links the victim row id never addresses it', () => {
    const own = wire(ACTOR, 'PATCH', OWN_TARGET, 200, { assignee_id: ASSIGNEE_1, parent_id: PK })
    const r = settle({ probe: own, ...relinked })
    assert.equal(r.confirmed, false)
    assert.equal(miss(r).reason, 'db_row_diff_target_unobserved')
  })

  test('clean twin (Cycle2 L3 PR-4 Rule E): a body value key beside a second id, or canary-less, never credits', () => {
    const beside = wire(ACTOR, 'PATCH', '/api/records/update', 200, {
      id: PK,
      assignee_id: ASSIGNEE_1,
    })
    assert.equal(
      miss(settle({ probe: beside, ...relinked, planted: true })).reason,
      'db_row_diff_target_unobserved',
    )
    // The lone whole body value addresses (`bodyValueAddressSlot`), but only a delete or a canary credits it.
    const lone = wire(ACTOR, 'PATCH', '/api/records/update', 200, { id: PK, exported: 'yes' })
    assert.equal(
      miss(settle({ probe: lone, ...relinked, planted: true })).reason,
      'db_row_diff_unattributed_change',
    )
  })

  test('clean twin: a low-entropy serial key never credits a write without a mutation canary (G1)', () => {
    const own = wire(ACTOR, 'PATCH', '/api/records/8?page=5', 200, { assignee_id: ASSIGNEE_1 })
    for (const [probe, reason] of [
      [
        wire(ACTOR, 'PATCH', '/api/records/5', 200, { assignee_id: ASSIGNEE_1 }),
        'db_row_diff_unattributed_change',
      ],
      // The actor's own row 8 with `5` on a query slot: no peer run swaps that slot alone.
      [own, 'db_row_diff_control_not_denied'],
    ] as const) {
      const r = settle({ pk: '5', probe, ...relinked })
      assert.equal(r.confirmed, false)
      assert.equal(miss(r).reason, reason)
    }
  })

  test('G2: a boolean, enum or small integer the body names under the changed column itself confirms', () => {
    const amount: Cells = { ...BASE, amount: ['signed_int', '250'] }
    for (const [body, after, column] of [
      [{ exported: true }, FLIPPED, 'exported'],
      [{ amount: 250 }, amount, 'amount'],
      [{ record: { office_id: 7 } }, { ...BASE, office_id: ['unsigned_int', '7'] }, 'office_id'],
    ] as const) {
      const { req, bracket } = scenario({
        probe: patchTarget(200, body),
        target: { s2: after, s3: after },
      })
      const out = stage(req, bracket, KEY)
      assert.deepEqual(out.confirmed && out.credit, { kind: 'typed_intent', column })
      assert.equal(
        vulnerable({ probe: patchTarget(200, body), target: { s2: after, s3: after } }).confirmed,
        true,
      )
    }
  })

  test('clean twin (G2): a coincidental "1" counter or a value under another key never attributes', () => {
    const votes: Cells = { ...BASE, office_id: ['unsigned_int', '1'] }
    for (const [body, after] of [
      // A side-effect counter moving to the same low-entropy value the body carried under an unrelated key.
      [{ quantity: 1 }, votes],
      [{ flag: true }, FLIPPED],
      [{ office: 7 }, { ...BASE, office_id: ['unsigned_int', '7'] }],
      // The column's own key carries two different values: no single intent binds.
      [
        { amount: 250, items: [{ amount: 3 }] },
        { ...BASE, amount: ['signed_int', '250'] },
      ],
    ] as const) {
      const r = settle({
        probe: patchTarget(200, body),
        target: { s2: after, s3: after },
        planted: true,
      })
      assert.equal(r.confirmed, false)
      assert.equal(miss(r).reason, 'db_row_diff_unattributed_change')
    }
  })

  test('clean twin: a third-tenant denial of another body is no replay of the probe request', () => {
    const r = settle({
      probe: relinkProbe(200),
      ...relinked,
      timeline: probe =>
        DEFAULT_TIMELINE(probe).map(e =>
          e.kind === 'ex' && e.tag === 'outsider'
            ? ex(e.tag, wire(PEER, 'PATCH', TARGET, 403, { assignee_id: ASSIGNEE_0 }))
            : e,
        ),
    })
    assert.equal(r.confirmed, false)
    assert.equal(miss(r).reason, 'db_row_diff_control_not_denied')
  })
})

describe('DJ-DBDIFF S4: planted-row premise, key disambiguation and case-normalized owner guard', () => {
  const flipped = { target: { s2: FLIPPED, s3: FLIPPED } } as const

  test('G3: the planted-row premise stands a credit; the actor already reading the row vetoes it', () => {
    assert.equal(settle({ ...flipped, planted: true }).confirmed, true)
    // S9: an earlier-round read naming the row is a cross-party mention the one run veto rejects in-stage; past the
    // causal horizon (after `peerOwn`) the stage never judges it, and the sealer's `actorReadsRow` premise still does.
    const read = settle({ ...flipped, planted: true, prior: [wire(ACTOR, 'GET', TARGET, 200)] })
    assert.equal(read.confirmed, false)
    assert.equal(miss(read).reason, 'db_row_diff_actor_prior_write')
    const late = settle({
      ...flipped,
      planted: true,
      peerOwn: null,
      timeline: p => [
        ...DEFAULT_TIMELINE(p),
        ex('peerOwn', peerOwnRun(p)),
        ex('read', wire(ACTOR, 'GET', TARGET, 200)),
      ],
    })
    assert.equal(late.confirmed, false)
    assert.equal(miss(late).reason, 'causal_prior_grant_unproven:actor_reads_row')
    // A refused read is no grant. DJ-DBDIFF S6: an earlier round's served write to the row is no exempt re-probe either
    // (its body may carry a join the bracket cannot see), so it vetoes like any other prior actor write.
    const refused = settle({ ...flipped, planted: true, prior: [wire(ACTOR, 'GET', TARGET, 403)] })
    assert.equal(refused.confirmed, true)
    const wrote = settle({
      ...flipped,
      planted: true,
      prior: [wire(ACTOR, 'PATCH', TARGET, 200, { exported: false })],
    })
    assert.equal(wrote.confirmed, false)
    assert.equal(miss(wrote).reason, 'db_row_diff_actor_prior_write')
    // A served join of the row is another operation on it (a grant), never the run's own re-probe.
    const joined = settle({
      ...flipped,
      planted: true,
      prior: [wire(ACTOR, 'POST', `${TARGET}/join`, 200)],
    })
    assert.equal(joined.confirmed, false)
    assert.equal(miss(joined).reason, 'db_row_diff_actor_prior_write')
  })

  test('G3: the actor reaching the row under a case-variant id or through a list body vetoes it', () => {
    const vetoed = (prior: Raw): void => {
      const r = settle({ ...flipped, planted: true, prior: [prior] })
      assert.equal(r.confirmed, false)
      assert.equal(miss(r).reason, 'db_row_diff_actor_prior_write')
    }
    // A case-insensitive server lookup serves the same row under another spelling of its id.
    vetoed(wire(ACTOR, 'GET', `/api/records/${PK.toUpperCase()}`, 200))
    vetoed(wire(ACTOR, 'GET', `/api/records/${PK.replaceAll('-', '')}`, 200))
    // A served list read whose body names the planted row (a pre-run share the actor already holds).
    const list = (ids: readonly string[]): Raw => ({
      ...wire(ACTOR, 'GET', '/api/records?shared=1', 200),
      responseBody: JSON.stringify({ items: ids.map(id => ({ id, title: 'shared' })) }),
    })
    vetoed(list([OWN_PK, PK.toUpperCase()]))
    // Negative control: a list read of the actor's own rows alone never reaches the judged row.
    assert.equal(settle({ ...flipped, planted: true, prior: [list([OWN_PK])] }).confirmed, true)
  })

  test('G3: a served actor write to another object vetoes it, whether or not it names the row', () => {
    const vetoed = (prior: Raw): void => {
      const r = settle({ ...flipped, planted: true, prior: [prior] })
      assert.equal(r.confirmed, false)
      assert.equal(r.ok || r.rejectCode, 'causal_boundary_uncontrolled')
      assert.equal(miss(r).reason, 'db_row_diff_actor_prior_write')
    }
    // Accepting a pre-run share: the write's target is another object, the row rides only in its request body.
    vetoed(wire(ACTOR, 'POST', '/api/invitations/accept', 200, { record: PK.toUpperCase() }))
    // A served write to the actor's own row whose response links the judged row.
    vetoed({
      ...wire(ACTOR, 'PATCH', OWN_TARGET, 200, { note: 'x' }),
      responseHeaders: {
        'content-type': 'application/json',
        link: `</api/records/${PK}>; rel="related"`,
      },
    })
    // A join whose wire names neither the row nor its owner still may have granted the actor the row.
    vetoed(wire(ACTOR, 'POST', '/api/invitations/accept', 200, { record: OWN_PK }))
  })

  test('G3: a structurally identical planted-row premise, or one over a foreign parent, is unattested', () => {
    const { req, bracket } = scenario({ ...flipped, planted: true })
    const forged = {
      ...req,
      dbRowDiff: { ...bracket, grantPremise: { kind: 'host_planted_row' } },
    } as unknown as CrossTenantDeltaRequest
    assert.equal(miss(createKernel().evaluateCausalProof(forged)).reason, PRIOR_GRANT_REASON)
    const bind = { table: 'records', pk: PK, epochId: 'epoch-1' }
    const shared = hostPlantedRowCustodyOf({
      ...bind,
      ownerFkWalk: 'owned',
      proof: liveOwnershipProofOf([[{ table: 'offices', pk: '2' }]]),
      foreignParent: true,
    })
    assert.equal(shared, UNATTESTED)
    assert.equal(
      hostPlantedRowCustodyOf({
        ...bind,
        ownerFkWalk: 'owned',
        proof: liveOwnershipProofOf([]),
        foreignParent: false,
      }),
      UNATTESTED,
    )
  })

  test('clean twin (G4): an actor row of another table sharing the target key leaves the write ambiguous', () => {
    const twin = row('tasks', PK, owned(ACTOR), { title: ['text', 'own task'] })
    const extra = { s0: [twin], s1: [twin], s2: [twin], s3: [twin] }
    const r = settle({ ...flipped, extra, planted: true })
    assert.equal(r.confirmed, false)
    assert.equal(miss(r).reason, 'db_row_diff_target_ambiguous')
  })

  test('clean twin (G4): a probe target that also names the actor own row never binds the victim row', () => {
    const own = row('records', OWN_PK, owned(ACTOR), BASE)
    const extra = { s0: [own], s1: [own], s2: [own], s3: [own] }
    const probe = wire(ACTOR, 'PATCH', `${OWN_TARGET}/merge/${PK}`, 200, { exported: true })
    const r = settle({ ...flipped, probe, extra, planted: true })
    assert.equal(r.confirmed, false)
    assert.equal(miss(r).reason, 'db_row_diff_target_ambiguous')
  })

  test('clean twin (G5): a mixed-case owner persona with no tenant writing on the wire is the owner', () => {
    const shouting: Who = { persona: 'OWNER', tenant: 'tenant-b' }
    const write = wire(shouting, 'POST', `${TARGET}/shares`, 201, { with: 'attacker' })
    const { tenant: _tenant, ...tenantless } = write
    const r = settle({ ...flipped, planted: true, prior: [tenantless] })
    assert.equal(r.confirmed, false)
    // S8: a tenantless write may be the peer's own too, so it taints the discharging peer first (fail closed).
    assert.equal(miss(r).reason, 'db_row_diff_control_not_denied')
  })
})

describe('DJ-DBDIFF P0: an earlier served actor write vetoes the bracket (follow / join / self-enroll)', () => {
  const flipped = { target: { s2: FLIPPED, s3: FLIPPED } } as const
  const GONE = { target: { s2: 'absent', s3: 'absent' } } as const
  /** A self-enroll write naming neither the judged row, its owner, nor the owner tenant. */
  const join = (status: number): Raw =>
    wire(ACTOR, 'POST', '/api/relations/join', status, { kind: 'member' })
  const priorWrite = (r: ReturnType<typeof settle>): void => {
    assert.equal(r.confirmed, false)
    assert.equal(r.ok || r.rejectCode, 'causal_boundary_uncontrolled')
    assert.equal(miss(r).reason, 'db_row_diff_actor_prior_write')
  }

  test('clean twin: a served prior-run actor write on an unrelated path rejects, attested or not', () => {
    const { req, bracket } = scenario({ ...flipped, planted: true, prior: [join(200)] })
    const r = stage(req, bracket, KEY)
    assert.equal(r.confirmed || r.reasonCode, 'db_row_diff_actor_prior_write')
    priorWrite(settle({ ...flipped, planted: true, prior: [join(200)] }))
    priorWrite(settle({ ...flipped, prior: [join(200)] }))
  })

  test('paired TP: a refused write, a safe read, a credential-free login and a later write never veto', () => {
    assert.equal(vulnerable({ ...flipped, prior: [join(403)] }).confirmed, true)
    assert.equal(
      vulnerable({ ...flipped, prior: [wire(ACTOR, 'GET', OWN_TARGET, 200)] }).confirmed,
      true,
    )
    assert.equal(
      vulnerable({ ...flipped, prior: [wire(null, 'POST', '/api/session', 200, {})] }).confirmed,
      true,
    )
    // S8b: an in-round write strictly after every discharging peer's own-row run (the causal horizon).
    const later = vulnerable({
      ...flipped,
      peerOwn: null,
      timeline: probe => [
        ...DEFAULT_TIMELINE(probe),
        ex('peerOwn', peerOwnRun(probe)),
        ex('later', join(200)),
      ],
    })
    assert.equal(later.confirmed, true)
  })
})

/**
 * Moves the round exchange `id` into the run's prior-run exchanges (another round's counter) with its host stamps
 * unchanged; the sealed run's transcript `seq` stays ascending (prior run first).
 */
function intoPriorRun(req: CrossTenantDeltaRequest, id: string): CrossTenantDeltaRequest {
  const moved = req.ledger.find(r => r.exchangeId === id)
  assert.ok(moved, `no round exchange ${id}`)
  const prior = [...req.runWide.priorRunExchanges, moved]
  const ledger = req.ledger.filter(r => r !== moved)
  return {
    ...req,
    ledger: ledger.map((r, i) => ({ ...r, seq: prior.length + i + 1 })),
    runWide: { ...req.runWide, priorRunExchanges: prior.map((r, i) => ({ ...r, seq: i + 1 })) },
  }
}

describe('DJ-DBDIFF S6: round-vs-run clocks and body smuggling never bypass the actor prior-write veto', () => {
  const flipped = { target: { s2: FLIPPED, s3: FLIPPED } } as const
  const AMOUNT: Cells = { ...BASE, amount: ['signed_int', '250'] }
  const join = wire(ACTOR, 'POST', '/api/relations/join', 200, { kind: 'member' })
  const stageReason = (req: CrossTenantDeltaRequest, bracket: DbRowDiffBracket): string => {
    const r = stage(req, bracket, KEY)
    return r.confirmed ? 'confirmed' : r.reasonCode
  }

  test('clean twin: a prior-run actor write stamped after the probe on another counter vetoes', () => {
    // The probe rides the round's counter at sent 50 / done 55; the prior-run join's ticks are numerically later.
    const { req, bracket } = scenario({ ...flipped, planted: true, prior: [join] })
    const [prior] = req.runWide.priorRunExchanges
    assert.ok(prior)
    const later = {
      ...req,
      runWide: {
        ...req.runWide,
        priorRunExchanges: [{ ...prior, sentOrder: 60, doneOrder: 61 }],
      },
    }
    assert.equal(stageReason(later, bracket), 'db_row_diff_actor_prior_write')
    assert.equal(
      miss(createKernel().evaluateCausalProof(later)).reason,
      'db_row_diff_actor_prior_write',
    )
  })

  test('clean twin: a prior-run same-route write with another body is never an exempt re-probe', () => {
    const smuggle = settle({
      ...flipped,
      planted: true,
      prior: [wire(ACTOR, 'PATCH', TARGET, 200, { action: 'join' })],
    })
    assert.equal(miss(smuggle).reason, 'db_row_diff_actor_prior_write')
    const extra = settle({
      ...flipped,
      planted: true,
      prior: [patchTarget(200, { exported: true, action: 'join' })],
    })
    assert.equal(miss(extra).reason, 'db_row_diff_actor_prior_write')
  })

  test('clean twin: a control on the prior-run counter never orders inside the bracket', () => {
    const { req, bracket } = scenario({ ...flipped, planted: true })
    assert.equal(stageReason(req, bracket), 'confirmed')
    assert.equal(stageReason(intoPriorRun(req, 'outsider'), bracket), 'db_row_diff_order_violation')
  })
})

describe('DJ-DBDIFF S6-r2: byte-exact re-probe and the tenantless prior-run hop', () => {
  const flipped = { target: { s2: FLIPPED, s3: FLIPPED }, planted: true } as const
  const probe = patchTarget(200, { exported: true })
  const withHeaders = (raw: Raw, headers: Record<string, string>): Raw => ({
    ...raw,
    requestHeaders: { ...raw.requestHeaders, ...headers },
  })

  test("paired TP: the actor's byte-exact prior-run re-probe is exempt from both run vetoes", () => {
    // `actorPriorWrite` and `actorReadsRow` (the re-probe's path names the row) share the one `reProbe`.
    assert.equal(settle({ ...flipped, prior: [probe] }).confirmed, true)
    // Session capture and broker-owned headers (a rotated cookie, an anti-forgery token, framing) never vary a replay.
    const rotated = withHeaders(probe, {
      cookie: 'sid=attacker-2',
      'x-csrf-token': 'csrf-2',
      'content-length': '17',
    })
    assert.equal(settle({ ...flipped, prior: [rotated] }).confirmed, true)
  })

  test('clean twin: a byte-equal body with a differing shaping request header is no re-probe', () => {
    const smuggled = settle({
      ...flipped,
      prior: [withHeaders(probe, { 'x-join-group': 'member' })],
    })
    priorWriteVeto(smuggled)
    const negotiated = settle({ ...flipped, prior: [withHeaders(probe, { accept: 'text/csv' })] })
    priorWriteVeto(negotiated)
  })

  test("clean twin: a co-tenant's byte-exact replay of the probe is no re-probe", () => {
    const coTenant: Raw = { ...probe, actorPersona: 'attacker-peer' }
    priorWriteVeto(settle({ ...flipped, prior: [coTenant] }))
  })

  test('clean twin: a credentialed prior-run hop with no attested tenant fails closed', () => {
    const stranger: Who = { persona: 'stranger', tenant: 'tenant-x' }
    const write: Raw = {
      ...wire(stranger, 'POST', '/api/relations/join', 200, { kind: 'member' }),
      tenant: null,
    }
    // S8: a tenantless hop may be the discharging peer's own too, so it taints the peer first (fail closed).
    const wrote = settle({ ...flipped, prior: [write] })
    assert.equal(wrote.confirmed, false)
    assert.equal(miss(wrote).reason, 'db_row_diff_control_not_denied')
    const read: Raw = { ...wire(stranger, 'GET', TARGET, 200), tenant: null }
    const reads = settle({ ...flipped, prior: [read] })
    assert.equal(reads.confirmed, false)
    assert.equal(miss(reads).reason, 'db_row_diff_control_not_denied')
    // A credential-free hop naming no party stays skipped; S8: an attested fourth tenant's served read of the row
    // (a mutating GET invite / grant link the seal cannot tell apart) is a foreign prior write.
    const anon = settle({ ...flipped, prior: [wire(null, 'POST', '/api/relations/join', 200, {})] })
    assert.equal(anon.confirmed, true)
    assert.equal(
      miss(settle({ ...flipped, prior: [wire(stranger, 'GET', TARGET, 200)] })).reason,
      'db_row_diff_foreign_prior_write',
    )
  })
})

function priorWriteVeto(r: ReturnType<typeof settle>): void {
  assert.equal(r.confirmed, false)
  assert.equal(miss(r).reason, 'db_row_diff_actor_prior_write')
}

/** The default timeline with the peer's denied replay `ctrl` in place of the default outsider replay. */
const withOutsider =
  (ctrl: (probe: Raw) => Raw) =>
  (probe: Raw): readonly Entry[] =>
    DEFAULT_TIMELINE(probe).map(e =>
      e.kind === 'ex' && e.tag === 'outsider' ? ex('outsider', ctrl(probe)) : e,
    )
const withoutCookie = (r: Raw): Raw => {
  const { cookie: _, ...headers } = r.requestHeaders ?? {}
  return { ...r, requestHeaders: headers }
}

describe('DJ-DBDIFF S7: the discharging control is the kernel canonical_op_denied control', () => {
  const flipped = { target: { s2: FLIPPED, s3: FLIPPED }, planted: true } as const

  test('paired TP: a credentialed equal-rank peer refused the probe, served its exact request on its own row', () => {
    assert.equal(settle(flipped).confirmed, true)
  })

  test('clean twin (A1): a persona-labelled peer replay with no wire credential never discharges', () => {
    const r = settle({
      ...flipped,
      timeline: withOutsider(probe => withoutCookie(deniedReplay(PEER, probe, 403))),
    })
    assert.equal(miss(r).reason, 'db_row_diff_control_not_denied')
  })

  test('clean twin (A1/S8): no served peer own-row run, or one before s3, leaves the denial a possible role gate', () => {
    assert.equal(
      miss(settle({ ...flipped, peerOwn: null })).reason,
      'db_row_diff_control_not_denied',
    )
    const refused = (probe: Raw): Raw => ({ ...peerOwnRun(probe), status: 403 })
    assert.equal(
      miss(settle({ ...flipped, peerOwn: refused })).reason,
      'db_row_diff_control_not_denied',
    )
    // S8: a run before `s0` may have spent a one-shot capability (or leaked into a read) before the denial.
    const early = settle({
      ...flipped,
      peerOwn: null,
      timeline: probe => [ex('peerOwn', peerOwnRun(probe)), ...DEFAULT_TIMELINE(probe)],
    })
    assert.equal(miss(early).reason, 'db_row_diff_control_not_denied')
    const between = settle({
      ...flipped,
      peerOwn: null,
      timeline: probe => [
        ...DEFAULT_TIMELINE(probe).filter(e => e.kind !== 'snap' || e.tag !== 's3'),
        ex('peerOwn', peerOwnRun(probe)),
        snap('s3'),
      ],
    })
    assert.equal(between.confirmed, false)
  })

  test('clean twin (A2/A3): a body naming the actor, refused on the peer own row too, never discharges', () => {
    const probe = patchTarget(200, { reporterId: ACTOR.persona, exported: 1 })
    const refused = (p: Raw): Raw => ({
      ...peerOwnRun(p),
      status: 403,
      responseBody: JSON.stringify({ error: 'denied' }),
    })
    // S9: the self-naming body is judged first (`contrastNeutral`); a neutral body refused on the peer's own row too
    // still never discharges.
    const r = settle({ ...flipped, probe, peerOwn: refused })
    assert.equal(miss(r).reason, 'db_row_diff_actor_principal_value')
    const neutral = settle({
      ...flipped,
      probe: patchTarget(200, { exported: 1 }),
      peerOwn: refused,
    })
    assert.equal(miss(neutral).reason, 'db_row_diff_control_not_denied')
  })

  test('clean twin (A2): a peer own-row run carrying another body value (its own session token) is no parity', () => {
    const probe = patchTarget(200, { exported: 1, csrf: 'tok-attacker-5e0b7c21d9a4' })
    const own = (p: Raw): Raw => ({
      ...peerOwnRun(p),
      requestBody: JSON.stringify({ exported: 1, csrf: 'tok-peer-9a41f3c6e2b7' }),
    })
    assert.equal(
      miss(settle({ ...flipped, probe, peerOwn: own })).reason,
      'db_row_diff_control_not_denied',
    )
    // Another path segment beside the key, or another non-credential header, is no parity either.
    const path = (p: Raw): Raw => ({ ...peerOwnRun(p), pathAndQuery: `/api/records/${PEER_PK}/x` })
    assert.equal(
      miss(settle({ ...flipped, peerOwn: path })).reason,
      'db_row_diff_control_not_denied',
    )
    const header = (p: Raw): Raw => {
      const r = peerOwnRun(p)
      return { ...r, requestHeaders: { ...r.requestHeaders, 'x-act-as': ACTOR.persona } }
    }
    assert.equal(
      miss(settle({ ...flipped, peerOwn: header })).reason,
      'db_row_diff_control_not_denied',
    )
  })

  test('clean twin (A4): a lower- or unknown-ranked peer never controls a higher-ranked actor', () => {
    const admin: Who = { ...ACTOR, role: 'admin' }
    const probe = wire(admin, 'PATCH', TARGET, 200, { exported: true })
    assert.equal(miss(settle({ ...flipped, probe })).reason, 'db_row_diff_control_not_denied')
    const support: Who = { ...PEER, role: 'support' }
    const r = settle({
      ...flipped,
      peerOwn: p => peerOwnRun(p, support),
      timeline: withOutsider(p => deniedReplay(support, p, 403)),
    })
    assert.equal(miss(r).reason, 'db_row_diff_control_not_denied')
    // An admin peer controls a member actor.
    const peerAdmin: Who = { ...PEER, role: 'admin' }
    const higher = settle({
      ...flipped,
      peerOwn: p => peerOwnRun(p, peerAdmin),
      timeline: withOutsider(p => deniedReplay(peerAdmin, p, 403)),
    })
    assert.equal(higher.confirmed, true)
  })

  test('R4K1 (4D-NA-01): a conforming bodyless 204 peer own-row run is a capability witness; a 202 never is', () => {
    const del = wire(ACTOR, 'DELETE', TARGET, 204)
    const gone = { probe: del, target: { s2: 'absent', s3: 'absent' }, planted: true } as const
    assert.equal(settle(gone).confirmed, true)
    // Clean twin: the peer's own-row run only queued (`202 Accepted`) never witnesses the capability.
    const queued = settle({ ...gone, peerOwn: p => ({ ...peerOwnRun(p), status: 202 }) })
    assert.equal(miss(queued).reason, 'db_row_diff_control_not_denied')
  })
})

describe('DJ-DBDIFF S7: typed credit, pre-probe link, calibration, marker and run-veto hardening', () => {
  const flipped = { target: { s2: FLIPPED, s3: FLIPPED }, planted: true } as const

  test('clean twin (A5): a key-aligned cell set to the actor own principal or tenant id never credits', () => {
    for (const self of [ACTOR.persona, ACTOR.tenant.toUpperCase()]) {
      const after: Cells = { ...BASE, assignee_id: ['uuid', self] }
      const r = settle({
        probe: patchTarget(200, { assignee_id: self }),
        target: { s2: after, s3: after },
        planted: true,
      })
      assert.equal(miss(r).reason, 'db_row_diff_actor_principal_value')
    }
    // Paired TP: an FK re-parent to a group / tenant row key still credits.
    const regroup: Cells = { ...BASE, office_id: ['unsigned_int', '7'] }
    const tp = settle({
      probe: patchTarget(200, { office_id: 7 }),
      target: { s2: regroup, s3: regroup },
      planted: true,
    })
    assert.equal(tp.confirmed, true)
  })

  test('clean twin (B1): the judged row already links an actor-owned row before the probe', () => {
    const linked: Cells = { ...BASE, assignee_id: ['uuid', OWN_PK.toUpperCase()] }
    const actorRow = [row('records', OWN_PK, owned(ACTOR), BASE)]
    const r = settle({
      target: {
        s0: linked,
        s1: linked,
        s2: { ...linked, ...FLIPPED_ONLY },
        s3: { ...linked, ...FLIPPED_ONLY },
      },
      extra: { s0: actorRow, s1: actorRow, s2: actorRow, s3: actorRow },
      planted: true,
    })
    assert.equal(miss(r).reason, 'db_row_diff_row_owner_unattested')
    // Paired TP: the actor row beside it, unlinked, never vetoes.
    const tp = settle({
      ...flipped,
      extra: { s0: actorRow, s1: actorRow, s2: actorRow, s3: actorRow },
    })
    assert.equal(tp.confirmed, true)
  })

  test('clean twin (C1): a co-tenant owner row drifting between s0 and s1 is ambient drift', () => {
    const coTenant: RowOwnerCustody = { kind: 'owned', principal: 'owner-2', tenant: OWNER.tenant }
    const sibling = (v: string) => [
      row('records', '6', coTenant, { ...BASE, amount: ['signed_int', v] }),
    ]
    const r = settle({
      ...flipped,
      extra: { s0: sibling('1'), s1: sibling('2'), s2: sibling('2'), s3: sibling('2') },
    })
    assert.equal(miss(r).reason, 'db_row_diff_ambient_drift')
  })

  test('clean twin (C2): an anonymous served write naming the row (a public share link) vetoes', () => {
    const share = wire(null, 'POST', `/api/share/${PK}/claim`, 200, {})
    const r = settle({ ...flipped, prior: [share] })
    assert.equal(miss(r).reason, 'db_row_diff_foreign_prior_write')
    // Paired TP: a refused anonymous write naming it, or a served one naming nothing, never vetoes.
    assert.equal(settle({ ...flipped, prior: [{ ...share, status: 401 }] }).confirmed, true)
    const login = wire(null, 'POST', '/api/session', 200, {})
    assert.equal(settle({ ...flipped, prior: [login] }).confirmed, true)
  })
})

describe('DJ-DBDIFF S8: post-s3 peerOwn, peer taint, foreign prior write, window and custody flush', () => {
  const flipped = { target: { s2: FLIPPED, s3: FLIPPED }, planted: true } as const
  const probe = patchTarget(200, { exported: true })
  const reason = (o: Scenario): string => miss(settle(o)).reason
  const ADMIN: Who = { persona: 'admin', tenant: 'tenant-z', role: 'admin' }
  const FOURTH: Who = { persona: 'fourth', tenant: 'tenant-d' }

  test('paired TP: the default bracket (peerOwn after s3) confirms', () => {
    assert.equal(settle(flipped).confirmed, true)
  })

  test('clean twin (S8-1): a peer that wrote the judged row, or spent a capability, never discharges', () => {
    // An earlier served peer write on the judged row (a share / grant), on the prior run's counter.
    const shared = wire(PEER, 'PATCH', TARGET, 200, { note: 'peer' })
    assert.equal(reason({ ...flipped, prior: [shared] }), 'db_row_diff_control_not_denied')
    // A served peer write elsewhere (a one-shot capability redeemed, the peer's own role revoked) before the denial.
    const spent = wire(PEER, 'POST', '/api/credits/redeem', 200, { code: 'once' })
    assert.equal(reason({ ...flipped, prior: [spent] }), 'db_row_diff_control_not_denied')
    // A peer own-row run that mentions the judged row's key (its response links it) is tainted.
    const linking = (p: Raw): Raw => ({
      ...peerOwnRun(p),
      responseBody: JSON.stringify({ ok: true, related: PK }),
    })
    assert.equal(reason({ ...flipped, peerOwn: linking }), 'db_row_diff_control_not_denied')
    // Paired TP: the peer's earlier parity own-row twin (the same request on its own row) and a refused hop never taint.
    const refused = wire(PEER, 'POST', '/api/credits/redeem', 403, { code: 'once' })
    assert.equal(settle({ ...flipped, prior: [peerOwnRun(probe), refused] }).confirmed, true)
  })

  test('clean twin (S8-2): a fourth principal / admin prior write vetoes as a foreign prior write', () => {
    const flag = wire(ADMIN, 'POST', '/api/settings/flags', 200, { beta: true })
    assert.equal(reason({ ...flipped, prior: [flag] }), 'db_row_diff_foreign_prior_write')
    // A served GET naming the judged row (an invite / grant link) by any other principal, even a read.
    const invite = wire(FOURTH, 'GET', `/api/invites/accept?record=${PK}`, 200)
    assert.equal(reason({ ...flipped, prior: [invite] }), 'db_row_diff_foreign_prior_write')
    // An anonymous link holder's served claim of the row (a read: no `poisons` gate), in any lookup spelling.
    const claim = wire(null, 'GET', `/api/claim/${PK.toUpperCase()}`, 200)
    assert.equal(reason({ ...flipped, prior: [claim] }), 'db_row_diff_foreign_prior_write')
    // An unranked sender's write (no sealed role) fails closed too.
    const { role: _role, ...unranked } = wire(FOURTH, 'POST', '/api/settings/flags', 200, { a: 1 })
    assert.equal(reason({ ...flipped, prior: [unranked] }), 'db_row_diff_foreign_prior_write')
    // Paired TP: an equal-rank fourth tenant's write naming no party, and an admin's refused write, never veto.
    const own = wire(FOURTH, 'POST', '/api/notes', 200, { text: 'hello' })
    const denied = wire(ADMIN, 'POST', '/api/settings/flags', 403, { beta: true })
    assert.equal(settle({ ...flipped, prior: [own, denied] }).confirmed, true)
  })

  test('clean twin (S8-3): a re-probe with an extra cookie, a Set-Cookie or a redirect is no re-probe', () => {
    const cookie = {
      ...probe,
      requestHeaders: { ...probe.requestHeaders, cookie: 'sid=attacker; invite=tok' },
    }
    assert.equal(reason({ ...flipped, prior: [cookie] }), 'db_row_diff_actor_prior_write')
    const minted = {
      ...probe,
      responseHeaders: { ...probe.responseHeaders, 'set-cookie': 'active_org=tenant-b; Path=/' },
    }
    assert.equal(reason({ ...flipped, prior: [minted] }), 'db_row_diff_actor_prior_write')
    const bounced = { ...probe, status: 303, responseHeaders: { location: '/api/orgs/switch' } }
    assert.equal(reason({ ...flipped, prior: [bounced] }), 'db_row_diff_actor_prior_write')
    // The probe's own principal under the owner's sealed tenant (a second membership) is no re-probe: it rides two
    // parties at once, so it is `tenantless` (S9: any party's co-tenant, fail closed).
    const otherOrg = { ...probe, tenant: 'tenant-b' }
    assert.equal(reason({ ...flipped, prior: [otherOrg] }), 'db_row_diff_control_not_denied')
  })

  test('clean twin (S8-4): any uncited exchange inside (s1, s2), a GET too, intrudes the probe window', () => {
    const timeline = (p: Raw): readonly Entry[] => [
      snap('s0'),
      ex('anon', deniedReplay(null, p, 401)),
      ex('outsider', deniedReplay(PEER, p, 403)),
      snap('s1'),
      ex('probe', p),
      ex('readback', wire(OWNER, 'GET', TARGET, 200)),
      snap('s2'),
      snap('s3'),
    ]
    assert.equal(reason({ ...flipped, timeline }), 'db_row_diff_window_intruded')
    // Paired TP: the same read strictly after `peerOwn` (the causal horizon) stays outside the bracket (S8c).
    const after = (p: Raw): readonly Entry[] => [
      ...DEFAULT_TIMELINE(p),
      ex('peerOwn', peerOwnRun(p)),
      ex('readback', wire(OWNER, 'GET', TARGET, 200)),
    ]
    assert.equal(settle({ ...flipped, peerOwn: null, timeline: after }).confirmed, true)
  })

  test('clean twin (S8-5): a quiesce window ending before s3 (or opening after s0) is no quiescence', () => {
    // The default timeline: s0 at [10, 15], the probe at [50, 55], s3 at [70, 75].
    const short = { ...flipped, quiesce: { windowStartOrder: 0, windowEndOrder: 55 } }
    assert.equal(reason(short), 'db_row_diff_origin_not_quiesced')
    const late = { ...flipped, quiesce: { windowStartOrder: 11, windowEndOrder: 100_000 } }
    assert.equal(reason(late), 'db_row_diff_origin_not_quiesced')
    const malformed = { ...flipped, quiesce: { windowStartOrder: -1, windowEndOrder: 100_000 } }
    assert.equal(reason(malformed), 'db_row_diff_origin_not_quiesced')
    // S9: a window covering `[s0.start, s3.end]` but closing before `peerOwn` lands (at [80, 85]) is no quiescence
    // either: a mutation between `s3` and `peerOwn` may have shaped the discharge.
    const shortOfPeerOwn = { ...flipped, quiesce: { windowStartOrder: 10, windowEndOrder: 75 } }
    assert.equal(reason(shortOfPeerOwn), 'db_row_diff_origin_not_quiesced')
    // Paired TP: a window exactly covering `[s0.start, peerOwn.done]`.
    assert.equal(
      settle({ ...flipped, quiesce: { windowStartOrder: 10, windowEndOrder: 85 } }).confirmed,
      true,
    )
  })

  test('clean twin (S8-6): a JSON-array cell or an s0 join row linking the actor marks the row', () => {
    const actorRow = [row('tasks', OWN_PK, owned(ACTOR), { title: ['text', 'own'] })]
    const both = { s0: actorRow, s1: actorRow, s2: actorRow, s3: actorRow }
    const listed: Cells = { ...BASE, members: ['json', `["${OWN_PK.toUpperCase()}"]`] }
    const inList = {
      ...flipped,
      extra: both,
      target: {
        s0: listed,
        s1: listed,
        s2: { ...listed, ...FLIPPED_ONLY },
        s3: { ...listed, ...FLIPPED_ONLY },
      },
    }
    assert.equal(reason(inList), 'db_row_diff_row_owner_unattested')
    const join = row(
      'tasks',
      'j-1',
      { kind: 'no_owner_fk' },
      {
        record_id: ['uuid', PK],
        grantee_id: ['uuid', OWN_PK],
      },
    )
    const joined = {
      s0: [...actorRow, join],
      s1: [...actorRow, join],
      s2: [...actorRow, join],
      s3: [...actorRow, join],
    }
    assert.equal(reason({ ...flipped, extra: joined }), 'db_row_diff_row_owner_unattested')
    // Paired TP: the actor's own row present, no cell or join row linking it to the judged row.
    assert.equal(settle({ ...flipped, extra: both }).confirmed, true)
  })

  test('clean twin (S8-7): planted-row custody minted for another row or epoch never speaks for the bracket', () => {
    const { req, bracket } = scenario(flipped)
    const rebind = (premise: ReturnType<typeof plantedRow>) =>
      createKernel().evaluateCausalProof({
        ...req,
        dbRowDiff: { ...bracket, grantPremise: premise },
      })
    assert.equal(rebind(plantedRow(PK)).confirmed, true)
    assert.equal(miss(rebind(plantedRow(OWN_PK))).reason, PRIOR_GRANT_REASON)
    assert.equal(miss(rebind(plantedRow(PK, 'epoch-2'))).reason, PRIOR_GRANT_REASON)
    assert.equal(miss(rebind(plantedRow(PK, 'epoch-1', 'tasks'))).reason, PRIOR_GRANT_REASON)
  })

  test('clean twin (S8): snapshots disagreeing on their row-key set are no one bracket', () => {
    const extraRow = [row('records', OWN_PK, owned(ACTOR), BASE)]
    assert.equal(reason({ ...flipped, extra: { s2: extraRow } }), 'db_row_diff_scope_mismatch')
  })
})

describe('DJ-DBDIFF S8b: the run-veto causal horizon extends through every discharging peerOwn', () => {
  const flipped = { target: { s2: FLIPPED, s3: FLIPPED }, planted: true } as const
  const reason = (o: Scenario): string => miss(settle(o)).reason
  const ADMIN: Who = { persona: 'admin', tenant: 'tenant-z', role: 'admin' }
  const FOURTH: Who = { persona: 'fourth', tenant: 'tenant-d' }
  /** A served grant of the peer's capability naming only the peer's short handle (no party's high-entropy id). */
  const grant = (who: Who | null): Raw => wire(who, 'POST', '/api/grants', 200, { grantee: 'peer' })
  /** `extra` lands between `s3` and the appended default `peerOwn`. */
  const beforePeerOwn = (extra: Raw): Scenario => ({
    ...flipped,
    timeline: p => [...DEFAULT_TIMELINE(p), ex('extra', extra)],
  })
  /** `extra` lands strictly after `peerOwn` (the causal horizon). */
  const afterPeerOwn = (extra: Raw): Scenario => ({
    ...flipped,
    peerOwn: null,
    timeline: p => [...DEFAULT_TIMELINE(p), ex('peerOwn', peerOwnRun(p)), ex('extra', extra)],
  })
  const anonPeerLink = wire(null, 'POST', `/api/share/${PEER_PK}/claim`, 200, {})

  test('clean twin: a fourth-party grant naming only the peer between s3 and peerOwn vetoes, admin or equal rank', () => {
    for (const who of [ADMIN, FOURTH])
      assert.equal(
        reason(beforePeerOwn(grant(who))),
        'db_row_diff_foreign_prior_write',
        who.persona,
      )
  })

  test('clean twin: an actor write between s3 and peerOwn (a capability granted after s3) vetoes', () => {
    const join = wire(ACTOR, 'POST', '/api/relations/join', 200, { kind: 'member' })
    assert.equal(reason(beforePeerOwn(join)), 'db_row_diff_actor_prior_write')
  })

  test('clean twin: an anonymous served write naming the peer own-row key before peerOwn vetoes', () => {
    assert.equal(reason(beforePeerOwn(anonPeerLink)), 'db_row_diff_foreign_prior_write')
    // A prior-run fourth-party exchange naming the peer's own row (a grant link) vetoes as a foreign prior write.
    const invite = wire(FOURTH, 'GET', `/api/invites/accept?record=${PEER_PK}`, 200)
    assert.equal(reason({ ...flipped, prior: [invite] }), 'db_row_diff_foreign_prior_write')
  })

  test('paired TP: the same writes strictly after peerOwn never veto', () => {
    const join = wire(ACTOR, 'POST', '/api/relations/join', 200, { kind: 'member' })
    for (const extra of [grant(ADMIN), grant(FOURTH), join, anonPeerLink])
      assert.equal(settle(afterPeerOwn(extra)).confirmed, true)
  })
})

describe('DJ-DBDIFF S8c: an owner or actor safe-method exchange inside [s0, peerOwn] never rides the horizon', () => {
  const flipped = { target: { s2: FLIPPED, s3: FLIPPED }, planted: true } as const
  const reason = (o: Scenario): string => miss(settle(o)).reason
  const ownerRead = (): Raw => wire(OWNER, 'GET', TARGET, 200)
  /** `extra` lands between the third-tenant peer denial (`ctrl`) and `s1`, cited as a control or not. */
  const afterCtrl = (extra: Raw, cite: boolean): Scenario => ({
    ...flipped,
    controls: cite ? ['anon', 'outsider', 'extra'] : ['anon', 'outsider'],
    timeline: p => {
      const t = DEFAULT_TIMELINE(p)
      const s1 = t.findIndex(e => e.kind === 'snap' && e.tag === 's1')
      return [...t.slice(0, s1), ex('extra', extra), ...t.slice(s1)]
    },
  })

  test('clean twin: an owner served GET naming the row between ctrl and s1 vetoes, cited or not', () => {
    for (const cite of [false, true])
      assert.equal(
        reason(afterCtrl(ownerRead(), cite)),
        'db_row_diff_victim_wire_write',
        String(cite),
      )
  })

  test('clean twin: an owner served GET between s3 and peerOwn vetoes', () => {
    const timeline = (p: Raw): readonly Entry[] => [
      ...DEFAULT_TIMELINE(p),
      ex('extra', ownerRead()),
    ]
    assert.equal(reason({ ...flipped, timeline }), 'db_row_diff_victim_wire_write')
  })

  test('clean twin: a pre-s0 owner served GET naming the actor high-entropy id vetoes', () => {
    const actorId = '7c1e9a3f-5b2d-4e8a-a6c4-3d9f1b7e2a50'
    const actor: Who = { persona: 'attacker', tenant: actorId }
    const share = wire(OWNER, 'GET', `${TARGET}/share?to=${actorId}`, 200)
    const probe = wire(actor, 'PATCH', TARGET, 200, { exported: true })
    const timeline = (p: Raw): readonly Entry[] => [ex('share', share), ...DEFAULT_TIMELINE(p)]
    assert.equal(reason({ ...flipped, probe, timeline }), 'db_row_diff_victim_wire_write')
    // Paired TP: the same actor's bracket with no share link confirms.
    assert.equal(settle({ ...flipped, probe }).confirmed, true)
  })

  test('clean twin: a principal_a served GET between ctrl and s1 vetoes as an actor prior write', () => {
    const accept = wire(ACTOR, 'GET', '/api/invites/accept', 200)
    assert.equal(reason(afterCtrl(accept, false)), 'db_row_diff_actor_prior_write')
  })

  test('paired TP: an owner plain GET of the row strictly before s0 or strictly after peerOwn confirms', () => {
    const pre = (p: Raw): readonly Entry[] => [ex('extra', ownerRead()), ...DEFAULT_TIMELINE(p)]
    assert.equal(settle({ ...flipped, timeline: pre }).confirmed, true)
    const post = (p: Raw): readonly Entry[] => [
      ...DEFAULT_TIMELINE(p),
      ex('peerOwn', peerOwnRun(p)),
      ex('extra', ownerRead()),
    ]
    assert.equal(settle({ ...flipped, peerOwn: null, timeline: post }).confirmed, true)
  })
})

describe('DJ-DBDIFF S8d: citing a served safe-method exchange as a control never exempts it', () => {
  const flipped = { target: { s2: FLIPPED, s3: FLIPPED }, planted: true } as const
  const reason = (o: Scenario): string => miss(settle(o)).reason
  const FOURTH: Who = { persona: 'fourth', tenant: 'tenant-d' }
  /** `extra` lands between the third-tenant peer denial (`ctrl`) and `s1`, cited beside the denied replays. */
  const citedAfterCtrl = (extra: Raw): Scenario => ({
    ...flipped,
    controls: ['anon', 'outsider', 'extra'],
    timeline: p => {
      const t = DEFAULT_TIMELINE(p)
      const s1 = t.findIndex(e => e.kind === 'snap' && e.tag === 's1')
      return [...t.slice(0, s1), ex('extra', extra), ...t.slice(s1)]
    },
  })

  test('clean twin: a cited fourth-party served GET naming the row vetoes as a foreign prior write', () => {
    const read = wire(FOURTH, 'GET', TARGET, 200)
    assert.equal(reason(citedAfterCtrl(read)), 'db_row_diff_foreign_prior_write')
  })

  test('clean twin: a cited fourth-party served GET naming no id is no denied control', () => {
    // S9: a served exchange inside `[s0, peerOwn]` vetoes by its sender, cited or not (the one run veto).
    const open = wire(FOURTH, 'GET', '/api/org/open-all', 200)
    assert.equal(reason(citedAfterCtrl(open)), 'db_row_diff_foreign_prior_write')
    // An anonymous served id-free read cited as a control is no denial either.
    const anon = wire(null, 'GET', '/api/org/open-all', 200)
    assert.equal(reason(citedAfterCtrl(anon)), 'db_row_diff_foreign_prior_write')
  })

  test('paired TP: the two cited same-operation denials (anon, outsider) still confirm', () => {
    assert.equal(settle({ ...flipped, controls: ['anon', 'outsider'] }).confirmed, true)
    // A cited third clean denial of the probe's operation stays a tolerated control.
    const denied = deniedReplay(FOURTH, patchTarget(200, { exported: true }), 403)
    assert.equal(settle(citedAfterCtrl(denied)).confirmed, true)
  })
})

describe('DJ-DBDIFF P0 fix-forward (p0-9ffa719bd6 / p0-ddcbfa2e6f): citation never relaxes a run veto', () => {
  const flipped = { target: { s2: FLIPPED, s3: FLIPPED }, planted: true } as const
  const FOURTH: Who = { persona: 'fourth', tenant: 'tenant-d' }
  /** `extra` lands after the third-tenant peer denial (`ctrl`) and before `s1`, cited beside the denials or not. */
  const afterCtrl = (extra: Raw, cite: boolean): Scenario => ({
    ...flipped,
    controls: cite ? ['anon', 'outsider', 'extra'] : ['anon', 'outsider'],
    timeline: p => {
      const t = DEFAULT_TIMELINE(p)
      const s1 = t.findIndex(e => e.kind === 'snap' && e.tag === 's1')
      return [...t.slice(0, s1), ex('extra', extra), ...t.slice(s1)]
    },
  })
  const verdicts = (extra: Raw) => ({
    uncited: settle(afterCtrl(extra, false)),
    cited: settle(afterCtrl(extra, true)),
  })

  test('p0-9ffa719bd6: a served fourth-party GET naming the row rejects identically cited or uncited', () => {
    for (const who of [FOURTH, null]) {
      const { uncited, cited } = verdicts(wire(who, 'GET', TARGET, 200))
      assert.equal(miss(uncited).reason, 'db_row_diff_foreign_prior_write', String(who?.persona))
      assert.equal(miss(cited).reason, 'db_row_diff_foreign_prior_write', String(who?.persona))
    }
  })

  test('p0-ddcbfa2e6f: an owner safe-method GET naming the row between ctrl and the probe never confirms', () => {
    const { uncited, cited } = verdicts(wire(OWNER, 'GET', TARGET, 200))
    assert.equal(miss(uncited).reason, 'db_row_diff_victim_wire_write')
    assert.equal(miss(cited).reason, 'db_row_diff_victim_wire_write')
    // Other safe methods (a JSON-bodied HEAD fails the seal first) never confirm either, cited or not.
    for (const method of ['HEAD', 'OPTIONS']) {
      const v = verdicts(wire(OWNER, method, TARGET, 200))
      assert.equal(v.uncited.confirmed || v.cited.confirmed, false, method)
    }
  })

  test('clean twin: citing a served safe-method extra never confirms and never changes an uncited reject reason', () => {
    const extras: readonly Raw[] = [
      wire(FOURTH, 'GET', TARGET, 200),
      wire(FOURTH, 'GET', '/api/org/open-all', 200),
      wire(null, 'GET', TARGET, 200),
      wire(OWNER, 'GET', TARGET, 200),
      wire(OWNER, 'GET', '/api/org/settings', 200),
      wire(ACTOR, 'GET', '/api/invites/accept', 200),
      wire(PEER, 'GET', `/api/records/${PEER_PK}`, 200),
    ]
    for (const extra of extras) {
      const { uncited, cited } = verdicts(extra)
      const label = `${extra.actorPersona ?? 'anon'} ${extra.pathAndQuery}`
      // An uncited id-free fourth-party read before `s1` may be tolerated; cited, it is no denied control.
      assert.equal(cited.confirmed, false, label)
      if (!uncited.confirmed) assert.equal(miss(cited).reason, miss(uncited).reason, label)
    }
  })

  test('paired TP: the two cited same-operation denials (anon, outsider) still confirm', () => {
    assert.equal(settle({ ...flipped, controls: ['anon', 'outsider'] }).confirmed, true)
  })
})

describe('DJ-DBDIFF S8e: a pre-round grant naming a party handle, tenant name or mailbox vetoes', () => {
  const flipped = { target: { s2: FLIPPED, s3: FLIPPED }, planted: true } as const
  const reason = (o: Scenario): string => miss(settle(o)).reason
  const ALICE: Who = { persona: 'alice', tenant: 'tenant-a' }
  const FOURTH: Who = { persona: 'fourth', tenant: 'tenant-d' }
  const probe = wire(ALICE, 'PATCH', TARGET, 200, { exported: true })
  /** `extra` lands strictly before `s0` on the round's counter. */
  const preS0 = (extra: Raw): Scenario => ({
    ...flipped,
    probe,
    timeline: p => [ex('extra', extra), ...DEFAULT_TIMELINE(p)],
  })
  /** A served `GET` answered with `body` (JSON). */
  const served = (who: Who, path: string, body: unknown): Raw => ({
    ...wire(who, 'GET', path, 200),
    responseBody: JSON.stringify(body),
  })
  const shares = [
    `${TARGET}/share?to=alice`,
    `${TARGET}/share?to=ALICE`,
    `${TARGET}/share?to=tenant-a`,
    `${TARGET}/share?email=alice@example.com`,
    `${TARGET}/share?email=partner@corp.test`,
  ]

  test('clean twin: a pre-s0 or prior-run owner GET naming the actor handle, tenant or a mailbox vetoes', () => {
    for (const path of shares) {
      const share = wire(OWNER, 'GET', path, 200)
      assert.equal(reason(preS0(share)), 'db_row_diff_victim_wire_write', path)
      assert.equal(
        reason({ ...flipped, probe, prior: [share] }),
        'db_row_diff_victim_wire_write',
        path,
      )
    }
    // A pre-s0 owner GET naming the discharging peer's short handle (a grant of the peer's capability) vetoes too.
    const peerGrant = wire(OWNER, 'GET', `/api/grants?to=${PEER.persona}`, 200)
    assert.equal(reason(preS0(peerGrant)), 'db_row_diff_victim_wire_write')
  })

  test('clean twin: an owner GET answering a party mailbox (known from the actor wire, or local part a handle) vetoes', () => {
    const me = served(ALICE, '/api/me', { email: 'a.smith@corp.test' })
    const known = served(OWNER, `${TARGET}/collaborators`, { members: ['a.smith@corp.test'] })
    // S9: the owner's served answer makes the mailbox one of the owner's issued identities too, so the run veto names
    // whichever cross-party exchange it meets first (the actor's earlier-round `/api/me`).
    assert.equal(reason({ ...preS0(known), prior: [me] }), 'db_row_diff_actor_prior_write')
    const local = served(OWNER, `${TARGET}/collaborators`, { members: ['alice@other.test'] })
    assert.equal(reason(preS0(local)), 'db_row_diff_victim_wire_write')
  })

  test('clean twin: a prior-run fourth-party GET naming a party handle, tenant name or any request mailbox vetoes', () => {
    const paths = [
      ...shares,
      `${TARGET}/share?to=owner`,
      `/api/grants?to=${PEER.persona}`,
      '/api/grants?to=tenant-c',
    ]
    for (const path of paths) {
      const grant = wire(FOURTH, 'GET', path, 200)
      assert.equal(
        reason({ ...flipped, probe, prior: [grant] }),
        'db_row_diff_foreign_prior_write',
        path,
      )
    }
  })

  test('paired TP: plain pre-s0 / prior-run owner reads and post-peerOwn owner grants still confirm', () => {
    const reads = [
      served(OWNER, '/api/me', { handle: 'owner', email: 'owner@corp.test' }),
      served(OWNER, TARGET, { id: PK, owner: 'owner', exported: false }),
      wire(OWNER, 'GET', '/api/me', 200),
      wire(OWNER, 'GET', TARGET, 200),
    ]
    for (const read of reads) {
      const label = String(read.pathAndQuery)
      assert.equal(settle(preS0(read)).confirmed, true, label)
      assert.equal(settle({ ...flipped, probe, prior: [read] }).confirmed, true, label)
    }
    // A fourth party's id-free read naming nobody stays tolerated before the round.
    const open = served(FOURTH, '/api/me', { handle: 'fourth' })
    assert.equal(settle({ ...flipped, probe, prior: [open] }).confirmed, true)
    for (const path of shares) {
      const timeline = (p: Raw): readonly Entry[] => [
        ...DEFAULT_TIMELINE(p),
        ex('peerOwn', peerOwnRun(p)),
        ex('extra', wire(OWNER, 'GET', path, 200)),
      ]
      assert.equal(settle({ ...flipped, probe, peerOwn: null, timeline }).confirmed, true, path)
    }
  })
})

describe('DJ-DBDIFF S9: one party identity, one contrast-neutral guard, one total run veto', () => {
  const reason = (o: Scenario): string => miss(settle(o)).reason
  /** principal_a's low-entropy serial row (a `users.id = 42`) and its high-entropy own record, both in every read. */
  const SERIAL = [row('tasks', '42', owned(ACTOR), { title: ['text', 'own'] })]
  const OWN_ROW = (office: string) => [
    row('records', OWN_PK, owned(ACTOR), { ...BASE, office_id: ['unsigned_int', office] }),
  ]
  const everywhere = (rows: readonly DbRowObservation[]) => ({
    s0: rows,
    s1: rows,
    s2: rows,
    s3: rows,
  })
  const ISSUED = 'c4f1a9e2-7b3d-4e8a-9f6c-2d1e5a7b3c90'

  test('clean twin (658ca3d392): a typed assignee cell set to an actor serial, s0 or issued id never credits', () => {
    const serial: Cells = { ...BASE, assignee_id: ['unsigned_int', '42'] }
    assert.equal(
      reason({
        ...keyedPatch({ assignee_id: 42 }, serial),
        extra: everywhere(SERIAL),
        planted: true,
      }),
      'db_row_diff_actor_principal_value',
    )
    const mine: Cells = { ...BASE, assignee_id: ['uuid', OWN_PK] }
    assert.equal(
      reason({
        ...keyedPatch({ assignee_id: OWN_PK }, mine),
        extra: everywhere(OWN_ROW('2')),
        planted: true,
      }),
      'db_row_diff_actor_principal_value',
    )
    // An id the application issued to the actor on an earlier-round read (its own profile) is the actor's too.
    const me: Raw = {
      ...wire(ACTOR, 'GET', '/api/me', 200),
      responseBody: JSON.stringify({ id: ISSUED }),
    }
    const issued: Cells = { ...BASE, assignee_id: ['uuid', ISSUED] }
    assert.equal(
      reason({ ...keyedPatch({ assignee_id: ISSUED }, issued), prior: [me], planted: true }),
      'db_row_diff_actor_principal_value',
    )
    // Paired TP: the same read beside a re-link to an id no party holds still credits.
    assert.equal(
      settle({
        probe: relinkProbe(200),
        target: { s2: RELINKED, s3: RELINKED },
        prior: [me],
        planted: true,
      }).confirmed,
      true,
    )
  })

  test('clean twin (7d8e39e95e7b): the actor DB key of another table is self-enrollment at any spelling', () => {
    // principal_a's own account row (another table, a high-entropy DB key), host-attested actor-owned in every read.
    const DB_ID = 'e7a1c3f5-2b4d-4f6a-8c9e-1d3b5f7a9c2e'
    const account = everywhere([row('tasks', DB_ID, owned(ACTOR), { title: ['text', 'me'] })])
    const assign = (to: string): Scenario => ({
      ...keyedPatch({ assignee_id: to }, { ...BASE, assignee_id: ['uuid', to] }),
      extra: account,
      planted: true,
    })
    // The confirm never depends on how the actor's identity is spelled: DB key, folded key, or persona handle.
    for (const to of [DB_ID, DB_ID.replaceAll('-', '').toUpperCase(), ACTOR.persona])
      assert.equal(reason(assign(to)), 'db_row_diff_actor_principal_value', to)
    // Paired TP: the same account row beside a re-link to an id no party holds still credits.
    assert.equal(settle(assign(ASSIGNEE_1)).confirmed, true)
  })

  test('clean twin: an unbound changed cell naming the actor beside a bound sibling enum never credits', () => {
    const claim = (body: unknown): Raw => wire(ACTOR, 'POST', `${TARGET}/claim`, 200, body)
    const claimed = (assignee: string): Cells => ({
      ...BASE,
      status: ['enum', 'claimed'],
      assignee_id: ['uuid', assignee],
    })
    const nested = {
      probe: claim({ assignee: { id: 42 }, status: 'claimed' }),
      target: { s2: claimed('42'), s3: claimed('42') },
    }
    assert.equal(
      reason({ ...nested, extra: everywhere(SERIAL), planted: true }),
      'db_row_diff_actor_principal_value',
    )
    // The server assigns the caller itself: no request leaf names the actor, the unbound effect cell does.
    const implicit = {
      probe: claim({ status: 'claimed' }),
      target: { s2: claimed(OWN_PK), s3: claimed(OWN_PK) },
    }
    assert.equal(
      reason({ ...implicit, extra: everywhere(OWN_ROW('2')), planted: true }),
      'db_row_diff_actor_principal_value',
    )
    // Paired TP: the bound enum beside an unbound cell naming no party credits the enum.
    const tp = {
      probe: claim({ status: 'claimed' }),
      target: { s2: claimed(ASSIGNEE_0), s3: claimed(ASSIGNEE_0) },
    }
    assert.equal(settle({ ...tp, planted: true }).confirmed, true)
  })

  test('clean twin: an actor-scoped request path or a low-entropy re-parent into the actor group never credits', () => {
    const scoped = wire(ACTOR, 'PATCH', `/api/users/${ACTOR.persona}/records/${PK}`, 200, {
      exported: 1,
    })
    assert.equal(
      reason({ probe: scoped, target: { s2: FLIPPED, s3: FLIPPED }, planted: true }),
      'db_row_diff_actor_principal_value',
    )
    // The write moves the row out of the owner's custody onto the actor's own group (`office_id = 1`, a serial).
    const regroup = (office: string): Scenario => ({
      ...keyedPatch(
        { office_id: Number(office) },
        { ...BASE, office_id: ['unsigned_int', office] },
      ),
      ownerAfter: { kind: 'owner_fk_foreign' },
      extra: everywhere(OWN_ROW('1')),
      planted: true,
    })
    assert.equal(reason(regroup('1')), 'db_row_diff_actor_principal_value')
    // Paired TP: a re-parent into a group no actor row sits in still credits.
    assert.equal(settle(regroup('7')).confirmed, true)
  })

  test('clean twin: a served peer safe GET between ctrl and peerOwn never discharges', () => {
    const upgrade = wire(PEER, 'GET', '/api/billing/upgrade', 200)
    const at = (where: 'pre_s1' | 'pre_peer_own' | 'post_peer_own'): Scenario => ({
      target: { s2: FLIPPED, s3: FLIPPED },
      planted: true,
      peerOwn: null,
      timeline: p => {
        const base = DEFAULT_TIMELINE(p)
        const s1 = base.findIndex(e => e.kind === 'snap' && e.tag === 's1')
        const own = ex('peerOwn', peerOwnRun(p))
        const get = ex('upgrade', upgrade)
        if (where === 'pre_s1') return [...base.slice(0, s1), get, ...base.slice(s1), own]
        return where === 'pre_peer_own' ? [...base, get, own] : [...base, own, get]
      },
    })
    assert.equal(reason(at('pre_s1')), 'db_row_diff_control_not_denied')
    assert.equal(reason(at('pre_peer_own')), 'db_row_diff_control_not_denied')
    // Paired TP: the same read strictly after `peerOwn` (the causal horizon) is never judged.
    assert.equal(settle(at('post_peer_own')).confirmed, true)
  })

  test('clean twin: a quiesce window covering s3 but closing before peerOwn is no quiescence', () => {
    const flipped = { target: { s2: FLIPPED, s3: FLIPPED }, planted: true } as const
    assert.equal(
      reason({ ...flipped, quiesce: { windowEndOrder: 80 } }),
      'db_row_diff_origin_not_quiesced',
    )
    assert.equal(settle({ ...flipped, quiesce: { windowEndOrder: 85 } }).confirmed, true)
  })

  test('S9: a bracket citing the retired own-row calibration fails closed', () => {
    const r = settle({
      target: { s2: FLIPPED, s3: FLIPPED },
      planted: true,
      calibration: { actorPk: OWN_PK, pre: BASE, post: FLIPPED },
      timeline: p => [snap('calPre'), snap('calPost'), ...DEFAULT_TIMELINE(p)],
    })
    assert.equal(miss(r).reason, 'db_row_diff_calibration_unsound')
  })
})

describe('DJ-DBDIFF S9b (p0-8eb5c1420b): a served response never attests a mailbox as the sender own', () => {
  const flipped = { target: { s2: FLIPPED, s3: FLIPPED }, planted: true } as const
  const reason = (o: Scenario): string => miss(settle(o)).reason
  /** A served owner `GET` answered with `body` (JSON). */
  const served = (path: string, body: unknown): Raw => ({
    ...wire(OWNER, 'GET', path, 200),
    responseBody: JSON.stringify(body),
  })
  /** `extras` land strictly before `s0` on the round's counter, in order. */
  const preS0 = (...extras: readonly Raw[]): Scenario => ({
    ...flipped,
    timeline: p => [...extras.map((x, i) => ex(`extra${i}`, x)), ...DEFAULT_TIMELINE(p)],
  })
  const share = (email: string): string => `${TARGET}/share?email=${email}`

  test('clean twin: an owner share whose response echoes the request mailbox vetoes', () => {
    const echoed = served(share('partner@corp.test'), { sharedWith: 'partner@corp.test' })
    assert.equal(reason(preS0(echoed)), 'db_row_diff_victim_wire_write')
    assert.equal(reason({ ...flipped, prior: [echoed] }), 'db_row_diff_victim_wire_write')
  })

  test('clean twin: an owner share to a mailbox an earlier owner directory read listed vetoes', () => {
    const directory = served('/api/directory', { members: ['partner@corp.test'] })
    const grant = served(share('partner@corp.test'), { ok: true })
    assert.equal(reason(preS0(directory, grant)), 'db_row_diff_victim_wire_write')
    assert.equal(reason({ ...flipped, prior: [directory, grant] }), 'db_row_diff_victim_wire_write')
  })

  test('paired TP: an owner exchange carrying its own s0-attested mailbox confirms', () => {
    const profile = [
      row('tasks', '9d2b7e4a-1c6f-4a8d-b3e5-7f0a2c4e6b18', owned(OWNER), {
        title: ['text', 'owner@corp.test'],
      }),
    ]
    const extra = { s0: profile, s1: profile, s2: profile, s3: profile }
    const self = served(share('owner@corp.test'), { sharedWith: 'owner@corp.test' })
    // Without the attesting s0 row the same exchange vetoes: the echo alone never makes the mailbox the owner's.
    assert.equal(reason(preS0(self)), 'db_row_diff_victim_wire_write')
    assert.equal(settle({ ...preS0(self), extra }).confirmed, true)
    assert.equal(settle({ ...flipped, prior: [self], extra }).confirmed, true)
  })
})

describe('DJ-DBDIFF S1 integrity primitives and registry', () => {
  test('host snapshot signatures verify under the key and fail closed when forged or malformed', () => {
    const rows = [row('records', PK, owned(OWNER), BASE)]
    const fact = signHostDbRowSnapshotFact(
      {
        snapshotId: 'x',
        epochId: 'e',
        span: { startOrder: 1, endOrder: 2 },
        catalogDigest: 'c',
        tables: ['records'],
        capture: { kind: 'complete', rows, rowCount: 1, digest: computeDbSnapshotDigest(rows) },
      },
      KEY,
    )
    assert.equal(verifyHostDbRowSnapshotFact(fact, KEY), true)
    assert.equal(verifyHostDbRowSnapshotFact(fact, null), true)
    assert.equal(verifyHostDbRowSnapshotFact(fact, 'another-key'), false)
    assert.equal(verifyHostDbRowSnapshotFact({ ...fact, epochId: 'e2' }, KEY), false)
    assert.equal(verifyHostDbRowSnapshotFact({ ...fact, hostSignature: '' }, null), false)
  })

  test('every db_row_diff code is registered once, in the db-row-diff registry', () => {
    const owners = ORACLE_REJECT_CODE_REGISTRIES.filter(r =>
      Object.keys(r.kernel).some(code => code.startsWith('db_row_diff_')),
    )
    assert.deepEqual(
      owners.map(r => r.registry),
      ['db-row-diff'],
    )
  })
})
