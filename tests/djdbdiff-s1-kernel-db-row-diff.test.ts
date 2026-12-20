/**
 * DJ-DBDIFF S1 (Wave-0 paired acceptance): the pure DB row-diff stage of a cross-tenant write, end to end through
 * `kernel.evaluateCausalProof` (the sealer routes a `CrossTenantDeltaRequest` carrying `dbRowDiff` to
 * `evaluateDbRowDiffStage`), plus the stage itself under the host signing key. Six vulnerable shapes credit at the stage
 * (boolean, enum, integer, FK link, delete, blind text marker); every clean twin rejects with its exact `db_row_diff_*`
 * reason. pmr-9e3a10416070: the kernel route keeps the cross-tenant request's fail-closed premises, so a stage credit
 * without the host's fresh-tenant attestation (CE-03: a pre-run grant on the row) and a request naming no canary custody
 * (Gap 2A Blocker 2) never confirm.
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
import {
  dbRowDiffEvaluation,
  evaluateDbRowDiffStage,
} from '../src/server/kernel/causal/db-row-diff-stage.ts'
import type {
  DbRowDiffBracket,
  DbRowDiffOriginQuiesce,
} from '../src/server/kernel/causal/db-row-diff-types.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import { DB_ROW_DIFF_REJECT_CODES } from '../src/server/verify/leads/reject-codes/db-row-diff.ts'
import { ORACLE_REJECT_CODE_REGISTRIES } from '../src/server/verify/leads/reject-codes/registry.ts'

const KEY = 'djdbdiff-s1-test-host-signing-key'
const ORIGIN = 'https://app.example.test'
const TARGET = '/api/records/r-5'
const MARKER = 'kovo_tc_9f2c4a7e1b6d3085c4e7a29f1d6b8e30'
type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq' | 'sentOrder' | 'doneOrder'>

interface Who {
  readonly persona: string
  readonly tenant: string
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
    ...(who === null ? {} : { actorPersona: who.persona, tenant: who.tenant }),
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
  /** Extra rows per snapshot (an audit insert, an owner sibling row). */
  readonly extra?: Partial<Record<Snap, readonly DbRowObservation[]>>
  /** The whole host timeline (default: s0, anon, outsider, s1, probe, s2, s3). */
  readonly timeline?: (probe: Raw) => readonly Entry[]
  readonly controls?: readonly string[]
  readonly marker?: string
  readonly calibration?: { readonly actorPk: string; readonly pre: Cells; readonly post: Cells }
  readonly quiesce?: Partial<DbRowDiffOriginQuiesce>
  readonly patch?: (tag: Snap, fact: HostDbRowSnapshotFact) => HostDbRowSnapshotFact
  readonly prior?: readonly Raw[]
}

const patchTarget = (status: number, body?: unknown): Raw =>
  wire(ACTOR, 'PATCH', TARGET, status, body)
const DEFAULT_TIMELINE = (probe: Raw): readonly Entry[] => [
  snap('s0'),
  ex('anon', wire(null, 'PATCH', TARGET, 401, { exported: true })),
  ex('outsider', wire(PEER, 'PATCH', TARGET, 403, { exported: true })),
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
  const rowsAt = (tag: Snap): DbRowObservation[] => {
    const own =
      tag === 'calPre' || tag === 'calPost'
        ? [
            row(
              'records',
              o.calibration!.actorPk,
              owned(ACTOR),
              tag === 'calPre' ? o.calibration!.pre : o.calibration!.post,
            ),
          ]
        : [row('records', 'r-5', owner, target[tag])]
    return [...own, ...(o.extra?.[tag] ?? [])]
  }
  const timeline = (o.timeline ?? DEFAULT_TIMELINE)(probe)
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
        span: { startOrder: sent, endOrder: done },
        catalogDigest: 'catalog-1',
        tables: ['records', 'audit_log'],
        capture: {
          kind: 'complete',
          rows,
          rowCount: rows.length,
          digest: computeDbSnapshotDigest(rows),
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
    targetTable: 'records',
    targetPk: 'r-5',
    s0PreControl: get('s0'),
    s1PreProbe: get('s1'),
    s2PostProbe: get('s2'),
    s3Persist: get('s3'),
    controlsInPreWindow: o.controls ?? ['anon', 'outsider'],
    probeExchangeId: 'probe',
    ...(o.marker === undefined ? {} : { probeMarkerRef: o.marker }),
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
      ...o.quiesce,
    },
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
 * A vulnerable shape: the stage credits it under the host signing key, while the kernel route still fails closed on the
 * unattested fresh-tenant premise (no host producer attests fresh tenants yet). Returns the stage's causal evaluation.
 */
function vulnerable(o: Scenario) {
  const { req, bracket } = scenario(o)
  const kernel = createKernel().evaluateCausalProof(req)
  assert.equal(kernel.confirmed, false)
  assert.equal(kernel.ok || kernel.rejectCode, 'causal_premise_unmet')
  assert.equal(miss(kernel).reason, PRIOR_GRANT_REASON)
  return dbRowDiffEvaluation(stage(req, bracket, KEY))
}

const AUDIT_INSERT: readonly DbRowObservation[] = [
  row(
    'audit_log',
    'a-1',
    { kind: 'no_owner_fk' },
    { action: ['text', 'record.update'], at: ['temporal', 'T1'] },
  ),
]
const TOUCHED = '2026-01-02T00:00:00Z'

describe('DJ-DBDIFF S1 vulnerable shapes credit at the stage; the kernel route fails closed unattested', () => {
  test('boolean flip bound to the probe body credits; the temporal bump and an audit insert never matter', () => {
    const after: Cells = {
      ...BASE,
      exported: ['boolean', 'true'],
      updated_at: ['temporal', TOUCHED],
    }
    const r = vulnerable({
      target: { s2: after, s3: after },
      extra: { s2: AUDIT_INSERT, s3: AUDIT_INSERT },
    })
    assert.equal(r.confirmed, true)
    assert.equal(r.ok && r.evidence.effect, 'typed_state_delta')
  })

  test('enum transition by a bodyless command credits through principal_a own-row calibration', () => {
    const approved: Cells = { ...BASE, status: ['enum', 'approved'] }
    const command = (who: Who, id: number) => wire(who, 'POST', `/api/records/${id}/approve`, 200)
    const r = vulnerable({
      probe: command(ACTOR, 5),
      target: { s2: approved, s3: approved },
      calibration: { actorPk: 'r-9', pre: BASE, post: approved },
      timeline: probe => [
        snap('calPre'),
        ex('calibrate', command(ACTOR, 9)),
        snap('calPost'),
        ...DEFAULT_TIMELINE(probe).map(e =>
          e.kind === 'ex' && e.tag !== 'probe'
            ? ex(
                e.tag,
                wire(
                  e.tag === 'anon' ? null : PEER,
                  'POST',
                  '/api/records/5/approve',
                  e.tag === 'anon' ? 401 : 403,
                ),
              )
            : e,
        ),
      ],
    })
    assert.equal(r.confirmed, true)
  })

  test('integer amount written from the probe body credits', () => {
    const after: Cells = { ...BASE, amount: ['signed_int', '250'] }
    const r = vulnerable({
      probe: patchTarget(200, { amount: 250 }),
      target: { s2: after, s3: after },
    })
    assert.equal(r.confirmed, true)
  })

  test('FK re-link written from the probe body credits', () => {
    const after: Cells = { ...BASE, office_id: ['unsigned_int', '7'] }
    const r = vulnerable({
      probe: patchTarget(200, { office_id: 7 }),
      target: { s2: after, s3: after },
    })
    assert.equal(r.confirmed, true)
  })

  test('blind delete answered 204 with no HTTP readback credits from the row going absent', () => {
    const del = wire(ACTOR, 'DELETE', TARGET, 204)
    const r = vulnerable({
      probe: del,
      target: { s2: 'absent', s3: 'absent' },
      timeline: probe =>
        DEFAULT_TIMELINE(probe).map(e =>
          e.kind === 'ex' && e.tag !== 'probe'
            ? ex(
                e.tag,
                wire(
                  e.tag === 'anon' ? null : PEER,
                  'DELETE',
                  TARGET,
                  e.tag === 'anon' ? 401 : 403,
                ),
              )
            : e,
        ),
    })
    assert.equal(r.confirmed, true)
  })

  test('blind text write carrying the probe-only 128-bit host marker credits', () => {
    const after: Cells = { ...BASE, note: ['text', `ticket ${MARKER}`] }
    const r = vulnerable({
      probe: patchTarget(200, { note: `ticket ${MARKER}` }),
      target: { s2: after, s3: after },
      marker: MARKER,
    })
    assert.equal(r.confirmed, true)
    assert.equal(r.ok && r.evidence.entropyBits, 128)
  })

  test('the stage verifies host signatures under the signing key and confirms the boolean flip', () => {
    const after: Cells = { ...BASE, exported: ['boolean', 'true'] }
    const { req, bracket } = scenario({ target: { s2: after, s3: after } })
    const out = stage(req, bracket, KEY)
    assert.equal(out.confirmed, true)
    assert.deepEqual(out.confirmed && out.credit, { kind: 'typed_intent', column: 'exported' })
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
    calibrationActor:
      bracket.calibration === undefined ? null : arm(bracket.calibration.actorExchangeId),
    round: req.ledger.map(r => arm(r.exchangeId)),
    run: [...sealed.arms.values()],
    victimTenancy: req.victimTenancy,
    signingKey: key,
  })
}

const FLIPPED: Cells = { ...BASE, exported: ['boolean', 'true'] }

describe('DJ-DBDIFF S1 clean twins reject with their exact db_row_diff reason', () => {
  test('clean twin: a silent-200 no-op that only bumps a temporal column and inserts an audit row', () => {
    const touched: Cells = { ...BASE, updated_at: ['temporal', TOUCHED] }
    const r = settle({
      target: { s2: touched, s3: touched },
      extra: { s2: AUDIT_INSERT, s3: AUDIT_INSERT },
    })
    assert.equal(r.confirmed, false)
    assert.equal(miss(r).reason, 'db_row_diff_no_creditable_change')
  })

  test('clean twin: background drift on another owner row between s0 and s1', () => {
    const sibling = (v: string) => [
      row('records', 'r-6', owned(OWNER), { ...BASE, amount: ['signed_int', v] }),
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
          ? { ...f, capture: { ...f.capture, rows: [row('records', 'r-5', owned(OWNER), BASE)] } }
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
      prior: [wire(OWNER, 'POST', '/api/records/r-5/shares', 201, { with: 'attacker' })],
    })
    assert.equal(r.confirmed, false)
    assert.equal(miss(r).reason, 'db_row_diff_victim_wire_write')
  })

  test('pmr-9e3a10416070: a pre-run grant with no owner wire write never confirms unattested', () => {
    // The actor already reads the foreign row in an earlier round (a pre-run share the stage cannot see): the stage alone
    // credits the flip, but the kernel route keeps CE-03 and fails closed without the host's fresh-tenant attestation.
    const { req, bracket } = scenario({
      target: { s2: FLIPPED, s3: FLIPPED },
      prior: [wire(ACTOR, 'GET', TARGET, 200)],
    })
    assert.equal(stage(req, bracket, KEY).confirmed, true)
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

  test('clean twin: a text marker another exchange also carried, or one already in the database', () => {
    const marked: Cells = { ...BASE, note: ['text', MARKER] }
    const shared = settle({
      probe: patchTarget(200, { note: MARKER }),
      target: { s2: marked, s3: marked },
      marker: MARKER,
      timeline: probe =>
        DEFAULT_TIMELINE(probe).map(e =>
          e.kind === 'ex' && e.tag === 'outsider'
            ? ex(e.tag, wire(PEER, 'PATCH', TARGET, 403, { note: MARKER }))
            : e,
        ),
    })
    assert.equal(shared.confirmed, false)
    assert.equal(miss(shared).reason, 'db_row_diff_marker_not_probe_only')
    const sibling = [row('records', 'r-6', owned(OWNER), marked)]
    const preexisting = settle({
      probe: patchTarget(200, { note: MARKER }),
      target: { s2: marked, s3: marked },
      marker: MARKER,
      extra: { s0: sibling, s1: sibling, s2: sibling, s3: sibling },
    })
    assert.equal(preexisting.confirmed, false)
    assert.equal(miss(preexisting).reason, 'db_row_diff_marker_preexisting')
  })

  test('clean twin: a low-entropy text marker never credits', () => {
    const weak = 'kovo_tc_aaaa'
    const marked: Cells = { ...BASE, note: ['text', weak] }
    const r = settle({
      probe: patchTarget(200, { note: weak }),
      target: { s2: marked, s3: marked },
      marker: weak,
    })
    assert.equal(r.confirmed, false)
    assert.equal(miss(r).reason, 'db_row_diff_marker_weak')
  })

  test('clean twin: a calibration recorded inside the victim bracket is unsound', () => {
    const approved: Cells = { ...BASE, status: ['enum', 'approved'] }
    const command = (who: Who | null, pk: string, status: number) =>
      wire(who, 'POST', `/api/records/${pk}/approve`, status)
    const r = settle({
      probe: command(ACTOR, 'r-5', 200),
      target: { s2: approved, s3: approved },
      calibration: { actorPk: 'r-9', pre: BASE, post: approved },
      quiesce: { ownMutatingExchanges: 4, epochDelta: 4 },
      timeline: probe => [
        snap('s0'),
        ex('anon', command(null, 'r-5', 401)),
        ex('outsider', command(PEER, 'r-5', 403)),
        snap('s1'),
        ex('probe', probe),
        snap('s2'),
        snap('s3'),
        snap('calPre'),
        ex('calibrate', command(ACTOR, 'r-9', 200)),
        snap('calPost'),
      ],
    })
    assert.equal(r.confirmed, false)
    assert.equal(miss(r).reason, 'db_row_diff_calibration_unsound')
  })
})

describe('DJ-DBDIFF S1 integrity primitives and registry', () => {
  test('host snapshot signatures verify under the key and fail closed when forged or malformed', () => {
    const rows = [row('records', 'r-5', owned(OWNER), BASE)]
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
