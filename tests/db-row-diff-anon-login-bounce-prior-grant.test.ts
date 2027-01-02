// @kernel
/**
 * Proof (P1 candidate 1, `cleanlyRefused` / 4D-03): an anonymous prior-run WRITE that commits a grant and then
 * bounces to the login page (`302 Location: /login`, no Set-Cookie) is not "a refusal that mutated nothing". The
 * run-quiet veto must still judge it by `crossMentions` (it names the judged row's key), exactly as the served `200`
 * claim of S8-2 vetoes (`db_row_diff_foreign_prior_write`). Paired TP: the default bracket keeps confirming, and an
 * anonymous login bounce naming no party never vetoes.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  computeDbSnapshotDigest,
  signHostDbRowSnapshotFact,
  type DbRowObservation,
  type DbRowValueClass,
  type HostDbRowSnapshotFact,
  type RowOwnerCustody,
} from '../src/server/host-db-snapshot-log.ts'
import {
  sealLedger,
  type CrossTenantDeltaRequest,
} from '../src/server/kernel/causal/adapters/authz-causal-bridge.ts'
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

/** The live host's SHA-256 ownership-plane pin (64 lowercase hex) every bracket read names. */
const OWNERSHIP_DIGEST = '5e1f0a9c'.repeat(8)
const KEY = 'djdbdiff-s1-test-host-signing-key'
const ORIGIN = 'https://app.example.test'
/** principal_b's row key: a high-entropy object id (a small serial key never addresses a row). */
const PK = '3f6c2a1e-8b4d-4c7a-9e2f-1a5b7c9d0e3f'
const TARGET = `/api/records/${PK}`
/** The third-tenant peer's own row of the judged table (its served own-row run of the probe's request, `peerOwn`). */
const PEER_PK = '5b8e1d4c-7a2f-4e6b-9c3d-2f7a1e5b8c4d'
const ASSIGNEE_0 = 'usr-3b9d7e1c5a'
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
const FLIPPED: Cells = { ...BASE, exported: ['boolean', 'true'] }

describe('4D-03 login bounce: an anonymous committed write that redirects to /login still faces the prior-grant veto', () => {
  const flipped = { target: { s2: FLIPPED, s3: FLIPPED }, planted: true } as const
  const reason = (o: Scenario): string => miss(settle(o)).reason
  /** A credential-free write answered by a clean login bounce (no cookie, empty complete body). */
  const bounce = (method: string, path: string, body: unknown): Raw => ({
    ...wire(null, method, path, 302, body),
    responseHeaders: { location: '/login' },
    responseBody: '',
  })

  test('paired TP: the default bracket confirms', () => {
    assert.equal(settle(flipped).confirmed, true)
  })

  test('paired TP: an anonymous login bounce naming no party never vetoes', () => {
    const login = bounce('POST', '/api/session', { remember: true })
    assert.equal(settle({ ...flipped, prior: [login] }).confirmed, true)
  })

  test('control: the served anonymous claim of the row vetoes (S8-2)', () => {
    const claim = wire(null, 'POST', `/api/claim/${PK.toUpperCase()}`, 200, {})
    assert.equal(reason({ ...flipped, prior: [claim] }), 'db_row_diff_foreign_prior_write')
  })

  test('clean twin: an anonymous claim of the row that commits then bounces to /login vetoes', () => {
    const claim = bounce('POST', `/api/claim/${PK.toUpperCase()}`, {})
    assert.equal(reason({ ...flipped, prior: [claim] }), 'db_row_diff_foreign_prior_write')
  })

  test('clean twin: an anonymous accept-invite form naming the actor and the row then bouncing to /login vetoes', () => {
    const accept = bounce('POST', '/api/invites/accept', {
      email: 'attacker@example.test',
      record: PK,
    })
    assert.equal(reason({ ...flipped, prior: [accept] }), 'db_row_diff_foreign_prior_write')
  })
})
