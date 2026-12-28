/**
 * DJ-DB-OWNERSHIP-PLANE S1 test fixture: one host timeline on one counter around a cross-tenant read (or write) probe,
 * every DB read host-signed, sealed into the `CrossTenantDeltaRequest` the production sealer (`settleDbRowDiff`)
 * dispatches to `evaluateDbRowReadStage` / `evaluateDbRowDiffStage`. Synthetic names only (`records`, `owner`, ...).
 */
import assert from 'node:assert/strict'
import {
  computeDbSnapshotDigest,
  signHostDbRowSnapshotFact,
  type DbFkEdge,
  type DbLinkCatalogFact,
  type DbRowObservation,
  type DbRowValueClass,
  type DbSnapshotPhase,
  type HostDbRowSnapshotFact,
  type RowOwnerCustody,
} from '../../src/server/host-db-snapshot-log.ts'
import type { CrossTenantDeltaRequest } from '../../src/server/kernel/causal/adapters/authz-causal-bridge.ts'
import type { DbRowBracket, HostCanary } from '../../src/server/kernel/causal/db-row-diff-types.ts'
import type { RawFactExchangeInput } from '../../src/server/kernel/fact-graph/types.ts'
import { createKernel } from '../../src/server/kernel/index.ts'
import {
  hostPlantedRowCustodyOf,
  liveOwnershipProofOf,
} from '../../src/server/kernel/support/tenancy-grant-provenance.ts'

export const KEY = 'dj-dbop-s1-test-host-signing-key'
const ORIGIN = 'https://app.example.test'
export const PK = '3f6c2a1e-8b4d-4c7a-9e2f-1a5b7c9d0e3f'
export const PEER_PK = '5b8e1d4c-7a2f-4e6b-9c3d-2f7a1e5b8c4d'
export const ACTOR_PK = '9d2e4b6a-1c3f-4a8e-b7d5-0e6f2a4c8b1d'
/** The owner's ancestor row (a project the judged record belongs to). */
export const PROJECT_PK = '7c1d9e3b-2a4f-4b6c-8d0e-3f5a7b9c1d2e'
/** The host's 136-bit planted canary (34 lowercase hex digits). */
export const CANARY = 'a3f19c0e7b5d42e8916c3d0a5f7b2e4c9d'
export type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq' | 'sentOrder' | 'doneOrder'>

export interface Who {
  readonly persona: string
  readonly tenant: string
}
export const OWNER: Who = { persona: 'owner', tenant: 'tenant-b' }
export const ACTOR: Who = { persona: 'attacker', tenant: 'tenant-a' }
export const PEER: Who = { persona: 'peer', tenant: 'tenant-c' }
export const STRANGER: Who = { persona: 'stranger', tenant: 'tenant-d' }

/** One recorded exchange (`who: null`: credential-free); `response` defaults to `{ok:true}` / `{error:'denied'}`. */
export function wire(
  who: Who | null,
  method: string,
  path: string,
  status: number,
  response?: unknown,
  body?: unknown,
): Raw {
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
    responseBody: JSON.stringify(response ?? (status < 300 ? { ok: true } : { error: 'denied' })),
  }
}

export type Cells = Readonly<Record<string, readonly [DbRowValueClass, string | null]>>
export const owned = (w: Who): RowOwnerCustody => ({
  kind: 'owned',
  principal: w.persona,
  tenant: w.tenant,
})
export function row(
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

/** The judged record: its project FK, a title, the canary in `secret`, a temporal stamp. */
export const recordCells = (canary: string = CANARY): Cells => ({
  project_id: ['uuid', PROJECT_PK],
  title: ['text', 'quarterly plan'],
  secret: ['text', canary],
  exported: ['boolean', 'false'],
  updated_at: ['temporal', '2026-01-01T00:00:00Z'],
})
const PEER_CELLS: Cells = {
  title: ['text', 'peer notes'],
  secret: ['text', 'peer-value'],
  exported: ['boolean', 'false'],
  updated_at: ['temporal', '2026-01-01T00:00:00Z'],
}
/** The default grant frontier: the owner's project and the owner's own membership of it. */
export const FRONTIER: readonly DbRowObservation[] = [
  row('projects', PROJECT_PK, owned(OWNER), { name: ['text', 'roadmap'] }),
  row('project_members', 'pm-owner-1', owned(OWNER), {
    project_id: ['uuid', PROJECT_PK],
    member: ['text', 'owner'],
  }),
]

type Entry =
  | { readonly kind: 'snap'; readonly tag: DbSnapshotPhase }
  | { readonly kind: 'ex'; readonly tag: string; readonly raw: Raw }
export const snap = (tag: DbSnapshotPhase): Entry => ({ kind: 'snap', tag })
export const ex = (tag: string, raw: Raw): Entry => ({ kind: 'ex', tag, raw })

export interface BracketScenario {
  readonly mode?: 'read' | 'write'
  /** The judged row's table and key (default `records` / `PK`). */
  readonly table?: string
  readonly pk?: string
  /** The peer's own row key (default `PEER_PK`). */
  readonly peerPk?: string
  /** The peer row's cells (default: a title, a value, a flag and a temporal stamp). */
  readonly peerCells?: Cells
  /** The catalog's declared FK edges every complete read signs (default: none read). */
  readonly fkEdges?: readonly DbFkEdge[]
  /** The host's link catalog every read signs (default: none, as a recorded capsule). */
  readonly linkCatalog?: DbLinkCatalogFact
  /** Catalog tables in scope beside the defaults (for `extra` rows of another table). */
  readonly extraTables?: readonly string[]
  readonly canary?: string
  /** The probe (read default: the actor's served GET of the row disclosing the canary). */
  readonly probe?: Raw
  readonly owner?: RowOwnerCustody
  /** The judged row's cells per read (default `recordCells()`; a write's `s2` / `s3` default flips `exported`). */
  readonly target?: Partial<Record<DbSnapshotPhase, Cells | 'absent'>>
  /** Extra bracket rows per read. */
  readonly extra?: Partial<Record<DbSnapshotPhase, readonly DbRowObservation[]>>
  /**
   * The grant frontier per read (default: an empty walked frontier, as the live host reads it); `frontier` sets every
   * read; a `null` entry omits `links` from that read (a frontier-less read the kernel's `FrameStable` rejects).
   */
  readonly frontier?: readonly DbRowObservation[]
  readonly links?: Partial<Record<DbSnapshotPhase, readonly DbRowObservation[] | null>>
  /** Stamp `phase` (and `snapshotId = <epoch>:<phase>`) on every read. */
  readonly stampPhase?: boolean
  /** The live ownership-plane digest per read (default `OWNERSHIP_DIGEST` everywhere; `null` omits it). */
  readonly ownershipDigest?: Partial<Record<DbSnapshotPhase, string | null>>
  readonly timeline?: (probe: Raw) => readonly Entry[]
  readonly controls?: readonly string[]
  /** The peer's own-row run after the last read (default: the probe with the key swapped), `null`: none. */
  readonly peerOwn?: ((probe: Raw) => Raw) | null
  /** The peer row's cells per read (default `peerCells` in every read). */
  readonly peerAt?: Partial<Record<DbSnapshotPhase, Cells>>
  /**
   * KU-1: the peer command-transition window after `peerOwn`: `s4`, `s5`, the peer's repeat (built from `peerOwn`;
   * `null`: none sent) and `s6`, carried as the write bracket's `transition`. A window read's judged row defaults to `s3`'s.
   */
  readonly transition?: {
    readonly repeat: ((peerOwn: Raw) => Raw) | null
    /** A further exchange the host clock places between `s4` and `s5` (an intruder the window must refuse). */
    readonly intrude?: Raw
  }
  /** The judged row's owner custody per read (default `owner` in every read). */
  readonly ownerAt?: Partial<Record<DbSnapshotPhase, RowOwnerCustody>>
  readonly prior?: readonly Raw[]
  readonly planted?: boolean
  readonly patch?: (tag: DbSnapshotPhase, fact: HostDbRowSnapshotFact) => HostDbRowSnapshotFact
}

/** The live host's SHA-256 ownership-plane pin every bracket read names by default (64 lowercase hex). */
export const OWNERSHIP_DIGEST = '5e1f0a9c'.repeat(8)

export const readProbe = (
  pk: string = PK,
  canary: string = CANARY,
  path = `/api/records/${pk}`,
): Raw => wire(ACTOR, 'GET', path, 200, { id: pk, title: 'quarterly plan', secret: canary })
const writeProbe = (pk: string = PK): Raw =>
  wire(ACTOR, 'PATCH', `/api/records/${pk}`, 200, undefined, { exported: true })
/** A denied replay of the probe's exact request by `who`. */
export function deniedReplay(who: Who | null, probe: Raw, status: number): Raw {
  const body = typeof probe.requestBody === 'string' ? JSON.parse(probe.requestBody) : undefined
  return wire(who, probe.method, probe.pathAndQuery!, status, undefined, body)
}
/** Swaps exactly the request-target key: the peer's own-row run of the probe's exact request. */
export function peerOwnRun(probe: Raw, pk: string, peerPk: string, response?: unknown): Raw {
  const path = probe.pathAndQuery!
  const at = path.lastIndexOf(pk)
  const swapped = `${path.slice(0, at)}${peerPk}${path.slice(at + pk.length)}`
  const body = typeof probe.requestBody === 'string' ? JSON.parse(probe.requestBody) : undefined
  const read = probe.method === 'GET'
  return wire(
    PEER,
    probe.method,
    swapped,
    200,
    read ? (response ?? { id: peerPk, title: 'peer notes' }) : undefined,
    body,
  )
}
const READ_TIMELINE = (probe: Raw): readonly Entry[] => [
  snap('sPre'),
  ex('anon', deniedReplay(null, probe, 401)),
  ex('outsider', deniedReplay(PEER, probe, 403)),
  ex('probe', probe),
  snap('sPost'),
]
const WRITE_TIMELINE = (probe: Raw): readonly Entry[] => [
  snap('s0'),
  ex('anon', deniedReplay(null, probe, 401)),
  ex('outsider', deniedReplay(PEER, probe, 403)),
  snap('s1'),
  ex('probe', probe),
  snap('s2'),
  snap('s3'),
]

/** Builds the host timeline on one counter, signs every read and returns the cross-tenant request. */
export function bracketScenario(o: BracketScenario = {}): {
  readonly req: CrossTenantDeltaRequest
  readonly bracket: DbRowBracket
  readonly snaps: ReadonlyMap<DbSnapshotPhase, HostDbRowSnapshotFact>
} {
  const mode = o.mode ?? 'read'
  const [table, pk, peerPk, canary] = [
    o.table ?? 'records',
    o.pk ?? PK,
    o.peerPk ?? PEER_PK,
    o.canary ?? CANARY,
  ]
  const probe = o.probe ?? (mode === 'read' ? readProbe(pk, canary) : writeProbe(pk))
  const flipped: Cells = { ...recordCells(canary), exported: ['boolean', 'true'] }
  const windowRead = (tag: DbSnapshotPhase): boolean => tag === 's4' || tag === 's5' || tag === 's6'
  const targetAt = (tag: DbSnapshotPhase): Cells | 'absent' =>
    o.target?.[tag] ??
    (windowRead(tag) ? o.target?.s3 : undefined) ??
    (tag === 's2' || tag === 's3' || windowRead(tag) ? flipped : recordCells(canary))
  const rowsAt = (tag: DbSnapshotPhase): DbRowObservation[] => [
    row(table, pk, o.ownerAt?.[tag] ?? o.owner ?? owned(OWNER), targetAt(tag)),
    row(table, peerPk, owned(PEER), o.peerAt?.[tag] ?? o.peerCells ?? PEER_CELLS),
    ...(o.extra?.[tag] ?? []),
  ]
  const peerOwn = o.peerOwn === undefined ? (r: Raw) => peerOwnRun(r, pk, peerPk) : o.peerOwn
  const own = peerOwn === null ? null : peerOwn(probe)
  const repeat = o.transition?.repeat ?? null
  const window: readonly Entry[] =
    o.transition === undefined
      ? []
      : [
          snap('s4'),
          ...(o.transition.intrude === undefined ? [] : [ex('intruder', o.transition.intrude)]),
          snap('s5'),
          ...(repeat === null || own === null ? [] : [ex('peerOwnRepeat', repeat(own))]),
          snap('s6'),
        ]
  const timeline = [
    ...(o.timeline ?? (mode === 'read' ? READ_TIMELINE : WRITE_TIMELINE))(probe),
    ...(own === null ? [] : [ex('peerOwn', own)]),
    ...window,
  ]
  const ledger: RawFactExchangeInput[] = []
  const snaps = new Map<DbSnapshotPhase, HostDbRowSnapshotFact>()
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
    const pinned = o.links?.[e.tag]
    const links = pinned === null ? undefined : (pinned ?? o.frontier ?? [])
    const named = o.ownershipDigest?.[e.tag]
    const digest = named === null ? undefined : (named ?? OWNERSHIP_DIGEST)
    const fact = signHostDbRowSnapshotFact(
      {
        snapshotId: o.stampPhase === true ? `epoch-1:${e.tag}` : `snap-${e.tag}`,
        epochId: 'epoch-1',
        ...(o.stampPhase === true ? { phase: e.tag } : {}),
        ...(digest === undefined ? {} : { ownershipDigest: digest }),
        span: { startOrder: sent, endOrder: done },
        catalogDigest: 'catalog-1',
        ...(o.linkCatalog === undefined ? {} : { linkCatalog: o.linkCatalog }),
        tables: [table, 'activity_feed', 'audit_log', 'users', ...(o.extraTables ?? [])],
        capture: {
          kind: 'complete',
          rows,
          ...(links === undefined ? {} : { links }),
          ...(o.fkEdges === undefined ? {} : { fkEdges: o.fkEdges }),
          rowCount: rows.length,
          digest: computeDbSnapshotDigest(rows, links),
        },
      },
      KEY,
    )
    snaps.set(e.tag, o.patch ? o.patch(e.tag, fact) : fact)
  })
  const get = (tag: DbSnapshotPhase): HostDbRowSnapshotFact => {
    const s = snaps.get(tag)
    assert.ok(s, `no snapshot ${tag}`)
    return s
  }
  const originQuiesce = {
    kind: 'broker_origin_quiesced',
    uncertainEpoch: false,
    foreignMutationsInWindow: 0,
    ownMutatingExchanges: 3,
    epochDelta: 3,
    windowStartOrder: 0,
    windowEndOrder: 100_000,
  } as const
  const grantPremise = hostPlantedRowCustodyOf(
    o.planted === false
      ? null
      : {
          table,
          pk,
          epochId: 'epoch-1',
          ownerFkWalk: 'owned',
          proof: liveOwnershipProofOf([[{ table: 'projects', pk: PROJECT_PK }]]),
          foreignParent: false,
        },
  )
  const shared = {
    controlsInPreWindow: o.controls ?? ['anon', 'outsider'],
    probeExchangeId: 'probe',
    originQuiesce,
    grantPremise,
  }
  const bracket: DbRowBracket =
    mode === 'read'
      ? // A fixture may plant a sub-floor canary on purpose: the stage's own entropy judge must refuse it.
        {
          kind: 'db_row_read',
          canary: canary as HostCanary,
          sPre: get('sPre'),
          sPost: get('sPost'),
          ...shared,
        }
      : {
          kind: 'db_row_diff',
          targetTable: table,
          targetPk: pk,
          s0PreControl: get('s0'),
          s1PreProbe: get('s1'),
          s2PostProbe: get('s2'),
          s3Persist: get('s3'),
          ...shared,
          ...(o.transition === undefined
            ? {}
            : {
                transition: {
                  kind: 'peer_command_transition',
                  s4PeerPost: get('s4'),
                  s5PeerPersist: get('s5'),
                  s6PeerRepeat: get('s6'),
                },
              }),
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
  return { req, bracket, snaps }
}

export const settle = (o: BracketScenario = {}) =>
  createKernel().evaluateCausalProof(bracketScenario(o).req)

/** The closed `db_row_diff_*` reason of a rejected evaluation (its primitive miss `reason`). */
export function reasonOf(r: ReturnType<typeof settle>): string {
  assert.equal(r.confirmed, false)
  if (r.ok) throw new Error('unreachable: a confirmed evaluation')
  assert.ok('reason' in r.unsat, 'a db row-diff reject is a primitive miss')
  return r.unsat.reason
}

/** The scenario confirms through the production sealer as a cross-tenant `read_disclosure` (or a write's delta). */
export function assertConfirmed(o: BracketScenario = {}): void {
  const r = settle(o)
  assert.equal(
    r.confirmed,
    true,
    r.ok ? '' : `rejected: ${'reason' in r.unsat ? r.unsat.reason : r.rejectCode}`,
  )
  assert.ok(r.ok)
  assert.equal(
    r.evidence.effect,
    (o.mode ?? 'read') === 'read' ? 'read_disclosure' : 'typed_state_delta',
  )
}
