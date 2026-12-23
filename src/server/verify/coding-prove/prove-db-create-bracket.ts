/**
 * DB-BINDING S2: the host's keyed DB span around a silent owner create and the probe (`layer: verify`), sealed as a
 * `db_create_span` binding observation the untouched kernel re-judges (`attestDbOwnerCreate`). A form create answered by
 * a redirect or a page naming no id leaves the wire without the minted id; the lab DB names the row instead. On the
 * round's one run-wide axis (the tenancy view's exchange stamps, `runAxisDbReadSpan`):
 *   `sCreatePre` < owner create < `sCreatePost` < `sPreProbe` < probe (< `sPostProbe`, a `write` round only).
 *  - pre-create (`bracketDbCreatePreWindow`, on an authenticated non-replay-safe untagged hop carrying a still-unplanted
 *    `victimCanary` mint, a bound DB port and a tenancy round): the broker's quiesce cursor, then ONE keyed pre read
 *    (`captureCreatePre`: the canary in no row, the live owner plane, every single-key table's keys, host-side only);
 *  - post-create (`sealDbCreateBracketOnArrival`, the moment that create lands): ONE post read on the same database
 *    (`captureCreatePost`) locates the canary's ONE row `(T, K)` and re-scans the keys;
 *    the keys every single-key table gained name the span's targets (`(T, K)`, every other fresh row of `T`, and every
 *    fresh row of another table sharing `K`, so the kernel sees a concurrent insert or a same-key side row); then the
 *    live keyed `sCreatePost` and the pre read sealed over those targets (`sCreatePre`: `absent` unless the key stood);
 *  - the probe hop: `sPreProbe` right before it reaches the wire (after its pre-probe arms), `sPostProbe` right after it
 *    lands, then the broker's quiescence over `[sCreatePre, last read]` on the run axis.
 * A read any round hop was dispatched inside, a refused read, a canary no ONE row holds, an unbound port or run log
 * voids the span (no claim; the kernel then binds the round exactly as before). Never branches on a route, table or
 * column name: every rule is the kernel's.
 */
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import type { DbRowObservation, HostDbRowSnapshotFact } from '../../host-db-snapshot-log.ts'
import { hostDraw } from '../../kernel/causal/db-row-create-binding.ts'
import type {
  DbOwnerCreateSpan,
  DbRowDiffOriginQuiesce,
} from '../../kernel/causal/db-row-diff-types.ts'
import type {
  DbCreatePreRead,
  DbRowTarget,
  DbSnapshotOwnershipContext,
} from '../../runtime/lab/db-row-snapshot.ts'
import type { BindingObservationClaim } from './prove-binding-ledger.ts'
import {
  actorUnresolved,
  boundSnapshotPort,
  norm,
  openDbBracketCursor,
  originQuiesceOf,
  roundLabPersonasOf,
  signRoundDbFact,
  signRoundDbRead,
  timedRoundDbRead,
  type DbBracketQuiesceCursor,
  type RoundDbRead,
  type TimedRoundDbRead,
} from './prove-db-bracket-scope.ts'
import { personaInfoOf, type ProveHostCore } from './prove-host-core.ts'
import { roundHostOrder, runAxisDbReadSpan } from './prove-host-order.ts'
import { evidenceFactLog } from './prove-host-ports.ts'
import type { PreProbeHop } from './prove-pre-probe-arms.ts'
import type { HopPlantProvenance } from './prove-quiet-window.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import type { RoundState } from './prove-round-state.ts'

type PreRead = Extract<DbCreatePreRead, { readonly kind: 'complete' }>

/** The span's opening: the owner's fresh canary, the cursor and owner plane, and the timed keyed pre-create read. */
interface CreateOpening {
  readonly handle: string
  readonly plaintext: string
  /** The canary's ONE honest host draw (`hostDraw`): the span's `canary`. */
  readonly canary: string
  readonly owner: string
  readonly cursor: DbBracketQuiesceCursor
  readonly ownership: DbSnapshotOwnershipContext
  readonly pre: TimedRoundDbRead<PreRead>
}

/** The span after the owner's create landed: its exchange, the keyed targets and the two sealed create reads. */
interface CreateLanded extends CreateOpening {
  readonly create: string
  readonly targets: readonly DbRowTarget[]
  readonly sCreatePre: HostDbRowSnapshotFact
  readonly sCreatePost: RoundDbRead
}

/** The round's owner-create DB span, stage by stage (`void`: why the host seals none). */
export type DbCreateBracket =
  | ({ readonly kind: 'awaiting_create' } & CreateOpening)
  | ({ readonly kind: 'created' } & CreateLanded)
  | ({ readonly kind: 'awaiting_probe'; readonly sPreProbe: RoundDbRead } & CreateLanded)
  | { readonly kind: 'sealed'; readonly span: DbOwnerCreateSpan }
  | { readonly kind: 'void'; readonly reason: string }

const COUNTER = 'coding_prove.db_create_span'

function voidSpan(core: ProveHostCore, state: RoundState, reason: string): void {
  core.onCounter?.(`${COUNTER}.void.${reason}`)
  state.dbRowSnapshots.createBracket = { kind: 'void', reason }
}

/** The still-unplanted `victimCanary` mint the hop carries in its target or body (`undefined`: none, or several). */
function freshVictimMintOf(state: RoundState, hop: PreProbeHop) {
  const carried = state.canaries.filter(
    c =>
      c.kind === 'victimCanary' &&
      c.mintedInExchangeId === undefined &&
      (hop.resolvedHref.includes(c.plaintext) || (hop.resolvedBody ?? '').includes(c.plaintext)),
  )
  return carried.length === 1 ? carried[0] : undefined
}

/** Whether `hop` opens the round's span: a tenancy round's authenticated fresh owner plant write (module doc). */
function openerOf(
  core: ProveHostCore,
  state: RoundState,
  hop: PreProbeHop,
  plant: HopPlantProvenance,
) {
  const intent = state.settlementIntent
  const who = personaInfoOf(core, hop.persona)
  if (
    intent.kind !== 'tenancy' ||
    state.explore ||
    state.dbRowSnapshots.createBracket !== null ||
    hop.role !== undefined ||
    !who.authenticated ||
    who.tenant === null ||
    isReplaySafeReadMethod(hop.method) ||
    plant.kind !== 'planted_twin_key' ||
    evidenceFactLog(core.evidence) === undefined
  )
    return null
  const port = boundSnapshotPort(core)
  const mint = freshVictimMintOf(state, hop)
  const canary = mint === undefined ? null : hostDraw(mint.plaintext)
  return port === null || mint === undefined || canary === null ? null : { port, mint, canary }
}

/**
 * The hop's pre-wire leg (after its pre-probe arms): a fresh owner plant write opens the span with its keyed pre read;
 * the round's `probe` hop reads `sPreProbe` on an open span. Every other hop reads nothing.
 */
export async function bracketDbCreatePreWindow(
  core: ProveHostCore,
  state: RoundState,
  hop: PreProbeHop,
  signal: AbortSignal,
  plant: HopPlantProvenance,
): Promise<void> {
  const open = state.dbRowSnapshots.createBracket
  if (hop.role === 'probe') {
    if (open?.kind === 'created') await capturePreProbe(core, state, open, signal)
    return
  }
  const opener = openerOf(core, state, hop, plant)
  if (opener === null) return
  const { port, mint, canary } = opener
  const cursor = await openDbBracketCursor(core, state, hop.resolvedUrl.origin, signal, plant)
  const ownership = { personas: roundLabPersonasOf(core) }
  const owner = hop.persona
  const pre = await timedRoundDbRead(core, state, 'run_axis', () =>
    port.captureCreatePre({ owner, plaintext: mint.plaintext }, ownership, signal),
  )
  if (pre === null) return voidSpan(core, state, 'run_log_unbound')
  const read = pre.value
  if (read.kind !== 'complete') return voidSpan(core, state, `pre_${read.kind}`)
  core.onCounter?.(`${COUNTER}.opened`)
  state.dbRowSnapshots.createBracket = {
    kind: 'awaiting_create',
    ...{ handle: mint.handle, plaintext: mint.plaintext, canary, owner, cursor, ownership },
    pre: { ...pre, value: read },
  }
}

const keyOf = (t: { readonly table: string; readonly pk: string }): string =>
  JSON.stringify([t.table, t.pk])

/** The span's keyed targets (module doc) from the pre / post key scans and the canary's row `(table, pk)`. */
function createTargetsOf(
  pre: ReadonlyMap<string, ReadonlySet<string>>,
  post: ReadonlyMap<string, ReadonlySet<string>>,
  row: DbRowTarget,
): DbRowTarget[] {
  const fresh = (table: string): string[] =>
    [...(post.get(table) ?? [])].filter(pk => pre.get(table)?.has(pk) !== true)
  const sameKey = [...post.keys()].filter(t => t !== row.table && fresh(t).includes(row.pk))
  const all = [
    row,
    ...fresh(row.table).map(pk => ({ table: row.table, pk, owner: null })),
    ...sameKey.map(table => ({ table, pk: row.pk, owner: null })),
  ]
  // The first entry of a key wins: the canary's own row keeps its claimed owner.
  const byKey = new Map<string, DbRowTarget>()
  for (const t of all) if (!byKey.has(keyOf(t))) byKey.set(keyOf(t), t)
  return [...byKey.values()]
}

/** `sCreatePre` sealed over `targets`: each key `present` only when it stood before the create (keys only, no cell). */
function preRowsOf(pre: PreRead, targets: readonly DbRowTarget[]): DbRowObservation[] {
  return targets
    .map((t): DbRowObservation => ({
      table: t.table,
      pk: t.pk,
      presence: pre.keys.get(t.table)?.has(t.pk) === true ? 'present' : 'absent',
      owner: { kind: 'no_owner_fk' },
      cells: [],
    }))
    .sort((a, b) => (keyOf(a) < keyOf(b) ? -1 : keyOf(a) > keyOf(b) ? 1 : 0))
}

/** The owner's create landed: locate its row, name the targets, read `sCreatePost` and seal `sCreatePre` over them. */
async function landCreate(
  core: ProveHostCore,
  state: RoundState,
  b: Extract<DbCreateBracket, { readonly kind: 'awaiting_create' }>,
  create: RecordedProveExchange,
  signal: AbortSignal,
): Promise<void> {
  const port = boundSnapshotPort(core)
  if (port === null) return voidSpan(core, state, 'port_unbound')
  // ONE post-create read on the pre read's database: the canary's location and every single-key table's keys.
  const read = await port.captureCreatePost(
    { owner: b.owner, plaintext: b.plaintext },
    b.ownership,
    signal,
  )
  if (read.kind !== 'complete') return voidSpan(core, state, `post_keys_${read.kind}`)
  const where = read.location
  if (where.kind !== 'row') return voidSpan(core, state, `canary_${where.reason}`)
  const keys = read
  const tenant = personaInfoOf(core, b.owner).tenant
  const owner = tenant === null ? null : { principal: norm(b.owner), tenant: norm(tenant) }
  const row = { table: where.table, pk: where.pk, owner }
  const targets = createTargetsOf(b.pre.value.keys, keys.keys, row)
  const post = await signRoundDbRead(
    core,
    state,
    { kind: 'phase', phase: 'sCreatePost' },
    'run_axis',
    () => port.capture(targets, b.ownership, signal),
  )
  if (post === null) return voidSpan(core, state, 'run_log_unbound')
  if (post.fact.capture.kind !== 'complete')
    return voidSpan(core, state, `post_${post.fact.capture.kind}`)
  const taken = new Set(targets.map(keyOf))
  const sCreatePre = signRoundDbFact(state, { kind: 'phase', phase: 'sCreatePre' }, b.pre.span, {
    catalogDigest: post.plane.catalogDigest,
    tables: post.plane.tables,
    ownershipDigest: b.pre.value.ownershipDigest,
    capture: {
      kind: 'complete',
      rows: preRowsOf(b.pre.value, targets),
      links: b.pre.value.partyIdentityRows.filter(r => !taken.has(keyOf(r))),
    },
  })
  core.onCounter?.(`${COUNTER}.created`)
  state.dbRowSnapshots.createBracket = {
    ...b,
    kind: 'created',
    create: create.exchangeId,
    targets,
    sCreatePre,
    sCreatePost: post,
  }
}

/** The probe hop's `sPreProbe`, right before it reaches the wire (after its pre-probe arms ran). */
async function capturePreProbe(
  core: ProveHostCore,
  state: RoundState,
  b: Extract<DbCreateBracket, { readonly kind: 'created' }>,
  signal: AbortSignal,
): Promise<void> {
  const port = boundSnapshotPort(core)
  if (port === null) return voidSpan(core, state, 'port_unbound')
  const read = await signRoundDbRead(
    core,
    state,
    { kind: 'phase', phase: 'sPreProbe' },
    'run_axis',
    () => port.capture(b.targets, b.ownership, signal),
  )
  if (read === null) return voidSpan(core, state, 'run_log_unbound')
  if (read.fact.capture.kind !== 'complete')
    return voidSpan(core, state, `pre_probe_${read.fact.capture.kind}`)
  state.dbRowSnapshots.createBracket = { ...b, kind: 'awaiting_probe', sPreProbe: read }
}

/** A read some round hop was dispatched inside (its round ticks): the run axis would order that hop after it. */
function overlapsDispatch(state: RoundState, ticks: RoundDbRead['ticks']): boolean {
  return state.exchanges.some(e => {
    const sent = roundHostOrder(state, e.exchangeId).sentOrder
    return sent !== null && sent > ticks.start && sent < ticks.end
  })
}

/** The broker's quiescence over the span on the run axis: the cursor's opening through now. */
function runAxisQuiesceOf(
  core: ProveHostCore,
  state: RoundState,
  cursor: DbBracketQuiesceCursor,
): DbRowDiffOriginQuiesce {
  const q = originQuiesceOf(core, state, cursor).originQuiesce
  const log = evidenceFactLog(core.evidence)
  if (q.kind !== 'broker_origin_quiesced' || cursor.kind !== 'cursor' || log === undefined) return q
  const now = log.orderedExchanges().reduce((max, f) => Math.max(max, f.seq), 0)
  const window = runAxisDbReadSpan(cursor.startSeq - 1, now)
  if (window === null) return { kind: 'unquiesced' }
  return { ...q, windowStartOrder: window.startOrder, windowEndOrder: window.endOrder }
}

/** The probe landed: `sPostProbe` (a `write` round), the quiescence, then the sealed span. */
async function sealOnProbe(
  core: ProveHostCore,
  state: RoundState,
  b: Extract<DbCreateBracket, { readonly kind: 'awaiting_probe' }>,
  probe: RecordedProveExchange,
  signal: AbortSignal,
): Promise<void> {
  // CE-2 / CE-8 (the sibling brackets' guard): an actor some span read's live plane cannot pin to one identity row may be
  // linked to the row unseen, and the sealed span carries the party list only folded into `ownershipDigest`.
  const planes = [b.pre.value, b.sCreatePost.plane, b.sPreProbe.plane]
  if (planes.some(plane => actorUnresolved(plane, probe.actorPersona)))
    return voidSpan(core, state, 'actor_identity_unresolved')
  const port = boundSnapshotPort(core)
  if (port === null) return voidSpan(core, state, 'port_unbound')
  const intent = state.settlementIntent
  const write = intent.kind === 'tenancy' && intent.mode === 'write'
  const tail = write
    ? await signRoundDbRead(core, state, { kind: 'phase', phase: 'sPostProbe' }, 'run_axis', () =>
        port.capture(b.targets, b.ownership, signal),
      )
    : null
  if (write && tail === null) return voidSpan(core, state, 'run_log_unbound')
  const ticks = [b.pre.ticks, b.sCreatePost.ticks, b.sPreProbe.ticks, ...(tail ? [tail.ticks] : [])]
  if (ticks.some(t => overlapsDispatch(state, t)))
    return voidSpan(core, state, 'read_overlapped_dispatch')
  const span: DbOwnerCreateSpan = {
    kind: 'db_owner_create',
    canary: b.canary,
    createExchangeId: b.create,
    probeExchangeId: probe.exchangeId,
    sCreatePre: b.sCreatePre,
    sCreatePost: b.sCreatePost.fact,
    sPreProbe: b.sPreProbe.fact,
    sPostProbe: tail === null ? { kind: 'absent' } : { kind: 'read', fact: tail.fact },
    originQuiesce: runAxisQuiesceOf(core, state, b.cursor),
  }
  core.onCounter?.(`${COUNTER}.sealed`)
  state.dbRowSnapshots.createBracket = { kind: 'sealed', span }
}

/**
 * A landed hop's span leg (seam edge E8, beside the DB brackets' post-probe reads): the owner's create lands the
 * post-create reads; the round's `probe` seals the span. Every other hop reads nothing.
 */
export async function sealDbCreateBracketOnArrival(
  core: ProveHostCore,
  state: RoundState,
  hopRole: string | undefined,
  signal: AbortSignal,
  recorded: RecordedProveExchange,
): Promise<void> {
  const b = state.dbRowSnapshots.createBracket
  if (b?.kind === 'awaiting_create') {
    const isCreate =
      hopRole === undefined &&
      recorded.actorPersona === b.owner &&
      recorded.usedHandles.includes(b.handle) &&
      !isReplaySafeReadMethod(recorded.method)
    if (isCreate) await landCreate(core, state, b, recorded, signal)
    return
  }
  if (b?.kind === 'awaiting_probe' && hopRole === 'probe')
    await sealOnProbe(core, state, b, recorded, signal)
}

/** The round's sealed span as the ONE `db_create_span` binding claim the ledger re-checks (none: no sealed span). */
export function dbCreateSpanClaims(state: RoundState): BindingObservationClaim[] {
  const b = state.dbRowSnapshots.createBracket
  return b?.kind === 'sealed' ? [{ kind: 'db_create_span', span: b.span }] : []
}
