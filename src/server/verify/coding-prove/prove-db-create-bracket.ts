/**
 * DB-BINDING S2: the host's keyed DB span around a silent owner create and the probe (`layer: verify`), sealed as a
 * `db_create_span` binding observation the untouched kernel re-judges (`attestDbOwnerCreate`). A form create answered by
 * a redirect or a page naming no id leaves the wire without the minted id; the lab DB names the row instead. On the
 * round's one run-wide axis (the tenancy view's exchange stamps, `runAxisDbReadSpan`):
 *   `sCreatePre` < owner create < `sCreatePost` < `sPreProbe` < probe (< `sPostProbe`, a `write` or `delete` round only).
 *  - pre-create (`bracketDbCreatePreWindow`, on an authenticated non-replay-safe untagged or owner-setup hop carrying a still-unplanted
 *    `victimCanary` mint, a bound DB port and a tenancy or universal round): the lab databases' discovery (`discover`, under the
 *    round's own signal), the broker's quiesce cursor, then ONE keyed pre read (`captureCreatePre`: the canary in no row
 *    of any database and, per database, the live owner plane and every single-key table's keys, host-side only);
 *  - post-create (`sealDbCreateBracketOnArrival`, the moment that create lands): ONE post read across the same databases
 *    (`captureCreatePost`) locates the canary's ONE row `(T, K)` and re-scans the keys of its database, the one every
 *    later span read stays on (`capturePlant`; a database with no pre read voids the span: `pre_plant_missing`);
 *    the read keys name the span's targets (`(T, K)`, every other fresh row of `T`, and every row of another table
 *    sharing `K`, fresh or standing, so the kernel sees a concurrent insert or a same-key row the probe may address); then the
 *    live keyed `sCreatePost` and the pre read sealed over those targets (`sCreatePre`: `absent` unless the key stood);
 *  - each candidate probe hop (`probeCandidateOf`: the round's claimed `probe`, or an untagged authenticated non-owner
 *    hop whose URL or body carries the created row's key as a whole token, the hop a `kovo.http` + `kovo.bind({ probe })`
 *    script binds only after sending it): `sPreProbe` right before it reaches the wire (after its pre-probe arms,
 *    travelling with the hop as its `DbCreateProbeLeg`), `sPostProbe` right after it lands, then the broker's quiescence
 *    over `[sCreatePre, last read]` on the run axis, sealed into `sealedByProbe` under that probe's exchange id. The
 *    landed span stays open across candidates: a helper read never consumes it before the bound probe.
 * Every fresh `victimCanary` create opens its OWN span (`CreateSpanLedger`, keyed by the mint handle), so a second owner
 * create of the round is bound too; a probe is read and sealed for each landed span it is a candidate of.
 * A read any round hop was dispatched inside, a refused read, a canary no ONE row holds, an unbound port or run log
 * voids the span (a candidate's failure drops only that candidate; no claim, the kernel then binds the round exactly as
 * before), and a refused read's void names its cause (`<stage>_refused.<tag>`). A voided span re-opens on a later owner write carrying a fresh `victimCanary`. Every span read is bounded by
 * half the round's remaining clock (`boundedSpanRead`: a timed-out read voids the span, never the round clock). The settlement
 * claims the ONE span sealed for its bound probe (`dbCreateSpanClaims`). Never branches on a route, table or column
 * name: every rule is the kernel's.
 */
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import {
  captureOmitsTables,
  verifyHostDbRowSnapshotFact,
  type DbRowObservation,
  type HostDbRowSnapshotFact,
} from '../../host-db-snapshot-log.ts'
import { hostDraw } from '../../kernel/causal/db-row-create-binding.ts'
import { carriesToken } from '../../kernel/support/carries-token.ts'
import type {
  DbOwnerCreateSpan,
  DbRowDiffOriginQuiesce,
} from '../../kernel/causal/db-row-diff-types.ts'
import type {
  DbCreatePostRead,
  DbCreatePreRead,
  DbRowTarget,
  DbSnapshotOwnershipContext,
  PrePlantRead,
} from '../../runtime/lab/db-row-snapshot.ts'
import type { BindingObservationClaim } from './prove-binding-ledger.ts'
import {
  actorUnresolved,
  norm,
  openDbBracketCursor,
  originQuiesceOf,
  requestCarriesCanary,
  roundLabPersonasOf,
  signRoundDbRead,
  timedRoundDbRead,
  type DbBracketQuiesceCursor,
  type RoundDbRead,
  type TimedRoundDbRead,
} from './prove-db-bracket-scope.ts'
import { signRoundDbFact } from './prove-db-bracket-seal.ts'
import { heldForDbSnapshot } from './prove-db-snapshot-hold.ts'
import { boundSnapshotPort, snapshotPortOn } from './prove-db-universe-port.ts'
import type { HopDial } from './prove-fork-universe.ts'
import { personaInfoOf, type ProveHostCore } from './prove-host-core.ts'
import { roundHostOrder, runAxisDbReadSpan } from './prove-host-order.ts'
import { evidenceFactLog } from './prove-host-ports.ts'
import type { PreProbeHop } from './choreography/control-arm-builders.ts'
import type { HopPlantProvenance } from './prove-quiet-window.ts'
import { mintedLocationSegmentsOf } from './prove-redirect-create.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import type { RoundState } from './prove-round-state.ts'
import { phaseRemainingMs } from './prove-settlement-clock.ts'
import { recordedProbeIntentOf } from './prove-universal-intent.ts'
import {
  NonAuthzLeafDepthExceededError,
  scalarLeaves,
  type ScalarLeaf,
} from './support/json-leaves.ts'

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
  /** The database the create landed in, and that database's own pre-create read. */
  readonly plantIndex: number
  readonly prePlant: PrePlantRead
  readonly targets: readonly [DbRowTarget, ...DbRowTarget[]]
  readonly sCreatePre: HostDbRowSnapshotFact
  readonly sCreatePost: RoundDbRead
  /** Every span sealed so far, by its probe's exchange id (the settlement claims the one its bound probe names). */
  readonly sealedByProbe: ReadonlyMap<string, DbOwnerCreateSpan>
}

/** The round's owner-create DB span, stage by stage (`void`: why the host seals none; a later fresh create re-opens). */
export type DbCreateBracket =
  | ({ readonly kind: 'awaiting_create' } & CreateOpening)
  | ({ readonly kind: 'created' } & CreateLanded)
  | { readonly kind: 'void'; readonly reason: string }

type CreatedSpan = Extract<DbCreateBracket, { readonly kind: 'created' }>

/** One landed span's `sPreProbe` for one candidate hop: the span's canary handle and create, and the read. */
export interface CreateProbeRead {
  readonly handle: string
  readonly create: string
  readonly sPreProbe: RoundDbRead
}

/** A hop's probe leg: the `sPreProbe` of each landed span it is a candidate of, travelling with it to its arrival. */
export type DbCreateProbeLeg =
  | { readonly kind: 'none' }
  | { readonly kind: 'candidate'; readonly reads: readonly CreateProbeRead[] }

/** What a hop that may create the owner's row was sent for: a script's untagged hop, or a host arm's owner setup. */
type HopPurpose = 'untagged' | 'ownerSetup'

/** The create purpose of a hop's host-owned settlement tag (`null`: a probe, a control or any other tagged arm). */
function createPurposeOf(role: string | undefined): HopPurpose | null {
  switch (role) {
    case undefined:
      return 'untagged'
    case 'victimSetup':
      return 'ownerSetup'
    default:
      return null
  }
}

const NO_PROBE_LEG: DbCreateProbeLeg = Object.freeze({ kind: 'none' })
const COUNTER = 'coding_prove.db_create_span'

function voidSpan(core: ProveHostCore, state: RoundState, handle: string, reason: string): void {
  core.onCounter?.(`${COUNTER}.void.${reason}`)
  state.dbRowSnapshots.creates.spans.set(handle, { kind: 'void', reason })
}

type FailedRead =
  | { readonly kind: 'refused'; readonly reason: string }
  | { readonly kind: 'truncated'; readonly cause: string }

/** A refusal's host-authored head (`read_failed: <error>`, `row_unkeyed:<table>`): never its error text or table. */
const refusalTag = (reason: string): string => reason.split(':')[0]!.split(';')[0]!.trim()

/** A failed read as a counter suffix: `refused.<tag>` or `truncated`. */
const failureTag = (read: FailedRead): string =>
  read.kind === 'refused' ? `refused.${refusalTag(read.reason)}` : read.kind

/** A failed read's void reason: `read_timeout` when only the span's own read bound fired, else `<stage>_<failure>`. */
const failedReadReason = (stage: string, read: FailedRead, bound: BoundedSignal): string =>
  bound.timedOut() ? `${stage}_read_timeout` : `${stage}_${failureTag(read)}`

interface BoundedSignal {
  readonly signal: AbortSignal
  readonly timedOut: () => boolean
}

/**
 * The span read's signal: the round's, bounded by half of what the running phase's deadline has left. A snapshot of a
 * fixture-heavy database may take seconds, so no fixed read constant fits. The read itself runs with the round clock
 * paused (`heldForDbSnapshot`), so it spends hold credit first and the hops after it keep at least as much. A round whose clock was never armed has no deadline to share: its signal alone bounds the read.
 */
function boundedSpanRead(state: Pick<RoundState, 'clock'>, signal: AbortSignal): BoundedSignal {
  const remainingMs = phaseRemainingMs(state.clock, signal)
  if (remainingMs === undefined) return { signal, timedOut: () => false }
  const timeout = AbortSignal.timeout(Math.ceil(remainingMs / 2))
  return {
    signal: AbortSignal.any([signal, timeout]),
    timedOut: () => timeout.aborted && !signal.aborted,
  }
}

/** Every `victimCanary` the hop carries in its target or body, and the still-unplanted ones among them. */
function victimMintsOf(state: RoundState, hop: PreProbeHop) {
  const carried = state.canaries.filter(
    c =>
      c.kind === 'victimCanary' &&
      requestCarriesCanary(c.plaintext, hop.resolvedHref, hop.resolvedBody),
  )
  return { carried, fresh: carried.filter(c => c.mintedInExchangeId === undefined) }
}

/**
 * Whether `hop` opens a span: a tenancy round's authenticated owner write (`HopPurpose`) carrying ONE still-unplanted
 * `victimCanary` (beside any other host mints) whose own span is not open (none yet, or its last one voided). An
 * authenticated write carrying a `victimCanary` that opens none counts its first failed gate (`skip.<gate>`).
 */
function openerOf(core: ProveHostCore, state: RoundState, hop: PreProbeHop, dial: HopDial) {
  const who = personaInfoOf(core, hop.persona)
  if (!who.authenticated || isReplaySafeReadMethod(hop.method)) return null
  const mints = victimMintsOf(state, hop)
  if (mints.carried.length === 0) return null
  const skip = (gate: string): null => {
    core.onCounter?.(`${COUNTER}.skip.${gate}`)
    return null
  }
  const { kind } = state.settlementIntent
  if (kind !== 'tenancy' && kind !== 'universal') return skip('intent_not_tenancy')
  if (state.explore) return skip('explore_round')
  if (createPurposeOf(hop.role) === null) return skip('hop_role_tagged')
  if (who.tenant === null) return skip('tenant_unresolved')
  if (evidenceFactLog(core.evidence) === undefined) return skip('run_log_unbound')
  const port = snapshotPortOn(core, state, dial)
  if (port === null) return skip(dial.kind === 'fork' ? 'fork_dial' : 'port_unbound')
  const [mint, ...more] = mints.fresh
  if (mint === undefined) return skip('victim_canary_planted')
  if (more.length > 0) return skip('victim_canary_ambiguous')
  const open = state.dbRowSnapshots.creates.spans.get(mint.handle)
  if (open !== undefined && open.kind !== 'void') return skip(`span_${open.kind}`)
  const canary = hostDraw(mint.plaintext)
  if (canary === null) return skip('canary_not_host_draw')
  return { port, mint, canary }
}

/**
 * Whether `hop` is a candidate probe of the landed span `b`: the round's claimed `probe`, or an untagged authenticated
 * hop of another persona whose URL (path or query) or body carries the created row's key as a whole token (the hop a
 * `kovo.bind({ probe })` script may bind after sending it). The kernel re-judges whichever one the settlement binds.
 */
function isProbeCandidate(core: ProveHostCore, b: CreatedSpan, hop: PreProbeHop): boolean {
  if (hop.role === 'probe') return true
  if (hop.role !== undefined || hop.persona === b.owner) return false
  if (!personaInfoOf(core, hop.persona).authenticated) return false
  const pk = b.targets[0].pk
  return carriesToken(hop.resolvedHref, pk) || carriesToken(hop.resolvedBody ?? '', pk)
}

/** The hop's `sPreProbe` of every landed span it is a candidate of (none, or a failed read: no leg for that span). */
async function probeLegOf(
  core: ProveHostCore,
  state: RoundState,
  hop: PreProbeHop,
  signal: AbortSignal,
): Promise<DbCreateProbeLeg> {
  const reads: CreateProbeRead[] = []
  for (const b of [...state.dbRowSnapshots.creates.spans.values()]) {
    if (b.kind !== 'created' || !isProbeCandidate(core, b, hop)) continue
    const read = await capturePreProbe(core, state, b, signal)
    if (read !== null) reads.push(read)
  }
  return reads.length === 0 ? NO_PROBE_LEG : { kind: 'candidate', reads }
}

/**
 * The hop's pre-wire leg (after its pre-probe arms): a fresh owner plant write opens its span with its keyed pre read;
 * a candidate probe of a landed span reads its `sPreProbe` (returned as the hop's leg). Every other hop, a
 * fork-dialed one included (`snapshotPortOn`), reads nothing.
 */
export async function bracketDbCreatePreWindow(
  core: ProveHostCore,
  state: RoundState,
  hop: PreProbeHop,
  signal: AbortSignal,
  plant: HopPlantProvenance,
  dial: HopDial,
): Promise<DbCreateProbeLeg> {
  const opener = openerOf(core, state, hop, dial)
  if (opener !== null) await openSpan(core, state, hop, signal, plant, opener)
  return snapshotPortOn(core, state, dial) === null
    ? NO_PROBE_LEG
    : probeLegOf(core, state, hop, signal)
}

/** Open the span of `opener`'s fresh canary: discovery, the quiesce cursor, then the keyed pre-create read. */
async function openSpan(
  core: ProveHostCore,
  state: RoundState,
  hop: PreProbeHop,
  signal: AbortSignal,
  plant: HopPlantProvenance,
  { port, mint, canary }: NonNullable<ReturnType<typeof openerOf>>,
): Promise<void> {
  const voided = (reason: string): void => voidSpan(core, state, mint.handle, reason)
  // Catalog discovery is the run's one-time cost: held off the round's clock like every read, never per-read bounded.
  const discovery = await heldForDbSnapshot(core, state.clock, () => port.discover(signal))
  if (discovery.kind !== 'ready') return voided(`pre_${failureTag(discovery)}`)
  const cursor = await openDbBracketCursor(core, state, hop.resolvedUrl.origin, signal, plant)
  const ownership = { personas: roundLabPersonasOf(core) }
  const owner = hop.persona
  const bound = boundedSpanRead(state, signal)
  const pre = await timedRoundDbRead(core, state, 'run_axis', () =>
    port.captureCreatePre({ owner, plaintext: mint.plaintext }, ownership, bound.signal),
  )
  if (pre === null) return voided('run_log_unbound')
  const read = pre.value
  if (read.kind !== 'complete') return voided(failedReadReason('pre', read, bound))
  for (const d of read.dropped) core.onCounter?.(`${COUNTER}.pre_plant_dropped.${failureTag(d)}`)
  core.onCounter?.(`${COUNTER}.opened`)
  state.dbRowSnapshots.creates.spans.set(mint.handle, {
    kind: 'awaiting_create',
    ...{ handle: mint.handle, plaintext: mint.plaintext, canary, owner, cursor, ownership },
    pre: { ...pre, value: read },
  })
}

const keyOf = (t: { readonly table: string; readonly pk: string }): string =>
  JSON.stringify([t.table, t.pk])

/** The span's keyed targets (module doc) from the pre / post key scans and the canary's row `(table, pk)`, row first. */
function createTargetsOf(
  pre: ReadonlyMap<string, ReadonlySet<string>>,
  post: ReadonlyMap<string, ReadonlySet<string>>,
  row: DbRowTarget,
): [DbRowTarget, ...DbRowTarget[]] {
  const fresh = (table: string): string[] =>
    [...(post.get(table) ?? [])].filter(pk => pre.get(table)?.has(pk) !== true)
  // A standing row under the same key is as addressable by the probe as a fresh one: the kernel must see both.
  const sameKey = [...post.keys()].filter(t => t !== row.table && post.get(t)?.has(row.pk))
  const rest = [
    ...fresh(row.table).map(pk => ({ table: row.table, pk, owner: null })),
    // Claimed for the created row's owner, which the live custody walk proves or refuses: the kernel admits a companion
    // only when the create's sender owns it.
    ...sameKey.map(table => ({ table, pk: row.pk, owner: row.owner })),
  ]
  // The first entry of a key wins: the canary's own row keeps its claimed owner.
  const byKey = new Map<string, DbRowTarget>([[keyOf(row), row]])
  for (const t of rest) if (!byKey.has(keyOf(t))) byKey.set(keyOf(t), t)
  const [, ...others] = byKey.values()
  return [row, ...others]
}

/** `sCreatePre` sealed over `targets`: each key `present` only when it stood before the create (keys only, no cell). */
function preRowsOf(pre: PrePlantRead, targets: readonly DbRowTarget[]): DbRowObservation[] {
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

/** A refused canary location's void reason, its typed ambiguity cause kept (`canary_row_ambiguous.<cause>`). */
function unlocatedReason(where: Extract<DbCreatePostRead, { readonly kind: 'unlocated' }>): string {
  const l = where.location
  return l.reason === 'row_ambiguous' ? `canary_row_ambiguous.${l.cause}` : `canary_${l.reason}`
}

/**
 * The create's host-attested response keys its own request never carried (`created_wire_key`): its minted `Location`
 * segments (`mintedLocationSegmentsOf`) and every string / number JSON response scalar its request (path, query,
 * body) never carries as a whole token. A JSON body past the registered leaf-depth ceiling names no key (fail closed).
 */
function createdWireKeysOf(create: RecordedProveExchange): string[] {
  let leaves: ScalarLeaf[]
  try {
    leaves = scalarLeaves(create.responseJson)
  } catch (err) {
    if (err instanceof NonAuthzLeafDepthExceededError) return []
    throw err
  }
  const sent = `${create.pathAndQuery}\n${create.requestBody ?? ''}`
  const fresh = leaves.flatMap(([, v]) =>
    typeof v === 'boolean' || carriesToken(sent, String(v)) ? [] : [String(v)],
  )
  return [...new Set([...mintedLocationSegmentsOf(create).map(s => s.value), ...fresh])]
}

/** The owner's create landed: locate its row, name the targets, read `sCreatePost` and seal `sCreatePre` over them. */
async function landCreate(
  core: ProveHostCore,
  state: RoundState,
  b: Extract<DbCreateBracket, { readonly kind: 'awaiting_create' }>,
  create: RecordedProveExchange,
  signal: AbortSignal,
): Promise<void> {
  const voided = (reason: string): void => voidSpan(core, state, b.handle, reason)
  const port = boundSnapshotPort(core, state)
  if (port === null) return voided('port_unbound')
  // ONE post-create read across the pre read's databases: the canary's location, then only its row's keys.
  const located = boundedSpanRead(state, signal)
  const owned = {
    owner: b.owner,
    plaintext: b.plaintext,
    createdWireKeys: createdWireKeysOf(create),
  }
  const read = await heldForDbSnapshot(core, state.clock, () =>
    port.captureCreatePost(owned, b.ownership, located.signal),
  )
  if (read.kind === 'unlocated') return voided(unlocatedReason(read))
  if (read.kind !== 'complete') return voided(failedReadReason('post_keys', read, located))
  const { plantIndex } = read
  const prePlant = b.pre.value.byPlant.get(plantIndex)
  if (prePlant === undefined) return voided('pre_plant_missing')
  const where = read.location
  const tenant = personaInfoOf(core, b.owner).tenant
  const owner = tenant === null ? null : { principal: norm(b.owner), tenant: norm(tenant) }
  const row = { table: where.table, pk: where.pk, owner }
  const targets = createTargetsOf(prePlant.keys, read.keys, row)
  const bound = boundedSpanRead(state, signal)
  const post = await signRoundDbRead(
    core,
    state,
    { kind: 'phase', phase: 'sCreatePost' },
    'run_axis',
    () => port.capturePlant(plantIndex, targets, b.ownership, bound.signal),
  )
  if (post === null) return voided('run_log_unbound')
  if (post.fact.capture.kind !== 'complete')
    return voided(failedReadReason('post', post.fact.capture, bound))
  const taken = new Set(targets.map(keyOf))
  const sCreatePre = signRoundDbFact(
    core,
    state,
    { kind: 'phase', phase: 'sCreatePre' },
    b.pre.span,
    {
      catalogDigest: post.plane.catalogDigest,
      tables: post.plane.tables,
      ownershipDigest: prePlant.ownershipDigest,
      capture: {
        kind: 'complete',
        rows: preRowsOf(prePlant, targets),
        links: prePlant.partyIdentityRows.filter(r => !taken.has(keyOf(r))),
        // AUDIT20 PR3: the pre read spans the post read's targets, so it leaves the same tables uncovered (and a span
        // naming any uncovered table is never cited: `createSpanCoversTables`).
        omittedTables: post.fact.capture.omittedTables ?? [],
        fkEdges: post.fact.capture.fkEdges ?? [],
      },
    },
  )
  core.onCounter?.(`${COUNTER}.created`)
  state.dbRowSnapshots.creates.spans.set(b.handle, {
    ...b,
    kind: 'created',
    create: create.exchangeId,
    plantIndex,
    prePlant,
    targets,
    sCreatePre,
    sCreatePost: post,
    sealedByProbe: new Map(),
  })
}

/** A candidate probe's `sPreProbe`, right before it reaches the wire (after its pre-probe arms ran). */
async function capturePreProbe(
  core: ProveHostCore,
  state: RoundState,
  b: CreatedSpan,
  signal: AbortSignal,
): Promise<CreateProbeRead | null> {
  const port = boundSnapshotPort(core, state)
  if (port === null) {
    core.onCounter?.(`${COUNTER}.probe_skip.port_unbound`)
    return null
  }
  const bound = boundedSpanRead(state, signal)
  const read = await signRoundDbRead(
    core,
    state,
    { kind: 'phase', phase: 'sPreProbe' },
    'run_axis',
    () => port.capturePlant(b.plantIndex, b.targets, b.ownership, bound.signal),
  )
  if (read === null) {
    core.onCounter?.(`${COUNTER}.probe_skip.run_log_unbound`)
    return null
  }
  const capture = read.fact.capture
  if (capture.kind !== 'complete') {
    core.onCounter?.(`${COUNTER}.probe_skip.${failedReadReason('pre_probe', capture, bound)}`)
    return null
  }
  core.onCounter?.(`${COUNTER}.probe_candidate`)
  return { handle: b.handle, create: b.create, sPreProbe: read }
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

/**
 * Whether the span cites its probe's `sPostProbe`. The kernel reads the created row's deletion only to admit a same-key
 * companion in another table (`effectInBoundRow`), so a whole `delete` read showing the row gone is cited whenever the
 * span has one. With none it settles nothing, and citing it would refuse a delete that cascades to the row's children
 * (`db_row_diff_grant_frontier_moved`): it is counted, and the owner's sealed readback judges the deletion. Any other
 * read, a failed one included, is cited and judged.
 */
function citesPostProbe(
  mode: 'write' | 'delete',
  tail: RoundDbRead,
  [row, ...others]: CreateLanded['targets'],
): 'cited' | 'row_deleted' {
  const { capture } = tail.fact
  if (mode === 'write' || capture.kind !== 'complete') return 'cited'
  if (others.some(t => t.table !== row.table)) return 'cited'
  const after = capture.rows.find(r => keyOf(r) === keyOf(row))
  return after?.presence === 'absent' ? 'row_deleted' : 'cited'
}

/**
 * A candidate probe landed: `sPostProbe` (a `write` or `delete` round), the quiescence, then its span sealed under the
 * probe's exchange id. A failed leg drops only this candidate (`probe_void.<reason>`); the landed span stays open.
 */
async function sealOnProbe(
  core: ProveHostCore,
  state: RoundState,
  b: CreatedSpan,
  leg: CreateProbeRead,
  probe: RecordedProveExchange,
  signal: AbortSignal,
): Promise<void> {
  const drop = (reason: string): void => core.onCounter?.(`${COUNTER}.probe_void.${reason}`)
  // CE-2 / CE-8 (the sibling brackets' guard): an actor some span read's live plane cannot pin to one identity row may be
  // linked to the row unseen, and the sealed span carries the party list only folded into `ownershipDigest`.
  const planes = [b.prePlant, b.sCreatePost.plane, leg.sPreProbe.plane]
  if (planes.some(plane => actorUnresolved(plane, probe.actorPersona)))
    return drop('actor_identity_unresolved')
  const port = boundSnapshotPort(core, state)
  if (port === null) return drop('port_unbound')
  const intent = recordedProbeIntentOf(state, probe)
  const mode = intent.kind === 'tenancy' ? intent.mode : 'read'
  const bound = boundedSpanRead(state, signal)
  let tail: RoundDbRead | null = null
  if (mode !== 'read') {
    const slot = { kind: 'phase', phase: 'sPostProbe' } as const
    const before = leg.sPreProbe.fact.capture
    // A row the probe deleted keeps its surviving frontier in `links`, so the kernel compares the same frame.
    const lastPresent =
      before.kind === 'complete' ? before.rows.filter(r => r.presence === 'present') : []
    tail = await signRoundDbRead(core, state, slot, 'run_axis', () =>
      port.capturePlant(b.plantIndex, b.targets, { ...b.ownership, lastPresent }, bound.signal),
    )
    if (tail === null) return drop('run_log_unbound')
    const cite = citesPostProbe(mode, tail, b.targets)
    core.onCounter?.(`${COUNTER}.post_probe.${mode}.${cite}`)
    if (cite === 'row_deleted') tail = null
  }
  // A refused / truncated `sPostProbe` still seals: the kernel refuses its span by that read's typed capture.
  if (tail !== null && tail.fact.capture.kind !== 'complete')
    core.onCounter?.(`${COUNTER}.${failedReadReason('post_probe', tail.fact.capture, bound)}`)
  const ticks = [
    b.pre.ticks,
    b.sCreatePost.ticks,
    leg.sPreProbe.ticks,
    ...(tail ? [tail.ticks] : []),
  ]
  if (ticks.some(t => overlapsDispatch(state, t))) return drop('read_overlapped_dispatch')
  const span: DbOwnerCreateSpan = {
    kind: 'db_owner_create',
    canary: b.canary,
    createExchangeId: b.create,
    probeExchangeId: probe.exchangeId,
    sCreatePre: b.sCreatePre,
    sCreatePost: b.sCreatePost.fact,
    sPreProbe: leg.sPreProbe.fact,
    sPostProbe: tail === null ? { kind: 'absent' } : { kind: 'read', fact: tail.fact },
    originQuiesce: runAxisQuiesceOf(core, state, b.cursor),
  }
  // Re-read the span after the awaited read: a concurrent candidate may have sealed into it meanwhile.
  const { spans } = state.dbRowSnapshots.creates
  const now = spans.get(b.handle)
  if (now?.kind !== 'created' || now.create !== b.create) return drop('span_moved')
  core.onCounter?.(`${COUNTER}.sealed`)
  const sealedByProbe = new Map([...now.sealedByProbe, [probe.exchangeId, span]])
  spans.set(b.handle, { ...now, sealedByProbe })
}

/**
 * A landed hop's span leg (seam edge E8, beside the DB brackets' post-probe reads): the owner's create lands the
 * post-create reads; a candidate probe (`leg`) seals its span. Every other hop reads nothing.
 */
export async function sealDbCreateBracketOnArrival(
  core: ProveHostCore,
  state: RoundState,
  hop: { readonly role: string | undefined; readonly leg: DbCreateProbeLeg },
  signal: AbortSignal,
  recorded: RecordedProveExchange,
): Promise<void> {
  const { spans } = state.dbRowSnapshots.creates
  if (createPurposeOf(hop.role) !== null && !isReplaySafeReadMethod(recorded.method))
    for (const b of [...spans.values()])
      if (
        b.kind === 'awaiting_create' &&
        recorded.actorPersona === b.owner &&
        recorded.usedHandles.includes(b.handle)
      )
        await landCreate(core, state, b, recorded, signal)
  if (hop.leg.kind !== 'candidate') return
  for (const read of hop.leg.reads) {
    const b = spans.get(read.handle)
    if (b?.kind === 'created' && b.create === read.create)
      await sealOnProbe(core, state, b, read, recorded, signal)
    else core.onCounter?.(`${COUNTER}.probe_void.span_moved`)
  }
}

/**
 * The span of the settlement's owner `create` sealed for its bound `probe`, as the `db_create_span` binding claim the
 * ledger re-checks (none: no span sealed for the pair; one still open on it counts `unsealed.<stage>`).
 */
export function dbCreateSpanClaims(
  core: ProveHostCore,
  state: RoundState,
  hops: { readonly create: string; readonly probe: string },
): BindingObservationClaim[] {
  const { creates, signingKey } = state.dbRowSnapshots
  return [...creates.spans.values()].flatMap((b): BindingObservationClaim[] => {
    if (b.kind === 'void' || (b.kind === 'created' && b.create !== hops.create)) return []
    const miss = (reason: string): [] => {
      core.onCounter?.(`${COUNTER}.${reason}`)
      return []
    }
    const span = b.kind === 'created' ? b.sealedByProbe.get(hops.probe) : undefined
    if (span === undefined) return miss(`unsealed.${b.kind}`)
    if (!createSpanSignedUnder(span, signingKey)) return miss('snapshot_unsigned')
    if (!createSpanCoversTables(span)) return miss('snapshot_omits_tables')
    return [{ kind: 'db_create_span', span }]
  })
}

/**
 * AUDIT20 PR3: the kernel's create credit rests on absence claims (the created row is the ONLY row that appeared, no
 * other table's row shares its key, no actor link), and `attestDbOwnerCreate` never reads a read's host-signed
 * `omittedTables`. So a span any whole read of which names a table it could not cover is never cited (fail closed).
 * A row-free read is the kernel's to refuse by its typed capture, so only `complete` reads are checked here.
 */
export function createSpanCoversTables(span: DbOwnerCreateSpan): boolean {
  const tail = span.sPostProbe.kind === 'read' ? [span.sPostProbe.fact] : []
  const facts = [span.sCreatePre, span.sCreatePost, span.sPreProbe, ...tail]
  return !facts.some(f => f.capture.kind === 'complete' && captureOmitsTables(f.capture))
}

/**
 * Audit 16 A4: the kernel's keyless replay checks only signature shape, so every read of an owner-create span is
 * re-verified under the round's host key before it is cited (as the insert / read / row brackets do): a cell edited
 * after sealing (row digest recomputed or not) fails here, at cite time.
 */
export function createSpanSignedUnder(span: DbOwnerCreateSpan, signingKey: string): boolean {
  const tail = span.sPostProbe.kind === 'read' ? [span.sPostProbe.fact] : []
  return [span.sCreatePre, span.sCreatePost, span.sPreProbe, ...tail].every(fact =>
    verifyHostDbRowSnapshotFact(fact, signingKey),
  )
}
