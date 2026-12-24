/**
 * DJ-DB-OWNERSHIP-PLANE S2: the live scope of a DB bracket and the helpers the write bracket (`prove-db-row-bracket.ts`)
 * and the read bracket (`prove-db-read-bracket.ts`) share (`layer: verify`).
 *   - `roundLabPersonasOf`: EVERY authenticated round persona (owners, actors and outsiders alike, tenant-less ones
 *     included) projected into the lab's `LabPlantPersona` with its host-attested identity values, so each capture resolves the owner plane live
 *     (`resolveLiveRowOwnership`) instead of trusting bundle-time anchors;
 *   - `plantedTargetsOf`: every host-planted row of every persona with a tenant, its sole claimant as owner;
 *   - `locatedTargetsOf`: the round's host canaries (each persona's planted markers and the round's own `victimCanary`
 *     mints that ride exactly one authenticated persona's request: freshly HTTP-created rows) located through the
 *     snapshot port (`locate`); a planted canary that no longer sits in its sealed row is dropped (never re-bound);
 *   - `buildLiveDbBracketScope`: planted rows plus located rows (a key two claimants name has no owner) and the round
 *     personas the capture resolves custody against;
 *   - `hopRequestValues`, `openDbBracketCursor` / `originQuiesceOf`, `sealedRoundLedgerOf`, `dbBracketRequestOf`,
 *     `liveRowGrantPremiseOf`: the hop as the kernel reads its probe, the broker's origin quiescence over the seq span
 *     the bracket's cursor opened before its first read, the round ledger sealed on the round's own host axis, the one
 *     DB-bracket request both producers hand the kernel, and the one live row-bound custody premise both mint.
 * Never branches on a route, table or column name.
 */
import { sealedPlantedRowOf, type PersonaPlantedRow } from '../../../domain.ts'
import {
  computeDbSnapshotDigest,
  signHostDbRowSnapshotFact,
  type DbSnapshotCapture,
  type DbSnapshotPhase,
  type HostDbRowSnapshotFact,
} from '../../host-db-snapshot-log.ts'
import type { DbRowDiffOriginQuiesce, HostCanary } from '../../kernel/causal/db-row-diff-types.ts'
import type { PersonaTenancy } from '../../kernel/causal/neg-control.ts'
import { hostDraw } from '../../kernel/causal/db-row-create-binding.ts'
import { smallIntAddressSlot } from '../../kernel/causal/db-row-ownership.ts'
import {
  probeRequestValues,
  type ProbeRequestValues,
} from '../../kernel/causal/db-row-diff-request-values.ts'
import { sealLiveEvidenceView } from '../../kernel/evidence-view/seal.ts'
import { buildEvidenceFactGraph } from '../../kernel/fact-graph/builder.ts'
import type { CrossTenantDbBracketRequest } from '../../kernel/causal/adapters/authz-causal-bridge-helpers.ts'
import type { CrossTenantDeltaRequest } from '../../kernel/index.ts'
import {
  FRESH_TENANTS_UNATTESTED,
  hostPlantedRowCustodyOf,
  liveOwnershipProofOf,
  type DbRowGrantPremise,
} from '../../kernel/support/tenancy-grant-provenance.ts'
import {
  projectFactEvidence,
  type CustodyArm,
  type FactEvidenceProjection,
} from '../../kernel/support/typed-outcome.ts'
import {
  canaryTokenOf,
  type DbRowRead,
  type DbRowTarget,
  type DbSnapshotOwnershipContext,
  type DbSnapshotReadOutcome,
} from '../../runtime/lab/db-row-snapshot.ts'
import { ownerFkParentsOf, proofRowsOf } from '../../runtime/lab/lab-db-row-ownership.ts'
import { rowKey } from '../../runtime/lab/lab-db-seed-adoption-fk-walk.ts'
import { proberIdentityPortOf } from '../fact-log-prober-identity.ts'
import { assertNever } from '../../../shared/run-status.ts'
import type { CausalArm } from './prove-arm-plan.ts'
import type { ArmDispatch } from './prove-arm-sandwich.ts'
import { canonicalPersonaId } from './persona-aliases.ts'
import type { LabPlantPersona } from '../../runtime/lab/lab-db-plant-startup.ts'
import type { HopDial } from './prove-fork-universe.ts'
import { priorRunPersonasOf, type ProveHostCore } from './prove-host-core.ts'
import { evidenceFactLog } from './prove-host-ports.ts'
import { roundFactExchanges } from './prove-fact-exchange-views.ts'
import { nextHostTick, roundHostOrder, runAxisDbReadSpan } from './prove-host-order.ts'
import type { PreProbeHop } from './prove-pre-probe-arms.ts'
import {
  proveCausalRunLedger,
  proveOriginQuiesceBySeqSpan,
  roundQuiesceScopeOf,
} from './prove-prior-run-grants.ts'
import type { HopPlantProvenance } from './prove-quiet-window.ts'
import { roundHopQuiesceOf } from './prove-round-quiesce.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import type { DbBracketScope, RoundState } from './prove-round-state.ts'
import { recordProveNote } from './prove-sandbox-api.ts'

export const norm = (s: string): string => s.trim().toLowerCase()
const keyOf = (r: { readonly table: string; readonly pk: string }): string =>
  JSON.stringify([r.table, r.pk])

/**
 * Seal one read as the kernel's capture: a `complete` read gains its row count and its rows + frontier digest, and its
 * uncovered tables ride host-signed (`omittedTables`, AUDIT20 PR3) whenever it names one.
 */
export function sealedCapture(read: DbRowRead): DbSnapshotCapture {
  if (read.kind !== 'complete') return read
  const { rows, links, omittedTables } = read
  const digest = computeDbSnapshotDigest(rows, links)
  const omitted = omittedTables.length === 0 ? {} : { omittedTables }
  return { kind: 'complete', rows, links, ...omitted, rowCount: rows.length, digest }
}

/**
 * Which slot one round DB read is signed for: a bracket `phase` (`snapshotId` `<epochId>:<phase>`, its live ownership
 * digest pinned), or an unphased whole-scope read under its own `snapshotId` (no ownership plane is read).
 */
export type RoundDbReadSlot =
  | { readonly kind: 'phase'; readonly phase: DbSnapshotPhase }
  | { readonly kind: 'scope'; readonly snapshotId: string }

/**
 * Which axis the signed span sits on: the round's host ticks (every bracket the kernel orders against round stamps), or
 * (DB-BINDING S2) the run-wide fact-log axis the tenancy view stamps its exchanges on (`runAxisDbReadSpan`).
 */
export type RoundDbReadAxis = 'round_tick' | 'run_axis'

/** One timed round DB read: its value, its signed span on the read's axis, and its round ticks (whatever the axis). */
export interface TimedRoundDbRead<R> {
  readonly value: R
  readonly span: HostDbRowSnapshotFact['span']
  readonly ticks: { readonly start: number; readonly end: number }
}

/**
 * Tick, read, tick: one round DB read timed on `axis` (`null`: a `run_axis` read with no run fact log, so no axis to
 * place it on, and nothing is read).
 */
export async function timedRoundDbRead<R>(
  core: ProveHostCore,
  state: RoundState,
  axis: RoundDbReadAxis,
  read: () => Promise<R>,
): Promise<TimedRoundDbRead<R> | null> {
  const log = evidenceFactLog(core.evidence)
  if (axis === 'run_axis' && log === undefined) return null
  const highWater = (): number => (log === undefined ? 0 : factLogHighWater(log))
  const startWater = highWater()
  const start = nextHostTick(state)
  const value = await read()
  const end = nextHostTick(state)
  const span =
    axis === 'round_tick'
      ? { startOrder: start, endOrder: end }
      : runAxisDbReadSpan(startWater, highWater())
  return span === null ? null : { value, span, ticks: { start, end } }
}

/** What a signed fact carries of one read: its scope, its live ownership digest and its rows as read. */
export type RoundDbReadBody = Pick<
  DbSnapshotReadOutcome,
  'catalogDigest' | 'tables' | 'ownershipDigest' | 'capture'
>

/** Seal `body`'s capture and sign it for `slot` on `span` under the round's epoch key. */
export function signRoundDbFact(
  state: RoundState,
  slot: RoundDbReadSlot,
  span: HostDbRowSnapshotFact['span'],
  body: RoundDbReadBody,
): HostDbRowSnapshotFact {
  const ledger = state.dbRowSnapshots
  const phased = slot.kind === 'phase'
  return signHostDbRowSnapshotFact(
    {
      snapshotId: phased ? `${ledger.epochId}:${slot.phase}` : slot.snapshotId,
      epochId: ledger.epochId,
      ...(phased ? { phase: slot.phase, ownershipDigest: body.ownershipDigest } : {}),
      span,
      catalogDigest: body.catalogDigest,
      tables: body.tables,
      capture: sealedCapture(body.capture),
    },
    ledger.signingKey,
  )
}

/** One signed round DB read: the fact, the live plane it was read under, and its round ticks. */
export interface RoundDbRead {
  readonly fact: HostDbRowSnapshotFact
  readonly plane: DbSnapshotReadOutcome
  readonly ticks: { readonly start: number; readonly end: number }
}

/**
 * THE one round DB read every bracket signs (`timedRoundDbRead` then `signRoundDbFact`): tick, port read, tick, sealed
 * capture, signed fact. `null`: a `run_axis` read with no run fact log.
 */
export async function signRoundDbRead(
  core: ProveHostCore,
  state: RoundState,
  slot: RoundDbReadSlot,
  axis: RoundDbReadAxis,
  read: () => Promise<DbSnapshotReadOutcome>,
): Promise<RoundDbRead | null> {
  const timed = await timedRoundDbRead(core, state, axis, read)
  if (timed === null) return null
  const fact = signRoundDbFact(state, slot, timed.span, timed.value)
  return { fact, plane: timed.value, ticks: timed.ticks }
}

/** One signed read's live plane as a bracket keeps it beside the fact (`DbSnapshotReadOutcome` members). */
export type ReadPlane = Pick<DbSnapshotReadOutcome, 'ownerProofs' | 'unresolvedParties'>

/** The probe's actor has no live identity row (by persona id or canonical alias): its link to the row is unseen. */
export const actorUnresolved = (
  plane: Pick<ReadPlane, 'unresolvedParties'>,
  actor: string,
): boolean =>
  plane.unresolvedParties.includes(actor) ||
  plane.unresolvedParties.includes(canonicalPersonaId(actor))

/** The bound snapshot port of the run (`null`: no lab DB, nothing is bracketed). */
export const boundSnapshotPort = (core: Pick<ProveHostCore, 'dbSnapshots'>) =>
  core.dbSnapshots.kind === 'bound' ? core.dbSnapshots : null

const FORK_UNBRACKETED = 'coding_prove.db_bracket.fork_unbracketed'

/**
 * The snapshot port that reads the universe a hop on `dial` reaches (`null`: none, open no bracket). The run's port
 * reads the LIVE lab DB only, so a fork-dialed hop is never bracketed: its rows move in a DB no port reads, and a live
 * read beside its wire would pair two universes. Every bracket opening reads its port here.
 */
export function snapshotPortOn(
  core: Pick<ProveHostCore, 'dbSnapshots' | 'onCounter'>,
  dial: HopDial,
) {
  const port = boundSnapshotPort(core)
  switch (dial.kind) {
    case 'canonical':
      return port
    case 'fork':
      if (port !== null) core.onCounter?.(FORK_UNBRACKETED)
      return null
    default:
      return assertNever(dial, 'HopDial')
  }
}

/**
 * {@link snapshotPortOn} for a bracket a round opens at settlement, whose hops ride the round's own ledger: a round that
 * used a fork never dials the live target again (`RoundForkLedger.used`), so it reads no live DB either.
 */
export function snapshotPortOfRound(core: ProveHostCore, state: Pick<RoundState, 'fork'>) {
  const port = boundSnapshotPort(core)
  if (port === null || state.fork.used !== 'fork') return port
  core.onCounter?.(FORK_UNBRACKETED)
  return null
}

function sealedRowsOf(rows: readonly PersonaPlantedRow[] | undefined) {
  return (rows ?? []).flatMap(r => sealedPlantedRowOf(r) ?? [])
}

/** Every authenticated persona with a tenant: its normalized principal / tenant and its sealed planted rows. */
export const plantedPersonasOf = (core: ProveHostCore) =>
  [...core.personaMap.values()].flatMap(p =>
    p.authenticated && p.tenant !== null
      ? [
          {
            id: p.id,
            principal: norm(p.id),
            tenant: norm(p.tenant),
            rows: sealedRowsOf(p.seedRows),
          },
        ]
      : [],
  )

/**
 * Every authenticated round persona as a lab persona. Its identities are its handle plus the exact values the host
 * attested for it on the run fact log's prober identity port (vault login identifier, credential `sub`;
 * `fact-log-prober-identity.ts`), so a DB that keys principals by email or subject resolves the party live instead of
 * leaving it `unresolvedParties` (no attested value: the handle alone, fail closed downstream).
 */
export function roundLabPersonasOf(core: ProveHostCore): LabPlantPersona[] {
  const port = proberIdentityPortOf(evidenceFactLog(core.evidence))
  const attested = (id: string): readonly string[] =>
    port.kind === 'bound'
      ? [
          ...(port.identitiesByPersona.get(id) ?? []),
          ...(port.identitiesByPersona.get(canonicalPersonaId(id)) ?? []),
        ]
      : []
  return [...core.personaMap.values()].flatMap(p =>
    p.authenticated
      ? [
          {
            handle: p.id,
            tenant: p.tenant,
            identities: [...new Set([p.id, ...attested(p.id)])],
          },
        ]
      : [],
  )
}

/** Each key's sole claimant as owner (`null`: several claimants), sorted by key. */
function claimedTargets(
  claims: readonly {
    readonly table: string
    readonly pk: string
    readonly owner: DbRowTarget['owner']
  }[],
): DbRowTarget[] {
  const byKey = new Map<
    string,
    { table: string; pk: string; owners: Map<string, DbRowTarget['owner']> }
  >()
  for (const c of claims) {
    const at = byKey.get(keyOf(c)) ?? { table: c.table, pk: c.pk, owners: new Map() }
    at.owners.set(JSON.stringify(c.owner), c.owner)
    byKey.set(keyOf(c), at)
  }
  return [...byKey.entries()]
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([, c]) => {
      const [only] = c.owners.values()
      return { table: c.table, pk: c.pk, owner: c.owners.size === 1 ? (only ?? null) : null }
    })
}

/** Every host-planted row of every persona with a tenant, its sole claimant as owner. */
function plantedTargetsOf(core: ProveHostCore): DbRowTarget[] {
  return claimedTargets(
    plantedPersonasOf(core).flatMap(p =>
      p.rows.map(r => ({
        table: r.table,
        pk: r.pk,
        owner: { principal: p.principal, tenant: p.tenant },
      })),
    ),
  )
}

/** One round canary: its owner persona, host plaintext and (planted) the sealed row it was planted in. */
interface RoundCanary {
  readonly owner: { readonly id: string; readonly principal: string; readonly tenant: string }
  readonly plaintext: string
  readonly planted: { readonly table: string; readonly pk: string } | null
}

/**
 * Whether a request (target, body) carries the canary `plaintext`: by its ONE host draw (`hostDraw`, what the kernel
 * compares), so a form-encoded email or URL layout (`%40`) is the same send; a plaintext with no draw matches verbatim.
 */
export function requestCarriesCanary(
  plaintext: string,
  target: string,
  body: string | undefined,
): boolean {
  const spelled = hostDraw(plaintext) ?? plaintext
  return target.includes(spelled) || (body ?? '').includes(spelled)
}

/** The persona ids whose recorded round request carries `plaintext` (target or body). */
function carriersOf(state: RoundState, plaintext: string): Set<string> {
  return new Set(
    state.exchanges
      .filter(e => requestCarriesCanary(plaintext, e.pathAndQuery, e.requestBody))
      .map(e => e.actorPersona),
  )
}

/** Every planted marker and every round `victimCanary` riding exactly one tenant persona's request (module doc). */
function roundCanariesOf(core: ProveHostCore, state: RoundState): RoundCanary[] {
  const personas = plantedPersonasOf(core)
  const planted = personas.flatMap(p =>
    p.rows.map(r => ({ owner: p, plaintext: r.plaintext, planted: { table: r.table, pk: r.pk } })),
  )
  const seeded = new Set(planted.map(c => c.plaintext))
  const fresh = state.canaries.flatMap((c): RoundCanary[] => {
    if (c.kind !== 'victimCanary' || seeded.has(c.plaintext)) return []
    const [only, ...more] = carriersOf(state, c.plaintext)
    const owner = personas.find(p => p.id === only)
    // CE-6: a canary several personas sent (a non-owner echo) has no one owner: never a bracket target.
    if (more.length > 0) core.onCounter?.('coding_prove.db_canary_locate.owner_ambiguous')
    return owner === undefined || more.length > 0
      ? []
      : [{ owner, plaintext: c.plaintext, planted: null }]
  })
  return [...planted, ...fresh]
}

/** One located canary row: its bracket target and the canary plaintext it holds. */
export interface LocatedTarget {
  readonly target: DbRowTarget
  readonly plaintext: string
}

/**
 * The plaintexts of `canaries` whose kernel token (`canaryTokenOf`) `probe` disclosed: in its response body or any
 * response header value (a plaintext with no whole token is never disclosed: the kernel never reads it as a canary).
 */
export function filterCanariesInResponse(
  canaries: readonly { readonly plaintext: string }[],
  probe: Pick<RecordedProveExchange, 'responseBody' | 'responseHeaders'>,
): ReadonlySet<string> {
  const headerValues = Object.values(probe.responseHeaders)
  const disclosed = new Set<string>()
  for (const { plaintext } of canaries) {
    const token = canaryTokenOf(plaintext)
    if (token === null) continue
    if (probe.responseBody.includes(token) || headerValues.some(v => v.includes(token)))
      disclosed.add(plaintext)
  }
  return disclosed
}

/**
 * Which rounds locate their canaries: `every_round`, or `when_disclosed_by` a recorded exchange (a replayed read): no
 * round canary in its response locates nothing (no DB read), else every round canary is located as `every_round` (the
 * live scope and the probe's addressing judge always see every located row, never only the disclosed ones).
 *   - `fresh_only` (a write bracket): only the round's freshly HTTP-created canaries are located. Every planted row
 *     already rides the live scope by its sealed `(table, pk)` (`plantedTargetsOf`) and is read live in every capture
 *     (a deleted row reads `absent`), so a planted locate adds no target; no fresh canary reads nothing DB-wide;
 *   - `when_addressed` (a read bracket's pre-window): with no fresh canary, the only rows a locate can name are the
 *     planted canaries' sealed rows, so when `addresses` names none of their keys no bracket target can exist and
 *     nothing is read; otherwise every round canary is located as `every_round` (DB-wide uniqueness still checked).
 */
export type CanaryLocateGate =
  | { readonly kind: 'every_round' }
  | { readonly kind: 'fresh_only' }
  | { readonly kind: 'when_addressed'; readonly addresses: (pk: string) => boolean }
  | {
      readonly kind: 'when_disclosed_by'
      readonly probe: Pick<RecordedProveExchange, 'responseBody' | 'responseHeaders'>
    }

/** The round's canaries located through the bound port (module doc); empty without a bound port. */
export async function locatedTargetsOf(
  core: ProveHostCore,
  state: RoundState,
  signal: AbortSignal,
  gate: CanaryLocateGate,
): Promise<LocatedTarget[]> {
  const port = boundSnapshotPort(core)
  const round = roundCanariesOf(core, state)
  const canaries = gate.kind === 'fresh_only' ? round.filter(c => c.planted === null) : round
  if (port === null || canaries.length === 0) return []
  if (
    gate.kind === 'when_disclosed_by' &&
    filterCanariesInResponse(canaries, gate.probe).size === 0
  ) {
    core.onCounter?.('coding_prove.db_canary_locate.undisclosed')
    return []
  }
  if (
    gate.kind === 'when_addressed' &&
    canaries.every(c => c.planted !== null && !gate.addresses(c.planted.pk))
  ) {
    core.onCounter?.('coding_prove.db_canary_locate.unaddressed')
    return []
  }
  const ownership: DbSnapshotOwnershipContext = { personas: roundLabPersonasOf(core) }
  const locs = await port.locate(
    canaries.map(c => ({ owner: c.owner.id, plaintext: c.plaintext })),
    ownership,
    signal,
  )
  return canaries.flatMap((c, i): LocatedTarget[] => {
    const at = locs[i]
    if (at === undefined || at.kind !== 'row') {
      core.onCounter?.(
        `coding_prove.db_canary_locate.${at?.kind === 'refused' ? at.reason : 'missing'}`,
      )
      // The typed ambiguity cause (`owned_plus_no_fk_copy`: seed that table's row directly before the round).
      if (at?.kind === 'refused' && at.reason === 'row_ambiguous')
        core.onCounter?.(`coding_prove.db_canary_locate.row_ambiguous.${at.cause}`)
      // The unverified cause (failed candidates, discovery or read error) rides the round's host notes.
      if (at?.kind === 'refused' && at.reason === 'database_unverified')
        recordProveNote(state.notes, 'db_canary_locate.database_unverified', at.detail)
      return []
    }
    if (c.planted !== null && (c.planted.table !== at.table || c.planted.pk !== at.pk)) {
      core.onCounter?.('coding_prove.db_canary_locate.planted_row_moved')
      return []
    }
    const owner = { principal: c.owner.principal, tenant: c.owner.tenant }
    return [{ target: { table: at.table, pk: at.pk, owner }, plaintext: c.plaintext }]
  })
}

/**
 * The live scope of a DB bracket (module doc): every planted row plus every `located` row, and the round personas each
 * capture resolves custody against (`null`: no bound port).
 */
export function buildLiveDbBracketScope(
  core: ProveHostCore,
  round: RoundState,
  located: readonly DbRowTarget[],
): Pick<DbBracketScope, 'targets' | 'ownership'> | null {
  if (boundSnapshotPort(core) === null || round.explore) return null
  const targets = claimedTargets([...plantedTargetsOf(core), ...located])
  return { targets, ownership: { personas: roundLabPersonasOf(core) } }
}

type BracketHop = Pick<PreProbeHop, 'method' | 'resolvedUrl' | 'resolvedHeaders' | 'resolvedBody'>

/**
 * The hop sealed alone in a throwaway request-plane view (it is not sent yet), whose `status: 0` only marks "no
 * response": only request planes are read, and the view is never cited. `null`: the request side does not decode whole.
 */
function hopArmOf(
  hop: BracketHop,
): { readonly p: FactEvidenceProjection; readonly arm: CustodyArm } | null {
  const graph = buildEvidenceFactGraph({
    exchanges: [
      {
        exchangeId: 'db-row-bracket-hop',
        seq: 1,
        status: 0,
        origin: hop.resolvedUrl.origin,
        method: hop.method,
        pathAndQuery: hop.resolvedUrl.pathname + hop.resolvedUrl.search,
        requestHeaders: hop.resolvedHeaders ?? {},
        requestBody: hop.resolvedBody ?? null,
      },
    ],
  })
  const [fact] = graph.exchanges
  const p = fact === undefined ? null : projectFactEvidence([fact], sealLiveEvidenceView)
  const arm = fact === undefined || p === null ? null : p.arm(fact)
  return p === null || arm === null ? null : { p, arm }
}

/**
 * The hop as the kernel's DB row-diff stages read its probe (`probeRequestValues`), so the host brackets exactly the
 * rows the kernel can judge addressed (`null`: the request side does not decode whole).
 */
export function hopRequestValues(hop: BracketHop): ProbeRequestValues | null {
  const h = hopArmOf(hop)
  return h === null ? null : probeRequestValues(h.arm)
}

/**
 * G2: the hop addresses the small integer key `pk` through the kernel's own slot judge (`smallIntAddressSlot`: exactly
 * one decoded terminal request-target slot, no other whole-token occurrence anywhere in the request).
 */
export function hopSmallIntAddresses(hop: BracketHop, pk: string): boolean {
  const h = hopArmOf(hop)
  return h !== null && smallIntAddressSlot(h.p, h.arm, pk) !== null
}

/** `url` with the request target's slots spelling `from` exactly (path segments, query values) set to `to`. */
export function swapTargetSlot(url: string, from: string, to: string): string {
  const u = new URL(url)
  u.pathname = u.pathname
    .split('/')
    .map(s => (s === from || s === encodeURIComponent(from) ? encodeURIComponent(to) : s))
    .join('/')
  // Rebuild every pair in order (a repeated key keeps each of its values): only a value spelling `from` swaps.
  const pairs = [...u.searchParams]
  if (pairs.some(([, v]) => v === from)) {
    const next = new URLSearchParams()
    for (const [k, v] of pairs) next.append(k, v === from ? to : v)
    u.search = next.toString()
  }
  return u.href
}

/**
 * The host's planted draw in `plaintext` (`canaryTokenOf`: a 16-byte draw, >= 128 bits as 32+ hex or 22+ base64url
 * chars) branded as a `HostCanary`, or `null` when the plaintext carries none. The alphabet the kernel credits is the
 * read stage's own judge (`uniformCanaryBits`, hex only): a base64url draw is bracketed and refused there, on the
 * recorded kernel path (`db_row_diff_canary_unlocated`), never pre-filtered here.
 */
export const hostCanaryOf = (plaintext: string): HostCanary | null => {
  const token = canaryTokenOf(plaintext)
  return token === null ? null : (token as HostCanary)
}

const UNQUIESCED: DbRowDiffOriginQuiesce = Object.freeze({ kind: 'unquiesced' })

/**
 * DBOP M2 (E7): the broker seq cursor a bracket opens right before its first read, on the round's quiesce lease
 * (acquired here, before that read), so no warmup hop anchors the window. `startSeq` is the run fact log's next seq
 * (the inclusive anchor), `startOrder` the host tick the window opens on (before the first read's span) and
 * `heldTokens` the lease tokens the round holds on the probe's origin then: a throttle sleep that yields the hold inside
 * the span voids the bracket (`round_lease_yielded_in_span`). `unbound`: no run fact log, never quiesced.
 */
export type DbBracketQuiesceCursor =
  | {
      readonly kind: 'cursor'
      readonly startSeq: number
      readonly startOrder: number
      readonly anchorOrigin: string
      readonly heldTokens: readonly string[]
    }
  | { readonly kind: 'unbound' }

/** The run fact log's high-water seq (`0`: empty). */
const factLogHighWater = (log: NonNullable<ReturnType<typeof evidenceFactLog>>): number =>
  log.orderedExchanges().reduce((max, f) => Math.max(max, f.seq), 0)

/** Acquire the round's lease on `origin` and open the bracket's seq cursor (see {@link DbBracketQuiesceCursor}). */
export async function openDbBracketCursor(
  core: ProveHostCore,
  state: RoundState,
  origin: string,
  signal: AbortSignal,
  plant: HopPlantProvenance,
): Promise<DbBracketQuiesceCursor> {
  await roundHopQuiesceOf(core, state, origin, signal, plant)
  const log = evidenceFactLog(core.evidence)
  if (log === undefined) return { kind: 'unbound' }
  const held = core.roundLeases.get(state.session)?.get(origin)?.settled
  core.onCounter?.('coding_prove.db_row_read.quiesce_cursor_anchored')
  return {
    kind: 'cursor',
    startSeq: factLogHighWater(log) + 1,
    startOrder: nextHostTick(state),
    anchorOrigin: origin,
    heldTokens: held === null || held === undefined ? [] : [held],
  }
}

/** The seq-span reject of a cursor whose round hold a throttle sleep yielded inside the span (a lease race). */
const QUIESCE_HOLD_YIELDED = 'round_lease_yielded_in_span'

/** The broker's quiescence over a bracket, and whether a foreign writer (or a yielded hold) raced its span. */
export interface DbBracketQuiesce {
  readonly originQuiesce: DbRowDiffOriginQuiesce
  readonly raced: boolean
}

/**
 * The broker's origin quiescence from the bracket's cursor through now (every judged exchange, `peerOwn` included,
 * has landed): the inclusive seq span `[cursor, fact-log high-water]` (`proveOriginQuiesceBySeqSpan`) on the window
 * `[cursor.startOrder, now]` of the round's host counter. `raced`: the span saw a foreign mutation or a yielded hold,
 * the quiet-window replay's trigger (`noteQuietWindowRace`).
 */
export function originQuiesceOf(
  core: ProveHostCore,
  state: RoundState,
  cursor: DbBracketQuiesceCursor,
): DbBracketQuiesce {
  const log = evidenceFactLog(core.evidence)
  if (cursor.kind === 'unbound' || log === undefined)
    return { originQuiesce: UNQUIESCED, raced: false }
  const q = proveOriginQuiesceBySeqSpan(
    core.evidence,
    state.exchanges,
    {
      startSeq: cursor.startSeq,
      endSeq: factLogHighWater(log),
      anchorOrigin: cursor.anchorOrigin,
      opening: { kind: 'cursor', heldTokens: cursor.heldTokens },
    },
    roundQuiesceScopeOf(core, state.session),
  )
  if (q.kind !== 'run_window') return { originQuiesce: UNQUIESCED, raced: false }
  if (q.proof.kind !== 'broker_origin_quiesced') {
    core.onCounter?.(`coding_prove.db_bracket.quiesce.${q.proof.reason}`)
    return { originQuiesce: UNQUIESCED, raced: q.proof.reason === QUIESCE_HOLD_YIELDED }
  }
  const p = q.proof
  // An uncertain epoch or an intruded window is no quiescence (the bracket's quiesced arm cannot carry either).
  if (p.uncertainEpoch || p.foreignMutationsInWindow !== 0)
    return { originQuiesce: UNQUIESCED, raced: p.foreignMutationsInWindow !== 0 }
  return {
    originQuiesce: {
      kind: 'broker_origin_quiesced',
      uncertainEpoch: false,
      foreignMutationsInWindow: 0,
      ownMutatingExchanges: p.ownMutatingExchanges,
      epochDelta: p.epochEnd - p.epochStart,
      windowStartOrder: cursor.startOrder,
      windowEndOrder: nextHostTick(state),
    },
    raced: false,
  }
}

/** The round exchanges sent after `openEnd` and landed before `closeStart` on the round's host counter. */
export function exchangesBetween(
  state: RoundState,
  openEnd: number,
  closeStart: number,
): RecordedProveExchange[] {
  return state.exchanges.filter(e => {
    const o = roundHostOrder(state, e.exchangeId)
    return (
      o.sentOrder !== null &&
      o.doneOrder !== null &&
      o.sentOrder > openEnd &&
      o.doneOrder < closeStart
    )
  })
}

/** The bracket's sealed ledger, or the host producer miss that leaves it unarmed. */
export type SealedRoundLedger =
  | { readonly kind: 'unarmed'; readonly reason: string }
  | ({
      readonly kind: 'sealed'
      readonly ledger: CrossTenantDeltaRequest['ledger']
      readonly priorRunExchanges: NonNullable<
        CrossTenantDeltaRequest['runWide']
      >['priorRunExchanges']
    } & DbBracketQuiesce)

/**
 * The round's hops on its host ticks (the one counter the bracket's snapshot spans share), stamped with their round
 * persona custody (tenant / role), and every prior-run hop unstamped on that axis (never ordered after the probe or a
 * snapshot; `proveCausalRunLedger` stamps its attested tenant / role), with the broker's quiescence over the bracket's
 * cursor span ({@link originQuiesceOf}). Sealed last: every judged exchange (`peerOwn` included) has landed.
 */
export function sealedRoundLedgerOf(
  core: ProveHostCore,
  state: RoundState,
  cursor: DbBracketQuiesceCursor,
): SealedRoundLedger {
  const roundLedger = roundFactExchanges(core, state)
  const run = proveCausalRunLedger(
    core.evidence,
    state.exchanges,
    roundLedger,
    priorRunPersonasOf(core),
  )
  if (run.kind === 'round_unstamped')
    return { kind: 'unarmed', reason: 'run_ledger_round_unstamped' }
  const byId = new Map(state.exchanges.map(e => [e.exchangeId, e] as const))
  const ledger = (run.kind === 'run_window' ? run.ledger : roundLedger).map(raw => {
    const ex = byId.get(raw.exchangeId)
    return {
      ...raw,
      ...roundHostOrder(state, raw.exchangeId),
      tenant: ex?.actorTenant ?? null,
      role: ex?.actorRole ?? null,
    }
  })
  const priorRunExchanges = (run.kind === 'run_window' ? run.priorRunExchanges : []).map(raw => ({
    ...raw,
    sentOrder: null,
    doneOrder: null,
  }))
  return { kind: 'sealed', ledger, priorRunExchanges, ...originQuiesceOf(core, state, cursor) }
}

/**
 * The DB-bracket request the kernel judges through the bracket's own stage alone (`settleDbRowDiff`), minus the bracket:
 * the probe, its anonymous and third-tenant outsider controls, the owner's tenancy and the sealed run. The typed-delta
 * members the kernel's `CrossTenantRequestCore` still declares are unread on this arm; they are filled here once, for
 * both bracket producers (the write's `armDbRowDiffRequest`, the read's settlement).
 */
export function dbBracketRequestOf(args: {
  readonly sealed: Extract<SealedRoundLedger, { readonly kind: 'sealed' }>
  readonly probe: string
  readonly outsider: string
  readonly anon: string
  readonly tenancy: PersonaTenancy
}): Omit<CrossTenantDbBracketRequest, 'dbRowDiff'> {
  const { sealed, probe, tenancy } = args
  return {
    family: 'tenancy_canary',
    ledger: sealed.ledger,
    probe,
    create: probe,
    entityPath: [],
    fieldPath: [],
    hostMints: [],
    rounds: [],
    otherWrites: [],
    outsider: { exchangeId: args.outsider, tenancy },
    anon: args.anon,
    victimTenancy: tenancy,
    anchor: { kind: 'owner_readback' },
    runWide: { priorRunExchanges: sealed.priorRunExchanges, freshTenant: FRESH_TENANTS_UNATTESTED },
    canaryCustody: { kind: 'standalone' },
  }
}

/** A bracket's third-tenant peer replay and the dispatch it rode: its own-row run (`peerOwn`) reuses both (one plane). */
export interface DbPeerReplay {
  readonly arm: CausalArm
  readonly dispatch: ArmDispatch<CausalArm>
}

/** One signed bracket read beside the live plane it was read under. */
export interface SignedBracketRead {
  readonly fact: HostDbRowSnapshotFact
  readonly plane: ReadPlane
}

/**
 * G3 / CE-9 (M3): the host's row-bound custody premise of `target`, minted from the bracket's own first read (`first`:
 * the write's `s0PreControl`, the read's `sPre`), never from bundle-time custody: the live capture read the row `owned`
 * by the target's owner under a live `ownershipDigest`, through a walked ownership proof whose every vetted ancestor
 * (a multi-hop lineage's intermediate containers included) no other tenant's planted row (nor its FK parent) shares
 * (`hostPlantedRowCustodyOf`). An identity row carries no fresh-tenant attestation; any miss is `unattested`.
 */
export function liveRowGrantPremiseOf(
  core: ProveHostCore,
  first: SignedBracketRead | undefined,
  target: DbRowTarget,
  plane: 'db_row_read' | 'db_row_bracket',
): DbRowGrantPremise {
  const owner = target.owner
  const capture = first?.fact.capture
  if (
    first === undefined ||
    owner === null ||
    capture?.kind !== 'complete' ||
    !first.fact.ownershipDigest
  )
    return hostPlantedRowCustodyOf(null)
  const row = capture.rows.find(r => r.table === target.table && r.pk === target.pk)
  const custody = row?.owner
  if (custody?.kind !== 'owned' || norm(custody.principal) !== owner.principal)
    return hostPlantedRowCustodyOf(null)
  const walked = first.plane.ownerProofs.get(rowKey(target))
  if (walked === undefined) return hostPlantedRowCustodyOf(null)
  core.onCounter?.(`coding_prove.${plane}.premise.${walked.kind}`)
  if (walked.kind === 'identity_row') return hostPlantedRowCustodyOf(null)
  // The kernel reads the walk hop by hop: the direct parents as one hop, a walked lineage one row per hop.
  const proof = liveOwnershipProofOf(
    walked.kind === 'multihop_fk_walk' ? walked.lineage.map(r => [r]) : [ownerFkParentsOf(walked)],
  )
  const foreign = new Set(
    plantedPersonasOf(core)
      .filter(p => p.tenant !== owner.tenant)
      .flatMap(p =>
        p.rows.flatMap(r => [
          rowKey(r),
          ...r.fkParents.map(e => rowKey({ table: e.parentTable, pk: e.parentPk })),
        ]),
      ),
  )
  return hostPlantedRowCustodyOf({
    table: target.table,
    pk: target.pk,
    epochId: first.fact.epochId,
    ownerFkWalk: 'owned',
    proof,
    foreignParent: proofRowsOf(walked).some(e => foreign.has(rowKey(e))),
  })
}
