/**
 * Auto-matrix row admission (`layer: verify`; selection only, the untouched kernel judges), extracted from the sweep hub
 * (`prove-auto-matrix.ts`). ONE row admission for the proof-round sweep (`plantedRowsOf`) and the explore round's
 * pending rows (`admitMatrixRows`):
 *
 * - a row is a distinct owner readback the planted matrix's own owner admission accepts (`ownerReadbackAdmission`:
 *   one or more bindable owner markers in the response, none echoed in the request);
 * - every row passes the autonomous replay custody (`evaluateAutoReplayCustody`) on its OWN recorded method (no
 *   hand-typed sweep method): a replay-safe read is a sweep row; a custody refusal is `custody_<reason>`, and a
 *   lease-eligible non-destructive write readback is `write_replay_unbrokered` (the planted read matrix brokers reads
 *   only), counted, never swept;
 * - a custody-admitted safe-read `2xx` serving another tenant's high-entropy planted seed (`foreignSeedHoldersOf`) is
 *   one row of its sealed holder (the matrix's owner-first re-read admits it before any probe is sent);
 * - its probes are every other authenticated named-tenant persona the autonomous probe admission accepts
 *   (`admitAutoReplayProbe`) minus same-tenant non-peers (`personaPairTenancyOf`: tier visibility no peer claim
 *   confirms).
 */
import { isOpaqueDerivedTokenValue } from '../../boundary/custody/derived-needle-gate.ts'
import {
  isRedactionCandidateHeader,
  isRfcShapingHeader,
} from '../../core/http/credential-headers.ts'
import { isOpaqueCustodyValue } from '../../kernel/support/custody-token.ts'
import { isValidBaselineObjectId } from '../../kernel/support/value-provenance.ts'
import { asRawCallerHeaders, type RawCallerHeaders } from '../../core/http/header-planes.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import { assertNever } from '../../run-status.ts'
import { isNamedTenant, norm } from '../inline/live-tenancy-baseline-helpers.ts'
import { personaPairTenancyOf } from './prove-grant-seed-binding.ts'
import { probeAnonReplayHeaders } from './prove-anon-replay-headers.ts'
import {
  personaInfoOf,
  type CodingProvePersonaInfo,
  type ProveHostCore,
} from './prove-host-core.ts'
import { roundPersonasOf } from './prove-host-persona-sessions.ts'
import {
  ownerPlantedMarkers,
  ownerReadbackAdmission,
  plantedRowCountOf,
  type IneligibleOwnerReadback,
} from './prove-planted-matrix.ts'
import { foreignSeedHoldersOf } from './prove-explore-foreign-canary.ts'
import { isHttp2xx } from './prove-request-targets.ts'
import { personaCustodyOf } from './support/boot-persona-custody.ts'
import { AUTO_MATRIX_ROUND_MAX_REQUESTS } from '../../run-safety-budgets.ts'
import type { PlantedReadbackExchange } from './prove-db-plant-binding.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import type { RoundState } from './prove-round-state.ts'
import {
  admitAutoReplayProbe,
  evaluateAutoReplayCustody,
  holdsPlatformScope,
  type AutoReplayCustodyRefusal,
  type AutoReplaySessionVeto,
} from './wire-replay-custody.ts'

/** `<METHOD> <origin><normalized path template>`: the root-cause / dedup endpoint of an exchange. */
export const endpointKey = (e: Pick<RecordedProveExchange, 'method' | 'origin' | 'path'>): string =>
  `${e.method.toUpperCase()} ${e.origin}${normalizePathTemplate(e.path)}`

/** The run-wide sweep dedup key of a row: the owner's tenant + `endpoint` (one tenant's sweep never covers another's). */
export const sweepKeyOf = (ownerTenant: string | null, endpoint: string): string =>
  `${norm(ownerTenant)}\u0000${endpoint}`

/** One planted row: its owner persona and exact request line. */
const rowKeyOf = (
  e: Pick<RecordedProveExchange, 'actorPersona' | 'method' | 'origin' | 'pathAndQuery'>,
): string => `${norm(e.actorPersona)}\u0000${e.method.toUpperCase()} ${e.origin}${e.pathAndQuery}`

/** Why a recorded owner readback is no sweep row (counted `readback_ineligible.<reason>`, never silent). */
export type IneligibleReadback =
  | IneligibleOwnerReadback
  | `custody_${AutoReplayCustodyRefusal}`
  | 'write_replay_unbrokered'

export interface PlantedRow {
  readonly owner: string
  /** The owner readback's own replay-safe read method (custody `safe_read`). */
  readonly method: string
  readonly url: string
  /** The credential-free framing the planted bytes were observed under ({@link replayFramingOf}). */
  readonly headers: RawCallerHeaders
  /** `<METHOD> <origin><normalized path template>` of the owner readback. */
  readonly endpoint: string
  /** The run-wide dedup key: the owner's tenant + `endpoint` (one tenant's sweep never covers another's rows). */
  readonly sweepKey: string
  /** The row's sweep probes: every other tenant persona the owner's read is not tier visibility to. */
  readonly probes: readonly string[]
}

/**
 * Whether a header value may be secret material: opaque by shape (`isOpaqueDerivedTokenValue`) and long enough to be a
 * minted identifier or token. A flag, version or date (`1`, `v2`, `2024-10-01`) is framing.
 */
const mayCarryCapability = (value: string): boolean =>
  isOpaqueDerivedTokenValue(value) &&
  (isOpaqueCustodyValue(value) || isValidBaselineObjectId(value))

/**
 * The request framing every hop of a row re-sends (`Accept`, a partial-render or API-version header, ...): a target that
 * negotiates its response serves the planted bytes only under it. Never a principal's authority: the hop's credential,
 * broker-injected and persona-secret-bearing headers are stripped (`probeAnonReplayHeaders`), and so are every
 * credential-candidate name (`isRedactionCandidateHeader`) and the actor's own vault-attested routing selectors (the
 * broker sends each persona's own). A value that may be secret material ({@link mayCarryCapability}) rides only under an
 * RFC request-shaping name, so an owner capability under an app-chosen name never reaches a probe (dropping framing only
 * loses the row's admission, never adds a claim). The anonymous control replays the same framing.
 */
function replayFramingOf(
  core: ProveHostCore,
  e: PlantedReadbackExchange,
): RawCallerHeaders {
  const { routingHeaders } = personaInfoOf(core, e.actorPersona)
  const routing = new Set(Object.keys(routingHeaders).map(k => k.toLowerCase()))
  const kept = Object.entries(probeAnonReplayHeaders(core, e).headers).filter(([name, value]) => {
    const lower = name.toLowerCase()
    if (isRedactionCandidateHeader(lower) || routing.has(lower)) return false
    return isRfcShapingHeader(lower) || !mayCarryCapability(value)
  })
  return asRawCallerHeaders(Object.fromEntries(kept))
}

/** Worst case of one row in one proof round: owner admission + every probe + one anonymous control. */
export const matrixRowCost = (probes: number): number => probes + 2

/**
 * The sweep's probe personas of `owner`: every other authenticated named-tenant persona of this round the autonomous
 * read replay admits (`admitAutoReplayProbe`: never a `recon_only` seat or a declared platform-scope principal) minus
 * same-tenant non-peers (`personaPairTenancyOf`; a same-tenant outranking admin is one).
 */
export const sweepProbesOf = (
  core: ProveHostCore,
  state: RoundState,
  owner: CodingProvePersonaInfo,
): readonly string[] =>
  roundPersonasOf(core, state)
    .filter(p => isNamedTenant(p.tenant))
    .filter(p => personaPairTenancyOf(owner, p) !== 'same_tenant_non_peer')
    .filter(
      p =>
        admitAutoReplayProbe({ persona: p, caller: owner, replay: 'safe_read' }).kind ===
        'admitted',
    )
    .map(p => p.id)

/**
 * The session custody's verdict on a readback's target: `vetoed` when its path addresses a round persona's attested own
 * principal (`ProveSessionEndingRoundPort.addressesSharedPrincipal`), `unavailable` with no port bound.
 */
export function sessionVetoOf(
  core: ProveHostCore,
  personas: readonly CodingProvePersonaInfo[],
  e: Pick<PlantedReadbackExchange, 'path'>,
): AutoReplaySessionVeto {
  const port = core.wire.sessionEndingRounds
  switch (port.kind) {
    case 'unavailable':
      return { kind: 'unavailable', reason: port.reason }
    case 'bound':
      return port.addressesSharedPrincipal(e.path, new Set(personas.map(p => p.id)))
        ? { kind: 'vetoed', reason: 'shared_principal_addressed' }
        : { kind: 'admitted' }
    default:
      return assertNever(port, 'ProveSessionEndingRoundPort')
  }
}

/** The autonomous custody of a planted readback's replay: `null` = a sweepable read, else its ineligibility. */
function custodyIneligibility(
  core: ProveHostCore,
  personas: readonly CodingProvePersonaInfo[],
  e: PlantedReadbackExchange,
): IneligibleReadback | null {
  const custody = evaluateAutoReplayCustody({
    request: e,
    sessionVeto: () => sessionVetoOf(core, personas, e),
  })
  switch (custody.kind) {
    case 'refused':
      return `custody_${custody.reason}`
    case 'admitted':
      return custody.replay === 'safe_read' ? null : 'write_replay_unbrokered'
    default:
      return assertNever(custody, 'AutoReplayCustodyDecision')
  }
}

/** A round's planted-row scan: the admitted rows, and (row key ->) every readback no row of its key admitted. */
export interface PlantedRowScan {
  readonly rows: readonly PlantedRow[]
  readonly ineligible: ReadonlyMap<
    string,
    { readonly sweepKey: string; readonly reason: IneligibleReadback }
  >
}

/**
 * The round's planted rows: distinct owner readbacks the planted matrix would admit and autonomous custody replays as
 * a safe read, each probed by every sweep probe persona. Eligibility telemetry is the caller's (each counts its own).
 * `exchanges`: the round's own (default), or the explore matrix's unified wire (round + captured live `2xx` hops).
 */
export function plantedRowsOf(
  core: ProveHostCore,
  state: RoundState,
  exchanges: readonly PlantedReadbackExchange[] = state.exchanges,
): PlantedRowScan {
  const personas = roundPersonasOf(core, state)
  const rows = new Map<string, PlantedRow>()
  const ineligible = new Map<
    string,
    { readonly sweepKey: string; readonly reason: IneligibleReadback }
  >()
  const add = (owner: CodingProvePersonaInfo, e: PlantedReadbackExchange, key: string) => {
    const endpoint = endpointKey(e)
    const sweepKey = sweepKeyOf(owner.tenant, endpoint)
    const probes = sweepProbesOf(core, state, owner)
    const url = `${e.origin}${e.pathAndQuery}`
    rows.set(key, {
      owner: owner.id,
      method: e.method.toUpperCase(),
      url,
      headers: replayFramingOf(core, e),
      endpoint,
      sweepKey,
      probes,
    })
  }
  for (const e of exchanges) {
    // A holder's own readback of the line counted ineligible keeps it unswept (never re-admitted foreign).
    const holder = foreignSeedHolderOf(core, state, personas, e)
    const foreignKey = holder === null ? '' : rowKeyOf({ ...e, actorPersona: holder.id })
    if (holder !== null && !rows.has(foreignKey) && !ineligible.has(foreignKey))
      add(holder, e, foreignKey)
    const owner = core.personaMap.get(e.actorPersona)
    if (owner === undefined) continue
    const key = rowKeyOf(e)
    if (rows.has(key)) continue
    const endpoint = endpointKey(e)
    const sweepKey = sweepKeyOf(owner.tenant, endpoint)
    const admission = ownerReadbackAdmission(ownerPlantedMarkers(personas, owner.id), e)
    if (admission.kind === 'not_planted_readback') continue
    const reason =
      admission.kind === 'ineligible' ? admission.reason : custodyIneligibility(core, personas, e)
    if (reason !== null) {
      ineligible.set(key, { sweepKey, reason })
      continue
    }
    ineligible.delete(key)
    add(owner, e, key)
  }
  return { rows: [...rows.values()], ineligible }
}

/** A replay-safe read the autonomous custody admits (`safe_read`) that the target served (`2xx`). */
const isServedSafeRead = (
  core: ProveHostCore,
  personas: readonly CodingProvePersonaInfo[],
  e: PlantedReadbackExchange,
): boolean => isHttp2xx(e.status) && custodyIneligibility(core, personas, e) === null

/**
 * The foreign-seed holder of a served safe read (`foreignSeedHoldersOf`: another tenant's high-entropy planted seed in
 * the response, unechoed): its first holder with a sealed planted row (`plantedRowCountOf`) and a sweep probe, else null.
 */
function foreignSeedHolderOf(
  core: ProveHostCore,
  state: RoundState,
  personas: readonly CodingProvePersonaInfo[],
  e: PlantedReadbackExchange,
): CodingProvePersonaInfo | null {
  if (!isServedSafeRead(core, personas, e)) return null
  for (const id of foreignSeedHoldersOf(e, core.personaMap.values())) {
    const holder = core.personaMap.get(id)
    if (holder === undefined || plantedRowCountOf(personas, holder) === 0) continue
    if (sweepProbesOf(core, state, holder).length > 0) return holder
  }
  return null
}

/** Run-wide `(owner, owner tenant, endpoint)` keys the owner-first recovery already listed (released with the prove host). */
const RECOVERY_LISTED = new WeakMap<ProveHostCore, Set<string>>()

/** An owner's sealed `db_plant_custody` marker plaintexts (the planted rows its re-read can admit). */
const sealedMarkersOf = (
  personas: readonly CodingProvePersonaInfo[],
  p: CodingProvePersonaInfo,
): readonly string[] =>
  ownerPlantedMarkers(personas, p.id)
    .filter(m => m.origin.kind === 'db_plant_custody')
    .map(m => m.plaintext)

/**
 * The recovery owners: every authenticated named-tenant planted owner (never `recon_only` or platform scope) whose
 * sealed markers are not all already held by an earlier owner of its tenant (a second same-tenant persona carrying
 * distinct planted rows is its own owner, never truncated to the tenant's first).
 */
function recoveryOwnersOf(personas: readonly CodingProvePersonaInfo[]): CodingProvePersonaInfo[] {
  const covered = new Map<string, Set<string>>()
  const owners: CodingProvePersonaInfo[] = []
  for (const p of personas) {
    if (!p.authenticated || !isNamedTenant(p.tenant)) continue
    if (personaCustodyOf(p) === 'recon_only' || holdsPlatformScope(p)) continue
    const markers = sealedMarkersOf(personas, p)
    let seen = covered.get(norm(p.tenant))
    if (seen === undefined) covered.set(norm(p.tenant), (seen = new Set()))
    if (markers.every(m => seen.has(m))) continue
    for (const m of markers) seen.add(m)
    owners.push(p)
  }
  return owners
}

/**
 * The request line `owner` re-reads for a served safe read: as-is unless a path segment names another round tenant
 * (attested runtime value, never a wordlist) and none names the owner's own; then the one foreign tenant segment is
 * rewritten to the owner's tenant (a foreign-tenant URL re-read by the owner is never a planted readback, its row
 * always `row_unadmitted`). Several distinct foreign tenants in one path stay ambiguous: no row (`null`).
 */
function ownerScopedTarget(
  e: Pick<PlantedReadbackExchange, 'path' | 'pathAndQuery'>,
  owner: CodingProvePersonaInfo,
  tenants: ReadonlySet<string>,
): { readonly path: string; readonly pathAndQuery: string } | null {
  const own = norm(owner.tenant)
  const segments = e.path.split('/')
  const named = segments.map(s => norm(s)).filter(s => tenants.has(s))
  if (named.length === 0 || named.includes(own)) return e
  if (new Set(named).size > 1) return null
  const path = segments
    .map(s => (tenants.has(norm(s)) ? encodeURIComponent(owner.tenant ?? '') : s))
    .join('/')
  const tail = e.pathAndQuery.startsWith(e.path) ? e.pathAndQuery.slice(e.path.length) : null
  return tail === null ? null : { path, pathAndQuery: `${path}${tail}` }
}

/**
 * Owner-first readback recovery of a read round with no planted row (`no_planted_readback`): every distinct served
 * safe read of the round becomes ONE row per recovery owner (`recoveryOwnersOf`: each planted tenant's sealed planted
 * owners with distinct markers) that did not read the owner-scoped request line itself (`ownerScopedTarget`: another
 * tenant's URL is rewritten to the owner's tenant, never queued foreign), once per run per owner + endpoint (a replay
 * round re-lists its first round's rows). Every eligible row is listed; only rows inside the worst-case sweep allowance
 * enter the run-wide dedup (a row past it is the sweep's counted `allowance_exhausted` truncation and stays open for a
 * later round). The matrix's owner-first admission (`runPlantedReadRow`) sends no probe unless the owner's re-read
 * returns its sealed marker, so a row is never a claim by itself.
 */
export function ownerReadbackRecoveryRowsOf(
  core: ProveHostCore,
  state: RoundState,
): readonly PlantedRow[] {
  const personas = roundPersonasOf(core, state)
  const owners = recoveryOwnersOf(personas)
  const tenants = new Set(personas.map(p => norm(p.tenant)).filter(isNamedTenant))
  let listed = RECOVERY_LISTED.get(core)
  if (listed === undefined) RECOVERY_LISTED.set(core, (listed = new Set()))
  // A replay round (`round: 2`) re-derives its first round's rows: the run-wide dedup never starves a replay.
  const dedup = state.round !== 2
  const read = new Set(state.exchanges.map(e => rowKeyOf(e)))
  const rows: PlantedRow[] = []
  const thisRound = new Set<string>()
  let cost = 0
  for (const e of state.exchanges) {
    if (!isServedSafeRead(core, personas, e)) continue
    for (const owner of owners) {
      const target = ownerScopedTarget(e, owner, tenants)
      if (target === null) continue
      const line = { ...e, ...target, actorPersona: owner.id }
      const endpoint = endpointKey(line)
      const sweepKey = sweepKeyOf(owner.tenant, endpoint)
      const ownerKey = `${norm(owner.id)}\u0000${sweepKey}`
      if (dedup && (listed.has(ownerKey) || thisRound.has(ownerKey))) continue
      if (read.has(rowKeyOf(line))) continue
      const probes = sweepProbesOf(core, state, owner)
      if (probes.length === 0) continue
      // Every eligible row is listed: the sweep's own allowance stop (`allowance_exhausted`) counts and names the rows
      // past it (`coding_prove.auto_matrix.truncated.*`), never a silent pre-trim read as a complete clean sweep. Only
      // rows inside the worst-case allowance enter the run-wide dedup: a row past it stays open for a later round.
      cost += matrixRowCost(probes.length)
      thisRound.add(ownerKey)
      if (dedup && cost <= AUTO_MATRIX_ROUND_MAX_REQUESTS) listed.add(ownerKey)
      const url = `${e.origin}${target.pathAndQuery}`
      rows.push({
        owner: owner.id,
        method: e.method.toUpperCase(),
        url,
        headers: replayFramingOf(core, e),
        endpoint,
        sweepKey,
        probes,
      })
    }
  }
  return rows
}

/** An explore round's planted row the host settles through a two-round proof (`prove-explore-auto-matrix.ts`). */
export interface MatrixCandidateRow {
  readonly owner: string
  readonly url: string
  /** The credential-free framing the planted bytes were observed under. */
  readonly headers: RawCallerHeaders
  readonly endpoint: string
  /** The run-wide dedup key (owner tenant + `endpoint`) the run ledger records once the row is swept. */
  readonly sweepKey: string
  /** The sweep's probe personas of the row (every other named-tenant persona). */
  readonly probes: number
}

/**
 * The explore round's admitted planted owner readbacks (the proof sweep's own row admission), minus the rows no other
 * persona could probe, and every row whose endpoint the run already swept or the round already listed (keyed by owner
 * tenant + endpoint) (`coding_prove.explore_auto_matrix.deduplicated`). Eligibility telemetry is the explore round's
 * own (`coding_prove.explore_auto_matrix.readback_ineligible.<reason>`), once per `(endpoint, reason)` the round
 * neither listed nor the run swept, never a proof sweep's counter re-counted.
 */
export function admitMatrixRows(
  core: ProveHostCore,
  state: RoundState,
  swept: ReadonlySet<string>,
  exchanges: readonly PlantedReadbackExchange[] = state.exchanges,
): readonly MatrixCandidateRow[] {
  const scan = plantedRowsOf(core, state, exchanges)
  const listed = new Set<string>()
  const rows: MatrixCandidateRow[] = []
  for (const r of scan.rows) {
    if (r.probes.length === 0) continue
    if (swept.has(r.sweepKey) || listed.has(r.sweepKey)) {
      core.onCounter?.('coding_prove.explore_auto_matrix.deduplicated')
      continue
    }
    listed.add(r.sweepKey)
    const { owner, url, headers, endpoint, sweepKey } = r
    rows.push({ owner, url, headers, endpoint, sweepKey, probes: r.probes.length })
  }
  const ineligible = new Map<string, IneligibleReadback>()
  for (const { sweepKey, reason } of scan.ineligible.values())
    if (!swept.has(sweepKey) && !listed.has(sweepKey))
      ineligible.set(`${sweepKey} ${reason}`, reason)
  for (const reason of ineligible.values())
    core.onCounter?.(`coding_prove.explore_auto_matrix.readback_ineligible.${reason}`)
  return rows
}
