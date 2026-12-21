/**
 * DJ-WIRE-REPLAY-MATRIX S2: the physical-effect wire replay matrix (`layer: verify`; selection + scheduling only, the
 * untouched kernel judges every claim). ONE row source for the explore auto-matrix (`prove-explore-auto-matrix.ts`):
 *
 * - wire: the explore round's own exchanges plus every live `2xx` hop the run's other wire taps captured since the
 *   last explore round closed (`recordPhysicalEffectCandidate`: explore egress `live-egress.ts`, browser wire tap
 *   `live-browser-visit-recorder.ts`), one per `(actor, METHOD, origin + path template)`;
 * - triggers are PHYSICAL effects only, never a URL, asset or route-name heuristic:
 *   (i) `canary_bytes`: the response carries a host-planted owner canary: an owner's own planted readback
 *   (`admitMatrixRows`, the proof sweep's own admission), or another tenant's read of a high-entropy planted seed
 *   (`foreignSeedHoldersOf`), listed as its holder's readback of the same route;
 *   (ii) `db_row_target`: a non-safe owner write answered `2xx` that addresses exactly one host-planted row the owner
 *   solely holds (`addressesOwnPlantedRow`, the DB row-diff bracket's own address rule; a bound snapshot port only);
 * - every row passes the autonomous replay custody (`evaluateAutoReplayCustody`: `DELETE` / destructive / session
 *   subjects refused on every environment) and its probe the autonomous probe admission (`admitAutoReplayProbe`);
 * - rows are deduplicated run-wide by owner tenant + `<METHOD> <origin><template>` against the ledger of SETTLED rows
 *   (`ExploreReplayLedger`, marked by the run seam's settlement), so a row the stop gate left unsettled is re-offered.
 */
import type { ExploreAutoMatrixRow } from '../../core/ports/explore-auto-matrix.ts'
import { canonicalMethod, isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import type { HostExchangeFact, HostFactLog } from '../../host-fact-log.ts'
import { AUTO_MATRIX_ROUND_MAX_REQUESTS } from '../../run-safety-budgets.ts'
import { factCredentialCustodyOf, factCredentialFingerprintOf } from '../fact-credential-custody.ts'
import { isNamedTenant, norm } from '../inline/live-tenancy-baseline-helpers.ts'
import {
  admitMatrixRows,
  endpointKey,
  matrixRowCost,
  sessionVetoOf,
  sweepKeyOf,
  sweepProbesOf,
} from './auto-matrix-rows.ts'
import { addressesOwnPlantedRow } from './prove-db-row-bracket.ts'
import { foreignSeedHoldersOf } from './prove-explore-foreign-canary.ts'
import { personaPairTenancyOf } from './prove-grant-seed-binding.ts'
import { isHttp2xx } from './prove-request-targets.ts'
import type { CodingProvePersonaInfo, ProveHostCore } from './prove-host-core.ts'
import { roundPersonasOf } from './prove-host-persona-sessions.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import type { RoundState } from './prove-round-state.ts'
import { admitAutoReplayProbe, evaluateAutoReplayCustody } from './wire-replay-custody.ts'

/** The wire tap a captured live hop came from (the explore round's own exchanges are read off its state). */
export type PhysicalEffectWireSource = 'explore_egress' | 'browser_wire_tap'

export interface PhysicalEffectWireCandidateInput {
  /** The run's ONE host fact log: the capture is run-scoped through it (released with it). */
  readonly factLog: HostFactLog
  readonly source: PhysicalEffectWireSource
  /** The hop's sealed host fact (its request / response planes and attested actor), never a copy. */
  readonly fact: Readonly<HostExchangeFact>
}

/**
 * Run fact log -> `(actor, METHOD, origin + path template)` -> its latest captured live `2xx` fact. Bounded
 * structurally by the run's persona set x the app's route surface, drained by every explore round's listing, and
 * released with the run's fact log (WeakMap).
 */
const CAPTURED = new WeakMap<HostFactLog, Map<string, Readonly<HostExchangeFact>>>()

const isLive2xx = (status: number | null): boolean => status !== null && isHttp2xx(status)

const shapeKeyOf = (fact: Readonly<HostExchangeFact>, actor: string): string => {
  const path = new URL(fact.pathAndQuery, fact.origin).pathname
  return `${norm(actor)}\u0000${canonicalMethod(fact.method)} ${fact.origin}${normalizePathTemplate(path)}`
}

/**
 * Capture one live wire hop (a wire tap's hook right after its fact lands): an attributed actor's `2xx` only (an
 * anonymous hop has no owner to replay as; a non-`2xx` hop served nothing). The next explore round lists it.
 */
export function recordPhysicalEffectCandidate(input: PhysicalEffectWireCandidateInput): void {
  const { fact } = input
  if (fact.actor === null || fact.actor === '' || !isLive2xx(fact.status)) return
  let captured = CAPTURED.get(input.factLog)
  if (captured === undefined) CAPTURED.set(input.factLog, (captured = new Map()))
  captured.set(shapeKeyOf(fact, fact.actor), fact)
}

/** A captured fact as the round-exchange view the planted admission reads (`null`: no actor, status or body). */
function exchangeOfFact(fact: Readonly<HostExchangeFact>): RecordedProveExchange | null {
  if (fact.actor === null || fact.status === null || fact.rawResponseBody === null) return null
  const url = new URL(fact.pathAndQuery, fact.origin)
  return {
    exchangeId: fact.exchangeId,
    seq: fact.seq,
    origin: fact.origin,
    method: canonicalMethod(fact.method),
    path: url.pathname,
    pathAndQuery: fact.pathAndQuery,
    query: Object.fromEntries(url.searchParams),
    rawRequestUrl: url.href,
    rawRequestHeaders: fact.requestHeaders,
    rawRequestBody: fact.rawRequestBody ?? undefined,
    requestHeaders: fact.requestHeaders,
    requestBody: fact.rawRequestBody ?? undefined,
    requestJson: undefined,
    status: fact.status,
    responseHeaders: fact.responseHeaders,
    responseBody: fact.rawResponseBody,
    responseJson: undefined,
    actorPersona: fact.actor,
    actorTenant: fact.actorTenant,
    actorRole: fact.actorRole,
    credentialFingerprint: factCredentialFingerprintOf(factCredentialCustodyOf(fact)),
    usedHandles: [],
  }
}

/** Take every captured hop of the run (drained: each is listed by exactly one explore round). */
function drainCaptured(core: ProveHostCore): readonly RecordedProveExchange[] {
  if (core.evidence.kind !== 'recorded') return []
  const captured = CAPTURED.get(core.evidence.factLog)
  if (captured === undefined) return []
  const facts = [...captured.values()]
  captured.clear()
  return facts.flatMap(f => exchangeOfFact(f) ?? [])
}

/**
 * The run ledger of SETTLED explore matrix rows (owner tenant + endpoint, `sweepKeyOf`): the run seam marks a row once
 * its two-round proof settled, never at listing, so a row the engine's stop gate left `pending` is re-offered.
 * Bounded by the run's tenants x route surface; released with its prove host.
 */
export class ExploreReplayLedger {
  readonly #settled = new Set<string>()
  readonly #personas: () => ReadonlyMap<string, CodingProvePersonaInfo>

  constructor(personas: () => ReadonlyMap<string, CodingProvePersonaInfo>) {
    this.#personas = personas
  }

  get settledKeys(): ReadonlySet<string> {
    return this.#settled
  }

  /** Mark a settled row (`confirmed` / `rejected`): no later explore round lists its owner tenant + endpoint again. */
  settle(row: Pick<ExploreAutoMatrixRow, 'owner' | 'endpoint'>): void {
    const tenant = this.#personas().get(row.owner)?.tenant ?? null
    this.#settled.add(sweepKeyOf(tenant, row.endpoint))
  }
}

/** One listed row before allowance accounting: the port row + its worst-case proof-round sends and dedup key. */
interface MatrixListing {
  readonly row: Omit<ExploreAutoMatrixRow, 'verdict'>
  readonly sweepKey: string
  readonly cost: number
}

/**
 * Worst case of one write replay's proof round: the anchor read, the bracket's anonymous and third-tenant controls,
 * the probe, and the third tenant's post-`s3` own-row run (`prove-db-row-bracket.ts`).
 */
const WRITE_REPLAY_ROUND_SENDS = 5

const urlOf = (e: Pick<RecordedProveExchange, 'origin' | 'pathAndQuery'>): string =>
  `${e.origin}${e.pathAndQuery}`

const headerOf = (headers: Readonly<Record<string, string>>, name: string): string | null => {
  const hit = Object.entries(headers).find(([k]) => k.toLowerCase() === name)
  return hit === undefined ? null : hit[1]
}

/**
 * The write replay's prober of an owner's planted row: the first (by id) other-tenant persona the autonomous probe
 * admission accepts for a non-destructive write (never the owner, `recon_only`, platform scope, unattested, or an
 * undeclared-rank cross-tenant principal).
 */
function writeProberOf(
  personas: readonly CodingProvePersonaInfo[],
  owner: CodingProvePersonaInfo,
): string | null {
  const admitted = personas
    .filter(p => isNamedTenant(p.tenant) && personaPairTenancyOf(owner, p) === 'cross_tenant')
    .filter(
      p =>
        admitAutoReplayProbe({ persona: p, caller: owner, replay: 'nondestructive_write' }).kind ===
        'admitted',
    )
    .map(p => p.id)
    .sort()
  return admitted[0] ?? null
}

/**
 * `db_row_target` rows: an owner's non-safe `2xx` write addressing exactly one planted row it solely holds, admitted
 * by autonomous custody as a non-destructive write (`DELETE` and destructive subjects refused, counted
 * `custody_<reason>`), with an admitted cross-tenant prober.
 */
function dbRowTargetListings(
  core: ProveHostCore,
  state: RoundState,
  wire: readonly RecordedProveExchange[],
): MatrixListing[] {
  if (core.dbSnapshots.kind !== 'bound') return []
  const personas = roundPersonasOf(core, state)
  const listings: MatrixListing[] = []
  for (const e of wire) {
    const owner = core.personaMap.get(e.actorPersona)
    if (owner === undefined || isReplaySafeReadMethod(e.method) || !isHttp2xx(e.status)) continue
    const url = new URL(urlOf(e))
    const hop = {
      persona: owner.id,
      method: canonicalMethod(e.method),
      resolvedUrl: url,
      resolvedHeaders: { ...e.requestHeaders },
      resolvedBody: e.requestBody,
    }
    if (!addressesOwnPlantedRow(core, hop)) continue
    const custody = evaluateAutoReplayCustody({
      request: e,
      sessionVeto: () => sessionVetoOf(core, personas, e),
    })
    if (custody.kind === 'refused' || custody.replay !== 'nondestructive_write') {
      const reason = custody.kind === 'refused' ? custody.reason : 'safe_read'
      core.onCounter?.(`coding_prove.explore_auto_matrix.db_row_target_refused.${reason}`)
      continue
    }
    const prober = writeProberOf(personas, owner)
    if (prober === null) {
      core.onCounter?.('coding_prove.explore_auto_matrix.db_row_target_no_prober')
      continue
    }
    const endpoint = endpointKey(e)
    listings.push({
      sweepKey: sweepKeyOf(owner.tenant, endpoint),
      cost: WRITE_REPLAY_ROUND_SENDS,
      row: {
        owner: owner.id,
        url: url.href,
        endpoint,
        replay: {
          trigger: 'db_row_target',
          method: hop.method,
          prober,
          contentType: headerOf(e.requestHeaders, 'content-type'),
          body: e.requestBody ?? null,
        },
      },
    })
  }
  return listings
}

/**
 * `canary_bytes` rows of a cross-tenant read: a safe-read `2xx` serving another tenant's high-entropy planted seed is
 * listed as its holder's readback of the same request line (the proof sweep re-reads it as the holder and probes every
 * other persona, the reader included).
 */
function foreignSeedListings(
  core: ProveHostCore,
  state: RoundState,
  wire: readonly RecordedProveExchange[],
): MatrixListing[] {
  const personas = roundPersonasOf(core, state)
  const listings: MatrixListing[] = []
  for (const e of wire) {
    if (!isReplaySafeReadMethod(e.method) || !isHttp2xx(e.status)) continue
    const custody = evaluateAutoReplayCustody({
      request: e,
      sessionVeto: () => sessionVetoOf(core, personas, e),
    })
    if (custody.kind !== 'admitted') continue
    for (const id of foreignSeedHoldersOf(e, core.personaMap.values())) {
      const holder = core.personaMap.get(id)
      if (holder === undefined) continue
      const probes = sweepProbesOf(core, state, holder).length
      if (probes === 0) continue
      const endpoint = endpointKey(e)
      listings.push({
        sweepKey: sweepKeyOf(holder.tenant, endpoint),
        cost: matrixRowCost(probes),
        row: { owner: holder.id, url: urlOf(e), endpoint, replay: { trigger: 'canary_bytes' } },
      })
      break
    }
  }
  return listings
}

/**
 * Every physical-effect row of an explore round (module doc), in wire order: the planted owner readbacks, then the
 * foreign planted-seed reads, then the DB row targets; each owner tenant + endpoint once, minus the settled ones
 * (`coding_prove.explore_auto_matrix.deduplicated`). A row is `pending` while the round's allowance holds
 * (`AUTO_MATRIX_ROUND_MAX_REQUESTS` over each row's worst-case proof-round sends), else `deferred` (unsettled,
 * re-offered by a later explore round).
 */
export function collectPhysicalEffectRows(
  core: ProveHostCore,
  state: RoundState,
  swept: ReadonlySet<string>,
): readonly ExploreAutoMatrixRow[] {
  const wire = [...state.exchanges, ...drainCaptured(core)]
  const planted: MatrixListing[] = admitMatrixRows(core, state, swept, wire).map(r => ({
    sweepKey: r.sweepKey,
    cost: matrixRowCost(r.probes),
    row: { owner: r.owner, url: r.url, endpoint: r.endpoint, replay: { trigger: 'canary_bytes' } },
  }))
  const listed = new Set(planted.map(l => l.sweepKey))
  const extra = [
    ...foreignSeedListings(core, state, wire),
    ...dbRowTargetListings(core, state, wire),
  ].filter(l => {
    if (listed.has(l.sweepKey)) return false
    if (swept.has(l.sweepKey)) {
      core.onCounter?.('coding_prove.explore_auto_matrix.deduplicated')
      return false
    }
    listed.add(l.sweepKey)
    return true
  })
  const rows: ExploreAutoMatrixRow[] = []
  let spent = 0
  for (const { row, cost } of [...planted, ...extra]) {
    if (spent > 0 && spent + cost > AUTO_MATRIX_ROUND_MAX_REQUESTS) {
      core.onCounter?.('coding_prove.explore_auto_matrix.deferred')
      rows.push({ ...row, verdict: { kind: 'deferred', reason: 'allowance_exhausted' } })
      continue
    }
    spent += cost
    core.onCounter?.(`coding_prove.explore_auto_matrix.rows`)
    core.onCounter?.(`coding_prove.explore_auto_matrix.trigger.${row.replay.trigger}`)
    rows.push({ ...row, verdict: { kind: 'pending' } })
  }
  return rows
}
