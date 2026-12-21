/**
 * DJ-WIRE-REPLAY-MATRIX S2: the physical-effect wire replay matrix (`layer: verify`; selection + scheduling only, the
 * untouched kernel judges every claim). ONE row source for the explore auto-matrix (`prove-explore-auto-matrix.ts`):
 *
 * - wire: the explore round's own exchanges plus every live `2xx` hop the run's other wire taps captured since the
 *   last explore round closed (`recordPhysicalEffectCandidate`: explore egress `live-egress.ts`, browser wire tap
 *   `live-browser-visit-recorder.ts`), one per `(actor, METHOD, origin + path template)`;
 * - the trigger is a PHYSICAL effect only, never a URL, asset or route-name heuristic: `canary_bytes`, the response
 *   carries a host-planted owner canary: an owner's own planted readback (`admitMatrixRows`, the proof sweep's own
 *   admission), or another tenant's read of a high-entropy planted seed (`foreignSeedHoldersOf`), listed as its
 *   holder's readback of the same route;
 * - no owner-write replay row on the SAME row: a prober's replay of an owner's captured write on the row the owner's
 *   served write touched can never confirm (the kernel's run-level veto, `db_row_diff_victim_wire_write`; an owner's
 *   write re-addressed to a sibling row vetoes too). An actor's write re-addressed to another principal's UNTOUCHED
 *   sealed row is a separate claim, so `write-replay-matrix.ts` lists it as a `write_replay` row (`sibling_replay` /
 *   `disposable_twin_write` / `secondary_fk_swap`, a fresh `mutationCanary` swapped in), settled by the DB row-diff bracket and the kernel;
 * - every row passes the autonomous replay custody (`evaluateAutoReplayCustody`: `DELETE` / destructive / session
 *   subjects refused on every environment);
 * - rows are deduplicated run-wide by owner tenant + `<METHOD> <origin><template>` against the ledger of SETTLED rows
 *   (`ExploreReplayLedger`, marked by the run seam's settlement), so a row the stop gate left unsettled is re-offered.
 */
import type { ExploreAutoMatrixRow } from '../../core/ports/explore-auto-matrix.ts'
import { canonicalMethod, isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import type { HostExchangeFact, HostFactLog } from '../../host-fact-log.ts'
import { AUTO_MATRIX_ROUND_MAX_REQUESTS } from '../../run-safety-budgets.ts'
import { factCredentialCustodyOf, factCredentialFingerprintOf } from '../fact-credential-custody.ts'
import { norm } from '../inline/live-tenancy-baseline-helpers.ts'
import {
  admitMatrixRows,
  endpointKey,
  matrixRowCost,
  sessionVetoOf,
  sweepKeyOf,
  sweepProbesOf,
} from './auto-matrix-rows.ts'
import { foreignSeedHoldersOf } from './prove-explore-foreign-canary.ts'
import { isHttp2xx } from './prove-request-targets.ts'
import type { CodingProvePersonaInfo, ProveHostCore } from './prove-host-core.ts'
import { roundPersonasOf } from './prove-host-persona-sessions.ts'
import type { PlantedReadbackExchange } from './prove-db-plant-binding.ts'
import type { RoundState } from './prove-round-state.ts'
import { evaluateAutoReplayCustody } from './wire-replay-custody.ts'
import { planWriteReplays } from './write-replay-matrix.ts'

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
function exchangeOfFact(fact: Readonly<HostExchangeFact>): PlantedReadbackExchange | null {
  if (fact.actor === null || fact.status === null || fact.rawResponseBody === null) return null
  const url = new URL(fact.pathAndQuery, fact.origin)
  return {
    exchangeId: fact.exchangeId,
    seq: fact.seq,
    origin: fact.origin,
    method: canonicalMethod(fact.method),
    path: url.pathname,
    pathAndQuery: fact.pathAndQuery,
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
function drainCaptured(core: ProveHostCore): readonly PlantedReadbackExchange[] {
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

const urlOf = (e: Pick<PlantedReadbackExchange, 'origin' | 'pathAndQuery'>): string =>
  `${e.origin}${e.pathAndQuery}`

/**
 * `canary_bytes` rows of a cross-tenant read: a safe-read `2xx` serving another tenant's high-entropy planted seed is
 * listed as its holder's readback of the same request line (the proof sweep re-reads it as the holder and probes every
 * other persona, the reader included).
 */
function foreignSeedListings(
  core: ProveHostCore,
  state: RoundState,
  wire: readonly PlantedReadbackExchange[],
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
 * `write_replay` rows of the round's live `2xx` writes on their actor's own sealed rows (`planWriteReplays`), each
 * refusal counted (`coding_prove.explore_auto_matrix.write_replay_refused.<reason>`), minus settled / listed keys.
 * Worst case of one row: the probe, its anonymous control and the bracket's `peerOwn` run.
 */
function writeReplayListings(
  core: ProveHostCore,
  state: RoundState,
  wire: readonly PlantedReadbackExchange[],
  swept: ReadonlySet<string>,
  listed: Set<string>,
): MatrixListing[] {
  const personas = roundPersonasOf(core, state)
  const plan = planWriteReplays({
    personas,
    wire,
    canaries: state.canaries.map(c => c.plaintext),
    sessionVeto: e => sessionVetoOf(core, personas, e),
  })
  for (const reason of plan.refused)
    core.onCounter?.(`coding_prove.explore_auto_matrix.write_replay_refused.${reason}`)
  for (const u of plan.unaddressable)
    core.onCounter?.(
      `coding_prove.explore_auto_matrix.write_replay_refused.pk_unaddressable.${u.table}.${u.pkCol}`,
    )
  const listings: MatrixListing[] = []
  for (const r of plan.rows) {
    const sweepKey = sweepKeyOf(r.owner.tenant, r.endpoint)
    if (listed.has(sweepKey)) continue
    if (swept.has(sweepKey)) {
      core.onCounter?.('coding_prove.explore_auto_matrix.deduplicated')
      continue
    }
    listed.add(sweepKey)
    core.onCounter?.(`coding_prove.explore_auto_matrix.write_replay.${r.replay.remap}`)
    listings.push({
      sweepKey,
      cost: matrixRowCost(1),
      row: { owner: r.owner.id, url: r.url, endpoint: r.endpoint, replay: r.replay },
    })
  }
  return listings
}

/**
 * Every physical-effect row of an explore round (module doc), in wire order: the planted owner readbacks, then the
 * foreign planted-seed reads, then the remapped write replays; each owner tenant + endpoint once, minus the settled ones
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
  const extra = foreignSeedListings(core, state, wire).filter(l => {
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
  for (const { row, cost } of [
    ...planted,
    ...extra,
    ...writeReplayListings(core, state, wire, swept, listed),
  ]) {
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
