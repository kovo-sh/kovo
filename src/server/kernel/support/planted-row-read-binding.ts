/**
 * DJ6 G4: the HTML binding of a host-planted, read-anchored principal_b row (`tenancy_canary` read mode), the planted
 * sibling of the VOBM-A in-place seed read (`htmlSeedReadBinding`, `oracles/tenancy-created-id-html-read.ts`). A
 * planted row has no create on the wire, so its only custody is the host's: the sealed binding ledger's
 * `planted_row_custody` of the row (an `owned` owner-FK walk, the owner among its holders, the owner readback the
 * ledger re-derived itself). That custody names the pk; it routes ONLY through `factPathSwap`'s exact-target branch,
 * so a named THIRD tenant must have been refused the probe's exact target after the mint, in one quiet window with the
 * anchor and the probe, and the swap floors (no public / shared target, no prober membership) hold. Null on any doubt.
 *
 * Pure and synchronous: no I/O, clocks, randomness, env, or module-level mutable state.
 */
import { oracleFactId } from '../fact-graph/oracle-fact-adapter.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import { factPathSwap } from './object-binding-path-swap.ts'
import { sameSegments } from './object-binding-prg-arms.ts'
import type { CompoundSwapPorts } from './planted-row-target.ts'
import { runPool, type PrgRunInput } from './tenancy-sealed-run.ts'
import type { TenancyCanaryInput } from './tenancy-types.ts'
import { ambiguousTarget, requestContainsLiteral } from './tenancy-visibility-helpers.ts'
import { factPrincipalKey } from './tenancy-wire-primitives.ts'

/** The `tenancy_canary` input fields the planted read binding reads (the PRG run pool plus the sealed ledger). */
export type PlantedReadInput = PrgRunInput & Pick<TenancyCanaryInput, 'bindingLedger'>

/**
 * The caller's oracle-level fact predicates (the created-id HTML read layer's own), every member required: `before`
 * (host order), `page` (a non-JSON response), `renders` (a substantive owner page rendering the canary its request
 * never reflected), `sameOwner` (persona + tenant), `sighted` (a named non-owner principal named `key` not provably
 * after the probe, the swap's denial witnesses exempt), and `swap` (the compound swap ports for object `pk`).
 */
export interface PlantedReadWire {
  readonly before: (a: FactExchange, b: FactExchange) => boolean
  readonly page: (f: FactExchange) => boolean
  readonly renders: (f: FactExchange, canary: string) => boolean
  readonly sameOwner: (a: FactExchange, b: FactExchange) => boolean
  readonly sighted: (
    owner: FactExchange,
    probe: FactExchange,
    key: string,
    denials: ReadonlySet<FactExchange>,
  ) => boolean
  readonly swap: (pk: string) => CompoundSwapPorts<FactExchange>
}

/** `raw`'s path segments (query and fragment dropped, empty segments skipped). */
const segmentsOf = (raw: string): string[] =>
  (raw.split('#')[0] ?? '').split('?')[0]!.split('/').filter(Boolean)

/**
 * The pk of the planted row the probe reads, else null. ALL must hold:
 *   - `read` mode; the mint is the owner's read; the probe a non-JSON read on the mint's origin at an unambiguous,
 *     escape-free target; no principal but the owner ever sent the canary;
 *   - the ledger holds exactly ONE `planted_row_custody` of the canary (`owned` walk) whose holders include the mint's
 *     principal, and its readback is ONE recorded owner exchange (the anchor) that renders the canary as a page, was
 *     host-ordered before the probe, and names the pk as ONE whole path segment;
 *   - the probe reads the anchor's exact path, and `factPathSwap` over it is `equivalent` at the pk's index (its
 *     exact-target branch: the third-tenant refusal, the quiet window, the floors);
 *   - no named non-owner principal sighted the bare pk before the probe (the swap's denial witnesses exempt). R3-05:
 *     never the owner's path spelling, which a link to the same row under another route spelling (a flat alias, a
 *     relative link, a query handle) never contains; the sealed custody names ONE row of a single-column pk, so any
 *     foreign sighting of that pk may be that row.
 */
export function plantedReadId(
  graph: EvidenceFactGraph,
  mintKey: string,
  w: PlantedReadInput,
  wire: PlantedReadWire,
): string | null {
  const c = w.victimCanary,
    path = w.probeExchange.path,
    mf = graph.exchangesById.get(mintKey),
    pf = graph.exchangesById.get(oracleFactId(w.probeExchange)),
    owner = mf && factPrincipalKey(mf)
  if (
    w.mode !== 'read' ||
    w.bindingLedger === undefined ||
    !mf ||
    !pf ||
    !owner ||
    !mf.isReadOperation ||
    !pf.isReadOperation ||
    !wire.page(pf) ||
    pf.origin !== mf.origin ||
    ambiguousTarget(path) ||
    path.includes('%') ||
    graph.exchanges.some(e => !wire.sameOwner(e, mf) && requestContainsLiteral(e, c))
  )
    return null
  const custody = w.bindingLedger.entries.flatMap(({ observation: o }) =>
    o.kind === 'planted_row_custody' &&
    o.row.plaintext === c &&
    o.row.ownerFkWalk === 'owned' &&
    o.holders.includes(owner)
      ? [o]
      : [],
  )
  const [row] = custody
  if (custody.length !== 1 || row === undefined) return null
  const pool = [...runPool(w), ...(w.transcript ?? [])]
  const anchors = new Set(
    pool
      .filter(x => x.exchangeId === row.readback)
      .map(x => graph.exchangesById.get(oracleFactId(x))),
  )
  const [f] = anchors
  const pk = row.row.pk,
    segs = f ? segmentsOf(f.pathAndQuery) : []
  const idx = segs.indexOf(pk)
  if (
    anchors.size !== 1 ||
    f === undefined ||
    !wire.sameOwner(f, mf) ||
    !wire.renders(f, c) ||
    !wire.before(f, pf) ||
    idx < 0 ||
    segs.lastIndexOf(pk) !== idx ||
    !sameSegments(segs, segmentsOf(pf.pathAndQuery))
  )
    return null
  const sw = factPathSwap(graph.exchanges, f, pf, pk, 'read', wire.swap(pk), mf)
  return sw.kind === 'equivalent' && sw.idIdx === idx && !wire.sighted(mf, pf, pk, sw.witnesses)
    ? pk
    : null
}
