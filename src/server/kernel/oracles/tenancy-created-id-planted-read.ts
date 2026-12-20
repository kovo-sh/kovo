/**
 * DJ6 G4: the HTML binding of a host-planted, read-anchored principal_b row (`tenancy_canary` read mode), the planted
 * sibling of the VOBM-A in-place seed read (`htmlSeedReadBinding`, `tenancy-created-id-html-read.ts`). A planted row
 * has no create on the wire, so its only custody is the host's: the sealed binding ledger's `planted_row_custody` of
 * the row (an `owned` owner-FK walk, the owner among its holders, the owner readback the ledger re-derived itself).
 * That custody names the pk; it routes ONLY through `factPathSwap`'s exact-target branch, so a named THIRD tenant must
 * have been refused the probe's exact target after the mint, in one quiet window with the anchor and the probe, and
 * the swap floors (no public / shared target, no prober membership) hold. Null on any doubt (fail closed).
 *
 * Pure and synchronous: no I/O, clocks, randomness, env, or module-level mutable state.
 */
import { oracleFactId } from '../fact-graph/oracle-fact-adapter.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import { factPathSwap, swapSightKey } from '../support/object-binding-path-swap.ts'
import type { CompoundSwapPorts } from '../support/planted-row-target.ts'
import { runPool, type PrgRunInput } from '../support/tenancy-sealed-run.ts'
import type { TenancyCanaryInput } from '../support/tenancy-types.ts'
import { factPrincipalKey } from '../support/tenancy-wire-primitives.ts'
import { ambiguousTarget, requestContainsLiteral } from '../support/tenancy-visibility-helpers.ts'
import {
  foreignSighting,
  hostOrder,
  isNonJsonCreate,
  rendersCanary,
  type CreatedObjectBinding,
} from './tenancy-created-id-html-read.ts'
import { pathSegments, sameOwner, sameSegments } from './tenancy-peer-denial-witness.ts'

/** The `tenancy_canary` input fields the planted read binding reads (the PRG run pool plus the sealed ledger). */
export type PlantedReadInput = PrgRunInput & Pick<TenancyCanaryInput, 'bindingLedger'>

/**
 * The planted row the probe reads, else null. ALL must hold:
 *   - `read` mode; the mint is the owner's read; the probe a non-JSON read on the mint's origin at an unambiguous,
 *     escape-free target; no principal but the owner ever sent the canary;
 *   - the ledger holds exactly ONE `planted_row_custody` of the canary (`owned` walk) whose holders include the mint's
 *     principal, and its readback is ONE recorded owner exchange (the anchor) that renders the canary as a page, was
 *     host-ordered before the probe, and names the pk as ONE whole path segment;
 *   - the probe reads the anchor's exact path, and `factPathSwap` over it is `equivalent` at the pk's index (its
 *     exact-target branch: the third-tenant refusal, the quiet window, the floors);
 *   - no named non-owner principal sighted the owner's exact object path before the probe ({@link swapSightKey}, the
 *     swap's denial witnesses exempt).
 * `ports(pk)`: the caller's wire predicates for object `pk`.
 */
export function plantedReadBinding(
  graph: EvidenceFactGraph,
  mintKey: string,
  w: PlantedReadInput,
  ports: (pk: string) => CompoundSwapPorts<FactExchange>,
): CreatedObjectBinding | null {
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
    !isNonJsonCreate(pf) ||
    pf.origin !== mf.origin ||
    ambiguousTarget(path) ||
    path.includes('%') ||
    graph.exchanges.some(e => !sameOwner(e, mf) && requestContainsLiteral(e, c))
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
    segs = f ? pathSegments(f.pathAndQuery) : []
  const idx = segs.indexOf(pk)
  if (
    anchors.size !== 1 ||
    f === undefined ||
    !sameOwner(f, mf) ||
    !rendersCanary(f, c) ||
    !hostOrder(graph)(f, pf) ||
    idx < 0 ||
    segs.lastIndexOf(pk) !== idx ||
    !sameSegments(segs, pathSegments(pf.pathAndQuery))
  )
    return null
  const sw = factPathSwap(graph.exchanges, f, pf, pk, 'read', ports(pk), mf)
  return sw.kind === 'equivalent' &&
    sw.idIdx === idx &&
    !foreignSighting(graph, mf, pf, swapSightKey(f, pf, pk), sw.witnesses)
    ? { id: pk, holds: () => false, collection: false }
    : null
}
