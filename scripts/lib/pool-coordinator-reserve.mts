/**
 * pool-coordinator-reserve: gate-priority placement scoring against the coordinator host (`local`).
 *
 * `local` also carries every room session, the priorities server, ClickHouse and the R3-05 / preflight dispatchers.
 * Its probed headroom at placement time therefore overstates what a 2-3 min gate will actually get, and a merge gate
 * placed there starves while remotes idle. For gate-priority job kinds the local node's free cores are scored minus a
 * coordinator reserve: the cores its non-pool processes use, measured from the same probe as headroom (`load1`) less
 * the pool-leased in-flight cores already placed there. `local` keeps a gate only when it still has more free cores
 * than every admitted remote. This is a scoring input only: admission floors and caps are untouched.
 *
 * Zero dependencies.
 */

/** The probe fields this scoring reads (a probePool() node). */
export type ScoredNode = {
  readonly name: string
  readonly local?: boolean
  readonly load1?: number | null
}
type Inflight = { readonly cores?: number } | undefined
/** A selectNode()-shaped decision: only the fields scoring reads are typed; the rest pass through untouched. */
export type GateDecision = {
  readonly action: 'place' | 'wait'
  readonly node?: string
  readonly local?: boolean
  readonly headroom?: { readonly freeCores: number }
  readonly reason?: string
  readonly scores?: readonly PlaceScore[]
}
export type PlaceScore = { readonly node: string; readonly free: number; readonly reserve: number }

const round2 = (v: number): number => Math.round(v * 100) / 100

/** Cores used by non-pool processes on a `local` node (0 on remotes): probed load1 minus leased in-flight cores. */
export function coordinatorReserveCores(node: ScoredNode | undefined, inflight: Inflight): number {
  if (!node?.local) return 0
  const load1 = typeof node.load1 === 'number' && Number.isFinite(node.load1) ? node.load1 : 0
  return round2(Math.max(0, load1 - (Number(inflight?.cores) || 0)))
}

/**
 * Re-score a gate-priority decision. `selectOn(nodes)` reruns the caller's own selection on a node subset; every
 * node it admits alone is scored `free = headroom.freeCores - reserve`. Returns the decision with `scores`
 * ([{ node, free, reserve }]); a `local` pick with no admitted remote carries `reason: 'no_remote_eligible'`, and a
 * `local` pick that some admitted remote matches on scored free cores becomes that remote selection.
 */
export function scoreGatePlacement<N extends ScoredNode, D extends GateDecision>(
  nodes: readonly N[],
  decision: D,
  inflightByNode: Readonly<Record<string, Inflight>> | undefined,
  selectOn: (subset: N[]) => D,
): D {
  if (decision?.action !== 'place') return decision
  const rows: Array<PlaceScore & { readonly local: boolean }> = []
  for (const n of nodes) {
    const d = selectOn([n])
    if (d?.action !== 'place' || !d.headroom) continue
    const reserve = coordinatorReserveCores(n, inflightByNode?.[n.name])
    rows.push({
      node: n.name,
      local: !!n.local,
      free: round2(d.headroom.freeCores - reserve),
      reserve,
    })
  }
  const scores = rows.map(({ node, free, reserve }) => ({ node, free, reserve }))
  if (!decision.local) return { ...decision, scores }
  const remotes = rows.filter(r => !r.local)
  if (remotes.length === 0) return { ...decision, reason: 'no_remote_eligible', scores }
  const localFree = rows.find(r => r.node === decision.node)?.free ?? -Infinity
  if (remotes.every(r => r.free < localFree)) return { ...decision, scores }
  const remote = selectOn(nodes.filter(n => !n.local))
  return remote?.action === 'place' ? { ...remote, scores } : { ...decision, scores }
}

/** `PLACE_SCORE node=<n> free=<cores> reserve=<cores>` lines for one scored decision (chosen node first). */
export function formatPlaceScores(
  decision: GateDecision | null | undefined,
  jobKind: string,
): string[] {
  const scores = Array.isArray(decision?.scores) ? decision.scores : []
  const chosen = decision?.action === 'place' ? decision.node : ''
  const ordered = [
    ...scores.filter(s => s.node === chosen),
    ...scores.filter(s => s.node !== chosen),
  ]
  return ordered.map(
    s =>
      `PLACE_SCORE job=${jobKind} node=${s.node} free=${s.free} reserve=${s.reserve}${s.node === chosen ? ' chosen' : ''}`,
  )
}
