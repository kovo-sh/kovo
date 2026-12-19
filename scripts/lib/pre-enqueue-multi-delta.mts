/**
 * Multi-receipt delta attestation (TEST-10X C11): the merge train's tip reuses the fast suites of EVERY merged
 * head's fresh receipt, not only the one whose tree differs least from the tip.
 *
 * Soundness rule (per suite, per receipt): a required suite `t` is attested on the tip iff some receipt R
 *   - is a usable delta base (`lookupDeltaAttestations`: fresh, same gate fingerprint + toolchain, and its own
 *     merged-tree -> tip-tree delta touches no kernel / proof-kernel file, kernel manifest, package manifest,
 *     lockfile, tsconfig, opaque entry or deleted test),
 *   - planned on its own delta (`deltaGateTests`: no protected-test edit, a graph selection, not FULL),
 *   - ran a lane at least as wide as the tip's required lane,
 *   - ran `t`, and
 *   - its own delta cannot reach `t` (`t` is not in that delta's graph selection: closure + spine + opaque suites).
 * Every refusal drops only that receipt's credit (fail closed per receipt); every suite no receipt credits runs.
 */
import {
  GATE_TREE_CACHE_DELTA_TAG,
  LANE_RANK,
  planAttestedGate,
  savedTests,
  short,
  type AttestedGate,
  type GateLane,
  type TipInput,
  type TreeAttestation,
} from './pre-enqueue-tree-attestation.mts'
import {
  deltaGateTests,
  lookupDeltaAttestations,
  type ReceiptDelta,
} from './pre-enqueue-tree-delta.mts'

type Env = Record<string, string | undefined>
type DeltaHit = Extract<AttestedGate, { hit: true }>

/** One planned receipt: what it ran, and every suite its own delta to the tip can reach. */
export interface DeltaCredit {
  readonly entry: TreeAttestation
  readonly rerun: readonly string[]
}

/**
 * Pure: the suites each receipt still attests on the tip (lane at least `lane`; ran it; its own delta cannot reach
 * it), first crediting receipt per suite in `credits` order. A narrower lane credits nothing.
 */
export function unionDeltaCredits(
  lane: GateLane,
  credits: readonly DeltaCredit[],
): Map<string, TreeAttestation> {
  const attestedBy = new Map<string, TreeAttestation>()
  for (const { entry, rerun } of credits) {
    if (LANE_RANK[entry.lane] < LANE_RANK[lane]) continue
    const reached = new Set(rerun)
    for (const t of entry.ran) if (!reached.has(t) && !attestedBy.has(t)) attestedBy.set(t, entry)
  }
  return attestedBy
}

/**
 * Pure: the reduced gate for `required` from the union of every receipt's delta credits, plus the receipts that
 * credited at least one required suite (`primary`: the one crediting most). Misses as `planAttestedGate`.
 */
export function planMultiDeltaGate(
  required: { lane: GateLane | null; tests: readonly string[] },
  credits: readonly DeltaCredit[],
):
  | (Extract<ReturnType<typeof planAttestedGate>, { hit: true }> & {
      contributors: TreeAttestation[]
    })
  | { hit: false; reason: string } {
  const lane = required.lane
  if (!lane) return { hit: false, reason: 'gate_lane_runs_no_fast_tests' }
  if (required.tests.length === 0) return { hit: false, reason: 'no_required_fast_tests' }
  if (!credits.some(c => LANE_RANK[c.entry.lane] >= LANE_RANK[lane]))
    return { hit: false, reason: `lane_narrower_than_required:${lane}` }
  const attestedBy = unionDeltaCredits(lane, credits)
  const perEntry = new Map<TreeAttestation, number>()
  for (const t of new Set(required.tests)) {
    const e = attestedBy.get(t)
    if (e) perEntry.set(e, (perEntry.get(e) ?? 0) + 1)
  }
  const contributors = [...perEntry.keys()].sort((a, b) => perEntry.get(b)! - perEntry.get(a)!)
  const primary = contributors[0]
  if (!primary) return { hit: false, reason: 'no_required_test_attested' }
  // One synthetic receipt carrying exactly the union's credits: the single-receipt planner picks residual / canary.
  const merged: TreeAttestation = { ...primary, lane, ran: [...attestedBy.keys()] }
  const p = planAttestedGate(required, [merged])
  return p.hit ? { ...p, entry: primary, contributors } : p
}

/** The `files` / `delta_selected` union of the crediting receipts' deltas. */
function unionOf(lists: ReadonlyArray<readonly string[]>): number {
  return new Set(lists.flat()).size
}

/**
 * merge-batch's delta path (after an exact-tree miss): every usable merged-head receipt planned on its own delta,
 * credits unioned. A hit carries the `GATE_TREE_CACHE_DELTA` line; a miss its reason. Never throws.
 */
export async function resolveDeltaGate(
  input: TipInput,
  tree: string,
  opts: { env?: Env; now?: number },
): Promise<DeltaHit | { hit: false; reason: string }> {
  const found = lookupDeltaAttestations(input, tree, opts)
  if (!found.ok) return { hit: false, reason: found.reason }
  const sel = await deltaGateTests({ ...input, bases: found.bases })
  if (!sel.ok) return { hit: false, reason: sel.reason }
  const planned = sel.receipts.filter(
    (r): r is Extract<ReceiptDelta, { kind: 'planned' }> => r.kind === 'planned',
  )
  const credits = planned.map(r => ({ entry: r.base.entry, rerun: r.rerun }))
  const p = planMultiDeltaGate(sel.required, credits)
  if (!p.hit) return { hit: false, reason: p.reason }
  const used = planned.filter(r => p.contributors.includes(r.base.entry))
  const refused = found.refused.length + sel.receipts.length - planned.length
  const selected = p.canary ? 1 : p.residual.length
  const fields = [
    `files=${unionOf(used.map(r => r.base.files))} selected=${selected} tree=${tree}`,
    `attested_tree=${p.entry.mergedTreeSha} receipts=${used.length}/${planned.length} refused=${refused}`,
    `lane=${p.entry.lane} required_lane=${sel.required.lane} delta_selected=${unionOf(used.map(r => r.rerun))}`,
    `skipped=${p.skipped} residual=${p.residual.length}${p.canary ? ` canary=${p.canary}` : ''}`,
    `saved_tests=${savedTests(p)} branch=${p.entry.branch} head=${short(p.entry.headSha)}`,
  ]
  const { files, entry, residual, skipped, canary } = p
  const line = `${GATE_TREE_CACHE_DELTA_TAG} ${fields.join(' ')}`
  return {
    hit: true,
    files,
    entry,
    residual,
    skipped,
    canary,
    requiredLane: sel.required.lane!,
    line,
  }
}
