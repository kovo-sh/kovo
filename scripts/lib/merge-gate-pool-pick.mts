/**
 * In-process merge-gate pool pick / release: pool-scheduler's own `probePool` + `pickWithLeases` and pool-leases'
 * `releasePlacementLease` — exactly what `node scripts/pool-scheduler.mjs pick --job merge-gate --json` /
 * `release --lease-id <id>` ran, minus a node child (and its module-graph load) per pick. The lease is owned by
 * this process (`leasePid: process.pid`, the pid the CLI child recorded as its parent). With the file ledger off
 * (KOVO_POOL_LEASES_OFF / the test runner) every pick gets a fresh process-local store, as each CLI child had.
 */
type Node = { readonly name: string }
const scheduler = (await import(new URL('../pool-scheduler.mjs', import.meta.url).href)) as {
  loadPoolConfig(): Node[]
  probePool(o: { nodes: readonly Node[] }): Promise<{ nodes: Node[] }>
  pickWithLeases(
    state: { nodes: readonly Node[] },
    o: { job: string; leasePid: number; nodeName?: string; excludeNode?: string },
    leaseOpts: { store?: object },
  ): { decision: Record<string, unknown>; lease: { id: string } | null }
}
const leases = (await import(new URL('./pool-leases.mjs', import.meta.url).href)) as {
  leasesDisabled(): boolean
  createMemoryLeaseStore(): object
  releasePlacementLease(id: string): unknown
}

/** The pick's CLI-identical `--json` line (parsePickDecision input), or why the scheduler threw. */
export type MergeGatePick =
  | { readonly kind: 'decided'; readonly json: string }
  | { readonly kind: 'failed'; readonly error: string }

const errorText = (err: unknown): string => {
  const e = err as Error | undefined
  return `${e?.name || 'Error'}: ${String(e?.message ?? err).split('\n')[0]}`
}

/** One leased merge-gate pick; `node` pins it to one pool node, `excludeNode` skips one (name or ssh host). */
export async function pickMergeGateNode({
  node = '',
  excludeNode = '',
}: {
  node?: string
  excludeNode?: string
}): Promise<MergeGatePick> {
  try {
    const state = await scheduler.probePool({ nodes: scheduler.loadPoolConfig() })
    const pin = { ...(node ? { nodeName: node } : {}), ...(excludeNode ? { excludeNode } : {}) }
    const leaseOpts = leases.leasesDisabled() ? { store: leases.createMemoryLeaseStore() } : {}
    const pick = { job: 'merge-gate', leasePid: process.pid, ...pin }
    const { decision, lease } = scheduler.pickWithLeases(state, pick, leaseOpts)
    const leaseId = lease ? { leaseId: lease.id } : {}
    return { kind: 'decided', json: JSON.stringify({ job: 'merge-gate', ...decision, ...leaseId }) }
  } catch (err) {
    return { kind: 'failed', error: errorText(err) }
  }
}

/** Release one placement lease; `failed` carries the ledger error (leases also expire on their TTL). */
export function releaseMergeGateLease(
  leaseId: string,
): { readonly kind: 'released' } | { readonly kind: 'failed'; readonly error: string } {
  try {
    leases.releasePlacementLease(leaseId)
    return { kind: 'released' }
  } catch (err) {
    return { kind: 'failed', error: errorText(err) }
  }
}
