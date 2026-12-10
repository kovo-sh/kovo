/**
 * Solo fan-out for scripts/merge-batch.mjs: when a batch gate FAILS (not MAIN_RED), every member is gated solo on
 * the same base in parallel, one in-flight gate per eligible pool node, the remainder queued as nodes free up.
 * Parallelism comes only from the placement slots (no numeric cap). This replaces the O(log N) binary bisect as the
 * first response to a red batch; the bisect remains the fallback when the solo passers fail as a combination.
 *
 * Pure orchestration: no pool / git / gate imports (merge-batch.mjs injects them), so `.mts` stays free of the
 * untyped legacy `.mjs` modules.
 */

/** One placement slot: a pinned pool host (bisect parity: `local` pins the local node) or the gate's own placement. */
export interface FanoutSlot {
  hint: 'remote' | 'local'
  host: string
}

/** Minimal gate-result shape the fan-out reads (merge-batch.mjs `test()` result). */
export interface SoloGateResult {
  group: readonly unknown[]
  pass: boolean
}

/**
 * Placement slots for a solo fan-out: one per resolved pool host (pinned), or — when the pool offers no eligible
 * remote (null) — the legacy bisect pair (`remote` hint + `local` hint) on the gate's own placement.
 */
export function soloFanoutSlots(hosts: readonly string[] | null): FanoutSlot[] {
  if (!hosts || !hosts.length) {
    return [
      { hint: 'remote', host: '' },
      { hint: 'local', host: '' },
    ]
  }
  return hosts.map(host => ({ hint: host === 'local' ? 'local' : 'remote', host }))
}

/**
 * Gate every member solo with at most `slots.length` gates in flight: each slot pulls the next queued member as
 * soon as its previous gate settles. Results are returned in member order. A gate rejection propagates (fail
 * closed: the caller never mistakes a crashed gate for a verdict).
 */
export async function runSoloFanout<M, R>(
  members: readonly M[],
  slots: readonly FanoutSlot[],
  gateOne: (member: M, slot: FanoutSlot) => Promise<R>,
): Promise<R[]> {
  if (!slots.length) throw new Error('runSoloFanout: no placement slots')
  const out: R[] = new Array(members.length)
  let next = 0
  const worker = async (slot: FanoutSlot) => {
    while (next < members.length) {
      const i = next++
      out[i] = await gateOne(members[i], slot)
    }
  }
  await Promise.all(slots.map(worker))
  return out
}

/** Split solo results into gated passers / gated failures (conflict- or NOOP-dropped members have an empty group). */
export function partitionSolo<R extends SoloGateResult>(
  results: readonly R[],
): { passed: R[]; failed: R[] } {
  const gated = results.filter(r => r.group.length > 0)
  return { passed: gated.filter(r => r.pass), failed: gated.filter(r => !r.pass) }
}

/** The structured SOLO_FANOUT telemetry line (one per fan-out). */
export function formatSoloFanoutLine(s: {
  batch: number
  nodes: number
  passed: number
  failed: number
  wallMs: number
}): string {
  return `SOLO_FANOUT batch=${s.batch} nodes=${s.nodes} passed=${s.passed} failed=${s.failed} wall_ms=${s.wallMs}`
}
