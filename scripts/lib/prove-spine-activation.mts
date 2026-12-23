/**
 * Activation contract of the prod-smoke prove spine (`scripts/docker-prod-smoke.sh` step 9b): each prove capability its
 * proof script exercises, and the live run counter that capability bumps. A right verdict with a capability that never
 * activated is a silent regression, so a zero or absent counter fails the smoke.
 */
export const PROVE_SPINE_CAPABILITY_COUNTERS = {
  http: 'broker.exchanges',
  mint: 'coding_prove.compute_expr.algebraic_eval.challenge_unsolved',
  bind: 'coding_prove.explicit_bindings.settled',
  diff: 'coding_prove.sdk.primitive_calls.diff',
  auto_armer: 'coding_prove.auto_armer.settlement_dispatched.compute_expr',
  control_replay: 'coding_prove.control_replay.algebraic_twins_dispatched',
  settlement: 'coding_prove.route_settlement.dispatched.compute_expr',
  kernel: 'kernel.prove_calls',
} as const

/** `capability:count,...` for the smoke's OK line; throws naming every capability whose counter is not positive. */
export function proveSpineActivations(counters: Readonly<Record<string, number>>): string {
  const rows = Object.entries(PROVE_SPINE_CAPABILITY_COUNTERS).map(([capability, counter]) => ({
    capability,
    counter,
    count: counters[counter] ?? 0,
  }))
  const silent = rows.filter(row => !(row.count > 0))
  if (silent.length > 0)
    throw new Error(
      `FAIL prove capabilities never activated: ${silent.map(r => `${r.capability} (${r.counter})`).join(', ')}`,
    )
  return rows.map(row => `${row.capability}:${row.count}`).join(',')
}
