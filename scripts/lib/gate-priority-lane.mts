/**
 * GATE-CPU-PRIORITY lanes, typed: every gate the merge train or the pre-enqueue check starts names its lane, and
 * `scripts/lib/gate-priority-lane.sh` is the ONE lane -> nice / ionice / cgroup mapping (landing = nice 0 + CPUWeight
 * 1000, speculative = nice 5 + CPUWeight 250, both in kovo-gates.slice; advisory = nice 10 + idle I/O in
 * kovo-advisory.slice at CPUWeight 50, beside kovo-workers.slice's 100). A priority change only: no gate is skipped,
 * capped or delayed.
 *
 * Two command encodings, one mapping:
 *  - merge gates (`bash scripts/worker-gate.sh ...`, or any compound operator gate command): `mergeGateLaneCmd`
 *    prefixes `export KOVO_GATE_PRIORITY_LANE=<lane>;`, which worker-gate.sh applies; landing is the merge gate's
 *    own lane, so its command stays bare (worker-gate.sh resolves a bare non-preflight gate to `landing`).
 *  - pre-enqueue tree checks (`node scripts/lib/pre-enqueue-check.mts tree ...`, never a worker-gate.sh run):
 *    `laneExecCmd` runs the command through the helper's exec mode, so the node check and every child it spawns
 *    (tsc, static ratchets, the fast suites) run in the lane, inside the lane's transient `systemd-run --user --scope`.
 *    The lane is `advisory`, or `speculative` for a critical job (pool-scheduler-priority `preEnqueueCpuLane`).
 */
export type GateCpuLane = 'landing' | 'speculative' | 'advisory'
/**
 * A gate's lane as the merge train names it: a CPU lane, or `speculative_critical`, the speculative gate of a batch that
 * carries a `critical` ticket. It runs in the speculative CPU lane, but its picks yield to nobody (pool-scheduler-priority
 * `gatePickPriority`), so an emergency ticket never waits behind the running batch's Docker suite to start gating.
 */
export type GatePriorityLane = GateCpuLane | 'speculative_critical'

const LANES: Readonly<Record<GatePriorityLane, true>> = {
  landing: true,
  speculative: true,
  speculative_critical: true,
  advisory: true,
}

/** Narrow an untyped (JS caller) lane; callers fail closed on false. */
export function isGatePriorityLane(v: unknown): v is GatePriorityLane {
  return typeof v === 'string' && Object.hasOwn(LANES, v)
}

/** Repo-relative helper path: gate commands run with cwd = the gated checkout, which ships the helper. */
const GATE_PRIORITY_HELPER = 'scripts/lib/gate-priority-lane.sh'

/** A merge gate shell command (simple or compound) in `lane` (see the module doc: landing stays bare). */
export function mergeGateLaneCmd(lane: GatePriorityLane, cmd: string): string {
  const cpu: GateCpuLane = lane === 'speculative_critical' ? 'speculative' : lane
  return cpu === 'landing' ? cmd : `export KOVO_GATE_PRIORITY_LANE=${cpu}; ${cmd}`
}

/** `cmd` (a simple command: program + args) exec'd under `lane` by the helper. */
export function laneExecCmd(lane: GateCpuLane, cmd: string): string {
  return `bash ${GATE_PRIORITY_HELPER} ${lane} ${cmd}`
}
