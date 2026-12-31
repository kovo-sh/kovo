/**
 * pool-profiles: the compute pool's static cost model (extracted from scripts/pool-scheduler.mjs, which
 * re-exports every symbol here). Pure data + one lookup; zero dependencies.
 *
 *  - RESERVES: per node class headroom kept free for the desktop (interactive) or the OS (headless). The ONE host
 *    reserve source: the scheduler's admission headroom (pool-headroom.mjs) and the proportional `kovo.slice`
 *    caps (worker-memcap.mjs -> worker-memcap-proportional.mts) both subtract it from the live host shape.
 *  - KOVO_SLICE_MEMORY_HIGH_RATIO: `kovo.slice` MemoryHigh as a fraction of its reserve-derived MemoryMax.
 *  - JOB_PROFILES: predicted per-job cost (`cores` sustained reservation, `burstCores` informational, `ramGb`)
 *    plus capability requirements. `requiresClaude` kinds are the ONLY kinds the usage-quota gate
 *    (scripts/lib/pool-disk-quota.mjs) can refuse; OpenRouter `flash-scan` jobs never need Claude quota.
 *    `requiresDocker` kinds pass the disk / container admission gate before placement. `headlessOnly` kinds
 *    (Docker labs, scans, builds, KVM certs) never land on an interactive node: the desktop gets 0 of them.
 *    Gates reserve 8 sustained cores (their measured steady state; `burstCores` 20 stays informational).
 *    `containers` is the Docker container reservation weight a placement holds in pool-leases.json v2
 *    until the cgroup probe can see the containers (folded by `withContainerReservations`).
 *    `sandbox` names the kind's container-runtime consumer class (scripts/lib/pool-registry.mts `SandboxConsumer`):
 *    `untrusted_target` kinds run benchmark / OSS target apps and SANDBOX-RULE admits them ONLY on a verified
 *    `podman_rootless_delegated` node (never rootful); `trusted_rootful` kinds build repo-owned images and may use
 *    rootful Docker; `none` kinds need no container runtime (`kvm-cert` isolates in KVM VMs).
 *    `yieldsGateNodes` kinds never share a node with a live merge-gate lease (pool-gate-core-reserve `gateBusyRefusal`).
 *    `cpuFloor` kinds never wait for CPU headroom alone: with every node short of it, they are placed on the least
 *    loaded node whose other admission rules all pass (pool-cpu-floor.mts, decision reason `floor`).
 *  - LEASE_TTL_MS: cross-process placement lease TTL for EVERY job kind (pool-leases.json; dead owner trees
 *    are pruned sooner, live owners renew via `renewPlacementLease`).
 *  - DEFAULT_POOL: `local` (interactive desktop) + the three headless workers (kovo-worker-1..3): only the
 *    registry-absent fallback inside pool-registry `loadPoolConfig`; every consumer discovers nodes through it.
 *  - NODE_ROLES / NODE_ROLE_ASSIGNMENTS: a node's placement role (GATE-NODE a). `general` admits every workload class;
 *    `merge_checks_first` admits only the merge train's own class (pool-admission-order `merge-gate`: `merge-gate` and
 *    `merge-train-check` kinds), refuses every other class with `node_role_gate_only`, and is ranked first for merge
 *    checks (pool-scheduler `selectNode` via `partitionByNodeRole`); remaining shards spill through normal placement.
 *    Its `admitsWhileNoGateRuns` kinds are admitted too while the node holds no live `merge-gate` / `merge-train-check`
 *    lease, and wait (`node_gate_running`, transient) while it holds one.
 *  - `gateDisabled` (compute-pool.json node flag, pool-registry): whatever its role, the node refuses the `merge-gate`
 *    class (merge gates, merge-train checks: a landing waits for its slowest shard) with `node_gate_disabled`. It takes
 *    every other class: pre-enqueue checks and the rest of `static-check`, coding workers, research, ops
 *    (PRECHECK-W4 a: barred there too, each pre-enqueue check ran beside the landing gates). A static check waits while
 *    a warm-farm scan holds a node lock there (pool-headroom `scan_running`). For a slower node.
 */

export const RESERVES = Object.freeze({
  // kovo-cap: physical:HOST_INTERACTIVE_RESERVE_GUARD — desktop cores/RAM kovo work never takes (OOM/latency floor).
  interactive: Object.freeze({ coresRatio: 0.4, ramGb: 16 }),
  // kovo-cap: physical:HOST_HEADLESS_RESERVE_GUARD — OS + sshd + docker daemon headroom on a headless node.
  headless: Object.freeze({ coresRatio: 0.15, ramGb: 6 }),
})
/** The kernel throttles + reclaims `kovo.slice` at this fraction of its MemoryMax before the OOM kill. */
export const KOVO_SLICE_MEMORY_HIGH_RATIO = 0.9 // kovo-cap: physical:KOVO_SLICE_MEMORY_HIGH_GUARD — reclaim watermark

const profile = (cores, burstCores, ramGb, caps = {}) =>
  Object.freeze({
    cores,
    burstCores,
    ramGb,
    requiresClaude: false,
    requiresDocker: false,
    requiresKvm: false,
    containers: 0,
    headlessOnly: false,
    sandbox: 'none',
    yieldsGateNodes: false,
    cpuFloor: false,
    ...caps,
  })

/** Predicted per-job cost. `cores` is the sustained reservation; `burstCores` is informational. */
export const JOB_PROFILES = Object.freeze({
  'coding-worker': profile(4, 8, 5, { requiresClaude: true, remoteWorkerRamBudget: true }),
  // API-backed local lanes reserve launch headroom. Live load covers child test and build bursts.
  'codex-worker': profile(0.4, 4, 2),
  'merge-gate': profile(8, 20, 10),
  'worker-gate': profile(8, 20, 10),
  tsc: profile(2, 4, 8),
  /**
   * The merge train's own landing checks (kernel-check-offload R3-05 checks, merge-train-regen-registry row tools):
   * typecheck-sized, but placed in the `merge-gate` workload class (pool-admission-order `workloadClassOf`) so a
   * landing's 2-core check is never held behind the gates it is landing between. `cpuFloor`: those gates are what
   * saturates the pool, so a check that lacks only CPU headroom runs on the least loaded node instead of waiting.
   */
  'merge-train-check': profile(2, 4, 8, { cpuFloor: true }),
  /** Builds the repo-owned kovo-worker image (trusted source; rootful Docker allowed). */
  'docker-build': profile(6, 8, 8, {
    requiresDocker: true,
    containers: 1,
    headlessOnly: true,
    sandbox: 'trusted_rootful',
  }),
  'bench-scan': profile(6, 8, 10, {
    requiresDocker: true,
    containers: 3,
    headlessOnly: true,
    sandbox: 'untrusted_target',
  }),
  'warm-farm': profile(4, 8, 12, {
    requiresDocker: true,
    containers: 6,
    headlessOnly: true,
    sandbox: 'untrusted_target',
  }),
  'kvm-cert': profile(12, 16, 16, { requiresKvm: true, headlessOnly: true }),
  /** Standalone OpenRouter Flash per-repo warm-farm scan (docker lab + scanner); never Claude-quota gated. */
  'flash-scan': profile(6, 8, 10, {
    requiresDocker: true,
    containers: 3,
    headlessOnly: true,
    sandbox: 'untrusted_target',
  }),
  /** Read-only Claude code audit of an external repo mirror (scripts/lib/oss-mirror-cache.mjs). */
  'code-audit': profile(1, 2, 3, { requiresClaude: true }),
  /** Docker lab witness (vulnerable app + clean twin) for ground-truth verification. */
  'lab-witness': profile(4, 6, 6, {
    requiresDocker: true,
    containers: 2,
    headlessOnly: true,
    sandbox: 'untrusted_target',
  }),
  /**
   * kovo-dispatch post-job pinned session (R3-05 reviewer / pre-merge self-repair): a coding worker. Billed I/O-bound
   * like every `requiresClaude` kind (pool-headroom-cost `billedProfile`: 0.5 cores, 2 GB), never at these numbers; the
   * tests a session starts are covered by the node's live load. The repair after a rejection is a `coding-worker`.
   */
  'kernel-review': profile(4, 8, 5, { requiresClaude: true, remoteWorkerRamBudget: true }),
  /** kovo-dispatch post-job `worker-gate.sh --preflight` (scripts/lib/post-job-placement.mts): a gate. */
  'preflight-review': profile(8, 20, 10),
  /**
   * Pre-enqueue check of the branch merged with main (scripts/lib/pre-enqueue-check.mts), one lease per shard node
   * (scripts/lib/pre-enqueue-shard-run.mts): shard 1 runs tsc + the static ratchets beside its impacted fast suites,
   * every other shard runs fast suites only. It runs in the `advisory` lane (scripts/lib/gate-priority-lane.sh: nice 10,
   * idle I/O, kovo-advisory.slice CPUWeight 50), but its fast-test runner sizes its slots from the node's live free
   * cores (scripts/lib/dynamic-test-slots.mts) exactly like a merge-gate shard, so it bills the gate shard's measured
   * sustained 8 cores (burst 20): a 3-core typecheck bill let coding workers pile onto a node whose check then burst.
   * `yieldsGateNodes`: never placed beside a live merge-gate lease (it waits or spills to a gate-free node).
   */
  'pre-enqueue-check': profile(8, 20, 8, { yieldsGateNodes: true }),
  generic: profile(1, 2, 1),
})
export const DEFAULT_JOB_KIND = 'generic'

const MIN = 60_000
/**
 * Cross-process placement lease TTL for every job kind (a Flash scan runs 30m-45m; its lease outlives the
 * scan). TTL only bounds how long a crashed holder can leak a slot: live holders heartbeat
 * (`renewPlacementLease`), so jobs longer than their TTL never expire while their owner is alive.
 */
export const LEASE_TTL_MS = Object.freeze({
  'coding-worker': 15 * MIN,
  'codex-worker': 15 * MIN,
  'merge-gate': 5 * MIN,
  'worker-gate': 5 * MIN,
  tsc: 5 * MIN,
  'merge-train-check': 5 * MIN,
  'docker-build': 20 * MIN,
  'bench-scan': 30 * MIN,
  'warm-farm': 60 * MIN,
  /** A KVM VM gauntlet owns its node (every kvm-cert placement derives its lease TTL from this entry). */
  'kvm-cert': 45 * MIN,
  'flash-scan': 45 * MIN,
  'code-audit': 20 * MIN,
  'lab-witness': 30 * MIN,
  /** Post-job steps run under a blocking spawnSync (no heartbeat): the TTL covers the whole session / gate. */
  'kernel-review': 45 * MIN,
  'preflight-review': 20 * MIN,
  'pre-enqueue-check': 20 * MIN,
  generic: 10 * MIN,
})
export const DEFAULT_LEASE_TTL_MS = 10 * MIN
/** Lease TTL for `jobKind` (custom profile objects / unknown kinds get DEFAULT_LEASE_TTL_MS). */
export function leaseTtlMs(jobKind) {
  return (typeof jobKind === 'string' && LEASE_TTL_MS[jobKind]) || DEFAULT_LEASE_TTL_MS
}

export const DEFAULT_POOL = Object.freeze([
  Object.freeze({ name: 'local', local: true, interactive: true }),
  Object.freeze({ name: 'kovo-worker-1', host: 'kovo-worker-1', local: false, interactive: false }),
  Object.freeze({ name: 'kovo-worker-2', host: 'kovo-worker-2', local: false, interactive: false }),
  Object.freeze({ name: 'kovo-worker-3', host: 'kovo-worker-3', local: false, interactive: false }),
])

/** Placement roles: the workload classes (pool-admission-order `WorkloadClass`) each role admits. */
const NODE_ROLES = Object.freeze({
  general: Object.freeze({ admits: Object.freeze(['merge-gate', 'static-check', 'worker']) }),
  merge_checks_first: Object.freeze({
    admits: Object.freeze(['merge-gate']),
    // GATE-NODE-SHARE a (2026-12-29, one-day trial): pre-queue checks also run here while no gate or train check does.
    // This entry is the whole rule: delete it (and this comment) to go back to a gate-only node.
    admitsWhileNoGateRuns: Object.freeze(['pre-enqueue-check']),
  }),
})
/** kovo-worker-3 (MS-A2, 32 cores, 60 GB) puts merge-gate / merge-train-check first (GATE-NODE a). */
const NODE_ROLE_ASSIGNMENTS = Object.freeze({ 'kovo-worker-3': 'merge_checks_first' })
/** Permanent refusal reason of a class a node's role does not admit. */
const NODE_ROLE_GATE_ONLY_REASON = 'node_role_gate_only'
/** Transient wait reason of an `admitsWhileNoGateRuns` kind on a node running a merge gate or a merge-train check. */
export const NODE_GATE_RUNNING_REASON = 'node_gate_running'
/** Permanent refusal reason of the `merge-gate` class on a `gateDisabled` node. */
const NODE_GATE_DISABLED_REASON = 'node_gate_disabled'

/**
 * The placement role of `node` (unassigned nodes are `general`): node admission here, the gate's `AllowedCPUs=`
 * pinning (worker-memcap.mjs) and the `GATE_SHARD_PLACEMENT` log (sharded-gate-run.mts).
 */
export function nodeRole(node) {
  const name = node?.name
  return typeof name === 'string' && Object.hasOwn(NODE_ROLE_ASSIGNMENTS, name)
    ? NODE_ROLE_ASSIGNMENTS[name]
    : 'general'
}

/** Whether one node's live-lease fold (pool-headroom `leaseInflight`) holds a merge gate or a merge-train check. */
const runsMergeChecks = inflight => inflight?.mergeGates > 0 || inflight?.trainChecks > 0

/**
 * Split placeable nodes for a job of kind `jobKind` and class `workloadClass`: `admitted` (the role admits it now),
 * `waiting` rejection rows (`node_gate_running`: the role admits it once the node's merge gates and train checks end;
 * re-poll), `refused` rejection rows (permanent: `node_role_gate_only`, or `node_gate_disabled` for the `merge-gate`
 * class on a `gateDisabled` node), and `preferred` (the admitted `merge_checks_first` nodes: ranked first for merge
 * checks; empty for every other class). `inflightByNode` is the live-lease fold (`{}`: no lease is live, so `admitted`
 * is every node that could ever take the job). Throws on an unknown role or class (fail closed, never a silent admit).
 */
export function partitionByNodeRole(nodes, { jobKind, workloadClass }, inflightByNode) {
  if (!NODE_ROLES.general.admits.includes(workloadClass))
    throw new TypeError(`pool-profiles: unknown workload class ${JSON.stringify(workloadClass)}`)
  const admitted = []
  const waiting = []
  const refused = []
  const preferred = []
  for (const node of nodes) {
    const role = nodeRole(node)
    const spec = Object.hasOwn(NODE_ROLES, role) ? NODE_ROLES[role] : null
    if (!spec) throw new TypeError(`pool-profiles: unknown node role ${JSON.stringify(role)}`)
    if (!spec.admits.includes(workloadClass)) {
      if (!spec.admitsWhileNoGateRuns?.includes(jobKind))
        refused.push({ node: node.name, reason: NODE_ROLE_GATE_ONLY_REASON, role })
      else if (runsMergeChecks(inflightByNode[node.name]))
        waiting.push({ node: node.name, reason: NODE_GATE_RUNNING_REASON, role })
      else admitted.push(node)
      continue
    }
    if (workloadClass === 'merge-gate' && node.gateDisabled === true) {
      refused.push({ node: node.name, reason: NODE_GATE_DISABLED_REASON, role })
      continue
    }
    admitted.push(node)
    if (role === 'merge_checks_first') preferred.push(node)
  }
  return { admitted, waiting, refused, preferred }
}
