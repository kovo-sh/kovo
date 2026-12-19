/**
 * codex-headroom-spill: headroom-driven Codex placement for the pool, with no static Codex job-count cap.
 *
 * Codex runs only on nodes holding their own attested sign-in (pool-capabilities `isCodexAttested`). A remote attested
 * node is the scarce resource: dispatch-codex `placeCodexJob` sends every remote codex job there, so non-Codex work
 * piling onto it starves Codex even while the other workers have free cores.
 *
 *  - Soft affinity (`withCodexSoftAffinity`, pool-scheduler `selectNode`): for a non-Codex job every codex-reserved
 *    node (remote + attested) carries CODEX_SOFT_AFFINITY_LEASES phantom leases in the rank-only spread
 *    (pool-placement-spread `placementRankPenalty`). A free non-attested node therefore wins, while a non-attested
 *    node carrying that many more live leases than an idle reserved node loses the rank to it, so a burst spreads onto
 *    the reserved node instead of dogpiling one worker. Ranking only, never admission and never a ban.
 *  - Overflow spill (run-batch `placePending`): a remote codex job carries a `spill` variant (kovo-dispatch
 *    `codexSpillField`: the same job as Opus `effort: medium` on the non-attested workers). Once its own nodes have
 *    been in a capacity wait (pool-headroom CAPACITY_WAIT_REASONS: real headroom exhausted, never a priority yield or
 *    a ledger error) for longer than `spill.afterMs`, run-batch tries the variant on `spill.nodes`. It switches only if
 *    a node there admits it, and logs CODEX_HEADROOM_SPILL with reason `codex_nodes_offline` (every own node offline)
 *    or `codex_nodes_saturated` (up but out of headroom). Live headroom alone governs how many codex jobs run.
 *
 * Zero dependencies.
 */
import { CODEX_CAPABILITY, isCodexAttested } from './pool-capabilities.mts'

/** Job kind of a codex worker (kovo-dispatch `buildJobPlan`, pool-profiles). */
export const CODEX_JOB_KIND = 'codex-worker'
/** How long the codex-attested nodes must stay out of headroom before a queued codex job spills (operator-approved). */
export const CODEX_SPILL_SATURATED_MS = 60_000
/** The Claude model and effort a spilled codex job runs as. */
export const CODEX_SPILL_MODEL = 'opus'
export const CODEX_SPILL_EFFORT = 'medium'
/** Log event of a performed spill. */
export const CODEX_HEADROOM_SPILL = 'CODEX_HEADROOM_SPILL'

type AttestableNode = { name: string; local?: boolean; codexAttested?: boolean }

/** A node codex jobs are routed to over the pool: remote and holding its own attested Codex sign-in. */
export function isCodexReservedNode(node: AttestableNode): boolean {
  return node.local !== true && isCodexAttested({ ...node, local: false })
}

/** Phantom live leases a codex-reserved node carries in a non-Codex job's placement ranking (one spread unit each). */
export const CODEX_SOFT_AFFINITY_LEASES = 2

/**
 * `capable` with every codex-reserved node annotated with CODEX_SOFT_AFFINITY_LEASES `softAffinityLeases` (read by
 * pool-placement-spread `placementRankPenalty`) for a non-Codex job when both groups are non-empty; `capable`
 * unchanged when no preference applies (codex job, or no reserved / no unreserved node).
 */
export function withCodexSoftAffinity<N extends AttestableNode>(
  capable: readonly N[],
  job: { jobKind: unknown; requiredCap: unknown },
): readonly N[] {
  if (job.requiredCap === CODEX_CAPABILITY || job.jobKind === CODEX_JOB_KIND) return capable
  const reserved = capable.filter(isCodexReservedNode)
  if (reserved.length === 0 || reserved.length === capable.length) return capable
  return capable.map(n =>
    isCodexReservedNode(n) ? { ...n, softAffinityLeases: CODEX_SOFT_AFFINITY_LEASES } : n,
  )
}

/** A run-batch job's spill variant: launched with `cmd` as `kind` on `nodes` (`from` -> `to` names the models). */
export type HeadroomSpill = {
  readonly afterMs: number
  readonly cmd: string
  readonly kind: string
  readonly nodes: readonly string[]
  readonly from: string
  readonly to: string
}

/** The run-batch job fields this module reads and swaps. */
export type SpillableJob = {
  name: string
  cmd: string
  kind?: string
  remoteCmd?: string
  nodes?: readonly string[]
  spill?: HeadroomSpill
  saturatedSince?: number
}

/**
 * Record one admission outcome of `job`: a capacity wait opens (or extends) its saturation streak, anything else ends
 * it. True when the job carries a spill variant and the streak has lasted longer than `spill.afterMs`.
 */
export function spillDue(job: SpillableJob, capacityWait: boolean, nowMs: number): boolean {
  if (!capacityWait) {
    delete job.saturatedSince
    return false
  }
  job.saturatedSince ??= nowMs
  return job.spill !== undefined && nowMs - job.saturatedSince > job.spill.afterMs
}

/**
 * Switch `job` in place to its spill variant (cmd, remoteCmd when set, kind, node scope). Returns the undo, used when
 * no spill node admits it.
 */
export function enterSpill(job: SpillableJob): () => void {
  const { spill } = job
  if (!spill) throw new Error(`run-batch: job "${job.name}" has no spill variant`)
  const prev = { cmd: job.cmd, remoteCmd: job.remoteCmd, kind: job.kind, nodes: job.nodes, spill }
  job.cmd = spill.cmd
  if (job.remoteCmd !== undefined) job.remoteCmd = spill.cmd
  job.kind = spill.kind
  job.nodes = spill.nodes
  delete job.spill
  return () => Object.assign(job, prev)
}

/** Spill reason: the job's own nodes were all offline (probe miss), not merely out of headroom. */
export const CODEX_NODES_OFFLINE = 'codex_nodes_offline'
/** Spill reason: the job's own nodes were up but out of CPU / RAM / slot headroom. */
export const CODEX_NODES_SATURATED = 'codex_nodes_saturated'

/**
 * The CODEX_HEADROOM_SPILL line of a performed spill. `offlineNodes` (pool-headroom `offlineEligibleNodes` of the
 * wait that triggered it) names the job's own nodes when every one of them was offline: reason CODEX_NODES_OFFLINE
 * with `offline=<nodes>`, else CODEX_NODES_SATURATED, so an outage never reads as saturation.
 */
export function spillLine(
  job: { name: string },
  spill: HeadroomSpill,
  waitedMs: number,
  node: string,
  offlineNodes: readonly string[] | null,
): string {
  const waited = Math.round(waitedMs / 1000)
  const reason = offlineNodes
    ? `${CODEX_NODES_OFFLINE} offline=${offlineNodes.join(',')}`
    : CODEX_NODES_SATURATED
  return `${CODEX_HEADROOM_SPILL} job=${job.name} from=${spill.from} to=${spill.to} node=${node} waited_sec=${waited} reason=${reason}`
}

/** Usage errors of the run-batch `--jobs-file` `nodes` / `spill` fields; `{}` when both are absent. */
export function parseNodeScopeFields(
  job: { name: string; nodes?: unknown; spill?: unknown },
  knownKinds: readonly string[],
  ErrorClass: new (m: string) => Error,
): { nodes?: readonly string[]; spill?: HeadroomSpill } {
  const names = (v: unknown, what: string): string[] => {
    if (!Array.isArray(v) || v.length === 0 || !v.every(s => typeof s === 'string' && s.trim()))
      throw new ErrorClass(
        `job "${job.name}" has an invalid ${what} (a non-empty array of node names)`,
      )
    return v
  }
  if (job.nodes === undefined && job.spill === undefined) return {}
  if (job.nodes === undefined)
    throw new ErrorClass(`job "${job.name}" has a spill but no nodes scope`)
  const nodes = names(job.nodes, 'nodes')
  if (job.spill === undefined) return { nodes }
  const s = job.spill as Record<string, unknown>
  const text = (k: string) => typeof s?.[k] === 'string' && String(s[k]).trim() !== ''
  if (typeof s !== 'object' || s === null || !Number.isInteger(s.afterMs) || Number(s.afterMs) < 0)
    throw new ErrorClass(`job "${job.name}" has an invalid spill.afterMs`)
  if (!text('cmd') || !text('from') || !text('to'))
    throw new ErrorClass(`job "${job.name}" spill needs cmd, from and to`)
  if (!knownKinds.includes(String(s.kind)))
    throw new ErrorClass(`job "${job.name}" has an unknown spill.kind ${JSON.stringify(s.kind)}`)
  const spill: HeadroomSpill = {
    afterMs: Number(s.afterMs),
    cmd: String(s.cmd),
    kind: String(s.kind),
    nodes: names(s.nodes, 'spill.nodes'),
    from: String(s.from),
    to: String(s.to),
  }
  return { nodes, spill }
}

/** A dispatch-codex `placeCodexJob` placement (local / remote / refused). */
type CodexPlacement = { kind: string; nodes?: readonly string[] }

/**
 * What may keep a codex job from switching to CODEX_SPILL_MODEL: an R3-05 kernel lane (never switches models
 * mid-queue), or a Claude usage-quota lane that excludes the spill's Claude job kind (kovo-dispatch `spillGate`).
 */
export type SpillGate = { readonly kernel: boolean; readonly claudeQuotaAdmitted: boolean }

/**
 * The single spill decision: the non-reserved remote nodes a codex job placed at `placement` may spill onto as
 * CODEX_SPILL_MODEL; [] when it can never spill (non-remote placement, kernel job, Claude lane quota-excluded, no
 * non-reserved remote node).
 */
function codexSpillNodes(
  placement: CodexPlacement | null,
  gate: SpillGate,
  registry: readonly AttestableNode[],
): string[] {
  if (placement?.kind !== 'remote' || !placement.nodes?.length) return []
  if (gate.kernel || !gate.claudeQuotaAdmitted) return []
  return registry.filter(n => n.local !== true && !isCodexReservedNode(n)).map(n => n.name)
}

/**
 * Every model a job may actually run as once the spill decision is applied: `model`, plus CODEX_SPILL_MODEL when the
 * job carries a spill variant. kovo-dispatch brief lint reads this so a spilled run is linted for the Claude backend.
 */
export function jobRunModels(
  model: string,
  placement: CodexPlacement | null,
  gate: SpillGate,
  registry: readonly AttestableNode[],
): readonly string[] {
  return codexSpillNodes(placement, gate, registry).length > 0
    ? [model, CODEX_SPILL_MODEL]
    : [model]
}

/**
 * kovo-dispatch `runBatchJob` fields of a remote codex job: its `nodes` scope (the attested nodes `placeCodexJob`
 * chose) plus the Opus-medium `spill` variant over the registry's non-reserved remote nodes (`spillCmd` / `spillKind`
 * built by the caller). `{}` for any other placement, a closed `gate` (kernel lane, or the Claude usage-quota lane
 * excludes the Opus spill), or a registry without a non-reserved remote node.
 */
export function codexSpillFields(
  placement: CodexPlacement | null,
  job: { model: string; gate: SpillGate; spillCmd: string; spillKind: string },
  registry: readonly AttestableNode[],
): { nodes?: readonly string[]; spill?: HeadroomSpill } {
  const spillNodes = codexSpillNodes(placement, job.gate, registry)
  if (!placement?.nodes?.length || spillNodes.length === 0) return {}
  const to = `${CODEX_SPILL_MODEL}-${CODEX_SPILL_EFFORT}`
  const spill = {
    afterMs: CODEX_SPILL_SATURATED_MS,
    cmd: job.spillCmd,
    kind: job.spillKind,
    nodes: spillNodes,
    from: job.model,
    to,
  }
  return { nodes: placement.nodes, spill }
}

/**
 * The run-batch node set of a split batch whose single job carries a spill: the batch's attested nodes plus the
 * registry entries its spill may use (the job's own `nodes` scope keeps it on the attested ones until it spills).
 */
export function withSpillPoolNodes<N extends AttestableNode>(
  jobs: readonly { runBatchJob: { spill?: HeadroomSpill } }[],
  poolNodes: readonly N[] | null | undefined,
  registry: () => readonly N[],
): readonly N[] | null | undefined {
  const spill = jobs.length === 1 ? jobs[0].runBatchJob.spill : undefined
  if (!spill || !poolNodes) return poolNodes
  const have = new Set(poolNodes.map(n => n.name))
  const extra = registry().filter(
    n => spill.nodes.includes(n.name) && !have.has(n.name) && !isCodexReservedNode(n),
  )
  return [...poolNodes, ...extra]
}
