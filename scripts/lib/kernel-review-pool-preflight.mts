/**
 * Pool-placed approval preflight of the kernel review loop (`scripts/kernel-review-loop.mjs` `verifyApproval`;
 * devbox load-125 P0): `bash scripts/worker-gate.sh --preflight` (static shards + fast suite + typecheck) runs on ONE
 * pool node at the review worktree's HEAD, never on the host that drives the review. Placement is the gate's own
 * (post-land-pool-verifier `poolRemoteRun`: `pick --job worker-gate --exclude-node local`, the pick's lease held across
 * `remote-exec --base-ref <head>`), the same wire `runPoolFuzz` uses for the pre-round fuzz.
 *
 * The node's checkout has no `main`, so the gate's base is exported as `KOVO_GATE_BASE_REF=<base sha>` (and
 * `KOVO_CONTRACT_BASE`, overriding the job script's head-valued export; the caller
 * passes the merge-base the local `main` default resolved to). The gate child runs under `timeout -k` for the
 * caller's step budget. Verdict (`InfraVerdict<number>`, merge-infra-verdict `gateVerdict`):
 *   conclusive(rc): the gate ran to a verdict exit on a node (0 = green, 1 = red; WORKER_GATE_EXITS);
 *   inconclusive: no pool node (`wait` picks until the step budget expires, or an unreachable remote), a transport fault, a timed-out / killed
 *     gate, or the gate's own INFRA_FAULT exit. There is NO local fallback: the caller stops without a verdict.
 * Test hook: `KOVO_R305_POOL_SCHEDULER_BIN` (a pool-scheduler.mjs stand-in with the same pick / remote-exec / release CLI).
 */
import {
  gateVerdict,
  type InfraVerdict,
  inconclusive,
  WORKER_GATE_EXITS,
} from './merge-infra-verdict.mts'
import { type VerifierPool, poolRemoteRun, schedulerPool } from './post-land-pool-verifier.mts'

/** The approval gate's command, as it runs on the node. */
export const POOL_PREFLIGHT_GATE = 'bash scripts/worker-gate.sh --preflight'
const SHA_RE = /^[0-9a-f]{40}$/
const shellQuote = (v: string): string => `'${v.replace(/'/g, `'\\''`)}'`

export interface PoolPreflightRequest {
  /** Git checkout holding `head` (the review worktree): the `remote-exec --repo`. */
  readonly worktree: string
  /** Full commit sha the gate runs at. */
  readonly head: string
  /** Full commit sha the gate diffs against (`KOVO_GATE_BASE_REF`). */
  readonly base: string
  readonly timeoutMs: number
  readonly jobName: string
  readonly env: Record<string, string | undefined>
}

export interface PoolPreflightResult {
  readonly verdict: InfraVerdict<number>
  readonly node: string | null
  readonly output: string
}

/**
 * The node-side command: the gate under the caller's wall budget, against an explicit base sha. `KOVO_CONTRACT_BASE`
 * is pinned to the same base: the node's job script exports it as the review HEAD, and worker-gate prefers it for the
 * contract-change / verdict-flip checks (base === HEAD would skip both).
 */
export function poolPreflightCommand(base: string, timeoutMs: number): string {
  const sec = Math.max(1, Math.ceil(timeoutMs / 1000))
  const b = shellQuote(base)
  return `KOVO_GATE_BASE_REF=${b} KOVO_CONTRACT_BASE=${b} timeout -k 10 ${sec} ${POOL_PREFLIGHT_GATE}`
}

/** Run the approval preflight on a pool node at `head` (see the module doc); never on this host. */
export async function runPoolPreflight(
  o: PoolPreflightRequest,
  pool: VerifierPool = schedulerPool(
    o.worktree,
    o.env.KOVO_R305_POOL_SCHEDULER_BIN?.trim() || undefined,
  ),
): Promise<PoolPreflightResult> {
  const label = `${POOL_PREFLIGHT_GATE} on a pool node`
  if (!SHA_RE.test(o.head) || !SHA_RE.test(o.base)) {
    const detail = `${label}: head ${o.head.slice(0, 12) || '-'} / base ${o.base.slice(0, 12) || '-'} is not a full sha`
    return { verdict: inconclusive('setup', detail), node: null, output: '' }
  }
  // One step wall clock: a saturated pool's wait and the placed gate share `timeoutMs` (the gate gets what is left).
  const deadlineMs = pool.now() + o.timeoutMs
  const job = {
    cmd: () => poolPreflightCommand(o.base, Math.max(1, deadlineMs - pool.now())),
    jobName: o.jobName,
    sha: o.head,
    tag: 'R305_POOL_PREFLIGHT',
    deadlineMs,
  }
  const run = await poolRemoteRun(o.worktree, pool, job)
  if (run.kind === 'defer')
    return {
      verdict: inconclusive('remote', `${label}: not placed (${run.reason})`),
      node: null,
      output: '',
    }
  if (run.kind === 'error')
    return { verdict: inconclusive('remote', `${label}: ${run.detail}`), node: null, output: '' }
  return {
    verdict: gateVerdict(run.rc, `${label} ${run.node}`, WORKER_GATE_EXITS),
    node: run.node,
    output: run.output,
  }
}
