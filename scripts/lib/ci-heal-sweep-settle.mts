/**
 * GitHub's Verify run on main settles the owed post-merge full sweep (post-merge-full-sweep-ledger.mts). ci-auto-heal
 * hands over the run list it already polled; the newest completed run whose every fast-test shard reached a verdict
 * is recorded as one `github_verify` row, which covers every owed landing its sha contains.
 *
 * - green: the run concluded success. red: it failed; the landings count as run, the CI heal path owns the fix, and
 *   nothing here writes main-red.lock (GitHub red never locks main).
 * - A cancelled run, or one with a fast-test shard that never finished its suite step (cancelled, timed out, lost
 *   runner, failed install), settles nothing; the next older completed run is tried, for the landings it contains.
 * - Older runs than a recorded covering head add nothing, so the walk stops there. A re-run that changes the recorded
 *   verdict of the same run is recorded again.
 * - A GitHub, git or ledger fault settles nothing: one GITHUB_SWEEP_SETTLE_FAULT line, retried on the next tick.
 */
import { FAILED_CONCLUSIONS } from './ci-heal-local-verify.mts'
import type { JobsRead } from './ci-log-readability.mts'
import {
  appendConclusiveSweepRow,
  isConclusive,
  reachableFrom,
  readSweepLedger,
} from './post-merge-full-sweep-ledger.mts'

/** verify.yml's fast-test matrix jobs, and the `(shard k/N` its suite step names. */
const FAST_TEST_JOB_RE = /^fast-tests \(\d+\)$/
const SHARD_STEP_RE = /\(shard (\d+)\/(\d+)\b/

interface GhRun {
  readonly databaseId: number | string
  readonly headSha: string
  readonly status: string
  readonly conclusion: string | null
  readonly createdAt: string
}
interface GhJob {
  readonly name?: unknown
  readonly steps?: unknown
}
interface GhStep {
  readonly name?: unknown
  readonly conclusion?: unknown
}

/** Every shard 1..N of the fast-test matrix finished its suite step with `success` or `failure`. Pure. */
export function fastTestsReachedVerdict(jobs: readonly unknown[]): boolean {
  const shards = new Set<number>()
  const totals = new Set<number>()
  for (const job of jobs as readonly GhJob[]) {
    if (!FAST_TEST_JOB_RE.test(String(job?.name))) continue
    const steps = Array.isArray(job.steps) ? (job.steps as GhStep[]) : []
    const suite = steps.find(s => SHARD_STEP_RE.test(String(s?.name)))
    if (!suite || (suite.conclusion !== 'success' && suite.conclusion !== 'failure')) return false
    const [, shard, total] = SHARD_STEP_RE.exec(String(suite.name))!
    shards.add(Number(shard))
    totals.add(Number(total))
  }
  const [total] = totals
  return totals.size === 1 && shards.size === total
}

const verdictOf = (run: GhRun): 'green' | 'red' | null =>
  run.status !== 'completed'
    ? null
    : run.conclusion === 'success'
      ? 'green'
      : FAILED_CONCLUSIONS.has(String(run.conclusion))
        ? 'red'
        : null

interface SettleInput {
  readonly repo: string
  /** The gate state dir holding the sweep ledger. */
  readonly stateDir: string
  readonly runs: readonly GhRun[]
  readonly readJobs: (runId: string) => JobsRead
  readonly event: (e: Record<string, unknown>) => void
  readonly say: (line: string) => void
}

function settle(o: SettleInput): void {
  const rows = readSweepLedger(o.repo, o.stateDir)
  if (!rows.length) return
  const retired = new Set(rows.filter(r => r.event === 'retired').map(r => r.sha))
  const covering = rows.filter(r => isConclusive(r) && !retired.has(r.sha))
  const below = reachableFrom(
    o.repo,
    covering.map(r => `${r.sha}^@`),
  )
  const newestFirst = [...o.runs].sort((a, b) =>
    String(b.createdAt).localeCompare(String(a.createdAt)),
  )
  for (const run of newestFirst) {
    const verdict = verdictOf(run)
    if (!verdict) continue
    const runId = String(run.databaseId)
    const sha = String(run.headSha)
    if (below.has(sha)) return
    const recorded = rows.findLast(
      r => r.event === 'github_verify' && r.sha === sha && r.runId === runId,
    )
    if (recorded?.event === 'github_verify' && recorded.verdict === verdict) return
    const jobs = o.readJobs(runId)
    if (jobs.kind === 'fault') throw new Error(`run ${runId}: ${jobs.detail}`)
    if (!fastTestsReachedVerdict(jobs.value.jobs)) continue
    // An unfetched or malformed head throws here, before a row naming it could reach the ledger.
    const contained = reachableFrom(o.repo, [sha])
    if (!contained.has(sha)) throw new Error(`run ${runId}: head ${sha} is not a full commit name`)
    const settled = rows.filter(r => r.event === 'scheduled' && contained.has(r.sha)).length
    appendConclusiveSweepRow(o.repo, o.stateDir, sha, { event: 'github_verify', runId, verdict })
    o.event({ type: 'github_sweep_settled', runId, headSha: sha, verdict, settled })
    return
  }
}

/** Record the newest usable completed run in the sweep ledger. Never throws: settling never stops a heal tick. */
export function settleSweepsFromGithub(o: SettleInput): void {
  try {
    settle(o)
  } catch (err) {
    o.say(`GITHUB_SWEEP_SETTLE_FAULT ${JSON.stringify((err as Error)?.message ?? String(err))}`)
  }
}
