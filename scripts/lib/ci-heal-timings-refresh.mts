/**
 * The one automatic owner of the checked-in fast-test timing seed (`scripts/fast-test-timings.json`): GitHub packs its
 * fast-test shards from that file alone. ci-auto-heal hands over the run list it already polled on every `--heal` tick that has no red to heal:
 *
 * - A seed on `origin/<branch>` within SEED_DRIFT_MAX_RATIO of its tree is left alone (no GitHub read, no branch).
 * - A stale one is refreshed from the shard logs of the listed green runs (per-file median; the machines the balance is
 *   for) by fast-test-timings-refresh.mts, committed on SEED_REFRESH_BRANCH on top of `origin/<branch>`, and enqueued on
 *   the merge train at low priority. The train gates and lands it like any branch; a concurrent edit of the seed
 *   merges per key there (merge-train-regen-registry.mts `timings-union`), so it never conflicts.
 * - One refresh is in flight at a time, and one is tried per newest green run: a rejected one (the train or the
 *   pre-enqueue check names why) is rebuilt only once a newer run is green.
 * - A GitHub, git, ledger or enqueue fault lands nothing: one TIMINGS_SEED_REFRESH_FAULT line. It never stops a heal tick.
 */
import { enqueueHealBranch } from './ci-heal-enqueue.mts'
import { splitLogLine } from './ci-heal-local-verify.mts'
import { healHandoffFate } from './ci-heal-train-fate.mts'
import { refreshStaleSeedText, TIMINGS_SEED_REL } from './fast-test-timings-refresh.mts'
import { foldBlobsIntoTip, type GitOk } from './merge-train-inline-timings.mts'

const SEED_REFRESH_STREAM = 'timings-seed-refresh'
const SEED_REFRESH_BRANCH = `agents/${SEED_REFRESH_STREAM}`
/** Names the newest green run a refresh commit measured: that run is never tried twice. */
const NEWEST_RUN_TRAILER = 'Timings-newest-run'

/** The refresh commit's own identity: a timer host may have no git user configured. */
const REFRESH_IDENT = Object.freeze({
  GIT_AUTHOR_NAME: 'kovo-timings-refresh',
  GIT_AUTHOR_EMAIL: 'timings-refresh@kovo.local',
  GIT_COMMITTER_NAME: 'kovo-timings-refresh',
  GIT_COMMITTER_EMAIL: 'timings-refresh@kovo.local',
})

interface GhRun {
  readonly databaseId: number | string
  readonly status: string
  readonly conclusion: string | null
  readonly createdAt: string
}
interface ExecResult {
  readonly code: number
  readonly stdout: string
  readonly stderr: string
}
type Env = Record<string, string | undefined>

interface RefreshInput {
  /** The checkout whose `origin/<branch>` is judged and whose merge train is enqueued on. */
  readonly root: string
  readonly branch: string
  readonly runs: readonly GhRun[]
  readonly exec: (
    cmd: string,
    args: string[],
    opts?: { cwd: string; env?: Env; maxBuffer?: number },
  ) => ExecResult
  /** `gh run view <id> --log`: every job's log of one run. */
  readonly readLog: (runId: string) => ExecResult
  readonly env: Env
  readonly event: (e: Record<string, unknown>) => void
  readonly say: (line: string) => void
}

const failure = (what: string, r: ExecResult): Error =>
  new Error(`${what}: ${r.stderr.trim().split('\n').at(-1) || `exit ${r.code}`}`)

function refresh(o: RefreshInput): void {
  const green = o.runs
    .filter(r => r.status === 'completed' && r.conclusion === 'success')
    .sort((a, b) => String(b.createdAt).localeCompare(String(a.createdAt)))
    .map(r => String(r.databaseId))
  const newest = green[0]
  if (newest === undefined) return
  const gitOk: GitOk = (cwd, args, env) => {
    const r = o.exec('git', [...args], { cwd, env })
    if (r.code !== 0) throw failure(`git ${args[0]}`, r)
    return r.stdout
  }
  const git = (...args: string[]) => gitOk(o.root, args, o.env)
  const mainRef = `refs/remotes/origin/${o.branch}`
  const tip = git('rev-parse', '--verify', `${mainRef}^{commit}`).trim()
  // `<mode> <type> <oid>\t<path>`; a symlink is no test file (test-tiers.ts discoverTestFiles).
  const tree = git('ls-tree', '-r', '-z', tip, '--', 'tests')
    .split('\0')
    .filter(e => e.startsWith('100'))
    .map(e => e.slice(e.indexOf('\t') + 1))

  /** True while an earlier refresh is still in the train, or was already tried on this newest green run. */
  const alreadyTried = (): boolean => {
    const ref = `refs/heads/${SEED_REFRESH_BRANCH}`
    const [sha, base] = git('for-each-ref', '--format=%(objectname) %(parent)', ref)
      .trim()
      .split(' ')
    if (!sha || !base) return false
    const attempts = [{ outcome: 'enqueued', stream: SEED_REFRESH_STREAM, sha }]
    const fate = healHandoffFate({ ...o, failedHead: base, rs: { attempts } })
    if (fate.kind === 'fault') throw new Error(fate.detail)
    if (fate.kind === 'in_train') return true
    const format = `--format=%(trailers:key=${NEWEST_RUN_TRAILER},valueonly)`
    return git('log', '-1', format, sha).trim() === newest
  }
  const readLogs = (): string[] | null => {
    if (alreadyTried()) return null
    return green.map(runId => {
      const r = o.readLog(runId)
      if (r.code !== 0) throw failure(`gh run view ${runId} --log`, r)
      return r.stdout
        .split('\n')
        .map(line => splitLogLine(line).msg)
        .join('\n')
    })
  }
  const next = refreshStaleSeedText(git('show', `${tip}:${TIMINGS_SEED_REL}`), tree, readLogs)
  if (next === null) return
  const sha = foldBlobsIntoTip(
    gitOk,
    { repo: o.root, tip, env: { ...o.env, ...REFRESH_IDENT }, owner: 'branch' },
    [{ path: TIMINGS_SEED_REL, text: next.text }],
    {
      subject: 'chore(tests): refresh the fast-test timing seed',
      body:
        `Per-file medians of ${green.length} green GitHub Verify run(s): ${next.summary}\n\n` +
        `${NEWEST_RUN_TRAILER}: ${newest}`,
    },
  )
  git('update-ref', `refs/heads/${SEED_REFRESH_BRANCH}`, sha)
  const q = enqueueHealBranch({
    ...o,
    branch: SEED_REFRESH_BRANCH,
    priority: 'low',
    placementLane: 'low',
  })
  if (q.kind === 'failed') throw new Error(`${sha} ${q.step} exit ${q.run.code}: ${q.output}`)
  o.event({ type: 'timings_seed_refresh_enqueued', sha, runs: green, summary: next.summary })
  o.say(`TIMINGS_SEED_REFRESH_ENQUEUED sha=${sha} runs=${green.join(',')} ${next.summary}`)
}

/** Refresh a stale timing seed from the newest green runs and hand it to the merge train. Never throws. */
export function refreshTimingsSeedFromGithub(o: RefreshInput): void {
  try {
    refresh(o)
  } catch (err) {
    const why = JSON.stringify((err as Error)?.message ?? String(err))
    o.event({ type: 'timings_seed_refresh_fault', why })
    o.say(`TIMINGS_SEED_REFRESH_FAULT ${why}`)
  }
}
