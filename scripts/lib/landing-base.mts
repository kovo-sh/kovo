/**
 * The commit an implement job's branch will land on, told apart from the commit its session starts on.
 *
 * A remote job script pins its checkout commit as the gate base (pool-scheduler.mjs buildRemoteJobScript). For a repair
 * or a resumed session that commit is the branch's own tip, so a self-check against it sees only the repair. The
 * dispatcher therefore names the landing base in the job's own command, on local and remote nodes alike:
 *   - `KOVO_LANDING_BASE`: read by `worker-self-check.sh`, which takes its merge-base with HEAD when it runs (a main
 *     merged mid-session never counts as the branch's diff);
 *   - `KOVO_GATE_BASE_REF` / `KOVO_CONTRACT_BASE`: `dispatch-worker.mjs` narrows them to the fork point with HEAD
 *     (dispatch-gate-base.mts) for the checks a worker runs by hand.
 * The commit rides to the node as an extra ref of the bundle. The session's start commit stays the job script's own
 * `$BASE_SHA` (checkout, moved-HEAD test, pull-back bundle) and is never a substitute for the landing base.
 */
import { TARGET_SYNC_UPSTREAMS, type Git } from './kovo-dispatch-target-branch.mts'

const SHA_RE = /^[0-9a-f]{40,64}$/
/** Names no commit: the self-check fails on it instead of picking another base. */
const UNRESOLVED = 'unresolved-landing-base'

/** The newer of `origin/main` and `main` (`origin/main` when they diverged); null when neither resolves. */
export function mainLandingSha(git: Git, repoRoot: string): string | null {
  const sha = (args: string[]): string | null => {
    const r = git(repoRoot, args)
    return r.code === 0 && SHA_RE.test(r.stdout) ? r.stdout : null
  }
  const [origin, local] = TARGET_SYNC_UPSTREAMS.map(ref =>
    sha(['rev-parse', '--verify', '--quiet', `${ref}^{commit}`]),
  )
  if (!origin || !local) return origin ?? local ?? null
  return sha(['merge-base', origin, local]) === origin ? local : origin
}

/** Shell lines of the job command: they override the job script's own pin. */
export function landingBaseShellLines(landingSha: string | null): string[] {
  const base = landingSha !== null && SHA_RE.test(landingSha) ? landingSha : UNRESOLVED
  return [
    `export KOVO_LANDING_BASE=${base} KOVO_GATE_BASE_REF=${base} KOVO_CONTRACT_BASE=${base}`,
  ]
}
