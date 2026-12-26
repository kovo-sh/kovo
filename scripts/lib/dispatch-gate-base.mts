/**
 * dispatch-gate-base: the `KOVO_GATE_BASE_REF` + `KOVO_CONTRACT_BASE` pair scripts/dispatch-worker.mjs pins into
 * every worker child, so `worker-self-check.sh` / `worker-gate.sh --preflight` diff against the dispatch base.
 *
 * Resolution order:
 *   1. An explicit dispatch base in the inherited env: its fork point with HEAD (== the SHA when it is an ancestor).
 *      An implement job's command exports the commit its branch lands on (landing-base.mts); any other remote job keeps
 *      the job script's checkout commit (scripts/pool-scheduler.mjs buildRemoteJobScript). A SHA with no fork point
 *      here is passed on as it is, so every check against it fails closed instead of using another base.
 *   2. Otherwise the NEWEST fork point of HEAD with `main` / `origin/main` (`git merge-base HEAD main origin/main`), so
 *      a stale local `main` never wins over a fresher `origin/main`; then whichever single ref exists.
 * `{}` when nothing resolves (not a git checkout, no base ref): worker-gate then resolves its own base.
 */

type Env = Readonly<Record<string, string | undefined>>
/** `git -C <cwd> <args>` -> trimmed stdout, or null on a non-zero exit (dispatch-worker gitOut). */
type GitOut = (cwd: string, args: string[]) => string | null
type GateBaseEnv =
  | { KOVO_GATE_BASE_REF: string; KOVO_CONTRACT_BASE: string }
  | Record<string, never>

const SHA_RE = /^[0-9a-f]{40,64}$/

export function resolveGateBaseEnv(
  worktree: string | undefined,
  env: Env,
  git: GitOut,
): GateBaseEnv {
  if (!worktree) return {}
  const sha = (out: string | null): string | null => (out !== null && SHA_RE.test(out) ? out : null)
  const forkPoint = (...refs: string[]): string | null =>
    sha(git(worktree, ['merge-base', 'HEAD', ...refs]))
  // Only a full SHA is honored (never an option-like or symbolic value from the environment).
  const pinned = (value: string | undefined): string | null =>
    value !== undefined && SHA_RE.test(value) ? (forkPoint(value) ?? value) : null
  const gate =
    pinned(env.KOVO_GATE_BASE_REF) ??
    pinned(env.KOVO_CONTRACT_BASE) ??
    forkPoint('main', 'origin/main') ??
    forkPoint('origin/main') ??
    forkPoint('main')
  if (gate === null) return {}
  return { KOVO_GATE_BASE_REF: gate, KOVO_CONTRACT_BASE: pinned(env.KOVO_CONTRACT_BASE) ?? gate }
}
