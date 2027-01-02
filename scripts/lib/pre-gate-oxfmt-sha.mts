/**
 * PRE_GATE_OXFMT head binding: worker-exec already runs the zero-LLM PRE_GATE_OXFMT (`runWorkerExecOxfmt`) on the
 * worker's own worktree right after a clean implement exit. When that run ends formatted (it committed its fix, or
 * there was no drift to fix) it names the exact head it left in the job log:
 *
 *   [kovo-dispatch] PRE_GATE_OXFMT_SHA=<40-hex head>
 *
 * job-done then skips its own pre-gate (for a remote branch: a scratch `git worktree add` + oxfmt over the whole
 * diff) when the fetched branch tip IS that commit — identical bytes, identical verdict. Any other tip (a later
 * commit, a rescue checkpoint, no marker, an unreadable ref) runs the pre-gate as before. The last marker in the log
 * wins: worker-exec prints it after the worker's own captured output.
 */

/** The job-log marker prefix (one line, followed by the bound head SHA). */
const PRE_GATE_OXFMT_SHA_MARKER = '[kovo-dispatch] PRE_GATE_OXFMT_SHA='

const SHA_RE = /^[0-9a-f]{40}$/

/** `runPreGateOxfmtAll` / `runWorkerExecOxfmt` result, as far as the binding reads it. */
interface PreGateOxfmtOutcome {
  readonly fixed: boolean
  readonly reason: string | null
}
type Git = (
  cwd: string,
  args: string[],
) => { readonly code: number | null; readonly stdout: string }

/** Outcomes after which the worktree head is exactly what job-done's pre-gate would leave unchanged. */
const FORMATTED_REASONS: ReadonlySet<string | null> = new Set(['clean', 'legacy-lines-only'])

/** `runPreGateOxfmtAll` on a merge host whose pool gave no answer: an infrastructure fault, never "clean". */
export const FORMATTER_NO_VERDICT = 'formatter-no-verdict'

/** Whether the pass left (or found) its head formatted: it committed the fix, or there was nothing to fix. */
const leftFormatted = (o: PreGateOxfmtOutcome): boolean =>
  o.fixed || FORMATTED_REASONS.has(o.reason)

/** A commit a pre-gate pass left formatted, and the ref or commit its changed files were counted from. */
export interface FormattedHead {
  readonly sha: string
  readonly base: string
}

/** The head `branch` now has, when `outcome` (a pass of it against `base`) left it formatted; else null. */
export function formattedHead(
  outcome: PreGateOxfmtOutcome | null | undefined,
  branch: string,
  base: string,
  { git, repoRoot }: { readonly git: Git; readonly repoRoot: string },
): FormattedHead | null {
  if (!outcome || !leftFormatted(outcome)) return null
  const tip = git(repoRoot, ['rev-parse', '--verify', '--quiet', `refs/heads/${branch}^{commit}`])
  return tip.code === 0 ? { sha: tip.stdout.trim(), base } : null
}

/** Whether `head` is `tip` and a pass against `base` would look at the same changed files (same merge-base). */
export function formattedAgainst(
  head: FormattedHead,
  tip: string,
  base: string,
  { git, repoRoot }: { readonly git: Git; readonly repoRoot: string },
): boolean {
  if (head.sha !== tip) return false
  const [was, now] = [head.base, base].map(b => git(repoRoot, ['merge-base', b, tip]))
  return was!.code === 0 && now!.code === 0 && was!.stdout.trim() === now!.stdout.trim()
}

/** worker-exec: the marker line binding a formatted head, or null (no clean pre-gate outcome / unreadable head). */
export function preGateOxfmtShaLine(
  outcome: PreGateOxfmtOutcome | null | undefined,
  worktree: string,
  git: Git,
): string | null {
  if (!outcome || !leftFormatted(outcome)) return null
  const head = git(worktree, ['rev-parse', 'HEAD'])
  const sha = head.stdout.trim()
  return head.code === 0 && SHA_RE.test(sha) ? `${PRE_GATE_OXFMT_SHA_MARKER}${sha}` : null
}

/** The head the last well-formed marker in a job log binds, or null. */
export function parsePreGateOxfmtSha(logText: string): string | null {
  let sha: string | null = null
  for (const line of logText.split('\n')) {
    if (!line.startsWith(PRE_GATE_OXFMT_SHA_MARKER)) continue
    const cand = line.slice(PRE_GATE_OXFMT_SHA_MARKER.length).trim()
    if (SHA_RE.test(cand)) sha = cand
  }
  return sha
}

type PreGateOxfmtBinding =
  | { readonly kind: 'skip'; readonly line: string }
  | { readonly kind: 'run' }

/** job-done: skip its pre-gate only when `refs/heads/<branch>` in `repoRoot` is exactly the worker-bound head. */
export function preGateOxfmtBinding(
  job: { readonly stream: string; readonly branch: string },
  boundSha: string | null,
  { git, repoRoot }: { readonly git: Git; readonly repoRoot: string | null | undefined },
): PreGateOxfmtBinding {
  if (!boundSha || !repoRoot) return { kind: 'run' }
  const tip = git(repoRoot, [
    'rev-parse',
    '--verify',
    '--quiet',
    `refs/heads/${job.branch}^{commit}`,
  ])
  if (tip.code !== 0 || tip.stdout.trim() !== boundSha) return { kind: 'run' }
  const line = `[kovo-dispatch] PRE_GATE_OXFMT job=${job.stream} fixed=0 reason=worker-exec-formatted sha=${boundSha.slice(0, 12)}`
  return { kind: 'skip', line }
}
