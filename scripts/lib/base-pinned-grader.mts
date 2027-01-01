/**
 * base-pinned-grader.mts — the ONE way a gate runs a repo grader script against a candidate tree: the grader always
 * comes from a BASE commit, never from the candidate. A gate that runs `node scripts/<grader>` with cwd set to the
 * candidate worktree lets a branch rewrite the grader (or a module it imports) to exit 0 and pass; this is the QA bug
 * class of two cycles in a row (prove-flip, then the Proof-GT recall guard and the host deliverable checker).
 *
 * `basePinnedGraderCmd` renders one bash program, run with cwd = a git checkout of the candidate (a local scratch /
 * merged worktree, or a pool node's checkout: both share the object store holding `base`):
 *  1. `git archive` the base's `scripts` / `src` / `tests/fixtures` / `package.json` plus the grader's own
 *     `extraBasePaths` (e.g. the test helpers and parity corpus a fuzzer reads; each path the base has) into a fresh temp dir
 *     OUTSIDE the checkout (`$KOVO_TMPDIR`, else `$TMPDIR`, else /tmp), symlinks resolved (`pwd -P`) so the entry's
 *     argv[1] equals its realpath'd import.meta.url. The `subject` paths stay out: step 2 replaces them, and to write and
 *     delete a few thousand files for nothing is slow beside other checks (they share the file system's locks);
 *  2. copy each `subject` path from the candidate's working tree over it (the system under test, e.g. `src` for a
 *     replay of the candidate's kernel; none for a checker that reads the candidate through an argument);
 *  3. link the checkout's installed `node_modules` (never copied) and run `node <tmp>/<entry> <args>` with cwd = the
 *     candidate, so the grader reads candidate data through its arguments / cwd only.
 * Any materialization fault prints `BASE_PINNED_GRADER_FAULT <why>` and exits INFRA_FAULT_EXIT (75) before the grader
 * starts: no verdict (merge-infra-verdict.mts), never a pass. A grader killed by a signal re-raises it, so the caller's
 * spawn result carries the signal exactly as a direct child would; SIGTERM (a spawn timeout) kills the grader's children
 * and the grader. The temp tree is removed on every exit, also when the signal comes again while it is being removed: a
 * process-group kill sends it once to the group and once more when the group's leader has exited.
 */
import { spawnSync as nodeSpawnSync, type SpawnSyncReturns } from 'node:child_process'
import { shellQuote } from './shell-quote.mts'
import { INFRA_FAULT_EXIT } from './merge-infra-verdict.mts'
import { ownClockArgv, readOwnClockReport } from './own-clock-run.mts'
import { PRE_ENQUEUE_REMOTE_TIMEOUT_MS } from './pre-enqueue-remote-budget.mts'

type Env = Readonly<Record<string, string | undefined>>
type SpawnText = (
  cmd: string,
  args: string[],
  opts: Record<string, unknown>,
) => SpawnSyncReturns<string>

/** The stderr tag of a materialization fault (exit INFRA_FAULT_EXIT, no verdict). */
export const BASE_PINNED_GRADER_FAULT = 'BASE_PINNED_GRADER_FAULT'
/**
 * Base-tree paths a grader is materialized from: its scripts, the `src` modules they import, the oracle fixtures they
 * read (`tests/fixtures`, so a candidate never rewrites its own grader's corpus), the module type.
 */
const GRADER_TREE_PATHS: readonly string[] = Object.freeze([
  'scripts',
  'src',
  'tests/fixtures',
  'package.json',
])
const SHA_RE = /^[0-9a-f]{40}(?:[0-9a-f]{24})?$/
const REL_PATH_RE = /^(?!\/)(?!.*(?:^|\/)\.\.(?:\/|$))[A-Za-z0-9._/-]+$/

export interface BasePinnedGrader {
  /** Full commit sha whose grader runs (main, or a main commit such as the branch's merge-base). */
  readonly base: string
  /** Repo-relative grader script inside the base tree. */
  readonly entry: string
  readonly args: readonly string[]
  /** Candidate working-tree paths copied over the base tree (the system under test); [] = none. */
  readonly subject: readonly string[]
  /**
   * Further base-tree paths the grader reads beyond GRADER_TREE_PATHS (its helper modules, its corpus), materialized
   * from `base` so the candidate never supplies them; absent = none.
   */
  readonly extraBasePaths?: readonly string[]
}

function relPath(p: string, what: string): string {
  if (!REL_PATH_RE.test(p))
    throw new TypeError(`base-pinned grader: bad ${what} ${JSON.stringify(p)}`)
  return p.replace(/\/+$/, '')
}

/** From here on a repeated signal ends neither this shell nor the `rm` / `pkill` it starts (they inherit the ignore). */
const IGNORE_REPEATS = 'trap "" TERM INT HUP'

/** Wait for the grader or for the caller's death, whichever is first; the caller's death takes the SIGTERM path. */
const WAIT_WHILE_CALLER_LIVES: readonly string[] = [
  'tail --pid="$PPID" -s 0.5 -f /dev/null >/dev/null 2>&1 &',
  'WATCH=$!',
  'wait -n -p DONE "$CHILD" "$WATCH"; ST=$?',
  'if [ "$DONE" = "$WATCH" ]; then WATCH=; kill -TERM $$; fi',
  'kill "$WATCH" 2>/dev/null; WATCH=',
]

/**
 * Who bounds the program: `waiting` = its parent process waits on it with a timeout, so it stops when that parent dies
 * (a cancelled gate shard is killed outright and never sends the timeout's SIGTERM); `shipped` = another host or a
 * placement port runs it and owns its lifetime, so its parent may exit first.
 */
type GraderCaller = 'waiting' | 'shipped'

/** The bash program (cwd = a git checkout of the candidate) that runs `g.entry` from `g.base` against it. */
export function basePinnedGraderCmd(g: BasePinnedGrader): string {
  return graderProgram(g, 'shipped')
}

function graderProgram(g: BasePinnedGrader, caller: GraderCaller): string {
  if (!SHA_RE.test(g.base))
    throw new TypeError(`base-pinned grader: not a full commit sha ${JSON.stringify(g.base)}`)
  const entry = relPath(g.entry, 'entry')
  const subject = g.subject.map(p => relPath(p, 'subject path'))
  const basePaths = [
    ...new Set([
      ...GRADER_TREE_PATHS,
      ...(g.extraBasePaths ?? []).map(p => relPath(p, 'base path')),
    ]),
  ]
  const q = (xs: readonly string[]): string => xs.map(shellQuote).join(' ')
  return [
    'set -u',
    `fault() { echo "${BASE_PINNED_GRADER_FAULT} $1" >&2; exit ${INFRA_FAULT_EXIT}; }`,
    `BASE=${g.base}`,
    'G=; CHILD=; WATCH=',
    `trap '${IGNORE_REPEATS}; [ -n "$WATCH" ] && kill "$WATCH" 2>/dev/null; rm -rf "$G"' EXIT`,
    // SIGTERM (the caller's spawn timeout): kill the grader's own children first (a grader blocked in a sync child
    // cannot run a signal handler), then the grader, so no stuck child outlives the gate.
    `trap '${IGNORE_REPEATS}; [ -n "$CHILD" ] && { pkill -KILL -P "$CHILD"; kill -TERM "$CHILD"; } 2>/dev/null; exit 143' TERM`,
    "trap 'exit 130' INT; trap 'exit 129' HUP",
    // After the traps and deaf to signals itself: a signal here is handled once G names the directory to remove.
    // Resolve symlinks in the temp path (e.g. a symlinked $KOVO_TMPDIR): Node realpaths the entry module's
    // import.meta.url, so a grader whose isMain compares it to an unresolved argv[1] would skip main() and exit 0.
    `G=$(${IGNORE_REPEATS}; D=$(mktemp -d "\${KOVO_TMPDIR:-\${TMPDIR:-/tmp}}/kovo-pinned-grader.XXXXXX") && cd "$D" && pwd -P) ||`,
    '  fault "make temp dir"',
    'git cat-file -e "$BASE^{commit}" 2>/dev/null || fault "base $BASE is not in this checkout"',
    'mkdir "$G/tree" || fault mkdir',
    'P=""',
    `for p in ${q(basePaths)}; do git cat-file -e "$BASE:$p" 2>/dev/null && P="$P $p"; done`,
    '[ -n "$P" ] || fault "base $BASE has no grader tree"',
    '# shellcheck disable=SC2086',
    `git archive --format=tar -o "$G/base.tar" "$BASE" -- $P ${q(subject.map(p => `:(exclude,top,literal)${p}`))} ||`,
    '  fault "git archive base $BASE"',
    'tar -xf "$G/base.tar" -C "$G/tree" || fault "extract base"',
    'rm -f "$G/base.tar"',
    `for p in ${q(subject)}; do`,
    '  rm -rf "${G:?}/tree/$p" || fault "drop base $p"',
    '  if [ -e "$p" ]; then',
    '    mkdir -p "$(dirname "$G/tree/$p")" && cp -R -- "$p" "$G/tree/$p" || fault "copy candidate $p"',
    '  fi',
    'done',
    `[ -f "$G/tree/"${shellQuote(entry)} ] || fault "base $BASE has no "${shellQuote(entry)}`,
    'if [ -e node_modules ]; then ln -s "$PWD/node_modules" "$G/tree/node_modules" || fault "link node_modules"; fi',
    `node "$G/tree/"${shellQuote(entry)} ${q(g.args)} &`,
    'CHILD=$!',
    ...(caller === 'waiting' ? WAIT_WHILE_CALLER_LIVES : ['wait "$CHILD"; ST=$?']),
    // A signal death (128+n) is re-raised so the caller sees the signal, not an exit code.
    'if [ "$ST" -gt 128 ] && [ "$ST" -lt 160 ]; then',
    `  ${IGNORE_REPEATS}; rm -rf "$G"; trap - EXIT TERM INT HUP; kill -n "$((ST - 128))" $$`,
    'fi',
    'exit "$ST"',
  ].join('\n')
}

/** The argv of the pinned grader (a placement port ships it as-is: `bash -c <program>`). */
export function basePinnedGraderArgv(g: BasePinnedGrader): readonly string[] {
  return ['bash', '-c', basePinnedGraderCmd(g)]
}

/** The raw spawn result, and what the grader's own clock showed; null: it was cut off before it could say. */
export type PinnedGraderRun = SpawnSyncReturns<string> & { readonly clockMs: number | null }

/**
 * Run the pinned grader locally with cwd = the candidate checkout `at.cwd`. `timeoutMs` leaves out the time the grader
 * waited for a core (own-clock-run.mts), so a loaded host does not use it up; a grader stopped by it has the error
 * `ETIMEDOUT`, as one stopped by the outer wall stop, the budget of the whole pre-enqueue run. An exit code without a
 * report is own-clock-run.mts's own (it could not start bash, say), never the grader's: an error, as a failed spawn is.
 */
export function runBasePinnedGrader(
  g: BasePinnedGrader,
  at: {
    readonly cwd: string
    readonly env: Env
    readonly timeoutMs: number
    readonly maxBufferBytes: number
    readonly spawn?: SpawnText
  },
): PinnedGraderRun {
  const spawn = at.spawn ?? (nodeSpawnSync as SpawnText)
  const [cmd, ...args] = ownClockArgv(at.timeoutMs, ['bash', '-c', graderProgram(g, 'waiting')])
  const r = spawn(cmd!, args, {
    cwd: at.cwd,
    env: at.env,
    encoding: 'utf8',
    maxBuffer: at.maxBufferBytes,
    timeout: PRE_ENQUEUE_REMOTE_TIMEOUT_MS,
    stdio: ['pipe', 'pipe', 'pipe', 'pipe'],
  })
  const report = readOwnClockReport(r.output?.[3])
  const clockMs = report?.clockMs ?? null
  if (!r.error && r.status !== null && !report) {
    const why = `own-clock-run exited ${r.status} without a report: ${(r.stderr ?? '').trim()}`
    return { ...r, status: null, error: new Error(why), clockMs }
  }
  if (r.error || !report?.stoppedBy) return { ...r, clockMs }
  const error = Object.assign(new Error(`stopped at the ${report.stoppedBy}`), {
    code: 'ETIMEDOUT',
  })
  return { ...r, status: null, error, clockMs }
}
