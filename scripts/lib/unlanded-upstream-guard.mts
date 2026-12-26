/**
 * Code of an upstream that has not landed never reaches main inside another branch. A `--dag` job may start on its
 * upstreams' unlanded commits (kovo-dispatch-dag-early-start.mts); before the worker runs, `recordUpstreamPatches`
 * records the patch id (`git patch-id --stable`) of each such commit and of each upstream's combined diff. Every landing
 * route calls `findUnlandedUpstreams` before its gate (static-invariants/landing-routes-check-unlanded-upstreams.mts):
 * a branch is refused when
 *   - a commit it adds to main has a recorded patch id main does not have, however it got there (merge, copy, rebase); or
 *   - it is the early-started branch itself, not replayed yet (`refs/kovo/early-start/<branch>/base`), and an upstream
 *     of it is not wholly on main.
 * The upstream itself always passes, and so does any other attempt of the same work (`isSameWork`: `foo`, `foo-r2` and
 * `foo-r3`, whichever is recorded). An earlier attempt too: a retry reuses its commits, so they are its own code, and
 * "land the retry first" would be the wrong fix. Whether a stale attempt should land is not this guard's question.
 *
 * Limit: a patch id names one commit's exact diff. A copy that was edited, whose context lines differ, or that was
 * squashed with other work is not recognized. A squash of exactly one upstream is: it has the combined patch id.
 *
 * A record is `refs/kovo/early-start-patches/<start base>`; it goes once main has all its patches (checked at the next
 * early start). For an upstream that was given up while its code is wanted, delete that ref by hand.
 *
 *   node scripts/lib/unlanded-upstream-guard.mts --repo <checkout> --base <branch> --target <rev> --branch <b> --tip <rev>
 * exit 0 = none, 1 = one UNLANDED_UPSTREAM line per upstream, INFRA_FAULT_EXIT = a git fault named no verdict, 2 = usage.
 */
import { spawnSync } from 'node:child_process'
import { existsSync, realpathSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'
import { isSameWork } from './kovo-dispatch-dag-landed.mts'
import { syncGateVerdict } from './merge-infra-spawn-sync.mts'
import {
  conclusive,
  inconclusive,
  INFRA_FAULT_EXIT,
  type InfraVerdict,
  verdictExits,
  verdictExitsReading,
} from './merge-infra-verdict.mts'
import { MergeInfraFault } from './merge-train-thrown-fail.mts'

const PATCHES = 'refs/kovo/early-start-patches/'
const MAIN = 'main'
const GUARD_TIMEOUT_MS = 60_000
const GUARD_MAX_BUFFER_BYTES = 256 << 20
const IDENT = ['-c', 'user.name=kovo-dispatch', '-c', 'user.email=kovo-dispatch@localhost']
/** Plumbing diffs only: no user diff config reaches a patch id. */
const DIFF = 'git diff-tree -p --no-ext-diff --no-renames --full-index'
const EACH = `set -o pipefail; git rev-list --no-merges "$@" | ${DIFF} --stdin | git patch-id --stable`
const COMBINED = `set -o pipefail; ${DIFF} "$@" | git patch-id --stable`

/** The exits of the CLI that are a verdict on the branch (merge-stream.sh `rc_verdict`). */
export const UNLANDED_UPSTREAM_EXITS = verdictExits({ 0: 'pass', 1: 'fail' })

interface UpstreamPatches {
  readonly branch: string
  readonly sha: string
  /** Where its oldest unlanded commit left main: main can only have taken its patches after that. */
  readonly fork: string
  readonly each: readonly string[]
  readonly combined: string
}
interface PatchRecord {
  /** The early-started branch and its start base. */
  readonly branch: string
  readonly startBase: string
  readonly upstreams: readonly UpstreamPatches[]
}
export interface UnlandedUpstream {
  readonly branch: string
  readonly upstream: string
  readonly sha: string
  /** The branch's own commits holding the upstream's patches; empty = it is only not replayed yet. */
  readonly commits: readonly string[]
  readonly fix: string
}

/** The exact command that resolves an early-started branch's own record. */
export const resolveCommand = (repoRoot: string, branch: string): string =>
  `node scripts/lib/kovo-dispatch-dag-early-resolve.mts --branch ${branch} --repo ${repoRoot}`

/** One child whose exit 0 is its only verdict; anything else throws `MergeInfraFault`. */
function run(repo: string, cmd: string, args: readonly string[]): string {
  const r = spawnSync(cmd, args, {
    cwd: repo,
    encoding: 'utf8',
    env: { ...process.env, GIT_LITERAL_PATHSPECS: '1' },
    timeout: GUARD_TIMEOUT_MS,
    killSignal: 'SIGKILL',
    maxBuffer: GUARD_MAX_BUFFER_BYTES,
  })
  const label = `unlanded-upstream guard: ${cmd} ${args[0]}`
  const v = syncGateVerdict(
    r,
    label,
    verdictExitsReading([0], () => r.stdout),
  )
  const why = (r.stderr ?? '').trim().split('\n')[0]
  if (v.kind === 'inconclusive') throw new MergeInfraFault(v.fault, `${v.detail} ${why}`)
  // `git for-each-ref` skips a broken ref with a warning and exits 0: that ref may be the record.
  if (why && args[0] === 'for-each-ref') throw new MergeInfraFault('no_verdict', `${label}: ${why}`)
  return v.value
}
const git = (repo: string, ...args: string[]) => run(repo, 'git', args).trim()

/** Patch id -> the commits that have it, newest first (`EACH`: every commit of a rev-list; `COMBINED`: one diff). */
function patchIds(repo: string, script: string, ...args: string[]): Map<string, string[]> {
  const ids = new Map<string, string[]>()
  for (const line of run(repo, 'bash', ['-c', script, 'patch-ids', ...args]).split('\n')) {
    const [id, commit] = line.split(' ')
    if (id && commit) ids.set(id, [...(ids.get(id) ?? []), commit])
  }
  return ids
}

/** `read`'s verdict, or the infra fault it threw. */
function guarded<T>(read: () => T): InfraVerdict<T> {
  try {
    return conclusive(read())
  } catch (err) {
    if (err instanceof MergeInfraFault) return inconclusive(err.fault, err.message)
    throw err
  }
}

/** Every live record, and whether `branch`'s own early start is unresolved. A record that does not parse throws. */
function readRecords(repo: string, branch: string) {
  const own = `refs/kovo/early-start/${branch}/base`
  const rows = git(repo, 'for-each-ref', '--format=%(refname) %(contents:subject)', PATCHES, own)
  const records: PatchRecord[] = []
  let unresolved = false
  for (const row of rows.split('\n').filter(Boolean)) {
    const at = row.indexOf(' ')
    const ref = row.slice(0, at)
    if (ref === own) unresolved = true
    else
      try {
        records.push({ ...JSON.parse(row.slice(at + 1)), startBase: ref.slice(PATCHES.length) })
      } catch {
        throw new MergeInfraFault('no_verdict', `unreadable early-start record ${ref}`)
      }
  }
  return { records, unresolved }
}

/** Which of `u`'s patches `target` has: looked up among its commits since `u` forked that touch a file `u` touched. */
function onTarget(repo: string, target: string, u: UpstreamPatches) {
  const range = [`${u.fork}..${u.sha}`, '--no-merges', '--no-renames']
  const files = git(repo, 'log', '--format=', '--name-only', '-z', ...range).split('\0')
  const paths = [...new Set(files.filter(Boolean))]
  const ids = paths.length
    ? patchIds(repo, EACH, '--full-history', target, `^${u.fork}`, '--', ...paths)
    : new Map<string, string[]>()
  const squashed = ids.has(u.combined)
  return {
    has: (id: string) => squashed || ids.has(id),
    all: squashed || u.each.every(id => ids.has(id)),
  }
}

/**
 * Record the patches of the unlanded `upstreams` that `startBase` was built on, and drop the records main has caught up
 * with. A fault leaves no record: the caller must not start the job early.
 */
export function recordUpstreamPatches(
  repo: string,
  at: {
    readonly branch: string
    readonly startBase: string
    readonly upstreams: readonly { readonly branch: string; readonly sha: string }[]
  },
): InfraVerdict<null> {
  return guarded(() => {
    for (const old of readRecords(repo, at.branch).records)
      if (old.upstreams.every(u => onTarget(repo, MAIN, u).all))
        git(repo, 'update-ref', '-d', `${PATCHES}${old.startBase}`)
    const upstreams = at.upstreams.map(({ branch, sha }): UpstreamPatches => {
      const each = [...patchIds(repo, EACH, sha, `^${MAIN}`).keys()]
      const base = git(repo, 'merge-base', MAIN, sha)
      const [combined = ''] = patchIds(repo, COMBINED, base, sha).keys()
      const own = git(repo, 'rev-list', '--topo-order', sha, `^${MAIN}`).split('\n')
      const fork = git(repo, 'merge-base', MAIN, own.at(-1) || sha)
      return { branch, sha, fork, each, combined }
    })
    const message = JSON.stringify({ branch: at.branch, upstreams })
    const tree = `${at.startBase}^{tree}`
    const commit = git(repo, ...IDENT, 'commit-tree', tree, '-p', at.startBase, '-m', message)
    git(repo, 'update-ref', `${PATCHES}${at.startBase}`, commit)
    return null
  })
}

/** The recorded upstreams whose unlanded code `branch` at `tip` would bring to `target`, a commit of `base`. */
export function findUnlandedUpstreams(at: {
  readonly repo: string
  /** The branch landed on: early starts only ever wait for main. */
  readonly base: string
  readonly target: string
  readonly branch: string
  readonly tip: string
}): InfraVerdict<readonly UnlandedUpstream[]> {
  const { repo, base, target, branch, tip } = at
  if (base !== MAIN) return conclusive([])
  return guarded(() => {
    const { records, unresolved } = readRecords(repo, branch)
    if (!records.length) return []
    const added = patchIds(repo, EACH, tip, `^${target}`)
    const found = new Map<string, UnlandedUpstream>()
    for (const r of records)
      for (const u of r.upstreams) {
        const itself = isSameWork(branch, u.branch) || tip === u.sha
        if (itself || found.has(u.sha)) continue
        const held = [...new Set([...u.each, u.combined])].filter(id => added.has(id))
        const waiting = unresolved && r.branch === branch
        if (!held.length && !waiting) continue
        const main = onTarget(repo, target, u)
        const copied = main.all ? [] : held.filter(id => !main.has(id))
        if (!copied.length && (main.all || !waiting)) continue
        const commits = copied.flatMap(id => added.get(id)!)
        const drop = [...commits, r.startBase].map(c => c.slice(0, 7)).join('|')
        const fix = waiting
          ? resolveCommand(repo, branch)
          : `land ${u.branch} first, or drop its commits: ` +
            `GIT_SEQUENCE_EDITOR="sed -i -E '/^pick (${drop})/d'" git rebase -i ${MAIN} ${branch}`
        found.set(u.sha, { branch, upstream: u.branch, sha: u.sha, commits, fix })
      }
    return [...found.values()]
  })
}

/** The one refusal line of an unlanded upstream, with the command that fixes the branch. */
export function formatUnlandedUpstream(r: UnlandedUpstream): string {
  const held = r.commits.length
    ? `commits=${r.commits.map(c => c.slice(0, 12)).join(',')}`
    : 'not replayed onto main since its early start'
  return `UNLANDED_UPSTREAM branch=${r.branch} upstream=${r.upstream}@${r.sha.slice(0, 12)} ${held}; fix: ${r.fix}`
}

function cliMain(argv: string[]): number {
  const text = { type: 'string' } as const
  const options = { repo: text, base: text, target: text, branch: text, tip: text }
  const { repo, base, target, branch, tip } = parseArgs({ args: argv, options }).values
  if (!repo || !base || !target || !branch || !tip) {
    process.stderr.write(
      'usage: unlanded-upstream-guard.mts --repo <dir> --base <b> --target <rev> --branch <b> --tip <rev>\n',
    )
    return 2
  }
  const v = findUnlandedUpstreams({ repo, base, target, branch, tip })
  if (v.kind === 'inconclusive') {
    process.stdout.write(`unlanded-upstream: INCONCLUSIVE (${v.fault}): ${v.detail}\n`)
    return INFRA_FAULT_EXIT
  }
  for (const r of v.value) process.stdout.write(`${formatUnlandedUpstream(r)}\n`)
  return v.value.length ? 1 : 0
}

const argv1 = process.argv[1]
if (argv1 && existsSync(argv1) && realpathSync(argv1) === fileURLToPath(import.meta.url))
  process.exitCode = cliMain(process.argv.slice(2))
