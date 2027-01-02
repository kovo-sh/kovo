/**
 * Superseded-content revert guard (incident 2026-12-13, 3ea7c44462): a branch whose commit rewrote files outside its
 * task back to OLDER main content passed every gate (the deleted tests went with the code) and undid two landings.
 *
 * For every path the branch changes vs its merge-base with the target, the branch's blob B (a deleted path is the
 * absent blob) is a STALE_REVERT when the target's current blob differs from B and a first-parent landing L inside
 * the recent window moved that path AWAY from B (B was its pre-L content; for a deletion: L added the path). The
 * newest such landing is reported. Git plumbing only (`diff --raw`, first-parent `log --raw`, ancestry): blob ids,
 * never text.
 *
 * The one exception is explicit: a commit in `merge-base..tip` carrying `Revert-of: <sha>` (or git revert's own
 * `This reverts commit <sha>` line) where <sha> is L itself or a commit L brought into the target, or
 * `Revert-of: <a>..<b>` (the merge train's red-revert of a whole landing range) with L in `a..b`.
 *
 * Renames are not deletions: a deleted path whose content git's rename detection (`-M`, default similarity, merge-base
 * vs tip) finds under a path the same branch adds is no STALE_REVERT (the added path is checked like any other).
 *
 * A branch built on a branch that landed since, and with main merged in, has several merge bases. Against the one git
 * lists first, everything the merge of main brought in reads as the branch's own change. So with several bases a path
 * changed vs any of them counts only when merging the branch would change it on the target or conflicts (`merge-tree`).
 *
 * Shrink-only ratchet baselines (SHRINK_ONLY_BASELINES) are exempt when the branch's JSON is a shrink of the
 * target's CURRENT JSON (`isJsonShrinkOf`): removing a temporary entry may restore an older blob byte-for-byte without
 * restoring anything the target removed. Re-adding any entry the target dropped still flags (fail closed).
 *
 * Callers: the pre-enqueue check (scripts/lib/pre-enqueue-check.mts), merge-batch's preflight before landing
 * (scripts/merge-batch.mjs), and the worker self-check (scripts/worker-self-check.sh) through the CLI below:
 *   node scripts/lib/stale-revert-guard.mts --repo <checkout> --target <ref> [--tip <ref>]   (tip default HEAD)
 * exit 0 = none, 1 = STALE_REVERT rows + remediation printed, INFRA_FAULT_EXIT = inconclusive, 2 = usage. A git fault is `inconclusive` (merge-infra-verdict.mts): never landed, never blamed.
 */
import { spawnSync } from 'node:child_process'
import { existsSync, realpathSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { syncGateVerdict } from './merge-infra-spawn-sync.mts'
import {
  conclusive,
  INFRA_FAULT_EXIT,
  type InfraVerdict,
  verdictExitsReading,
} from './merge-infra-verdict.mts'

/** Recent first-parent landings of the target whose content a branch may not silently restore. */
const STALE_REVERT_WINDOW_COMMITS = 200 // kovo-cap: physical:STALE_REVERT_WINDOW_COMMITS
/** Wall clock of one git plumbing read (each is a local object-store walk; a hung git is an infra fault). */
const STALE_REVERT_GIT_TIMEOUT_MS = 60_000
/** stdout ceiling of one git read (a mass-reformat landing's raw diff stays far below it). */
const STALE_REVERT_GIT_MAX_BUFFER_BYTES = 256 << 20
const REVERT_OF_RE = /^Revert-of:[ \t]*([0-9a-f]{7,40})(?:\.\.([0-9a-f]{7,40}))?[ \t]*$/gim
const GIT_REVERT_RE = /\bThis reverts commit ([0-9a-f]{7,40})\b/g

export interface StaleRevert {
  path: string
  /** `deletion`: the branch removes the path (no rename); `restore`: the branch's blob is an older superseded one. */
  kind: 'deletion' | 'restore'
  /** First parent of the superseding landing: the commit whose content the branch reintroduces ('' = none). */
  reintroduces: string
  /** The first-parent landing that moved the path away from the branch's blob. */
  supersededBy: string
}

type Verdict<T> = InfraVerdict<T>
/** One git read: only an exit in `codes` (git's documented verdict exits for the command) reaches `parse`. */
type Git = <T>(
  args: string[],
  codes: readonly number[],
  parse: (code: number, stdout: string) => T | null,
) => Verdict<T>

function gitIn(repo: string): Git {
  return (args, codes, parse) => {
    const r = spawnSync('git', ['-C', repo, ...args], {
      encoding: 'utf8',
      timeout: STALE_REVERT_GIT_TIMEOUT_MS,
      killSignal: 'SIGKILL',
      maxBuffer: STALE_REVERT_GIT_MAX_BUFFER_BYTES,
    })
    return syncGateVerdict(
      r,
      `stale-revert guard: git ${args[0]}`,
      verdictExitsReading(codes, code => parse(code, r.stdout ?? '')),
    )
  }
}

const text = (_code: number, out: string) => out

/** Shrink-only ratchet baseline JSON files (entries may only be removed; numeric budgets may only fall). */
const SHRINK_ONLY_BASELINES: ReadonlySet<string> = new Set([
  'scripts/unwired-baseline.json',
  'scripts/prose-coaching-baseline.json',
  'scripts/evidence-binding-baseline.json',
])

/**
 * `branch` only removes entries of `target`: every object key it keeps maps to a shrink of target's value, every array
 * element it keeps occurs (structurally equal) in target's array, numbers never grow, other scalars are equal.
 */
function isJsonShrinkOf(branch: unknown, target: unknown): boolean {
  if (typeof branch === 'number' && typeof target === 'number') return branch <= target
  if (Array.isArray(branch)) {
    if (!Array.isArray(target)) return false
    const pool = target.map(t => JSON.stringify(t))
    for (const b of branch) {
      const i = pool.indexOf(JSON.stringify(b))
      if (i < 0) return false
      pool.splice(i, 1)
    }
    return true
  }
  if (branch !== null && typeof branch === 'object') {
    if (target === null || typeof target !== 'object' || Array.isArray(target)) return false
    const t = target as Record<string, unknown>
    return Object.entries(branch).every(([k, v]) => Object.hasOwn(t, k) && isJsonShrinkOf(v, t[k]))
  }
  return branch === target
}

/** `-z --raw` records (`:<modes> <old> <new> <status>`, path) -> path -> [old blob, new blob]. */
function rawEntries(tokens: readonly string[]): Map<string, [string, string]> {
  const out = new Map<string, [string, string]>()
  for (let i = 0; i + 1 < tokens.length; i += 2) {
    const meta = tokens[i]!.trim().split(' ')
    if (!meta[0]?.startsWith(':') || meta.length < 5)
      throw new Error(`stale-revert guard: malformed raw diff record ${tokens[i]}`)
    out.set(tokens[i + 1]!, [meta[2]!, meta[3]!])
  }
  return out
}

interface Landing {
  sha: string
  parent: string
  changes: Map<string, [string, string]>
}

/** The target's last STALE_REVERT_WINDOW_COMMITS first-parent commits, newest first, each with its own raw diff. */
function windowLandings(git: Git, target: string): Verdict<Landing[]> {
  const args = [
    'log',
    '--first-parent',
    '--diff-merges=first-parent',
    '--raw',
    '--no-renames',
    '--no-abbrev',
  ]
  const fmt = [
    ...args,
    '-z',
    '--format=%x01%H %P',
    `--max-count=${STALE_REVERT_WINDOW_COMMITS}`,
    target,
  ]
  const out = git(fmt, [0], text)
  if (out.kind === 'inconclusive') return out
  const landings = out.value
    .split('\x01')
    .filter(Boolean)
    .map(chunk => {
      const [head = '', ...rest] = chunk.split('\0')
      const [sha = '', parent = ''] = head.trim().split(' ')
      return { sha, parent, changes: rawEntries(rest.filter(t => t.trim())) }
    })
  return conclusive(landings)
}

/** `--is-ancestor`: exit 0 yes, 1 no; anything else is a fault. */
function isAncestor(git: Git, a: string, b: string): Verdict<boolean> {
  return git(['merge-base', '--is-ancestor', a, b], [0, 1], code => code === 0)
}

/** An explicit revert: one commit (`Revert-of: <sha>`, `This reverts commit <sha>`) or a range (`Revert-of: <a>..<b>`). */
interface Reverted {
  from: string | null
  to: string
}

/** One revert as a commit message names it: a commit (`from` null) or a landing range `from..to`; shas may be short. */
export interface NamedRevert {
  readonly from: string | null
  readonly to: string
}

/** The reverts commit-message text names, each spelling once. The release scope check reads messages through this too. */
export function namedReverts(messages: string): NamedRevert[] {
  const named = new Map<string, NamedRevert>()
  for (const m of messages.matchAll(REVERT_OF_RE))
    named.set(m[0], m[2] ? { from: m[1]!, to: m[2] } : { from: null, to: m[1]! })
  for (const m of messages.matchAll(GIT_REVERT_RE)) named.set(m[0], { from: null, to: m[1]! })
  return [...named.values()]
}

/** Reverts named in `base..tip` commit messages, resolved (a name that resolves to no commit exempts nothing). */
function revertedCommits(git: Git, base: string, tip: string): Verdict<Reverted[]> {
  const log = git(['log', '-z', '--format=%B', `${base}..${tip}`], [0], text)
  if (log.kind === 'inconclusive') return log
  const resolve = (name: string) =>
    git(['rev-parse', '--verify', '--quiet', `${name}^{commit}`], [0, 1], (code, out) =>
      code === 0 ? out.trim() : '',
    )
  const out: Reverted[] = []
  for (const { from: fromName, to: toName } of namedReverts(log.value)) {
    const to = resolve(toName)
    if (to.kind === 'inconclusive') return to
    const from = fromName === null ? conclusive('') : resolve(fromName)
    if (from.kind === 'inconclusive') return from
    if (to.value && (fromName === null || from.value))
      out.push({ from: from.value || null, to: to.value })
  }
  return conclusive(out)
}

/** `x` is in the range `from..to` (`from` null: everything reachable from `to`). */
function inRange(git: Git, x: string, from: string | null, to: string): Verdict<boolean> {
  const upTo = isAncestor(git, x, to)
  if (upTo.kind === 'inconclusive' || !upTo.value || from === null) return upTo
  const before = isAncestor(git, x, from)
  return before.kind === 'inconclusive' ? before : conclusive(!before.value)
}

/** A named commit the landing brought in (`parent..landing`), or a named range containing the landing. */
function revertCovers(
  git: Git,
  reverted: readonly Reverted[],
  l: Pick<Landing, 'sha' | 'parent'>,
): Verdict<boolean> {
  for (const r of reverted) {
    const covered =
      r.from === null
        ? inRange(git, r.to, l.parent || null, l.sha)
        : inRange(git, l.sha, r.from, r.to)
    if (covered.kind === 'inconclusive' || covered.value) return covered
  }
  return conclusive(false)
}

const ABSENT_BLOB = /^0+$/

/** Source paths of the renames git detects in `base..tip` (`-M`, default similarity): `R<score>\0<old>\0<new>`. */
function renamedFrom(git: Git, base: string, tip: string): Verdict<ReadonlySet<string>> {
  const args = ['diff', '--name-status', '-z', '-M', '--diff-filter=R', base, tip]
  return git(args, [0], (_code, out) => {
    const tokens = out.split('\0').filter(Boolean)
    const from = new Set<string>()
    for (let i = 0; i < tokens.length; i += 3) {
      if (!tokens[i]!.startsWith('R') || tokens[i + 2] === undefined)
        throw new Error(`stale-revert guard: malformed rename record ${tokens[i]}`)
      from.add(tokens[i + 1]!)
    }
    return from
  })
}

/**
 * The paths merging `tip` into `target` changes on `target`, plus every conflicted path: a modify/delete conflict
 * leaves the target's version in the merged tree, so the tree alone would hide the branch's deletion.
 */
function pathsMergeChanges(git: Git, target: string, tip: string): Verdict<ReadonlySet<string>> {
  const merge = git(
    ['merge-tree', '--write-tree', '--name-only', '--no-messages', '-z', target, tip],
    [0, 1],
    (_code, out) => {
      const [tree = '', ...conflicted] = out.split('\0').filter(Boolean)
      return /^[0-9a-f]{40,64}$/.test(tree) ? { tree, conflicted } : null
    },
  )
  if (merge.kind === 'inconclusive') return merge
  const args = ['diff', '--name-only', '-z', '--no-renames', target, merge.value.tree]
  return git(
    args,
    [0],
    (_code, out) => new Set([...merge.value.conflicted, ...out.split('\0').filter(Boolean)]),
  )
}

/** The branch's baseline blob is a JSON shrink of the target's current blob (absent/unparseable: not a shrink). */
function baselineShrinks(git: Git, blob: string, current: string): Verdict<boolean> {
  if (ABSENT_BLOB.test(blob) || ABSENT_BLOB.test(current)) return conclusive(false)
  const read = (sha: string) => git(['cat-file', 'blob', sha], [0], text)
  const b = read(blob)
  if (b.kind === 'inconclusive') return b
  const t = read(current)
  if (t.kind === 'inconclusive') return t
  try {
    return conclusive(isJsonShrinkOf(JSON.parse(b.value), JSON.parse(t.value)))
  } catch (err) {
    if (err instanceof SyntaxError) return conclusive(false)
    throw err
  }
}

interface Candidate {
  readonly path: string
  readonly landing: Landing
  readonly kind: StaleRevert['kind']
}

/** Paths `base..tip` leaves on a blob one of `landings` moved the target away from. */
function restoresSince(
  git: Git,
  base: string,
  input: { readonly target: string; readonly tip: string },
  landings: readonly Landing[],
): Verdict<Candidate[]> {
  const diff = (to: string) =>
    git(['diff', '--raw', '-z', '--no-renames', '--no-abbrev', base, to], [0], (_code, out) =>
      rawEntries(out.split('\0').filter(t => t.trim())),
    )
  const branch = diff(input.tip)
  if (branch.kind === 'inconclusive') return branch
  if (branch.value.size === 0) return conclusive([])
  const targetSide = diff(input.target)
  if (targetSide.kind === 'inconclusive') return targetSide
  let renamed: Verdict<ReadonlySet<string>> | null = null // computed on the first deletion candidate only
  const candidates: Candidate[] = []
  for (const [path, [baseBlob, blob]] of branch.value) {
    const current = targetSide.value.get(path)?.[1] ?? baseBlob
    if (blob === current) continue
    // A root commit (no parent) has no landing to revert: its diff is against the empty tree, so deleting a path it
    // created is an ordinary deletion, not a restore of superseded content (orphan-root history rewrite).
    const landing = landings.find(l => l.parent !== '' && l.changes.get(path)?.[0] === blob)
    if (!landing) continue
    const deleted = ABSENT_BLOB.test(blob)
    if (deleted) {
      renamed ??= renamedFrom(git, base, input.tip)
      if (renamed.kind === 'inconclusive') return renamed
      if (renamed.value.has(path)) continue
    }
    if (SHRINK_ONLY_BASELINES.has(path)) {
      const shrink = baselineShrinks(git, blob, current)
      if (shrink.kind === 'inconclusive') return shrink
      if (shrink.value) continue
    }
    candidates.push({ path, landing, kind: deleted ? 'deletion' : 'restore' })
  }
  return conclusive(candidates)
}

/**
 * STALE_REVERT findings of `tip` against `target` (both commit-ish in `repo`), in path order. Empty when the branch
 * restores no superseded content, or every restore is covered by an explicit revert.
 */
export function findStaleReverts(input: {
  repo: string
  target: string
  tip: string
}): Verdict<StaleRevert[]> {
  const git = gitIn(input.repo)
  const bases = git(['merge-base', '--all', input.target, input.tip], [0], (_code, out) =>
    out.split('\n').filter(Boolean),
  )
  if (bases.kind === 'inconclusive') return bases
  const [firstBase, ...moreBases] = bases.value
  if (firstBase === undefined) throw new Error('stale-revert guard: merge-base named no commit')
  const landings = windowLandings(git, input.target)
  if (landings.kind === 'inconclusive') return landings
  const byPath = new Map<string, Candidate>()
  for (const base of [firstBase, ...moreBases]) {
    const found = restoresSince(git, base, input, landings.value)
    if (found.kind === 'inconclusive') return found
    for (const c of found.value) byPath.set(c.path, c)
  }
  let candidates = [...byPath.values()]
  if (!candidates.length) return conclusive([])
  if (moreBases.length) {
    const merged = pathsMergeChanges(git, input.target, input.tip)
    if (merged.kind === 'inconclusive') return merged
    candidates = candidates.filter(c => merged.value.has(c.path))
    if (!candidates.length) return conclusive([])
  }
  const reverted = revertedCommits(git, firstBase, input.tip)
  if (reverted.kind === 'inconclusive') return reverted
  const found: StaleRevert[] = []
  for (const { path, landing, kind } of candidates.sort((a, b) => (a.path < b.path ? -1 : 1))) {
    const covered = revertCovers(git, reverted.value, landing)
    if (covered.kind === 'inconclusive') return covered
    if (!covered.value)
      found.push({ path, kind, reintroduces: landing.parent, supersededBy: landing.sha })
  }
  return conclusive(found)
}

/** `STALE_REVERT <path> (reintroduces <old> content, superseded by <landing>)` + the exact trailer that exempts it. */
export function formatStaleRevert(r: StaleRevert): string {
  const old = r.reintroduces ? r.reintroduces.slice(0, 12) : '(pre-history)'
  const landing = r.supersededBy.slice(0, 12)
  const why = `reintroduces ${old} content, superseded by ${landing}`
  return `STALE_REVERT ${r.path} (${why}); if intended, add \`Revert-of: ${landing}\` to a branch commit`
}

/**
 * Whether a commit in `landing..target` explicitly reverts the first-parent landing `landing` (first parent `parent`,
 * '' = root): the same `Revert-of:` / `This reverts commit` exemption `findStaleReverts` honours. Callers: force-land's
 * reconcile of a failed ticket whose head is already on main (merge-train-force-land.mts).
 */
export function landingRevertedOn(input: {
  repo: string
  landing: string
  parent: string
  target: string
}): Verdict<boolean> {
  const git = gitIn(input.repo)
  const reverted = revertedCommits(git, input.landing, input.target)
  if (reverted.kind === 'inconclusive') return reverted
  return revertCovers(git, reverted.value, { sha: input.landing, parent: input.parent })
}

/** The self-check CLI (header): the pre-enqueue guard's own verdict over `target...tip`, with the exact remediation. */
function cliMain(argv: readonly string[]): number {
  const arg = (flag: string) => {
    const at = argv.indexOf(flag)
    return at >= 0 ? argv[at + 1] : undefined
  }
  const repo = arg('--repo')
  const target = arg('--target')
  const tip = arg('--tip') ?? 'HEAD'
  if (!repo || !target) {
    process.stderr.write(
      'usage: stale-revert-guard.mts --repo <checkout> --target <ref> [--tip <ref>]\n',
    )
    return 2
  }
  const v = findStaleReverts({ repo, target, tip })
  if (v.kind === 'inconclusive') {
    process.stdout.write(`stale-revert: INCONCLUSIVE (${v.fault}): ${v.detail}\n`)
    return INFRA_FAULT_EXIT
  }
  if (!v.value.length) {
    process.stdout.write(`stale-revert: PASS (no superseded content restored vs ${target})\n`)
    return 0
  }
  for (const r of v.value) process.stdout.write(`${formatStaleRevert(r)}\n`)
  process.stdout.write(
    `stale-revert: FAILED: ${v.value.length} path(s) restore content a recent ${target} landing superseded; ` +
      `if unintended, restore each and amend: ${v.value.map(r => `git checkout ${target} -- ${r.path}`).join('; ')}\n`,
  )
  return 1
}

const argv1 = process.argv[1]
if (argv1 && existsSync(argv1) && realpathSync(argv1) === fileURLToPath(import.meta.url))
  process.exitCode = cliMain(process.argv.slice(2))
