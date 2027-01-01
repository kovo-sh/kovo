/**
 * Which landed commits no row of the post-merge review ledger holds. The ledger says how the reviews it knows ended; a
 * landing that never started one (a merge batch killed after its push, a landing path without a review) is not in it, so
 * git has to say what landed.
 *
 * - A commit has a review when it is in `base..head` of a `review_started`, `review_done`, `review_skipped` or
 *   `review_error` row. How that review ended is the rest of the release check's business. A row that names a commit git
 *   does not know holds nothing.
 * - A commit landed when `main` (the local one or origin's) has it in its history, whole ancestry and not only the
 *   first-parent line: a fast-forward puts a branch's own commits on that line, a merge keeps them off it.
 * - It counts from where the oldest reviewed range on main's first-parent line starts. Without such a range, none counts.
 * - It belongs to one landing: the oldest commit of main's first-parent line that has it. That landing's review is
 *   `<landing>^1..<landing>`, so one gap never pulls in the work that landed since.
 *
 * The ledger has thousands of ranges, so the graph is read once (`readGraph`) and every range is walked in memory. A graph
 * that cannot be read whole throws `GateGitReadError`; for the release check (`releaseCoverage`) it is `unreadable` and blocks.
 */
import { spawnSync } from 'node:child_process'
import { gateGitCommits, gateGitRead, GateGitReadError } from './gate-git.mts'
import type { LedgerRecord } from './post-merge-review-ledger.mts'

/** Commits by index, every child before its parents (`rev-list --topo-order`). */
export interface CommitGraph {
  readonly shas: readonly string[]
  readonly parents: ReadonlyArray<readonly number[]>
  /** The index of a sha as git or the ledger spells it; undefined when it is no commit of the graph. */
  readonly indexOf: (sha: string) => number | undefined
}

export interface ReviewedRange {
  readonly base: string
  readonly head: string
}

/** A landing with commits that no review row holds; `base` is its first parent. */
export interface UnreviewedLanding {
  readonly landing: string
  readonly base: string
  /** Its second parent when it is a merge, else itself. */
  readonly tip: string
  /** The commits without a row, newest first. */
  readonly commits: readonly string[]
}

const SHA_RE = /^[0-9a-f]{7,64}$/

/** The range of every ledger row that says a review was started, ended or skipped. */
export function reviewedRanges(records: readonly LedgerRecord[]): ReviewedRange[] {
  const ranges = new Map<string, ReviewedRange>()
  for (const r of records) {
    if (
      r.kind !== 'review_started' &&
      r.kind !== 'review_done' &&
      r.kind !== 'review_skipped' &&
      r.kind !== 'review_error'
    )
      continue
    const { base, head } = r
    if (SHA_RE.test(String(base)) && SHA_RE.test(String(head)))
      ranges.set(`${base}..${head}`, { base, head })
  }
  return [...ranges.values()]
}

/** The graph of `tips` and of every commit the ranges name, in one read. */
export function readGraph(
  root: string,
  tips: readonly string[],
  ranges: readonly ReviewedRange[],
): CommitGraph {
  const shallow = ['rev-parse', '--is-shallow-repository']
  if (gateGitRead(root, shallow).trim() !== 'false')
    throw new GateGitReadError(shallow, 'a shallow clone does not hold the whole history')
  const named = gateGitCommits(
    root,
    ranges.flatMap(r => [r.base, r.head]),
  )
  const args = ['rev-list', '--topo-order', '--parents', '--stdin']
  // The whole history is in this one read, so it has no size limit: it grows with every landing.
  const read = spawnSync('git', args, {
    ...{ cwd: root, encoding: 'utf8', maxBuffer: Infinity },
    input: [...new Set([...tips, ...named.values()]), ''].join('\n'),
  })
  if (read.status !== 0)
    throw new GateGitReadError(args, read.error?.message ?? (read.stderr.trim() || 'failed'))
  const rows = read.stdout.split('\n').filter(Boolean)
  const shas = rows.map(row => row.split(' ', 1)[0]!)
  const at = new Map(shas.map((sha, i) => [sha, i]))
  const parents = rows.map(row =>
    row
      .split(' ')
      .slice(1)
      .map(sha => {
        const i = at.get(sha)
        if (i === undefined) throw new GateGitReadError(args, `parent ${sha} is not listed`)
        return i
      }),
  )
  return { shas, parents, indexOf: sha => at.get(named.get(sha) ?? sha) }
}

/** `from` and its whole history, as one flag per commit. */
function historyOf({ shas, parents }: CommitGraph, from: readonly number[]): Uint8Array {
  const has = new Uint8Array(shas.length)
  for (const i of from) has[i] = 1
  for (let i = 0; i < has.length; i += 1) if (has[i]) for (const p of parents[i]!) has[p] = 1
  return has
}

interface KnownRange {
  readonly base: number
  readonly head: number
}

const knownRanges = (graph: CommitGraph, ranges: readonly ReviewedRange[]): KnownRange[] =>
  ranges.flatMap(r => {
    const [base, head] = [graph.indexOf(r.base), graph.indexOf(r.head)]
    return base === undefined || head === undefined ? [] : [{ base, head }]
  })

/**
 * The commits at least one `base..head` holds, as one flag per commit. Children come before their parents, so a commit's
 * side is final when its turn comes, and a range is done once no commit of its own is left to visit.
 */
function heldBy({ shas, parents }: CommitGraph, ranges: readonly KnownRange[]): Uint8Array {
  const held = new Uint8Array(shas.length)
  const [IN_RANGE, IN_BASE] = [1, 2]
  const side = new Uint8Array(shas.length)
  for (const { base, head } of ranges) {
    if (base === head) continue
    const touched = [head, base]
    side[head] = IN_RANGE
    side[base] = IN_BASE
    let left = 1
    for (let i = Math.min(base, head); left > 0; i += 1) {
      const s = side[i]
      if (!s) continue
      if (s === IN_RANGE) {
        held[i] = 1
        left -= 1
      }
      for (const p of parents[i]!) {
        const was = side[p]
        if (was === s || was === IN_BASE) continue
        if (was === IN_RANGE) left -= 1
        else touched.push(p)
        if (s === IN_RANGE) left += 1
        side[p] = s
      }
    }
    for (const i of touched) side[i] = 0
  }
  return held
}

/** For one `main`: the landings that brought commits of `release` which no range holds, oldest first. */
function unreviewedOn(
  graph: CommitGraph,
  main: number,
  release: Uint8Array,
  ranges: readonly KnownRange[],
  held: Uint8Array,
): UnreviewedLanding[] {
  const { shas, parents } = graph
  const line: number[] = []
  for (let i: number | undefined = main; i !== undefined; i = parents[i]![0]) line.push(i)
  const bases = new Set(ranges.map(r => r.base))
  const start = line.findLastIndex(i => bases.has(i))
  if (start < 0) return []
  const placed = historyOf(graph, [line[start]!])
  return line
    .slice(0, start)
    .reverse()
    .flatMap(landing => {
      const open: number[] = []
      const next = [landing]
      placed[landing] = 1
      for (let i = next.pop(); i !== undefined; i = next.pop()) {
        if (release[i] && !held[i]) open.push(i)
        for (const p of parents[i]!)
          if (!placed[p]) {
            placed[p] = 1
            next.push(p)
          }
      }
      if (open.length === 0) return []
      const [base, tip] = parents[landing]!
      const commits = open.sort((a, b) => a - b).map(i => shas[i]!)
      return [{ landing: shas[landing]!, base: shas[base!]!, tip: shas[tip ?? landing]!, commits }]
    })
}

export interface Coverage {
  /** Landings with commits of the asked history that no review row holds, oldest first. */
  readonly unreviewed: readonly UnreviewedLanding[]
  /** The commits of the asked history that no `main` has: a release branch's own. */
  readonly notLanded: readonly string[]
}

/** What the ledger's `ranges` leave without a review in the history of `tips` (a release commit, or `main`). Pure. */
export function coverageOf(
  graph: CommitGraph,
  ranges: readonly ReviewedRange[],
  tips: readonly string[],
  mains: readonly string[],
): Coverage {
  const at = (sha: string): number => {
    const i = graph.indexOf(sha)
    if (i === undefined) throw new Error(`commit ${sha} is not in the graph`)
    return i
  }
  const release = historyOf(graph, tips.map(at))
  const landed = historyOf(graph, mains.map(at))
  const known = knownRanges(graph, ranges)
  const held = heldBy(graph, known)
  const unreviewed = new Map<string, UnreviewedLanding>()
  for (const main of new Set(mains))
    for (const u of unreviewedOn(graph, at(main), release, known, held))
      unreviewed.set(u.landing, u)
  return {
    unreviewed: [...unreviewed.values()],
    notLanded: graph.shas.filter((_, i) => release[i] && !landed[i]),
  }
}

/** Where `base` stands here and on origin: a pushed landing can lead the local branch. Throws when neither exists. */
export function landedTips(root: string, base: string): string[] {
  const refs = [`refs/heads/${base}`, `refs/remotes/origin/${base}`]
  const args = ['for-each-ref', '--format=%(objectname)', ...refs]
  const tips = [...new Set(gateGitRead(root, args).split('\n').filter(Boolean))]
  if (tips.length === 0)
    throw new GateGitReadError(args, `no ${base} here, so nothing says which commits landed`)
  return tips
}

/** The coverage of the history of `tips` by the ledger's `records`, read from `root`. */
export function readCoverage(
  root: string,
  tips: readonly string[],
  mains: readonly string[],
  records: readonly LedgerRecord[],
): Coverage {
  const ranges = reviewedRanges(records)
  return coverageOf(readGraph(root, [...tips, ...mains], ranges), ranges, tips, mains)
}

/** What the release check knows of a release: its coverage, or why git could not say. */
export type ReleaseCoverage =
  | ({ readonly kind: 'read' } & Coverage)
  | { readonly kind: 'unreadable'; readonly reason: string }

export function releaseCoverage(
  root: string,
  commit: string,
  records: readonly LedgerRecord[],
): ReleaseCoverage {
  try {
    return { kind: 'read', ...readCoverage(root, [commit], landedTips(root, 'main'), records) }
  } catch (err) {
    if (!(err instanceof GateGitReadError)) throw err
    return { kind: 'unreadable', reason: err.message }
  }
}

/** Whether `c` holds the release; without --commit (undefined) nothing is asked. */
export const coverageBlocks = (c: ReleaseCoverage | undefined): boolean =>
  c !== undefined && (c.kind === 'unreadable' || c.unreviewed.length > 0)

/** What the release check prints: one line per unreviewed landing, one for all commits that never were on main. */
export function coverageLines(
  c: ReleaseCoverage,
  o: { readonly root: string; readonly stateDir: string },
): string[] {
  if (c.kind === 'unreadable')
    return [`UNREVIEWED unknown: git cannot say which commits landed (fails closed): ${c.reason}`]
  const { unreviewed, notLanded } = c
  const queue = `${o.stateDir}/review-queue.json`
  return [
    ...unreviewed.map(
      u =>
        `UNREVIEWED ${u.commits.join(' ')}: no review row holds it (landed by ${u.landing}). The next merge batch or ` +
        'merge consumer start reviews it; by hand: node scripts/lib/post-merge-review.mts run ' +
        `--repo ${o.root} --base ${u.base} --head ${u.landing} --state-dir ${o.stateDir} ` +
        `--queue-file ${queue} --branch landing-${u.landing.slice(0, 12)}=${u.tip}`,
    ),
    ...(notLanded.length > 0
      ? [
          `NOT_LANDED ${notLanded.length} commit(s) never on main, not judged: ${notLanded.join(' ')}`,
        ]
      : []),
  ]
}
