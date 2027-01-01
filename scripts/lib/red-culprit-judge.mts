/**
 * find-red-culprit: which landing broke one test file, from the landings in order and what the file did on them. Pure: no
 * git, no runs. `judge` gives the answer, or asks for the runs it still needs.
 *
 * Passing before a landing and failing since is not enough to blame it: its break may have been repaired while a later
 * one kept the file red, and every run in between looks the same. So a landing is named only when the red head, with just
 * this landing's change taken out, passes (`Landing.without`). The one exception is a landing that brought the test file
 * itself and on which the file fails: without it there is nothing to run.
 */
import { CI_ONLY_RERUNS } from './ci-heal-local-verify.mts'

/**
 * What one run of the file on one commit said. `absent`: the commit has no such file, so it did not pass there. `untold`:
 * the run ended without a pass or a fail (every case skipped). `lost`: it got no node or was killed; a new one may tell.
 */
export type Seen =
  | { readonly kind: 'pass' | 'fail' | 'absent' }
  | { readonly kind: 'untold' | 'lost'; readonly why: string }

/** A commit on main's first-parent line, or on such a line inside a merge. */
export interface Landing {
  readonly sha: string
  /** The commit before it on its line. */
  readonly parent: string
  readonly subject: string
  /** The branch its merge subject says it landed. */
  readonly branch: string | null
  /** The red head with only this landing's change taken out; null when nothing of it is left there. */
  readonly without: () => string | null
  /** What else it merged, when it is more than the landing of one branch: a batch, or main taken into a branch. */
  readonly sides: () => readonly Line[]
}
export interface Line {
  /** The commit before the first landing. */
  readonly base: string
  readonly landings: readonly Landing[]
}

export type Answer =
  | {
      readonly kind: 'named'
      readonly landing: Landing
      /** Several for a batch whose branches could not be told apart; none when no branch is known. */
      readonly branches: readonly string[]
      /** The test file came with this landing, and no earlier name of it is known. */
      readonly isNew: boolean
    }
  /** The runs are all there, and they name nobody. */
  | { readonly kind: 'nobody'; readonly reason: string }
  /** A run it needs was lost: ask again. */
  | { readonly kind: 'open'; readonly reason: string }
/** `shas`: one entry per run still needed. */
export type Ask = { readonly kind: 'ask'; readonly shas: readonly string[] }

export const short = (sha: string): string => sha.slice(0, 12)
const nobody = (reason: string): Answer => ({ kind: 'nobody', reason })

/** Ends the judgement from any depth: a run is missing, lost or says nothing. */
class Halt extends Error {
  readonly step: Answer | Ask
  constructor(step: Answer | Ask) {
    super(step.kind)
    this.step = step
  }
}

/** `seenAt`: every run of the file on a commit so far. */
export function judge(line: Line, seenAt: (sha: string) => readonly Seen[]): Answer | Ask {
  const need = (wanted: readonly (readonly [sha: string | null, runs: number])[]): void => {
    const missing = new Map<string, number>()
    for (const [sha, runs] of wanted)
      if (sha !== null) missing.set(sha, Math.max(missing.get(sha) ?? 0, runs - seenAt(sha).length))
    const shas = [...missing].flatMap(([sha, n]) => Array.from({ length: n }, () => sha))
    if (shas.length > 0) throw new Halt({ kind: 'ask', shas })
  }
  /** What the file does on `sha`, the same in each of at least `runs` runs. */
  const stateOf = (sha: string, runs: number, at = short(sha)): 'pass' | 'fail' | 'absent' => {
    need([[sha, runs]])
    const seen = seenAt(sha)
    const gap = seen.find(s => s.kind === 'lost') ?? seen.find(s => s.kind === 'untold')
    if (gap?.kind === 'lost')
      throw new Halt({ kind: 'open', reason: `no result on ${at}: ${gap.why}` })
    if (gap?.kind === 'untold') throw new Halt(nobody(`cannot be told: on ${at} ${gap.why}`))
    const [{ kind }] = seen as readonly { kind: 'pass' | 'fail' | 'absent' }[]
    if (seen.some(s => s.kind !== kind))
      throw new Halt(nobody(`cannot be told: it both passes and fails on ${at}`))
    return kind
  }
  const stateWithout = (l: Landing, runs: number) => {
    const sha = l.without()
    return sha && stateOf(sha, runs, `the red head without ${short(l.sha)}`)
  }

  function search({ base, landings }: Line): Answer {
    const points = [base, ...landings.map(l => l.sha)]
    need(points.map(p => [p, 1]))
    const head = stateOf(points.at(-1)!, 1)
    if (head !== 'fail')
      return nobody(
        `it ${head === 'pass' ? 'passes' : 'does not exist'} on ${short(points.at(-1)!)}`,
      )
    let first = landings.length
    while (first > 0 && stateOf(points[first - 1]!, 1) === 'fail') first -= 1
    if (first === 0)
      return nobody(`it fails on ${short(base)} already, before the first of these landings`)

    const [at, ...later] = landings.slice(first - 1) as [Landing, ...Landing[]]
    need([at.parent, at.sha, at.without()].map(sha => [sha, CI_ONLY_RERUNS]))
    const isNew = stateOf(at.parent, CI_ONLY_RERUNS) === 'absent'
    stateOf(at.sha, CI_ONLY_RERUNS) // one failing run may be a flake
    const left = stateWithout(at, CI_ONLY_RERUNS)
    if (left === 'pass') return within(at, isNew)

    // Its break is over, or not the only one: look for the later landing without which the red head passes.
    need(later.map(l => [l.without(), 1]))
    const open = later.findLast(l => stateWithout(l, 1) === 'pass')
    if (open && stateWithout(open, CI_ONLY_RERUNS) === 'pass') return within(open, false)
    if (isNew && left === 'absent') return within(at, true)
    return nobody(
      `cannot be told: it fails from ${short(at.sha)} on, but taking out that landing, or any one after it, ` +
        'does not make the red head pass',
    )
  }

  /** `l`, or the landing inside it that brought the failure. A merge is to blame only when nothing it merged fails. */
  function within(l: Landing, isNew: boolean): Answer {
    const sides = l.sides()
    const tipOf = (side: Line) => side.landings.at(-1)!.sha
    need(sides.map(s => [tipOf(s), 1]))
    const inside = sides.filter(s => stateOf(tipOf(s), 1) === 'fail').map(search)
    const found = inside.find(a => a.kind === 'named')
    if (found) return found
    // A batch landed as one: when none of its branches explains the failure alone, all of them are named.
    const noneFails = inside.length === 0 && (sides.length === 0 || stateOf(l.parent, 1) !== 'fail')
    if (noneFails || l.branch !== null)
      return { kind: 'named', landing: l, branches: branchesOf(l), isNew }
    const why =
      inside.map(a => ('reason' in a ? a.reason : '')).join('; ') ||
      'only what was there before it fails'
    return nobody(
      `cannot be told: it came in with the merge ${short(l.sha)}, and inside it: ${why}`,
    )
  }

  try {
    return search(line)
  } catch (err) {
    if (err instanceof Halt) return err.step
    throw err
  }
}

/** Its own branch and, for a batch, the ones inside it. A merge that only took main into a branch has none. */
const branchesOf = (l: Landing): string[] =>
  l.branch === null
    ? []
    : [...new Set([l.branch, ...l.sides().flatMap(s => s.landings.flatMap(branchesOf))])]

export interface Commit {
  readonly sha: string
  readonly parents: readonly string[]
  readonly subject: string
}

const LANDED_RE = /^Merge (?:(\S+) \(merge batch\)$|(?:remote-tracking )?branch '([^']+)')/
const MAIN_RE = /^(?:\S+\/)?main$/
function landedBranch(subject: string): string | null {
  const m = LANDED_RE.exec(subject)
  const name = m?.[1] ?? m?.[2] ?? null
  return name === null || MAIN_RE.test(name) ? null : name
}

/**
 * The landings up to `head`. `commits`: everything in `<last green>..<head>`. A merge is the landing of one branch when its
 * subject names a branch other than main and that branch merged nothing main did not have already; any other one keeps the
 * lines it merged, to be looked into.
 */
export function lineOf(
  commits: ReadonlyMap<string, Commit>,
  head: string,
  without: (sha: string, parent: string) => string | null,
): Line {
  const reach = (from: string): ReadonlySet<string> => {
    const seen = new Set<string>()
    for (const todo = [from]; todo.length > 0;) {
      const c = commits.get(todo.pop()!)
      if (!c || seen.has(c.sha)) continue
      seen.add(c.sha)
      todo.push(...c.parents)
    }
    return seen
  }
  const lineTo = (tip: string, known: ReadonlySet<string>): Line => {
    const own: Commit[] = []
    for (let c = commits.get(tip); c && !known.has(c.sha); c = commits.get(c.parents[0]!))
      own.push(c)
    own.reverse()
    return { base: own[0]!.parents[0]!, landings: own.map(landing) }
  }
  function landing({ sha, parents, subject }: Commit): Landing {
    const [parent, ...merged] = parents as [string, ...string[]]
    const branch = landedBranch(subject)
    const sides = once(() => {
      if (merged.length === 0) return []
      const known = reach(parent)
      const isNews = (p: string) => commits.has(p) && !known.has(p)
      const lines = merged.filter(isNews).map(p => lineTo(p, known))
      const oneBranch = lines.every(l =>
        l.landings.every(c => !commits.get(c.sha)!.parents.slice(1).some(isNews)),
      )
      return branch !== null && merged.length === 1 && oneBranch ? [] : lines
    })
    return { sha, parent, subject, branch, without: once(() => without(sha, parent)), sides }
  }
  return lineTo(head, new Set())
}

function once<T>(make: () => T): () => T {
  let made: { readonly value: T } | null = null
  return () => (made ??= { value: make() }).value
}
