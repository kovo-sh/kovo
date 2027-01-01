/**
 * find-red-culprit: which landing broke one test file, from the landings in order and what the file did on them. Pure: no
 * git, no runs. `judge` gives the answer, or asks for the runs it still needs.
 *
 * Passing before a landing and failing since is not enough to blame it: its break may have been repaired while a later
 * one kept the file red, and every run in between looks the same. So a landing is named only when the red head, with just
 * this landing's change taken out, passes (`Landing.without`). A commit without the test file proves nothing: a break may have
 * landed while the file was away. And a landing without which there is no test file cannot be proven to have broken it.
 *
 * It asks for few runs at a time: the range is halved, and landings are taken out of the red head one after the other.
 */
import { CI_ONLY_RERUNS } from './ci-heal-local-verify.mts'

/**
 * What one run of the file on one commit said. `absent`: the commit has no such file, so it did not pass there. `untold`:
 * the run ended without a pass or a fail (every case skipped). `lost`: it got no node or was killed; a new one may tell.
 */
export type Seen =
  | { readonly kind: 'pass' | 'fail' | 'absent' }
  | { readonly kind: 'untold' | 'lost'; readonly why: string }

/** A commit on main's own line, or on a first-parent line inside a merge. */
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

  /**
   * Halves the line to a commit that passes while the next one with the file does not; -1 when it meets none that passes.
   * Of several such commits it may find an early one: `search` then goes on with every landing after it.
   */
  function passBefore(points: readonly string[]): number {
    const there = points.flatMap((p, i) => (seenAt(p)[0]?.kind === 'absent' ? [] : [i]))
    let [pass, rest] = [stateOf(points[0]!, 1) === 'pass' ? 0 : -1, there.length]
    while (rest - pass > 1) {
      const mid = (pass + rest + 1) >> 1
      if (stateOf(points[there[mid]!]!, 1) === 'pass') pass = mid
      else rest = mid
    }
    return there[pass] ?? -1
  }

  function search(on: Line): Answer {
    const { base, landings } = on
    const points = [base, ...landings.map(l => l.sha)]
    const head = points.at(-1)!
    need([base, head].map(p => [p, 1]))
    const now = stateOf(head, 1)
    if (on === line && now !== 'fail')
      return nobody(`it ${now === 'pass' ? 'passes' : 'does not exist'} on ${short(head)}`)
    const passed = passBefore(points)
    if (passed < 0 && stateOf(base, CI_ONLY_RERUNS) === 'fail')
      return nobody(`it fails on ${short(base)} already, before the first of these landings`)

    const suspects = landings.slice(Math.max(passed, 0))
    const [at, ...later] = suspects as [Landing, ...Landing[]]
    need([at.parent, head, at.without()].map(sha => [sha, CI_ONLY_RERUNS]))
    for (const sha of [at.parent, head]) stateOf(sha, CI_ONLY_RERUNS) // one run may be a flake
    if (stateWithout(at, CI_ONLY_RERUNS) === 'pass') return within(at)

    // Its break is over, or not the only one: look for the later landing without which the red head passes.
    const open = later.findLast(l => stateWithout(l, 1) === 'pass')
    if (open && stateWithout(open, CI_ONLY_RERUNS) === 'pass') return within(open)
    const brought = suspects.find(l => stateWithout(l, 1) === 'absent')
    return nobody(
      `cannot be told: no landing after ${short(at.parent)} makes the red head pass when it alone is taken out` +
        (brought
          ? `; without ${short(brought.sha)} (${brought.subject}) there is no such test`
          : ''),
    )
  }

  /** `l`, or the landing inside it that brought the failure. A merge is to blame only when all it merged passes. */
  function within(l: Landing): Answer {
    const sides = l.sides()
    const tipOf = (side: Line) => side.landings.at(-1)!.sha
    need(sides.map(s => [tipOf(s), 1]))
    const inside = sides.filter(s => stateOf(tipOf(s), 1) !== 'pass').map(search)
    const found = inside.find(a => a.kind === 'named')
    if (found) return found
    // A batch landed as one: when none of its branches explains the failure alone, all of them are named.
    const noneFails = inside.length === 0 && (sides.length === 0 || stateOf(l.parent, 1) !== 'fail')
    if (noneFails || l.branch !== null)
      return { kind: 'named', landing: l, branches: branchesOf(l) }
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
 * The landings from `green` to `head`. `commits`: everything in `<green>..<head>`. Main may have moved onto a branch that had
 * merged it, so main's own line goes on with the first parent that contains `green`. A merge is the landing of one branch when its
 * subject names a branch other than main and that branch merged nothing main did not have already; any other one keeps the
 * lines it merged, to be looked into.
 */
export function lineOf(
  commits: ReadonlyMap<string, Commit>,
  green: string,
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
  const hasGreen = (sha: string) =>
    sha === green || [...reach(sha)].some(s => commits.get(s)!.parents.includes(green))
  const lineTo = (tip: string, known: ReadonlySet<string>, isMain: boolean): Line => {
    const own: Landing[] = []
    for (let c = commits.get(tip); c && !known.has(c.sha); c = commits.get(own[0]!.parent))
      own.unshift(landing(c, (isMain && c.parents.find(hasGreen)) || c.parents[0]!))
    return { base: own[0]!.parent, landings: own }
  }
  function landing({ sha, parents, subject }: Commit, parent: string): Landing {
    const merged = parents.filter(p => p !== parent)
    // On main's own line, a merge whose first parent is not main took main into the branch that landed with it.
    const into = parent === parents[0] ? null : / into (\S+)/.exec(subject)
    const branch = into ? into[1]! : landedBranch(subject)
    const sides = once(() => {
      if (merged.length === 0) return []
      const known = reach(parent)
      const isNews = (p: string) => commits.has(p) && !known.has(p)
      const lines = merged.filter(isNews).map(p => lineTo(p, known, branch === null))
      const oneBranch = lines.every(l =>
        l.landings.every(c => !commits.get(c.sha)!.parents.slice(1).some(isNews)),
      )
      return branch !== null && merged.length === 1 && oneBranch ? [] : lines
    })
    return { sha, parent, subject, branch, without: once(() => without(sha, parent)), sides }
  }
  return lineTo(head, new Set(), true)
}

function once<T>(make: () => T): () => T {
  let made: { readonly value: T } | null = null
  return () => (made ??= { value: make() }).value
}
