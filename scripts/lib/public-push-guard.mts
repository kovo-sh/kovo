/**
 * The one check for private content before commits become public: our keys, the names of privately audited apps, and
 * text of private reports (private-sources.mts says where those are). It reads EVERY commit of a range, because a push
 * publishes each of them: a key that a later commit deletes is still pushed.
 *
 * It runs at two doors: when a branch enters the merge train, on a host that has the sources (public-push-entry.mts), and
 * before the push itself (public-push.mts), for a landing always before the local branch moves. A finding names the
 * commit, the place and the kind, never the value, the name or the text; a path that holds private content is cut at the
 * first private part.
 */
import { type RunWords, resolveAgainstBase } from './public-push-base.mts'
import { NAME_EXEMPT_PATH, lineFinder } from './private-names.mts'
import { wordsOf } from './private-report-text.mts'
import { type PrivateSources, loadPrivateSources } from './private-sources.mts'
import {
  type PublicCommit,
  commitsBeyond,
  gitOutput,
  isBinary,
  publicCommits,
} from './public-push-commits.mts'

export type PrivateKind = 'key' | 'name' | 'report'
export interface PrivateFinding {
  readonly commit: string
  /** The file, or `COMMIT_MESSAGE` / `BRANCH_NAME`; a private part of a path is withheld. */
  readonly path: string
  /** Line in that commit's version of the file, or of its message; 0: the path itself. */
  readonly line: number
  readonly kind: PrivateKind
  /** What matched: "model key file 3", "private app name", "report text". */
  readonly label: string
}

export const COMMIT_MESSAGE = '(commit message)'
export const BRANCH_NAME = '(branch name)'
const WITHHELD = '(name withheld)'
const NAME_LABEL = 'private app name'
const REPORT_LABEL = 'report text'

/** A finding with the number of the text it stands in. */
type Placed = PrivateFinding & { readonly order: number }

/** One text that becomes public, and where it stands. */
interface Unit {
  readonly commit: string
  readonly place: string
  readonly text: Buffer
  /** Line to report for the n-th line of `text` (from 1). */
  readonly lineOf: (n: number) => number
  /** Names and report text count: not in bytes that are no text, nor in lists of other people's packages. */
  readonly prose: boolean
}

function* unitsOf(
  commits: Iterable<PublicCommit>,
  head: string,
  branch: string | undefined,
): Generator<Unit> {
  const whole = (commit: string, place: string, text: string, lineOf: Unit['lineOf']): Unit => ({
    ...{ commit, place, text: Buffer.from(text), lineOf, prose: true },
  })
  // The merge commit that lands a branch names it.
  if (branch !== undefined) yield whole(head, BRANCH_NAME, branch, () => 0)
  for (const c of commits) {
    for (const message of c.messages) yield whole(c.sha, COMMIT_MESSAGE, message, n => n)
    for (const f of c.files) {
      if (f.created) yield whole(c.sha, f.path, f.path, () => 0)
      const prose = !isBinary(f.content) && !NAME_EXEMPT_PATH.some(re => re.test(f.path))
      const lineOf = (n: number) => f.lines[n - 1] ?? 0
      yield { commit: c.sha, place: f.path, text: f.added, lineOf, prose }
    }
  }
}

/**
 * Private content in the commits that `head` reaches and none of `known` does. `publicTree`: the commit whose files say
 * what is public text already (null: none). `branch`: the name the range is landed under. Throws when git cannot read the
 * range or that tree.
 */
export function findPrivateContent({
  repo,
  known,
  publicTree,
  head,
  sources,
  branch,
}: {
  readonly repo: string
  readonly known: readonly string[]
  readonly publicTree: string | null
  readonly head: string
  readonly sources: PrivateSources
  readonly branch?: string
}): PrivateFinding[] {
  const { keys, names, reports } = sources
  const found: Placed[] = []
  const commonSeen: { readonly token: string; readonly finding: Placed }[] = []
  const runs = new Map<number, RunWords>()
  /** Every place a report run stands: in which text, and from which of its words. */
  const sightings: { run: number; order: number; first: number; finding: () => Placed }[] = []
  let order = 0
  for (const u of unitsOf(publicCommits(repo, known, head), head, branch)) {
    const at = ++order
    const lineAt = lineFinder(u.text)
    const finding = (kind: PrivateKind, label: string, index: number): Placed => {
      const line = u.lineOf(lineAt(index))
      return { commit: u.commit, path: u.place, line, kind, label, order: at }
    }
    for (const k of keys.find(u.text)) found.push(finding('key', k.label, k.index))
    if (!u.prose) continue
    /** A name is one finding per file: where it stands first. */
    const named = new Set<string>()
    for (const { token, index } of names.match(u.text)) {
      if (named.has(token)) continue
      named.add(token)
      const f = finding('name', NAME_LABEL, index)
      if (names.common.has(token)) commonSeen.push({ token, finding: f })
      else found.push(f)
    }
    const words = wordsOf(u.text)
    reports.runs.matches(words, (run, first) => {
      const [from, last] = [words.at[first]!, first + reports.runs.length]
      const place = () => finding('report', REPORT_LABEL, from)
      sightings.push({ run, order: at, first, finding: place })
      if (runs.has(run)) return
      const numbers = [...words.at.subarray(first, last)].map(i => isNumber(u.text, i))
      runs.set(run, { hashes: words.hash.slice(first, last), numbers })
    })
  }
  const counted = resolveAgainstBase({
    ...{
      repo,
      base: publicTree,
      runs,
      runWords: reports.runs.length,
      rareWords: reports.rareWords,
    },
    commonNames: new Set(commonSeen.map(s => s.token)),
  })
  found.push(...commonSeen.filter(s => counted.names.has(s.token)).map(s => s.finding))
  // A pasted paragraph is one finding, not one per word it goes on.
  let previous = { order: 0, first: 0 }
  for (const s of sightings) {
    if (!counted.runs.has(s.run)) continue
    if (s.order !== previous.order || s.first > previous.first + reports.runs.length)
      found.push(s.finding())
    previous = s
  }
  const isPrivate = (path: string): boolean => {
    const text = Buffer.from(path)
    const named = (t: string) => !names.common.has(t) || counted.names.has(t)
    return keys.find(text).length > 0 || names.match(text).some(m => named(m.token))
  }
  const reportPaths = new Set(
    found.filter(f => f.kind === 'report' && f.line === 0).map(f => f.path),
  )
  const shown = new Map<string, PrivateFinding>()
  for (const { order: _order, ...f } of found.sort(
    (a, b) => a.order - b.order || a.line - b.line,
  )) {
    const path = publicPath(f.path, p => isPrivate(p) || reportPaths.has(p))
    shown.set(JSON.stringify([f.commit, path, f.line, f.label]), { ...f, path })
  }
  return [...shown.values()]
}

/** Only digits: an id or a count is in no dictionary, but a list of numbers is no report text. */
function isNumber(text: Buffer, from: number): boolean {
  let i = from
  while (text[i]! >= 48 && text[i]! <= 57) i++
  const c = text[i] ?? 0
  return !((c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c >= 128)
}

/** `path` up to its first private directory or file name. */
function publicPath(path: string, isPrivate: (path: string) => boolean): string {
  if (path === COMMIT_MESSAGE || path === BRANCH_NAME || !isPrivate(path)) return path
  const parts = path.split('/')
  let shown = parts.length - 1
  while (shown > 0 && isPrivate(parts.slice(0, shown).join('/'))) shown--
  return [...parts.slice(0, shown), WITHHELD].join('/')
}

/** `commit 0123456789ab src/a.ts:12: key (model key file 3)`. */
export function formatPrivateFinding(f: PrivateFinding): string {
  const at = f.line > 0 ? `${f.path}:${f.line}` : f.path
  return `commit ${f.commit.slice(0, 12)} ${at}: ${f.kind} (${f.label})`
}

/** What to do about a finding. */
export const PRIVATE_CONTENT_REMEDY =
  'Nothing was pushed. Rewrite the history of the branch so that no commit holds it: a later commit that deletes it is ' +
  'not enough, because every commit is pushed. Replace a real key by a new one first; it counts as leaked only once it ' +
  'is pushed.'

export type PushGuardVerdict =
  | { readonly kind: 'clean'; readonly summary: string }
  | { readonly kind: 'private_content'; readonly findings: readonly PrivateFinding[] }
  /**
   * No verdict on `head`, and no pass: the sources are missing or unusable, git cannot read the range, or local `target`
   * itself holds private content, so that nothing built on it can be pushed. Never the fault of what is checked.
   */
  | { readonly kind: 'unchecked'; readonly reason: string }

/** The branch of origin that every landing goes to, and whose files say what is public text, whatever branch is pushed. */
export const PUBLIC_MAIN = 'main'

const commitAt = (repo: string, ref: string): string | null =>
  gitOutput(repo, ['rev-parse', '--verify', '--quiet', `${ref}^{commit}`])

/** The commits origin's branches stand at, as far as this clone knows; none: nothing is known to be public. */
const publicTips = (repo: string): string[] =>
  (gitOutput(repo, ['for-each-ref', '--format=%(objectname)', 'refs/remotes/origin/']) ?? '')
    .split('\n')
    .filter(Boolean)

/** The commits of `head` that local `target` does not have; null: `head` is that branch, or there is none. */
function ownCommits(repo: string, target: string, head: string): ReadonlySet<string> | null {
  const local = commitAt(repo, `refs/heads/${target}`)
  const own = local === null ? [] : commitsBeyond(repo, [local], head)
  return own.length > 0 ? new Set(own) : null
}

/**
 * Loads the sources of this host and checks every commit of `head` that no branch of origin has, to be pushed as its
 * `target`; every failure to check is a verdict of its own. `branch`: the name `head` is landed under.
 */
export function guardPublicRange(
  range: { readonly repo: string; readonly target: string; readonly head: string },
  env: Readonly<Record<string, string | undefined>>,
  branch?: string,
): PushGuardVerdict {
  const { repo, target, head } = range
  const started = performance.now()
  const loaded = loadPrivateSources(env)
  if (loaded.kind === 'unusable') return { kind: 'unchecked', reason: loaded.reason }
  const { sources } = loaded
  let findings: PrivateFinding[]
  try {
    const known = publicTips(repo)
    const publicTree = commitAt(repo, `refs/remotes/origin/${PUBLIC_MAIN}`)
    findings = findPrivateContent({ repo, known, publicTree, head, sources, branch })
    const own = findings.length > 0 ? ownCommits(repo, target, head) : null
    if (own) {
      const places = findings.map(formatPrivateFinding).join('; ')
      findings = findings.filter(f => own.has(f.commit))
      const reason = `local ${target} itself holds private content that origin does not have: ${places}`
      if (findings.length === 0) return { kind: 'unchecked', reason }
    }
  } catch (err) {
    return { kind: 'unchecked', reason: err instanceof Error ? err.message : String(err) }
  }
  if (findings.length > 0) return { kind: 'private_content', findings }
  const ms = Math.round(performance.now() - started)
  return { kind: 'clean', summary: `${sources.summary}, ${ms} ms` }
}
