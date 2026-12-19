/**
 * Line evidence for a red batch gate's typecheck / static-check findings (merge-batch-static-findings
 * `redGateOwnership`): a finding `{ file, line }` on the merged tip belongs to a member ONLY when that member's own
 * change covers the cited line. Touching the file is necessary, never sufficient: a file's sole toucher whose change
 * sits on other lines is not named (a caller's stale signature, a base-red line, a sibling's import fallout).
 *
 * Evidence, unioned over the members touching the file:
 *   - `blame`: the tip line's blamed commit (one `git blame --incremental` per file, memoised) is reachable from the
 *     member and not from the base;
 *   - `hunk`: the tip line, mapped back through the member->tip `-U0` hunks, falls in the member's own
 *     merge-base..member hunks (edits next to an unchanged line that blame hands to the base).
 * Exactly one member named is an owner; zero or 2+ (or a line blame cannot place in the tip) is `ambiguous`, never a
 * file-level fallback. Every git view is memoised for one `lineEvidence` call (one attribution pass, then dropped).
 */
import {
  lineInHunks,
  mapNewLineToOld,
  parseHunks,
  type GitRunner,
  type Hunk,
  type OwnedBranch,
} from './merge-batch-blame.mts'

/** One cited `file:line` of a failed typecheck / static phase. */
export interface LinedFinding {
  readonly file: string
  readonly line: number
}

/** The one member whose own change covers a finding's line, or why there is none. */
export type LineEvidence<B> =
  | { readonly kind: 'owner'; readonly owner: B }
  | { readonly kind: 'ambiguous'; readonly reason: string }

/** `git blame --incremental` group header: `<sha> <orig-line> <final-line> <num-lines>`. */
const INCREMENTAL_HEAD_RE = /^([0-9a-f]{40,64}) \d+ (\d+) (\d+)$/

/** Tip line -> blamed commit of one `git blame --incremental` output. */
function parseIncrementalBlame(out: string): Map<number, string> {
  const at = new Map<number, string>()
  for (const row of out.split('\n')) {
    const m = INCREMENTAL_HEAD_RE.exec(row)
    if (!m) continue
    const first = Number(m[2])
    for (let i = 0; i < Number(m[3]); i++) at.set(first + i, m[1]!)
  }
  return at
}

/**
 * Line evidence for every finding (same order). Throws when a member's merge-base diff is unreadable (the caller keeps
 * today's split); a finding whose file blame cannot read in the tip is `ambiguous`.
 */
export function lineEvidence<B extends OwnedBranch>(
  git: GitRunner,
  repo: string,
  o: { readonly baseSha: string; readonly tip: string; readonly group: readonly B[] },
  findings: readonly LinedFinding[],
): ReadonlyArray<LineEvidence<B>> {
  const memo = new Map<string, unknown>()
  const once = <T,>(key: string, fn: () => T): T => {
    if (!memo.has(key)) memo.set(key, fn())
    return memo.get(key) as T
  }
  const ok = (args: string[]) => git(repo, args, { allowFail: true })
  const mergeBase = (b: B) =>
    once(`mb:${b.sha}`, () => ok(['merge-base', o.baseSha, b.sha]).out || o.baseSha)
  const touched = (b: B) =>
    once(`files:${b.sha}`, () => {
      const r = ok(['diff', '--name-only', '--no-renames', mergeBase(b), b.sha])
      if (!r.ok) throw new Error(`static blame: cannot diff ${b.name} (${b.sha.slice(0, 8)})`)
      return new Set(r.out.split('\n').filter(Boolean))
    })
  const hunks = (from: string, to: string, file: string): Hunk[] | null =>
    once(`hunks:${from}:${to}:${file}`, () => {
      const r = ok(['diff', '-U0', '--no-renames', '--no-color', from, to, '--', file])
      return r.ok ? parseHunks(r.out) : null
    })
  const blame = (file: string): Map<number, string> | null =>
    once(`blame:${file}`, () => {
      const r = ok(['blame', '--incremental', o.tip, '--', file])
      return r.ok ? parseIncrementalBlame(r.out) : null
    })
  const ancestor = (commit: string, of: string) =>
    once(`anc:${commit}:${of}`, () => ok(['merge-base', '--is-ancestor', commit, of]).ok)
  const ownHunk = (b: B, f: LinedFinding) => {
    const toTip = hunks(b.sha, o.tip, f.file)
    const own = hunks(mergeBase(b), b.sha, f.file)
    const at = toTip && own ? mapNewLineToOld(toTip, f.line) : null
    return at !== null && lineInHunks(own!, at)
  }
  const names = (bs: readonly B[]) => bs.map(b => b.name).join(',') || 'none'

  return findings.map((f): LineEvidence<B> => {
    const touching = o.group.filter(b => touched(b).has(f.file))
    if (!touching.length) return { kind: 'ambiguous', reason: `no member touches ${f.file}` }
    const commit = blame(f.file)?.get(f.line)
    if (!commit) return { kind: 'ambiguous', reason: `${f.file}:${f.line} has no blame in the tip` }
    const byBlame = ancestor(commit, o.baseSha) ? [] : touching.filter(b => ancestor(commit, b.sha))
    const named = touching.filter(b => byBlame.includes(b) || ownHunk(b, f))
    if (named.length === 1) return { kind: 'owner', owner: named[0]! }
    return {
      kind: 'ambiguous',
      reason: `${f.file}:${f.line} touched by ${names(touching)}; line evidence names ${names(named)}`,
    }
  })
}
