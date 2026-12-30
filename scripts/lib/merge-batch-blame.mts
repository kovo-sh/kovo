/**
 * Exact Opus-finding -> batch-branch attribution for scripts/merge-batch.mjs (C29-LATENCY S3).
 *
 * A blocking seam finding `{ file, line }` is attributed, in order, by:
 *   1. `blame`: `git blame -L <line>,<line>` on the merged tip; the blamed commit is owned by every batch
 *      branch that reaches it while the base does not (commit reachability);
 *   2. `hunk`:  the tip line is mapped back into each branch's own file version (through the branch->tip
 *      `-U0` hunks) and overlap-tested against that branch's merge-base..branch hunks — this catches
 *      deletions and edits next to an unchanged line that blame alone hands to the base;
 *   3. `file`:  only for line-less findings — or a cited line blame cannot resolve in the tip at all (past
 *      EOF / file absent: invalid line evidence) — the branches whose own diff touched the file.
 * Anything left is `unattributed` (an external-seam finding with null blame): the caller isolates the
 * remaining branches with per-branch re-tests instead of ejecting the whole batch.
 *
 * `attributeFailingTests` (SPLIT-COST b) attributes a red batch gate's failing test files to the set of members that
 * reach them (direct touch or import closure), so merge-batch ejects that set and re-gates the rest as one group
 * instead of a solo fan-out.
 *
 * merge-batch-static-findings `lineOwnership` feeds a red gate's typecheck / static-check `file:line` findings
 * through `attributeFindings` + `planOpusEjection` (line evidence picks the owner of a file 2+ members touch).
 *
 * `git(cwd, args, { allowFail })` => `{ ok, out }` is injected by the caller (scripts/merge-batch.mjs).
 */

import { assertNever } from './merge-infra-verdict.mts'

const HUNK_RE = /^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@/

/** One `@@ -oldStart,oldLen +newStart,newLen @@` header of a `-U0` unified diff. */
export interface Hunk {
  oldStart: number
  oldLen: number
  newStart: number
  newLen: number
}

/** Result of one injected git invocation. */
export interface GitResult {
  ok: boolean
  out: string
}

/** Injected git runner: `git(cwd, args, { allowFail })` => `{ ok, out }`. */
export type GitRunner = (cwd: string, args: string[], opts?: { allowFail?: boolean }) => GitResult

/** One batch branch: its ref name and tip commit. */
export interface BatchBranch {
  name: string
  sha: string
}

/** A blocking review finding; only `file` / `line` are read, every other field is carried through. */
export interface Finding {
  file?: string
  line?: number
  [key: string]: unknown
}

/** Evidence used to attribute a finding to a branch. */
export type BlameMethod = 'blame' | 'hunk' | 'file'

/** A finding attributed to a branch, tagged with the evidence used. */
export type AttributedFinding = Finding & { blame: BlameMethod }

/** Attribution of blocking findings to batch branches. */
export interface Attribution {
  byBranch: Map<string, AttributedFinding[]>
  unattributed: Finding[]
}

/** The attribution view `planOpusEjection` reads (an `Attribution` or any read-only equivalent). */
export interface EjectionAttribution {
  byBranch: ReadonlyMap<string, readonly Finding[]>
  unattributed: readonly Finding[]
}

/** Ejection plan for an Opus BLOCK on a batch group. */
export interface OpusEjectionPlan<B extends BatchBranch = BatchBranch> {
  ejected: Array<{ branch: B; findings: readonly Finding[] }>
  rest: B[]
  isolate: boolean
}

/** A finding citing a concrete positive line in a named file. */
type LinedFinding = Finding & { file: string; line: number }

/** Parse the `@@ -a,b +c,d @@` headers of a `-U0` unified diff. */
export function parseHunks(diffText: string | null | undefined): Hunk[] {
  const hunks: Hunk[] = []
  for (const line of String(diffText || '').split('\n')) {
    const m = HUNK_RE.exec(line)
    if (!m) continue
    hunks.push({
      oldStart: Number(m[1]),
      oldLen: m[2] === undefined ? 1 : Number(m[2]),
      newStart: Number(m[3]),
      newLen: m[4] === undefined ? 1 : Number(m[4]),
    })
  }
  return hunks
}

/**
 * Map a line of the diff's NEW side back to its OLD side through `-U0` hunks (sorted, non-overlapping).
 * null when that new-side line was itself added or rewritten by the diff (it has no old-side twin).
 */
export function mapNewLineToOld(hunks: readonly Hunk[], line: number): number | null {
  let delta = 0
  for (const h of hunks) {
    const firstChanged = h.newLen > 0 ? h.newStart : h.newStart + 1
    if (line < firstChanged) return line + delta
    if (h.newLen > 0 && line < h.newStart + h.newLen) return null
    delta += h.oldLen - h.newLen
  }
  return line + delta
}

/** Does `line` (new-side coordinates) fall inside a hunk, or sit right next to a pure-deletion point? */
export function lineInHunks(hunks: readonly Hunk[], line: number): boolean {
  return hunks.some(h =>
    h.newLen > 0
      ? line >= h.newStart && line < h.newStart + h.newLen
      : line === h.newStart || line === h.newStart + 1,
  )
}

const BLAME_HEAD_RE = /^([0-9a-f]{40,64}) \d+ \d+/

/** Commit that last touched `file:line` in `tipSha`, or '' when blame cannot resolve it. */
export function blameCommit(
  git: GitRunner,
  repo: string,
  tipSha: string,
  file: string,
  line: number,
): string {
  const r = git(repo, ['blame', '--porcelain', '-L', `${line},${line}`, tipSha, '--', file], {
    allowFail: true,
  })
  if (!r.ok) return ''
  const m = BLAME_HEAD_RE.exec(r.out.split('\n')[0] || '')
  return m ? m[1] : ''
}

/** Memoized git views of the batch branches against one base/tip pair. */
interface BranchView {
  mergeBase: (b: BatchBranch) => string
  touched: (b: BatchBranch) => Set<string>
  hunks: (from: string, to: string, file: string) => Hunk[] | null
  reaches: (b: BatchBranch, commit: string) => boolean
  inBase: (commit: string) => boolean
  tipSha: string
}

/** Per-call memo of merge-bases, touched-file sets and hunk lists (one attribution pass, then dropped). */
function makeBranchView(git: GitRunner, repo: string, baseSha: string, tipSha: string): BranchView {
  const memo = new Map<string, unknown>()
  const once = <T,>(key: string, fn: () => T): T => {
    if (!memo.has(key)) memo.set(key, fn())
    return memo.get(key) as T
  }
  const mergeBase = (b: BatchBranch): string =>
    once(
      `mb:${b.sha}`,
      () => git(repo, ['merge-base', baseSha, b.sha], { allowFail: true }).out || baseSha,
    )
  const touched = (b: BatchBranch): Set<string> =>
    once(`files:${b.sha}`, () => {
      const r = git(repo, ['diff', '--name-only', '--no-renames', mergeBase(b), b.sha], {
        allowFail: true,
      })
      if (!r.ok)
        throw new Error(
          `merge-batch blame: cannot diff ${b.name} (${b.sha.slice(0, 8)}) against its merge-base`,
        )
      return new Set(r.out.split('\n').filter(Boolean))
    })
  const hunks = (from: string, to: string, file: string): Hunk[] | null =>
    once(`hunks:${from}:${to}:${file}`, () => {
      const r = git(repo, ['diff', '-U0', '--no-renames', '--no-color', from, to, '--', file], {
        allowFail: true,
      })
      return r.ok ? parseHunks(r.out) : null
    })
  const reaches = (b: BatchBranch, commit: string): boolean =>
    once(
      `anc:${commit}:${b.sha}`,
      () => git(repo, ['merge-base', '--is-ancestor', commit, b.sha], { allowFail: true }).ok,
    )
  const inBase = (commit: string): boolean =>
    once(
      `base:${commit}`,
      () => git(repo, ['merge-base', '--is-ancestor', commit, baseSha], { allowFail: true }).ok,
    )
  return { mergeBase, touched, hunks, reaches, inBase, tipSha }
}

/**
 * Branches owning the blamed commit of the tip line (reachable from the branch, not from the base);
 * null when blame cannot resolve the cited line in the tip at all.
 */
function attributeByBlame<B extends BatchBranch>(
  git: GitRunner,
  repo: string,
  view: BranchView,
  group: readonly B[],
  f: LinedFinding,
): B[] | null {
  const commit = blameCommit(git, repo, view.tipSha, f.file, f.line)
  if (!commit) return null
  if (view.inBase(commit)) return []
  return group.filter(b => view.reaches(b, commit))
}

/** Branches whose own merge-base..branch hunks overlap the tip line, mapped into that branch's file version. */
function attributeByHunks<B extends BatchBranch>(
  view: BranchView,
  group: readonly B[],
  f: LinedFinding,
): B[] {
  return group.filter(b => {
    if (!view.touched(b).has(f.file)) return false
    const toTip = view.hunks(b.sha, view.tipSha, f.file)
    const own = view.hunks(view.mergeBase(b), b.sha, f.file)
    if (!toTip || !own) return false
    const branchLine = mapNewLineToOld(toTip, f.line)
    return branchLine !== null && lineInHunks(own, branchLine)
  })
}

/** Does the finding cite a positive integer line in a named file? */
function hasLine(f: Finding): f is LinedFinding {
  return !!f.file && typeof f.line === 'number' && Number.isInteger(f.line) && f.line > 0
}

/**
 * Attribute blocking findings on the merged `tipSha` (built on `baseSha`) to the batch `group`.
 * Returns `{ byBranch: Map<name, finding[]>, unattributed: finding[] }`; each attributed finding carries
 * `blame: 'blame' | 'hunk' | 'file'` (the evidence used).
 */
export function attributeFindings(
  git: GitRunner,
  repo: string,
  {
    baseSha,
    tipSha,
    group,
    findings,
  }: {
    baseSha: string
    tipSha: string
    group: readonly BatchBranch[]
    findings: readonly Finding[]
  },
): Attribution {
  const view = makeBranchView(git, repo, baseSha, tipSha)
  const byBranch = new Map<string, AttributedFinding[]>()
  const unattributed: Finding[] = []
  for (const f of findings) {
    const lined = hasLine(f) ? f : null
    const blamed = lined ? attributeByBlame(git, repo, view, group, lined) : null
    let method: BlameMethod = 'blame'
    let owners = blamed || []
    if (lined && blamed && !owners.length) {
      owners = attributeByHunks(view, group, lined)
      method = 'hunk'
    } else if (!blamed && f.file) {
      const file = f.file
      owners = group.filter(b => view.touched(b).has(file))
      method = 'file'
    }
    if (!owners.length) {
      unattributed.push(f)
      continue
    }
    for (const b of owners)
      byBranch.set(b.name, [...(byBranch.get(b.name) || []), { ...f, blame: method }])
  }
  return { byBranch, unattributed }
}

/**
 * Pure ejection plan for an Opus BLOCK on a multi-branch group: eject exactly the attributed branches;
 * when any finding stayed unattributed, the clean rest is isolated (per-branch re-test) instead of being
 * re-run combined — or, before exact blame, ejected wholesale. A single-branch group is always its own culprit.
 */
export function planOpusEjection<B extends BatchBranch>(
  group: readonly B[],
  blocking: readonly Finding[],
  attribution: EjectionAttribution | null | undefined,
): OpusEjectionPlan<B> {
  if (group.length <= 1 || !attribution) {
    return {
      ejected: group.map(b => ({ branch: b, findings: blocking })),
      rest: [],
      isolate: false,
    }
  }
  const ejected = group
    .filter(b => attribution.byBranch.has(b.name))
    .map(b => ({ branch: b, findings: attribution.byBranch.get(b.name)! }))
  const out = new Set(ejected.map(e => e.branch.name))
  const rest = group.filter(b => !out.has(b.name))
  return { ejected, rest, isolate: attribution.unattributed.length > 0 && rest.length > 0 }
}

/**
 * Which batch members can affect a test (SPLIT-COST b): `closure` = the fast tests whose import closure contains a
 * changed file (scripts/lib/test-impact.ts `closureTests`); `full` = the selector widened to every test (unknown reach).
 */
export type TestReach =
  | { readonly kind: 'closure'; readonly tests: ReadonlySet<string> }
  | { readonly kind: 'full'; readonly reason: string }

/** The reach of each asked changed-file list, in order, or why nobody could compute any (an infrastructure fault). */
export type ReachAnswer =
  | { readonly kind: 'reached'; readonly reaches: readonly TestReach[] }
  | { readonly kind: 'no_verdict'; readonly reason: string }

/** Failing-test ownership of one ejected member: every failing file it reaches, and those no other member reaches. */
export interface TestOwner<B> {
  readonly member: B
  readonly tests: readonly string[]
  /** Failing files only this member reaches: red with it, green without it proves its blame (empty: shared only). */
  readonly exclusive: readonly string[]
}

/**
 * One member's reach as attribution saw it (merge-batch-decision-ledger `blame_ambiguous`): `full` (unknown reach:
 * a candidate for every failing file) or the closure's test count, plus the failing files it claimed.
 */
export type MemberReachSummary =
  | {
      readonly branch: string
      readonly kind: 'full'
      readonly reason: string
      readonly claimed: readonly string[]
    }
  | {
      readonly branch: string
      readonly kind: 'closure'
      readonly tests: number
      readonly claimed: readonly string[]
    }

/** The owner set that leaves a red batch (never every member), and the failing files it was named for. */
export interface EjectOwners<B> {
  readonly kind: 'eject'
  readonly owners: readonly TestOwner<B>[]
  readonly tests: readonly string[]
}

/**
 * Failing-test ownership of a red batch gate: `eject` carries every member that reaches a failing test file (the
 * owner set, ejected together; the rest re-gates as one group), `ambiguous` keeps the solo fan-out. `reach` holds the
 * per-member reach computed before the doubt (empty when attribution stopped before any reach was computed).
 */
export type TestOwnership<B> =
  | EjectOwners<B>
  | {
      readonly kind: 'ambiguous'
      readonly reason: string
      readonly reach: readonly MemberReachSummary[]
    }

/** A batch member; `carry` (origin's own landings riding first) is never ejectable. */
export type OwnedBranch = BatchBranch & { readonly carry?: boolean }

export interface TestOwnershipIo {
  /** Test reach of each member's changed files (merge-batch: `testReachIn` on the repo), all in one call. */
  readonly reach: (changed: readonly (readonly string[])[]) => ReachAnswer
}

/**
 * Attribute the gate's branch-caused failing test files (gate log minus base-red files) to the batch members. A test
 * file is claimed by every member whose merge-base..branch diff touches it or whose import-closure reach contains it.
 * A member with `full` (unknown) reach is a candidate for every failing file: it joins the owner set but never makes
 * a file exclusive, so it is solo-probed after a green re-gate, never blamed outright. The owner set is every member
 * claiming >= 1 failing file; it is ejected whole (`eject`). Any doubt is `ambiguous`: no failing file, an unreadable
 * diff, no reach verdict (infrastructure), an unclaimed file, an owner set covering every member (nothing left to
 * re-gate), or a carried owner. Reaches are computed in one call, for the members before the first unreadable diff.
 */
export function attributeFailingTests<B extends OwnedBranch>(
  git: GitRunner,
  repo: string,
  {
    baseSha,
    group,
    failing: gateFailing,
    baseRed,
  }: {
    baseSha: string
    group: readonly B[]
    /** Failing test files the gate log names. */
    failing: readonly string[]
    /** Of those, the files also red on base (MAIN_RED classifier): nobody's, never attributed. */
    baseRed: readonly string[]
  },
  io: TestOwnershipIo,
): TestOwnership<B> {
  const failing = gateFailing.filter(f => !baseRed.includes(f))
  const ambiguous = (reason: string, reach: readonly MemberReachSummary[] = []) =>
    ({ kind: 'ambiguous', reason, reach }) as const
  if (!failing.length) return ambiguous('no branch-caused failing test file in the gate log')
  if (group.length < 2) return ambiguous('single-member group')
  const view = makeBranchView(git, repo, baseSha, baseSha)
  const claims = new Map<string, B[]>(failing.map(f => [f, []]))
  const candidates = new Set<B>() // full-reach members: claim every file, prove none
  const reaches: { readonly member: B; readonly reach: TestReach }[] = []
  const summary = () =>
    reaches.map(({ member, reach }): MemberReachSummary => {
      const claimed = [...claims].filter(([, o]) => o.includes(member)).map(([f]) => f)
      return reach.kind === 'full'
        ? { branch: member.name, kind: 'full', reason: reach.reason, claimed }
        : { branch: member.name, kind: 'closure', tests: reach.tests.size, claimed }
    })
  const diffs: { readonly member: B; readonly changed: ReadonlySet<string> }[] = []
  let unreadable: string | null = null
  for (const member of group) {
    try {
      diffs.push({ member, changed: view.touched(member) })
    } catch (err) {
      unreadable = (err as Error).message
      break
    }
  }
  const answer = io.reach(diffs.map(d => [...d.changed]))
  if (answer.kind === 'no_verdict')
    return ambiguous(unreadable ?? `no reach verdict (infrastructure): ${answer.reason}`)
  for (const [i, { member, changed }] of diffs.entries()) {
    const reach = answer.reaches[i]!
    reaches.push({ member, reach })
    if (reach.kind === 'full') candidates.add(member)
    for (const [f, owners] of claims)
      if (reach.kind === 'full' || changed.has(f) || reach.tests.has(f)) owners.push(member)
  }
  if (unreadable !== null) return ambiguous(unreadable, summary())
  const unclaimed = [...claims].filter(([, o]) => !o.length).map(([f]) => f)
  if (unclaimed.length) return ambiguous(`no member reaches ${unclaimed.join(',')}`, summary())
  const owners = group.filter(b => [...claims.values()].some(o => o.includes(b)))
  if (owners.length === group.length)
    return ambiguous('every member reaches a failing test', summary())
  const carried = owners.find(b => b.carry)
  if (carried) return ambiguous(`failing tests owned by the carried ${carried.name}`, summary())
  const testsOf = (b: B, only: boolean) =>
    [...claims]
      .filter(([, o]) => o.includes(b) && (!only || (o.length === 1 && !candidates.has(b))))
      .map(([f]) => f)
  return {
    kind: 'eject',
    owners: owners.map(member => ({
      member,
      tests: testsOf(member, false),
      exclusive: testsOf(member, true),
    })),
    tests: [...claims.keys()],
  }
}

/** The structured BLAME_EJECT / BLAME_AMBIGUOUS telemetry line (one per red batch gate attributed). */
export function formatTestOwnershipLine(o: TestOwnership<BatchBranch>, batch: number): string {
  switch (o.kind) {
    case 'eject': {
      const names = (only: boolean) =>
        o.owners
          .filter(w => !only || w.exclusive.length)
          .map(w => w.member.name)
          .join(',') || '-'
      return `BLAME_EJECT batch=${batch} branches=${names(false)} proven=${names(true)} tests=${o.tests.join(',')}`
    }
    case 'ambiguous':
      return `BLAME_AMBIGUOUS batch=${batch} reason=${o.reason}`
    default:
      return assertNever(o)
  }
}

/** A test-impact selection (scripts/lib/test-impact.ts `ImpactResult`) as a member's `TestReach`. */
export function closureReach(impact: {
  readonly mode: 'scoped' | 'full'
  readonly reason: string
  readonly closureTests: readonly string[]
}): TestReach {
  return impact.mode === 'full'
    ? { kind: 'full', reason: impact.reason }
    : { kind: 'closure', tests: new Set(impact.closureTests) }
}
