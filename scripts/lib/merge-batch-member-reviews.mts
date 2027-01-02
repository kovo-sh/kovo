/**
 * The R3-05 kernel review of a merge-train group, one branch at a time. Every member is reviewed on exactly what its own
 * step adds to the tip, so a trailer of one branch never answers for another's edit, and a refusal names its branch.
 *
 * `tip` is the ONE question every landing asks (merge-batch-spec-checks.mts `createTipChecks`, which
 * merge-batch-land-group.mts reads before each publish): was every member reviewed on the base this tip lands on? It reads
 * the steps off the tip itself, so how the group came about (first gate, top-up, moved base, split, lost push, a stacked
 * group's reused gate) does not matter.
 *
 * What is a kernel file is answered by the tip that lands, whose manifest the train has rebuilt, together with the
 * manifests of the step's own two commits: the same answer for every step of a tip, and it only ever adds files.
 *
 * The preflight and every tip check of a run share one instance, and so do all passes of a queue cycle. A review that
 * passed, or still runs, answers for the same range again: same base commit, same members ahead, same trees before and
 * after, same files that only the landing makes kernel. So a group on an unmoved base is not reviewed twice, and on a
 * moved one each member is reviewed once more.
 */
import { mkdtempSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { isTrainSpecialPath, KERNEL_MANIFEST_REL } from './kernel-lane.mts'
import { resolveKovoTmpDir } from './kovo-tmpdir.mjs'
import { git } from './merge-batch-git.mts'
import { kernelMembers } from './merge-batch-kernel-isolation.mts'
import { identityEnv } from './merge-batch-landing.mts'
import type { KernelReview, Member } from './merge-batch-run-state.mts'
import { blobAt, gitExitVerdict } from './merge-infra-git.mts'
import { reviewOutcome } from './merge-infra-verdict.mts'
import { rebuiltFilesInChild } from './merge-train-compose-child.mts'
import type { TrainKernelReview } from './merge-train-kernel-review.mts'
import { kernelManifestMembers } from './merge-train-regen-scope.mts'

/** What one member's step adds: `pre..tip`, on a group composed on `base`. */
export interface MemberRange {
  /** With origin's own landings ahead (`carry`), the tip of those: that is the base the group lands on. */
  readonly base: string
  /** Heads of the members composed before it, in order. */
  readonly ahead: readonly string[]
  readonly member: Member
  readonly pre: string
  readonly tip: string
  /** `kernelOnceLanded` of the tip it lands with; empty while there is none. */
  readonly alsoKernel: readonly string[]
}

const linesOf = (repo: string, ...args: string[]): string[] =>
  git(repo, args).out.split('\n').filter(Boolean)
const changedFiles = (repo: string, from: string, to: string): string[] =>
  git(repo, ['diff', '--no-renames', '--name-only', '-z', from, to]).out.split('\0').filter(Boolean)

/** A tree without a manifest lists nothing: the checker itself refuses the step that ends on it. */
const listedAt = (repo: string, rev: string): ReadonlySet<string> =>
  new Set(kernelManifestMembers(blobAt(repo, rev, KERNEL_MANIFEST_REL, process.env)))

/** The files `pre..tip` changes that are kernel files on `landing`, though nothing in those two commits says so. */
export function kernelOnceLanded(
  repo: string,
  { pre, tip }: Pick<MemberRange, 'pre' | 'tip'>,
  landing: string,
): readonly string[] {
  const listed = listedAt(repo, landing)
  const kernel = changedFiles(repo, pre, tip).filter(f => listed.has(f) && !isTrainSpecialPath(f))
  if (!kernel.length) return []
  const known = [pre, tip].map(rev => listedAt(repo, rev))
  return kernel.filter(f => !known.some(k => k.has(f)))
}

/**
 * `base..tip` as the steps its members alone make, each merged on the one before it as the preflight does, and `rebuilt`:
 * the files in which the tip differs from their sum. The train wrote those, in whichever commit; they belong to no member.
 * Throws when the tip lacks a member.
 */
export function tipSteps(
  repo: string,
  base: string,
  tip: string,
  members: readonly Member[],
): { readonly steps: readonly MemberRange[]; readonly rebuilt: readonly string[] } {
  const line = linesOf(repo, 'log', '--first-parent', '--format=%H %P', `${base}..${tip}`)
  const commits = line.map(l => l.split(' '))
  const steps: MemberRange[] = []
  let pre = base
  let on: Pick<MemberRange, 'base' | 'ahead'> = { base, ahead: [] }
  const isIn = (m: Member) =>
    git(repo, ['merge-base', '--is-ancestor', m.sha, pre], { allowFail: true }).ok
  for (const member of members) {
    if (isIn(member)) continue
    const at = commits.find(([sha, , second]) => sha === member.sha || second === member.sha)?.[0]
    if (!at) throw new Error(`tip ${tip} has no step of ${member.name}`)
    const head = at === member.sha ? at : ownMerge(repo, pre, member, at)
    const alsoKernel = kernelOnceLanded(repo, { pre, tip: head }, tip)
    steps.push({ ...on, member, pre, tip: head, alsoKernel })
    on = member.carry ? { base: head, ahead: [] } : { ...on, ahead: [...on.ahead, member.sha] }
    pre = head
  }
  return { steps, rebuilt: changedFiles(repo, pre, tip) }
}

/** `member` merged onto `pre`, without what the train added in its own merge `at`; a conflict keeps `at`'s resolution. */
function ownMerge(repo: string, pre: string, member: Member, at: string): string {
  const args = ['merge-tree', '--write-tree', '--name-only', '--no-messages', pre, member.sha]
  const merge = git(repo, args, { allowFail: true })
  const v = gitExitVerdict(merge, `git merge-tree ${pre} ${member.name}`, [0, 1])
  if (v.kind === 'inconclusive') throw new Error(v.detail)
  const [merged = '', ...conflicts] = merge.out.split('\n').filter(Boolean)
  const tree = conflicts.length ? withFilesOf(repo, merged, at, [...new Set(conflicts)]) : merged
  if (linesOf(repo, 'rev-parse', `${at}^{tree}`, `${at}^1`).join() === `${tree},${pre}`) return at
  const message = `Merge ${member.name} (without the files the train rebuilt)`
  return git(repo, ['commit-tree', tree, '-p', pre, '-p', member.sha, '-m', message], {
    env: identityEnv(repo, process.env),
  }).out
}

/** `tree` with `files` as commit `from` has them. */
function withFilesOf(repo: string, tree: string, from: string, files: readonly string[]): string {
  const dir = mkdtempSync(join(resolveKovoTmpDir(), 'kovo-own-step-'))
  const env = { GIT_INDEX_FILE: join(dir, 'index'), GIT_LITERAL_PATHSPECS: '1' }
  try {
    git(repo, ['read-tree', tree], { env })
    git(repo, ['reset', '-q', from, '--', ...files], { env })
    return git(repo, ['write-tree'], { env }).out
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

const PASS: TrainKernelReview = { kind: 'pass', ok: true, note: '' }

export interface MemberReviews {
  /** The review of one member's step. An aborted `stop` rejects. */
  readonly member: (r: MemberRange, stop: AbortSignal | null) => Promise<TrainKernelReview>
  /**
   * Every member's review on the tip, beside each other: a refusal before a review that never ran, else a pass. Origin's
   * own landings (`carry`) are on main already: nothing here answers for them. The files the train rebuilt need no review,
   * but the proof that they are what their generators give for this tip; without it there is no verdict, so no landing.
   */
  readonly tip: (
    base: string,
    tip: string,
    members: readonly Member[],
    stop: AbortSignal | null,
  ) => Promise<TrainKernelReview>
}

export function createMemberReviews(d: {
  readonly repo: string
  readonly kernelReview: KernelReview
}): MemberReviews {
  const { repo, kernelReview } = d
  /** Range -> did its review pass (pending while it runs). */
  const passes = new Map<string, Promise<boolean>>()
  const keyOf = (r: MemberRange): string => {
    const trees = git(repo, ['rev-parse', `${r.pre}^{tree}`, `${r.tip}^{tree}`]).out.split('\n')
    return [r.base, ...r.ahead, r.member.sha, ...trees, ...r.alsoKernel].join(' ')
  }
  const member = async (r: MemberRange, stop: AbortSignal | null): Promise<TrainKernelReview> => {
    stop?.throwIfAborted()
    const key = keyOf(r)
    const known = passes.get(key)
    if (known && (await unlessStopped(known, stop))) return PASS
    const answer = (async () =>
      kernelReview({
        ...{ kind: 'commit', repo, commit: r.tip, base: r.pre, branch: r.member.name },
        alsoKernel: r.alsoKernel,
        stop,
      }))()
    passes.set(
      key,
      answer.then(
        a => reviewOutcome(a).kind === 'pass',
        () => false, // stopped or thrown: whoever started it sees that, anyone else reviews the range again
      ),
    )
    return answer
  }
  const tip: MemberReviews['tip'] = async (base, head, members, stop) => {
    const faulted = (err: unknown): TrainKernelReview => {
      stop?.throwIfAborted()
      const why = err instanceof Error ? err.message : String(err)
      const note = `landing-tip kernel review threw: ${why}`
      return { kind: 'infra_fault', ok: false, fault: 'no_verdict', note }
    }
    try {
      const { steps, rebuilt } = tipSteps(repo, base, head, members)
      const asked = steps.filter(r => !r.member.carry).map(r => member(r, stop))
      asked.push(rebuiltFilesInChild({ repo, tip: head, files: rebuilt }, stop))
      const answers = await Promise.all(asked.map(a => a.catch(faulted)))
      const first = (kind: 'violation' | 'infra_fault') =>
        answers.find(a => reviewOutcome(a).kind === kind)
      return first('violation') ?? first('infra_fault') ?? PASS
    } catch (err) {
      return faulted(err)
    }
  }
  return { member, tip }
}

/** `p`, or the rejection of `stop` if that comes first. */
async function unlessStopped<T>(p: Promise<T>, stop: AbortSignal | null): Promise<T> {
  if (!stop) return p
  const stopped = Promise.withResolvers<never>()
  const end = () => stopped.reject(stop.reason)
  stop.addEventListener('abort', end, { once: true })
  try {
    return await Promise.race([p, stopped.promise])
  } finally {
    stop.removeEventListener('abort', end)
  }
}

/** merge-train-compose-child.mts `buildTipInChild`, as the stacked candidate composes. */
type BuildTip<R> = (repo: string, base: string, branches: readonly Member[]) => Promise<R>

/**
 * `build` for a group gated ahead of time: without the kernel branches whose review already fails. The preflight takes
 * them out once the group is the head; gated with them, the result would be lost for the others. Only a branch that
 * touches the kernel lane and carries no `Reviewed-by:` is asked before the gate starts (it passes there only on a format-
 * or type-only edit). Its answer is kept for the checks beside that gate, and a group without such a branch never waits.
 * `stop` is the group's own: once the train has no use for it, its review ends and this rejects.
 */
export function withoutUnreviewed<
  R extends { readonly tip: string; readonly included: readonly Member[] },
>(build: BuildTip<R>, reviews: MemberReviews) {
  return async function compose(
    repo: string,
    base: string,
    branches: readonly Member[],
    stop: AbortSignal,
  ): Promise<R> {
    const built = await build(repo, base, branches)
    const at = { repo, baseSha: base, tip: built.tip }
    const suspects = kernelMembers({ ...at, members: built.included }).filter(
      b => !hasReviewTrailer(repo, base, b.sha),
    )
    if (!suspects.length) return built
    const asked = tipSteps(repo, base, built.tip, built.included).steps.filter(r =>
      suspects.includes(r.member),
    )
    const refused = await Promise.all(
      asked.map(async r =>
        reviewOutcome(await reviews.member(r, stop)).kind === 'violation' ? r.member.name : null,
      ),
    )
    const rest = branches.filter(b => !refused.includes(b.name))
    return rest.length < branches.length ? compose(repo, base, rest, stop) : built
  }
}

const hasReviewTrailer = (repo: string, base: string, sha: string): boolean =>
  git(repo, ['log', '--format=%(trailers:key=Reviewed-by,valueonly)', `${base}..${sha}`]).out !== ''
