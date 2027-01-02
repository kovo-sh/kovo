/**
 * The R3-05 kernel review of a merge-train group, one branch at a time. Every member is reviewed on exactly what its own
 * step adds to the tip, so a trailer of one branch never answers for another's edit, and a refusal names its branch.
 *
 * `tip` is the ONE question every landing asks (merge-batch-spec-checks.mts `createTipChecks`, which
 * merge-batch-land-group.mts reads before each publish): was every member reviewed on the base this tip lands on? It reads
 * the steps off the tip itself, so how the group came about (first gate, top-up, moved base, split, lost push, a stacked
 * group's reused gate) does not matter.
 *
 * The preflight and every tip check of a run share one instance, and so do all passes of a queue cycle. A review that
 * passed, or still runs, answers for the same range again: same base commit, same members ahead, same trees before and
 * after. So a group on an unmoved base is not reviewed twice, and on a moved one each member is reviewed once more.
 */
import { git } from './merge-batch-git.mts'
import { kernelMembers } from './merge-batch-kernel-isolation.mts'
import type { KernelReview, Member } from './merge-batch-run-state.mts'
import { reviewOutcome } from './merge-infra-verdict.mts'
import type { TrainKernelReview } from './merge-train-kernel-review.mts'

/** What one member's step adds: `pre..tip`, on a group composed on `base`. */
export interface MemberRange {
  /** With origin's own landings ahead (`carry`), the tip of those: that is the base the group lands on. */
  readonly base: string
  /** Heads of the members composed before it, in order. */
  readonly ahead: readonly string[]
  readonly member: Member
  readonly pre: string
  readonly tip: string
}

/**
 * The steps of `base..tip`, one per member that brought commits. Together they are the whole range: a fast-forwarded
 * branch owns its commits up to its head, a merged one its merge commit, and the last one also what the train put on top
 * (rebuilt generated files). Throws when the tip holds a step of no member.
 */
export function memberRanges(
  repo: string,
  base: string,
  tip: string,
  members: readonly Member[],
): MemberRange[] {
  const args = ['log', '--first-parent', '--reverse', '--format=%H %P', `${base}..${tip}`]
  const lines = git(repo, args).out.split('\n').filter(Boolean)
  const commits = lines.map(l => l.split(' '))
  const ranges: MemberRange[] = []
  let left = [...members]
  let [pre, next] = [base, 0]
  let on: Pick<MemberRange, 'base' | 'ahead'> = { base, ahead: [] }
  const stepEnd = (m: Member): number => {
    const own = commits.findIndex(([sha], i) => i >= next && sha === m.sha)
    if (own >= 0) return own
    const [, first, second] = commits[next] ?? []
    return first === pre && second === m.sha ? next : -1
  }
  for (;;) {
    const member = left.find(m => stepEnd(m) >= 0)
    if (!member) break
    const end = stepEnd(member)
    const head = commits[end]![0]!
    ranges.push({ ...on, member, pre, tip: head })
    on = member.carry ? { base: head, ahead: [] } : { ...on, ahead: [...on.ahead, member.sha] }
    left = left.filter(m => m !== member)
    ;[pre, next] = [head, end + 1]
  }
  const isIn = (m: Member) =>
    git(repo, ['merge-base', '--is-ancestor', m.sha, pre], { allowFail: true }).ok
  const lost = left.filter(m => !isIn(m)).map(m => m.name)
  const last = ranges.pop()
  if (lost.length || (!last && base !== tip))
    throw new Error(`tip ${tip} has no step of ${lost.join(', ') || 'any member'}`)
  return last ? [...ranges, { ...last, tip }] : []
}

const PASS: TrainKernelReview = { kind: 'pass', ok: true, note: '' }

export interface MemberReviews {
  /** The review of one member's step. An aborted `stop` rejects. */
  readonly member: (r: MemberRange, stop: AbortSignal | null) => Promise<TrainKernelReview>
  /**
   * Every member's review on the tip, beside each other: a refusal before a review that never ran, else a pass. Origin's
   * own landings (`carry`) are on main already: nothing here answers for them.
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
    return [r.base, ...r.ahead, r.member.sha, ...trees].join(' ')
  }
  const member = async (r: MemberRange, stop: AbortSignal | null): Promise<TrainKernelReview> => {
    stop?.throwIfAborted()
    const key = keyOf(r)
    const known = passes.get(key)
    if (known && (await unlessStopped(known, stop))) return PASS
    const answer = (async () =>
      kernelReview({
        ...{ kind: 'commit', repo, commit: r.tip, base: r.pre, branch: r.member.name },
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
      const own = memberRanges(repo, base, head, members).filter(r => !r.member.carry)
      const answers = await Promise.all(own.map(r => member(r, stop).catch(faulted)))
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
 */
export function withoutUnreviewed<
  R extends { readonly tip: string; readonly included: readonly Member[] },
>(build: BuildTip<R>, reviews: MemberReviews): BuildTip<R> {
  return async function compose(repo, base, branches): Promise<R> {
    const built = await build(repo, base, branches)
    const at = { repo, baseSha: base, tip: built.tip }
    const suspects = kernelMembers({ ...at, members: built.included }).filter(
      b => !hasReviewTrailer(repo, base, b.sha),
    )
    if (!suspects.length) return built
    const steps = memberRanges(repo, base, built.tip, built.included)
    const refused = await Promise.all(
      steps
        .filter(r => suspects.includes(r.member))
        .map(async r =>
          reviewOutcome(await reviews.member(r, null)).kind === 'violation' ? r.member : null,
        ),
    )
    const rest = branches.filter(b => !refused.some(x => x?.name === b.name))
    return rest.length < branches.length ? compose(repo, base, rest) : built
  }
}

const hasReviewTrailer = (repo: string, base: string, sha: string): boolean =>
  git(repo, ['log', '--format=%(trailers:key=Reviewed-by,valueonly)', `${base}..${sha}`]).out !== ''
