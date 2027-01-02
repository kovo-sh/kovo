/**
 * PARITY-PIN-SCOPE b: a speculative batch gate selects the UNION of each member's own selection, never the selection
 * of its whole `onSha..tip` diff. One member that adds a parity pin (test-impact `dataFileRoute` kernel-metadata: the
 * always-on parity set) then no longer turns that route on for every other member of the batch.
 *
 * Member j's own selection is the gate plan (`worker-gate.sh --print-plan`, via the shared merge-tip-plan TipPlans) of
 * its claimed sha over its own diff: `merge-base(onSha, member)..member`. The gate then runs a `residual` request over
 * the union (merge-batch-shard-request.mts: the tip selection restricted to it; its PASS owes the post-merge full
 * sweep, which still runs all parity as the safety net).
 *
 * The head gate (k = 0, built on main) keeps today's whole-diff selection (DEFAULT_SHARD_REQUEST). A stacked gate
 * (k > 0) always uses its members' union, a one-member batch included: its whole-diff default diffs from
 * `merge-base(main, tip)` and so would also cover every earlier speculative member's files. Fail closed to the default
 * when any member's plan is the `full` lane, any member's own diff or plan cannot be computed, or the union is empty.
 * Every speculative gate logs ONE `SPECULATIVE_MEMBER_UNION` line: per-member counts + union count.
 */
import { gitVerdict, trainGit } from './merge-infra-git.mts'
import { assertNever } from './merge-infra-verdict.mts'
import { DEFAULT_SHARD_REQUEST, type ShardRequest } from './merge-batch-shard-request.mts'
import type { GatePriorityLane } from './gate-priority-lane.mts'
import type { TipPlans } from './merge-tip-plan.mts'

export interface SpecMember {
  readonly name: string
  readonly sha: string
}
/** One member of the speculative batch gated at `gateTip` (built on `onSha`). */
export interface MemberPlanAt {
  readonly onSha: string
  readonly gateTip: string
  readonly member: SpecMember
  /** The lane of the gate it plans for: the plan's pool pick yields exactly when that gate's does. */
  readonly priorityLane: GatePriorityLane
  /** Aborted once the train drops the batch: the plan is cancelled. */
  readonly dropped: AbortSignal
}
/** A member's own selection: scoped test files (present in the gate tip), the full lane, or no answer. */
export type MemberSelection =
  | {
      readonly kind: 'selected'
      readonly files: readonly string[]
      /** Selected files absent from the gate tip (deleted on the base since the member forked): dropped. */
      readonly absent: number
    }
  | { readonly kind: 'full'; readonly reason: string }
  | { readonly kind: 'unavailable'; readonly reason: string }
export type SelectMember = (at: MemberPlanAt) => Promise<MemberSelection>

const SHA_RE = /^[0-9a-f]{40}(?:[0-9a-f]{24})?$/
const errText = (err: unknown) => (err instanceof Error ? err.message : String(err))
const countOf = (s: MemberSelection): string => {
  switch (s.kind) {
    case 'selected':
      return s.absent ? `${s.files.length}(-${s.absent}absent)` : String(s.files.length)
    case 'full':
      return 'FULL'
    case 'unavailable':
      return '?'
    default:
      return assertNever(s)
  }
}

/** The speculative gate `k`'s request: the members' selection union, or (fail closed) the whole-diff default. */
export async function memberUnionRequest(
  at: {
    readonly k: number
    readonly onSha: string
    readonly gateTip: string
    readonly members: readonly SpecMember[]
    readonly priorityLane: GatePriorityLane
    readonly dropped: AbortSignal
  },
  select: SelectMember,
  log: (line: string) => void,
): Promise<ShardRequest> {
  const head = `SPECULATIVE_MEMBER_UNION gate=${at.k} on=${at.onSha} tip=${at.gateTip}`
  if (at.k === 0) {
    log(`${head} members=${at.members.length} request=default reason=head_gate`)
    return DEFAULT_SHARD_REQUEST
  }
  const { onSha, gateTip, priorityLane, dropped } = at
  const picks = await Promise.all(
    at.members.map(member =>
      select({ onSha, gateTip, member, priorityLane, dropped }).catch(
        (err: unknown): MemberSelection => ({
          kind: 'unavailable',
          reason: `member select threw: ${errText(err)}`,
        }),
      ),
    ),
  )
  const counts = at.members.map((m, i) => `${m.name}:${countOf(picks[i]!)}`).join(',')
  const files = new Set<string>()
  for (const [i, p] of picks.entries()) {
    const name = at.members[i]!.name
    switch (p.kind) {
      case 'selected':
        for (const f of p.files) files.add(f)
        break
      case 'full':
      case 'unavailable': {
        const why = `member_${p.kind}:${name} detail=${JSON.stringify(p.reason)}`
        log(`${head} members=${counts} request=default reason=${why}`)
        return DEFAULT_SHARD_REQUEST
      }
      default:
        return assertNever(p)
    }
  }
  if (!files.size) {
    log(`${head} members=${counts} union=0 request=default reason=empty_union`)
    return DEFAULT_SHARD_REQUEST
  }
  log(`${head} members=${counts} union=${files.size} request=residual`)
  return { kind: 'residual', files: [...files].sort() }
}

/**
 * Production member selection (merge-batch.mjs): `merge-base(onSha, member)` through the train git runner, then the
 * shared tip plan of (that base, the member's sha): the same `--print-plan` placement (local checkout / pool trip)
 * the gate's own selection uses. A plan deferred to a shard node (pool capacity) has no node here: `unavailable`.
 */
export function memberSelector(tipPlans: TipPlans, repo: string, baseRef: string): SelectMember {
  return async ({ onSha, gateTip, member, priorityLane, dropped }) => {
    const mb = gitVerdict(
      trainGit(repo, ['merge-base', onSha, member.sha], process.env),
      'git merge-base',
      [0],
    )
    if (mb.kind !== 'verdict')
      return { kind: 'unavailable', reason: `merge_base_${mb.fault}: ${mb.detail}` }
    const baseSha = mb.stdout.trim()
    if (!SHA_RE.test(baseSha))
      return { kind: 'unavailable', reason: `merge_base_unreadable: ${JSON.stringify(baseSha)}` }
    const sel = await tipPlans.selection({
      repo,
      baseRef,
      baseSha,
      tipSha: member.sha,
      label: `member-plan ${member.name}`,
      shardRequest: DEFAULT_SHARD_REQUEST,
      priorityLane,
      // A plan only: no gate command, log, timings or shard placement (a deferred plan is `unavailable` below).
      gateCmd: '',
      logPath: '',
      timingsPath: '',
      dropped,
      placeFirst: () => Promise.reject(new Error('a member plan never places a shard')),
    })
    switch (sel.kind) {
      case 'fallback':
        return { kind: 'unavailable', reason: `member plan fallback: ${sel.reason}` }
      case 'deferred':
        return { kind: 'unavailable', reason: `member plan deferred: ${sel.reason}` }
      case 'selected': {
        if (sel.lane === 'full') return { kind: 'full', reason: sel.reason }
        const ls = gitVerdict(
          trainGit(
            repo,
            ['ls-tree', '-r', '-z', '--name-only', gateTip, '--', 'tests'],
            process.env,
          ),
          'git ls-tree',
          [0],
        )
        if (ls.kind !== 'verdict')
          return { kind: 'unavailable', reason: `gate_tip_ls_tree_${ls.fault}: ${ls.detail}` }
        const present = new Set(ls.stdout.split('\0'))
        const files = sel.files.filter(f => present.has(f))
        return { kind: 'selected', files, absent: sel.files.length - files.length }
      }
      default:
        return assertNever(sel)
    }
  }
}
