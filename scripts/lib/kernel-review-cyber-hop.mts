/**
 * R3-05 reviewer exit-42 hop decision (scripts/lib/kovo-dispatch-kernel-review.mjs `runReviewPass`). No policy of its
 * own: the reviewer session's fresh `<worktree>/.kovo-handoff.json` (the reviewer always runs `--mode implement`, a
 * writer mode; only a record written at/after the session start counts) is classified by the shared
 * dispatch-outcome `classifySyntheticHandoff`, and the hop target is the shared Tier-1.5 rule dispatch-cyber-env
 * `cyberHopTier` (the one kovo-dispatch-escalation `nextEscalationModel` takes): only a `genuine-safety-stop` with the
 * cyber custody file provisioned hops to `opus-cyber`. A model downgrade, fallback credit, transient / unreadable /
 * missing record (a remote session's record never crosses back) all fail closed. A session that committed before it
 * was stopped (record `postCommit`, or the branch head moved under it) never hops: its commits would otherwise ride
 * on the next session's verdict.
 */
import { join } from 'node:path'
import { cyberEnvPresent, cyberHopTier } from './dispatch-cyber-env.mts'
import {
  classifySyntheticHandoff,
  HANDOFF_FILENAME,
  readFreshHandoff,
} from './dispatch-outcome.mts'

/** The reviewer's plain tier (`--expected-model claude-opus-5-5`) on the shared ladder. */
const REVIEWER_TIER = 'opus'

export type ReviewerCyberHop =
  | { readonly kind: 'hop'; readonly model: string; readonly line: string }
  | { readonly kind: 'refused'; readonly reason: string; readonly line: string }

/**
 * Decide the one hop after a reviewer exit 42. `startedAt` = the session's start (epoch ms; older records are
 * stale), `committed` = the branch head moved during the session (or could not be resolved).
 */
export function reviewerCyberHop(input: {
  readonly job: { readonly stream: string; readonly localWorktree: string }
  readonly startedAt: number
  readonly committed: boolean
  readonly env: NodeJS.ProcessEnv
}): ReviewerCyberHop {
  const path = join(input.job.localWorktree, HANDOFF_FILENAME)
  const record = readFreshHandoff(path, { notBefore: input.startedAt })
  const { verdict } = classifySyntheticHandoff(record)
  const tag = `[kovo-dispatch] KERNEL_REVIEW_CYBER_HOP job=${input.job.stream}`
  const refused = (reason: string): ReviewerCyberHop => ({
    kind: 'refused',
    reason,
    line: `${tag} refused=${reason} verdict=${verdict}`,
  })
  if (input.committed || record?.postCommit != null) return refused('post-commit')
  const model = cyberHopTier(REVIEWER_TIER, verdict, () => cyberEnvPresent(input.env))
  if (!model) return refused('no-cyber-hop')
  return { kind: 'hop', model, line: `${tag} from=${REVIEWER_TIER} to=${model} verdict=${verdict}` }
}
