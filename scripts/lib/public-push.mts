/**
 * The one `git push` to the public remote in scripts/** (static-invariants/one-public-push-door.mts). It first reads
 * every commit origin does not have yet (public-push-guard.mts) and pushes only when none holds private content; when
 * the check cannot run, nothing is pushed either. Callers: the merge train's landing and catch-up push
 * (merge-batch-publish.mts), the CI healer (ci-heal-job.mts), and `merge-stream.sh --push` through the command line
 * (public-push-cli.mts). A caller that moves the local branch first asks `checkPublic` before it does, so that a refused
 * commit never stays on it.
 */
import { clearLandingPushIncident } from './merge-batch-push-incident.mts'
import type { RunHook } from './merge-batch-publish.mts'
import {
  PRIVATE_CONTENT_REMEDY,
  formatPrivateFinding,
  guardPublicRange,
} from './public-push-guard.mts'

/** Why the guard refused: private content in the commits, or no verdict on them (the check could not run). */
export type PushRefusal = 'private_content' | 'push_guard_fault'

export interface RefusedPush {
  readonly kind: 'refused'
  readonly block: PushRefusal
  readonly reason: string
}
export type PublicPush =
  | { readonly kind: 'ran'; readonly result: ReturnType<RunHook> }
  | RefusedPush

/** A commit to become origin's `branch`. */
interface PublicTarget {
  readonly repo: string
  readonly branch: string
  readonly sha: string
  readonly env: Readonly<Record<string, string | undefined>>
}

/** Would the guard refuse to push `sha` as origin's `branch`? null: no. */
export function checkPublic({ repo, branch, sha, env }: PublicTarget): RefusedPush | null {
  const verdict = guardPublicRange({ repo, target: branch, head: sha }, env)
  switch (verdict.kind) {
    case 'clean':
      return null
    case 'unchecked': {
      const reason = `private content not checked, nothing pushed: ${verdict.reason}`
      return { kind: 'refused', block: 'push_guard_fault', reason }
    }
    case 'private_content': {
      const found = verdict.findings.map(formatPrivateFinding).join('; ')
      const reason = `private content in commits for origin ${branch}: ${found}. ${PRIVATE_CONTENT_REMEDY}`
      return { kind: 'refused', block: 'private_content', reason }
    }
  }
}

/**
 * Pushes commit `sha` as origin's `branch` (a plain fast-forward, never forced), once the guard passed it. A push that
 * went through ends the open incident of a refused one in `stateDir`, whoever recorded it.
 */
export function pushPublic(
  o: PublicTarget & {
    /** Where the incident of a refused push is recorded (merge-batch-push-incident.mts). */
    readonly stateDir: string
    readonly run: RunHook
    readonly timeoutMs: number
  },
): PublicPush {
  const refused = checkPublic(o)
  if (refused) return refused
  const refspec = `${o.sha}:refs/heads/${o.branch}`
  // A `push.followTags` setting would publish tags nothing checked.
  const args = ['push', '--no-follow-tags', 'origin', refspec]
  const result = o.run('git', args, { cwd: o.repo, timeoutMs: o.timeoutMs })
  if (result.status === 0) clearLandingPushIncident(o.stateDir)
  return { kind: 'ran', result }
}
