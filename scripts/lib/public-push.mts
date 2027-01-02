/**
 * The one `git push` to the public remote in scripts/** (static-invariants/one-public-push-door.mts). It first reads
 * every commit origin does not have yet (public-push-guard.mts) and pushes only when none holds private content; when
 * the check cannot run, nothing is pushed either. Callers: the merge train's landing and catch-up push
 * (merge-batch-publish.mts), the CI healer (ci-heal-job.mts), and `merge-stream.sh --push` through the command line:
 *
 *   node scripts/lib/public-push-cli.mts --repo <dir> --branch <branch>
 */
import type { RunHook } from './merge-batch-publish.mts'
import { gitOutput } from './public-push-commits.mts'
import {
  PRIVATE_CONTENT_REMEDY,
  formatPrivateFinding,
  guardPublicRange,
} from './public-push-guard.mts'

/** Why the guard refused: private content in the commits, or a check that could not run. */
export type PushRefusal = 'private_content' | 'push_guard_fault'

export type PublicPush =
  | { readonly kind: 'ran'; readonly result: ReturnType<RunHook> }
  | { readonly kind: 'refused'; readonly block: PushRefusal; readonly reason: string }

/** Pushes commit `sha` as origin's `branch` (a plain fast-forward, never forced), once the guard passed it. */
export function pushPublic(o: {
  readonly repo: string
  readonly branch: string
  readonly sha: string
  readonly run: RunHook
  readonly timeoutMs: number
  readonly env: Readonly<Record<string, string | undefined>>
}): PublicPush {
  // Without the tracking ref nothing is known to be on origin: every commit counts as new.
  const tracking = `refs/remotes/origin/${o.branch}`
  const base = gitOutput(o.repo, ['rev-parse', '--verify', '--quiet', `${tracking}^{commit}`])
  const verdict = guardPublicRange({ repo: o.repo, base, head: o.sha }, o.env)
  switch (verdict.kind) {
    case 'unchecked': {
      const reason = `private content not checked, nothing pushed: ${verdict.reason}`
      return { kind: 'refused', block: 'push_guard_fault', reason }
    }
    case 'private_content': {
      const found = verdict.findings.map(formatPrivateFinding).join('; ')
      const reason = `private content in commits for origin ${o.branch}: ${found}. ${PRIVATE_CONTENT_REMEDY}`
      return { kind: 'refused', block: 'private_content', reason }
    }
    case 'clean': {
      const refspec = `${o.sha}:refs/heads/${o.branch}`
      // A `push.followTags` setting would publish tags nothing checked.
      const args = ['push', '--no-follow-tags', 'origin', refspec]
      return { kind: 'ran', result: o.run('git', args, { cwd: o.repo, timeoutMs: o.timeoutMs }) }
    }
  }
}
