/**
 * The guard at the entry of the merge train: private content is refused while the branch is still only on our machines.
 * `enqueueBranch` (merge-train-queue-store.mts) asks it for every ticket, whoever queues it; `merge-train-queue.mjs
 * enqueue` asks it once more before it places any check.
 *
 * A private sources file at its place (private-sources.mts) says that this host checks. Without one (a worker, GitHub, a
 * developer's checkout) the entry says that only the public checks ran. Nothing is lost by that: the push itself always
 * needs a usable file (public-push.mts). A file that is there and broken lets nothing in.
 */
import { hasPrivateSources } from './private-sources.mts'
import {
  PRIVATE_CONTENT_REMEDY,
  formatPrivateFinding,
  guardPublicRange,
} from './public-push-guard.mts'

type Env = Readonly<Record<string, string | undefined>>

/** The branch every ticket lands on: a head is compared with what origin has of it. */
const TARGET = 'main'

export interface PushGuardEntry {
  /** `unchecked`: the check could not run on this host; the branch itself was not judged, so the same enqueue is tried again. */
  readonly kind: 'enqueue' | 'refused' | 'unchecked'
  readonly line: string
}

/** `code` of the error `enqueueBranch` throws for an `unchecked` head (transient, like a busy queue lock). */
export const PRIVATE_CONTENT_UNCHECKED = 'EPRIVATECONTENTUNCHECKED'

export function runPublicPushEntry(
  req: { readonly repo: string; readonly branch: string; readonly sha: string },
  env: Env,
): PushGuardEntry {
  const { repo, branch, sha } = req
  const at = `sha=${sha.slice(0, 12)}`
  if (!hasPrivateSources(env)) {
    const line = `PUBLIC_PUSH_GUARD ${at} only the public checks ran (no private sources file on this host)`
    return { kind: 'enqueue', line }
  }
  const verdict = guardPublicRange({ repo, target: TARGET, head: sha }, env, branch)
  switch (verdict.kind) {
    case 'clean':
      return { kind: 'enqueue', line: `PUBLIC_PUSH_GUARD ${at} clean (${verdict.summary})` }
    case 'unchecked': {
      const line = `ENQUEUE_REFUSED_PRIVATE_UNCHECKED ${at} private content not checked: ${verdict.reason}`
      return { kind: 'unchecked', line }
    }
    case 'private_content': {
      const places = verdict.findings.map(f => `\n  ${formatPrivateFinding(f)}`).join('')
      const line = `ENQUEUE_REFUSED_PRIVATE_CONTENT ${at} private content in the branch:${places}\n${PRIVATE_CONTENT_REMEDY}`
      return { kind: 'refused', line }
    }
  }
}
