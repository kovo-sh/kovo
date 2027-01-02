/**
 * The guard at the entry of the merge train (`merge-train-queue.mjs enqueue`, before any check is placed): private
 * content is refused while the branch is still only on our machines.
 *
 * `KOVO_PUSH_HOST=1` in the environment of the queue command and of the daemon says that this host pushes to the public
 * remote. It is set by the operator and never inferred from a remote, a file or a host name. Where it is set, a branch
 * enters only after the check ran. Where it is not (a worker, GitHub, a developer's checkout), no private sources exist
 * and the entry says that only the public checks ran. The push itself is guarded with or without it (public-push.mts).
 */
import {
  PRIVATE_CONTENT_REMEDY,
  formatPrivateFinding,
  guardPublicRange,
} from './public-push-guard.mts'

type Env = Readonly<Record<string, string | undefined>>

const PUSH_HOST_ENV = 'KOVO_PUSH_HOST'

/** What the train already landed: a branch is checked beyond it. */
const LANDED = 'refs/heads/main'

/** What the setting says; any value but `1` is a mistake, never a "no". */
function pushHost(env: Env): 'yes' | 'no' | 'invalid' {
  const value = env[PUSH_HOST_ENV] ?? ''
  return value === '1' ? 'yes' : value === '' ? 'no' : 'invalid'
}

/** What a consumer that pushes has to say at its start when its host is not set up as the one that pushes; null: nothing. */
export function pushHostWarning(env: Env): string | null {
  if (pushHost(env) === 'yes') return null
  return (
    `PUBLIC_PUSH_GUARD this consumer pushes, but ${PUSH_HOST_ENV} is not 1: branches enqueued from here are checked ` +
    'for private content only at the push'
  )
}

export type PushGuardEntry =
  | { readonly kind: 'enqueue'; readonly line: string }
  /** `retryable`: the check could not run on this host; the branch itself was not judged. */
  | { readonly kind: 'refused'; readonly retryable: boolean; readonly line: string }

export function runPublicPushEntry(
  req: { readonly repo: string; readonly branch: string; readonly sha: string },
  env: Env,
): PushGuardEntry {
  const { repo, branch, sha } = req
  const at = `sha=${sha.slice(0, 12)}`
  const host = pushHost(env)
  if (host === 'invalid') {
    const why = `${PUSH_HOST_ENV} must be 1 on the host that pushes and unset elsewhere`
    return {
      kind: 'refused',
      retryable: true,
      line: `ENQUEUE_REFUSED_PRIVATE_UNCHECKED ${at} ${why}`,
    }
  }
  if (host === 'no') {
    const line = `PUBLIC_PUSH_GUARD ${at} only the public checks ran (${PUSH_HOST_ENV} is not set: this host does not push)`
    return { kind: 'enqueue', line }
  }
  const verdict = guardPublicRange({ repo, base: LANDED, head: sha }, env, branch)
  switch (verdict.kind) {
    case 'clean':
      return { kind: 'enqueue', line: `PUBLIC_PUSH_GUARD ${at} clean (${verdict.summary})` }
    case 'unchecked': {
      const line = `ENQUEUE_REFUSED_PRIVATE_UNCHECKED ${at} private content not checked: ${verdict.reason}`
      return { kind: 'refused', retryable: true, line }
    }
    case 'private_content': {
      const places = verdict.findings.map(f => `\n  ${formatPrivateFinding(f)}`).join('')
      const line = `ENQUEUE_REFUSED_PRIVATE_CONTENT ${at} private content in the branch:${places}\n${PRIVATE_CONTENT_REMEDY}`
      return { kind: 'refused', retryable: false, line }
    }
  }
}
