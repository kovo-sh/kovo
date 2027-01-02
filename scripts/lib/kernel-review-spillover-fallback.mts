/**
 * The R3-05 reviewer: `claude-opus-5-6` for every kernel diff (operator, 2027-01-01), in a fresh session of its own.
 *
 * A session that memory ended without a verdict or a commit judged nothing: it is run again once
 * (`KERNEL_REVIEW_OOM_RERUN`). The next memory kill of the chain, and any other failed session, fails closed.
 */
import { OOM_EXIT_CODE } from './worker-memcap.mjs'

/** The R3-05 reviewer ID (the pre-merge chain, the absence proof and the post-merge lane). */
export const KERNEL_REVIEW_MODEL = 'claude-opus-5-6'
/** The reviewer until 2027-01-01. It reviews nothing any more; what it signed stays valid. */
export const KERNEL_REVIEW_NEON_MODEL = 'gemini-4-neon-high'

/** The `reason` of a reviewer that runs because memory ended the session before it. */
const SESSION_OOM = 'session_oom'
export interface KernelReviewer {
  readonly model: string
  readonly reason: 'default_opus' | 'explicit_opus' | typeof SESSION_OOM
}
interface SessionResult {
  readonly status: number | null
  readonly signal?: unknown
}

/** What says that memory ended this session (exit 137 or SIGKILL), else null. */
export function sessionMemoryKill(rev: SessionResult): string | null {
  if (rev.status === OOM_EXIT_CODE) return `exit-${OOM_EXIT_CODE}`
  return rev.status === null && rev.signal === 'SIGKILL' ? 'SIGKILL' : null
}

/**
 * The reviewer that runs the review again after a session that memory ended, and its telemetry line. The caller asks only
 * when the session left no verdict and no commit, so nothing it decided is ever overruled; null = not such a session, or
 * the one rerun is spent.
 */
export function sessionRerun(
  stream: string,
  reviewer: KernelReviewer,
  rev: SessionResult,
): { readonly reviewer: KernelReviewer; readonly line: string } | null {
  const oom = sessionMemoryKill(rev)
  if (oom === null || reviewer.reason === SESSION_OOM) return null
  const detail = JSON.stringify(`${oom}; the session left no verdict and no commit`)
  return {
    reviewer: { ...reviewer, reason: SESSION_OOM },
    line: `[kovo-dispatch] KERNEL_REVIEW_OOM_RERUN job=${stream} model=${reviewer.model} reason=${SESSION_OOM} detail=${detail}`,
  }
}
