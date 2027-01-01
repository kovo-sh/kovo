/**
 * `check-post-merge-review.mts --except`: records the owner's decision to ship one release commit with one known P0, or
 * with `--dry-run` only prints the record.
 *
 * `GrantedException` is the only exception record `appendLedger` takes, and `grantException` is the only function that
 * makes one: its brand is not exported. It takes a P0 of the ledger that blocks exactly that commit now: an open one, or one
 * that main closed with a fix this commit lacks and that no proof clears. Everything else throws `NoReleaseExceptionError`, and nothing is recorded.
 */
import { backlogPathForLedger } from './pmr-backlog-reconcile.mts'
import { absenceProofOf } from './post-merge-review-absence-proof-record.mts'
import { unfiledBacklogP0s } from './post-merge-review-backlog-p0.mts'
import {
  appendLedger,
  foldLedger,
  isOpenP0,
  readRequiredLedger,
  UnreadableLedgerError,
} from './post-merge-review-ledger.mts'
import {
  exceptedLine,
  FULL_COMMIT_RE,
  isOneLine,
  type ReleaseExceptionRecord,
} from './post-merge-review-release-exception-record.mts'
import { judgeRelease, resolveCommit } from './post-merge-review-release-scope.mts'

declare const granted: unique symbol
/** An exception this module made. A record read back from a ledger is none. */
export type GrantedException = ReleaseExceptionRecord & { readonly [granted]: true }

class NoReleaseExceptionError extends Error {}

export interface ExceptOpts {
  readonly root: string
  readonly ledger: string
  readonly id: string
  /** The release commit as the user gave it. */
  readonly commit: string
  readonly decision: string
  readonly by: string
  readonly reason: string
  readonly dryRun: boolean
  readonly json: boolean
}

function grantException(o: ExceptOpts, env: NodeJS.ProcessEnv): GrantedException {
  const { root, ledger, id, commit: release, decision, by, reason } = o
  const refuse = (why: string): never => {
    throw new NoReleaseExceptionError(why)
  }
  for (const [flag, text] of Object.entries({ decision, by, reason }))
    if (!isOneLine(text)) refuse(`--${flag} must be a text on one line`)
  if (!FULL_COMMIT_RE.test(release)) refuse(`--commit ${release} is not the full sha of a commit`)
  const resolved = resolveCommit(root, release)
  if (resolved === '') refuse(`--commit ${release} does not resolve to a commit in ${root}`)
  if (resolved !== release)
    refuse(`--commit ${release} is not the full sha of a commit, it names ${resolved}`)

  const { records, absenceProofs, releaseExceptions, malformed } = readRequiredLedger(ledger)
  if (malformed > 0) refuse(`${malformed} unparsable ledger line(s): any may be about ${id}`)
  const f = foldLedger(records).findings.find(x => x.id === id)
  if (!f) {
    const { blocking, fixed } = unfiledBacklogP0s(backlogPathForLedger(ledger, env), records)
    if ([...blocking, ...fixed].some(row => row.id === id))
      refuse(
        `${id} is a P0 that only the backlog names, and only a finding of the ledger can have an exception: ` +
          `file it first with --file ${id} --findings <json file>`,
      )
    throw new NoReleaseExceptionError(`unknown finding id ${id}`)
  }
  if (f.status === 'overridden') refuse(`finding ${id} is overridden: it blocks no release`)
  if (f.severity !== 'P0') refuse(`finding ${id} is a ${f.severity}: only a P0 blocks a release`)
  const earlier = releaseExceptions.find(e => e.id === id && e.release === release)
  if (earlier)
    refuse(`finding ${id} already has an exception for ${release}, by decision ${earlier.decision}`)
  const judged = judgeRelease(
    root,
    release,
    isOpenP0(f) ? { open: [f], closed: [] } : { open: [], closed: [f] },
  )
  const verdict = judged.open.get(id) ?? judged.closed.get(id)
  if (verdict?.kind !== 'blocking')
    throw new NoReleaseExceptionError(`finding ${id} does not block ${release}`)
  const closing = () => resolveCommit(root, f.closedBy)
  if (
    verdict.reason === 'restored_by_revert' &&
    absenceProofOf(absenceProofs, { id, release, closing })
  )
    refuse(`finding ${id} is proven absent from ${release}: it does not block it`)
  const record: ReleaseExceptionRecord = {
    ...{ kind: 'release_exception', id, release, decision, by, reason },
    ts: new Date().toISOString(),
  }
  return record as GrantedException
}

/** Exit code: 0 recorded (or printed, with `--dry-run`), 1 refused. */
export function exceptFinding(
  o: ExceptOpts,
  env: NodeJS.ProcessEnv,
  { out, err }: Record<'out' | 'err', (line: string) => void>,
): number {
  try {
    const exception = grantException(o, env)
    if (!o.dryRun) appendLedger(o.ledger, [exception])
    if (o.json) out(JSON.stringify({ ok: true, dryRun: o.dryRun, exception }))
    else out(o.dryRun ? JSON.stringify(exception) : exceptedLine(exception))
    err(o.dryRun ? 'dry run: nothing is recorded' : `recorded in ${o.ledger}`)
    return 0
  } catch (e) {
    if (!(e instanceof NoReleaseExceptionError) && !(e instanceof UnreadableLedgerError)) throw e
    const error = `no exception, nothing is recorded: ${e.message}`
    if (o.json) out(JSON.stringify({ ok: false, error }))
    err(error)
    return 1
  }
}
