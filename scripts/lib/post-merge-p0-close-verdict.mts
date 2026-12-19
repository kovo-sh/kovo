/**
 * The close verdict of one landed P0 binding (post-merge-p0-dispatch.mts `closeLandedFixes`), decided per id from the
 * folded ledger alone. tests/QUARANTINE.json is capped at zero cases (`maxQuarantinedCases: 0`, enforced by
 * test-tiers.ts `checkQuarantineManifest` on every merged tree), so a legacy quarantine-expiry finding's entries have
 * left every landed head by construction: it closes on `quarantine_left_main` at that head, every other on `fix`.
 */
import {
  type FindingRecord,
  isQuarantineFinding,
  type WrittenCloseVerdict,
} from './post-merge-review-ledger.mts'

/** `close`: write `verdict`; `skip`: leave the id as is (`reason` for the CLOSE_SKIPPED line, `detail` for a fault). */
export type P0CloseRead =
  | { readonly kind: 'close'; readonly verdict: WrittenCloseVerdict }
  | { readonly kind: 'skip'; readonly reason: string; readonly detail: string }

const skip = (reason: string): P0CloseRead => ({ kind: 'skip', reason, detail: '' })

/** The folded ledger state of a landed id (`undefined`: no such finding). */
type FoldedFinding = Pick<FindingRecord, 'id' | 'file' | 'ruleId'> & { readonly status: string }

/** Close verdict of `f` at main `headSha` (`_repo`: the caller's checkout, unread since the quarantine cap is 0). */
export function readP0Close(
  f: FoldedFinding | undefined,
  _repo: string,
  headSha: string,
): P0CloseRead {
  if (!f) return skip('unknown id')
  if (f.status !== 'open') return skip(f.status)
  const verdict: WrittenCloseVerdict = isQuarantineFinding(f)
    ? { kind: 'quarantine_left_main', mainSha: headSha }
    : { kind: 'fix' }
  return { kind: 'close', verdict }
}
