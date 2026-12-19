/**
 * The close verdict of one landed P0 binding (post-merge-p0-dispatch.mts `closeLandedFixes`), contained per id: a
 * throwing main read (closeVerdictOnMain's tests/QUARANTINE.json at the landed head: missing, unparseable, git fault)
 * names no verdict on THIS finding: it routes through the merge-infra-verdict table (faultOutcome `no_verdict`) and is
 * a `skip` whose reason is that outcome's kind, `infra_fault` (the finding stays open for the next landing), never
 * aborting the close loop for the other ids.
 */
import { closeVerdictOnMain } from './flaky-quarantine-sweep.mts'
import { faultOutcome } from './merge-infra-verdict.mts'
import { type FindingRecord, type WrittenCloseVerdict } from './post-merge-review-ledger.mts'

/** `close`: write `verdict`; `skip`: leave the id as is (`reason` for the CLOSE_SKIPPED line, `detail` for a fault). */
export type P0CloseRead =
  | { readonly kind: 'close'; readonly verdict: WrittenCloseVerdict }
  | { readonly kind: 'skip'; readonly reason: string; readonly detail: string }

const skip = (reason: string, detail = ''): P0CloseRead => ({ kind: 'skip', reason, detail })

/** A main read that named no verdict -> skip, its reason/detail taken from the table's outcome. */
function faultSkip(detail: string): P0CloseRead {
  const o = faultOutcome('no_verdict', detail)
  return skip(o.kind, o.kind === 'violation' ? o.note : o.detail)
}

/** The folded ledger state of a landed id (`undefined`: no such finding). */
type FoldedFinding = Pick<FindingRecord, 'id' | 'file' | 'ruleId'> & { readonly status: string }

/** Close verdict of `f` at main `headSha` of `repo`. */
export function readP0Close(
  f: FoldedFinding | undefined,
  repo: string,
  headSha: string,
): P0CloseRead {
  if (!f) return skip('unknown id')
  if (f.status !== 'open') return skip(f.status)
  let verdict: WrittenCloseVerdict | null
  try {
    verdict = closeVerdictOnMain(f, repo, headSha)
  } catch (err) {
    return faultSkip(String((err as Error)?.message ?? err))
  }
  return verdict ? { kind: 'close', verdict } : skip('quarantine_on_main')
}
