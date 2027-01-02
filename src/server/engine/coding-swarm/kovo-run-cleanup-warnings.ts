/**
 * `kovo-run` rendering of a round's `afterEach` cleanup failures (`ProofCleanupWarning`): never swallowed, always
 * printed above the round (an explore table) or directly under the `--prove` verdict header, so a cleanup that left
 * state behind is read before the rest of the verdict. The explore `--json` document carries them as the leading
 * `cleanup_warnings` key; the `--prove --json` v2 document as its `cleanup` lines.
 */
import { assertNever } from '../../run-status.ts'
import type { ProofCleanupWarning } from '../../core/ports/kovo-scan-runtime.ts'

/** One human-readable line per warning (explore text table). */
export function renderCleanupWarningLine(w: ProofCleanupWarning): string {
  const round = `r${w.round === 0 ? 'explore' : w.round}`
  switch (w.kind) {
    case 'non_2xx':
      return `cleanup_warning ${round}: afterEach ${w.method} ${w.path} -> ${w.status}`
    case 'threw':
      return `cleanup_warning ${round}: afterEach threw ${w.name}: ${w.message}`
    case 'abandoned':
      return w.progress === 'in_flight'
        ? `cleanup_warning ${round}: afterEach ran out of time before it finished; its writes may not have landed`
        : `cleanup_warning ${round}: afterEach never ran: an earlier cleanup used up the time limit`
    default:
      return assertNever(w, 'ProofCleanupWarning')
  }
}

/** The leading `cleanup_warnings` key of a `--prove` / `--json` document (absent: no warning). */
export const cleanupWarningsKey = (
  warnings: readonly ProofCleanupWarning[] | undefined,
): { readonly cleanup_warnings?: readonly ProofCleanupWarning[] } =>
  warnings !== undefined && warnings.length > 0 ? { cleanup_warnings: warnings } : {}
