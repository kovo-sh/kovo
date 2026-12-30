/** The `PRE_ENQUEUE_FAIL` line's failure fields (pre-enqueue-check.mts `formatPreEnqueueLine`). */
import type { PreEnqueueFailure } from './pre-enqueue-check.mts'
import { preEnqueueContractFailure } from './pre-enqueue-static-ratchets.mts'

/** Files named on one `failed=` field before `,+<n>` (the dispatch log line stays one readable line). */
const FAILED_FILES_SHOWN = 6
const FIRST_ERROR_CHARS = 160

/** ` failed=<f>[,<f>…][,+<n>] [log=<path>] first_error="<line>"`: what failed, readable from the one log line. */
export function failureFields(r: PreEnqueueFailure): string {
  const shown = r.failedFiles.slice(0, FAILED_FILES_SHOWN)
  const more = r.failedFiles.length - shown.length
  const failed = shown.length
    ? ` failed=${[...shown, ...(more ? [`+${more}`] : [])].join(',')}`
    : ''
  const line = r.firstError.replace(/\s+/g, ' ').replaceAll('"', "'").trim()
  const clipped =
    line.length > FIRST_ERROR_CHARS ? `${line.slice(0, FIRST_ERROR_CHARS - 1)}…` : line
  const contract = preEnqueueContractFailure(r)?.failedContractSuites ?? []
  const suites = contract.length ? ` failed_contract_suites=${contract.join(',')}` : ''
  const log = r.log ? ` ${r.log}` : ''
  return `${failed}${suites}${log}${clipped ? ` first_error="${clipped}"` : ''}`
}
