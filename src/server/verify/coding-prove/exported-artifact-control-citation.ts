/**
 * Which recorded exchange an `exported_artifact_read` control slot cites (`layer: verify`, pure). A slot never
 * cherry-picks a refusal: an answer the kernel cannot credit as one outranks every refusal, whichever came first.
 */
import { assertNever } from '../../run-status.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'

/** Whose refusal the slot cites: a credential-free sender's, or another tenant's principal's. */
export type ControlSender = 'anonymous' | 'outsider'

export const isDenialStatus = (status: number): boolean => status === 401 || status === 403
export const isRedirectStatus = (status: number): boolean => status >= 300 && status < 400

/** Statuses that may be this sender's refusal: besides `401` / `403`, a login redirect or the outsider's `404`. */
function mayBeRefusal(sender: ControlSender, status: number): boolean {
  if (isDenialStatus(status)) return true
  switch (sender) {
    case 'anonymous':
      return isRedirectStatus(status)
    case 'outsider':
      return status === 404
    default:
      return assertNever(sender, 'ControlSender')
  }
}

/**
 * The slot's cited control, from its recorded candidates (same request, the slot's sender and window): the first that is
 * no refusal (the kernel then rejects), else the first redirect or `404` for the kernel to judge, else the host's send.
 */
export function citeControl(
  sender: ControlSender,
  candidates: readonly RecordedProveExchange[],
  hostSend: RecordedProveExchange,
  taken: ReadonlySet<string>,
): RecordedProveExchange {
  const open = candidates.filter(e => !taken.has(e.exchangeId))
  return (
    open.find(e => !mayBeRefusal(sender, e.status)) ??
    open.find(e => !isDenialStatus(e.status)) ??
    hostSend
  )
}
