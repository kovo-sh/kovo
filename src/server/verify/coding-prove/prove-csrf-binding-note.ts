/**
 * The note a declared `csrf` binding leaves when the target never saw its token (`layer: verify`): shared by `user.fetch`
 * and `kovo.jar()`.
 */
import type { CsrfBoundRequest } from './prove-csrf-binding.ts'
import { boundTokenStayedLiteral } from './prove-csrf-token-carrier.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { recordProveNote } from './prove-sandbox-api.ts'
import type { RoundState } from './prove-round-state.ts'

/** Note it when the token `bound` declares reached the target as the host's placeholder text. */
export function noteMaskedCsrfBinding(
  notes: RoundState['notes'],
  bound: CsrfBoundRequest,
  recorded: RecordedProveExchange,
): void {
  if (bound.kind !== 'bound' || !boundTokenStayedLiteral(recorded, bound.target)) return
  recordProveNote(
    notes,
    'csrf_binding_masked',
    `the target received the host's placeholder, not the token of ${bound.receipt.sourceExchangeId}, in ` +
      `${bound.target.kind} "${bound.target.name}": the host sends this token only in its own CSRF carrier`,
  )
}
