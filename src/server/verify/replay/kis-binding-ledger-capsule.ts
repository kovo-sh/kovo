/**
 * OB-W1C KIS parse gate for a persisted sealed host binding ledger (`prove-binding-ledger.ts`): a capsule whose
 * `bindingLedger` is not structurally a sealed ledger (entries anchored on host order spans, typed refusals, principal
 * custody rows) is refused whole, never re-sealed from a partial value. The replay re-seal itself lives in the reader.
 */
import type { SealedHostBindingLedger } from '../coding-prove/prove-binding-ledger.ts'

const isRec = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)
const isOrder = (v: unknown): v is number => typeof v === 'number' && Number.isSafeInteger(v)
const isSpan = (v: unknown): boolean =>
  isRec(v) && typeof v.exchangeId === 'string' && isOrder(v.sentOrder) && isOrder(v.doneOrder)
const isStrOrNull = (v: unknown): boolean => v === null || typeof v === 'string'
const isHeaderLines = (v: unknown): boolean =>
  Array.isArray(v) &&
  v.every(l => isRec(l) && typeof l.name === 'string' && typeof l.value === 'string')

const isEntry = (v: unknown): boolean =>
  isRec(v) && isRec(v.observation) && typeof v.observation.kind === 'string' && isSpan(v.anchor)
const isRefusal = (v: unknown): boolean =>
  isRec(v) && isRec(v.claim) && typeof v.code === 'string' && typeof v.detail === 'string'
const isPrincipal = (v: unknown): boolean =>
  isRec(v) &&
  isSpan(v.span) &&
  isStrOrNull(v.principal) &&
  isStrOrNull(v.roleTier) &&
  isHeaderLines(v.wireHeaders) &&
  isStrOrNull(v.credentialFingerprint)

/** True when a persisted value is structurally a sealed host binding ledger. */
export function isKisBindingLedger(v: unknown): v is SealedHostBindingLedger {
  return (
    isRec(v) &&
    Array.isArray(v.entries) &&
    v.entries.every(isEntry) &&
    Array.isArray(v.refusals) &&
    v.refusals.every(isRefusal) &&
    Array.isArray(v.principals) &&
    v.principals.every(isPrincipal)
  )
}
