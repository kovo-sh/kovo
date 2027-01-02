/**
 * The id a confirm makes and the id of the row that holds the finding never pass for each other, checked by `tsc` only
 * (never executed, never a `node --test` file). If one fits again, its `@ts-expect-error` goes unused and `tsc` fails
 * with TS2578. Every refusal sits beside the right value, which is accepted.
 */
import type { Finding } from '../../src/domain.ts'
import {
  broughtFindingId,
  freshFindingId,
  isStoredUnderNewId,
  type NewFindingId,
  type StoredFindingId,
} from '../../src/server/core/ids/finding-id.ts'
import type { LeadOperationKey } from '../../src/server/core/url/lead-operation-key.ts'
import type { Store } from '../../src/server/store.ts'
import type { FindingSinkObservers } from '../../src/server/verify/finding-sink.ts'

declare const store: Store
declare const text: string
declare const proved: LeadOperationKey
declare const args: Parameters<Store['upsertChainFinding']>
declare const entry: Parameters<FindingSinkObservers['coverage']['report']>[0]
const settles = (): boolean => true

const made = freshFindingId()
const stored = store.upsertChainFinding(...args)

// --- What the store answers is still a finding, and its id is a stored one ---
export const stillAFinding: Finding = stored
export const okStored: StoredFindingId = stored.id
export const okNew: NewFindingId = broughtFindingId(text)

// @ts-expect-error a new id does not name a stored finding
export const newAsStored: StoredFindingId = made
// @ts-expect-error the id of a stored finding is not a new one
export const storedAsNew: NewFindingId = stored.id
// @ts-expect-error plain text is not the id of a stored finding
export const textAsStored: StoredFindingId = text
// @ts-expect-error plain text is not a new id
export const textAsNew: NewFindingId = text

// --- Settling a review lead names the stored finding ---
store.supersedeVerificationLeadByOperation('run', 'origin', proved, stored.id, settles)
// @ts-expect-error a new id settles no lead
store.supersedeVerificationLeadByOperation('run', 'origin', proved, made, settles)
// @ts-expect-error plain text settles no lead
store.supersedeVerificationLeadByOperation('run', 'origin', proved, text, settles)

// --- So does the coverage entry of a confirm ---
export const okEntry: typeof entry = { ...entry, linkedFindingId: stored.id }
// @ts-expect-error a coverage entry never links a new id
export const newEntry: typeof entry = { ...entry, linkedFindingId: made }

// --- The one comparison takes them in order ---
isStoredUnderNewId(stored.id, made)
// @ts-expect-error the two ids are not swapped
isStoredUnderNewId(made, stored.id)
