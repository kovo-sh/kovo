/**
 * The two ids of a finding. A confirm makes a new id before it asks the store; the store may merge the finding into a
 * row it already holds, and then only that row's id names a finding. The compiler refuses one where the other is
 * asked, and plain text for both. Only this file turns text into either.
 */
import { randomUUID } from 'node:crypto'
import type { Finding } from '../../../domain.ts'

declare const newFindingIdTag: unique symbol
declare const storedFindingIdTag: unique symbol

/** Made before the store was asked: it may never name a stored finding. */
export type NewFindingId = string & { readonly [newFindingIdTag]: true }

/** The id of the row that holds the finding. */
export type StoredFindingId = string & { readonly [storedFindingIdTag]: true }

/** The new id an outcome brought along. */
export const broughtFindingId = (text: string): NewFindingId => text as NewFindingId

/** A new id nobody has used. */
export const freshFindingId = (): NewFindingId => broughtFindingId(randomUUID())

/** The id of a finding read from, or answered by, the store. */
export const storedFindingIdOf = (finding: Pick<Finding, 'id'>): StoredFindingId =>
  finding.id as StoredFindingId

/** The same finding, with the type of its id saying that the store holds it. */
export const asStoredFinding = <T extends Finding>(
  finding: T,
): T & { readonly id: StoredFindingId } => ({ ...finding, id: storedFindingIdOf(finding) })

/** Whether the store made a row under the new id, rather than merging the finding into an earlier one. */
export const isStoredUnderNewId = (stored: StoredFindingId, made: NewFindingId): boolean =>
  String(stored) === String(made)
