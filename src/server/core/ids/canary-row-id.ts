/**
 * The id of a marker's database row (`canaries.id`). The marker itself, the random text inside an address, is another
 * text: the compiler refuses one where the other is asked. Only this file turns text into a row id.
 */
import { randomUUID } from 'node:crypto'

declare const canaryRowIdTag: unique symbol

/** Text at run time. The type does not say so, so a row id never passes for a marker or any other text. */
export type CanaryRowId = { readonly [canaryRowIdTag]: true }

/** The id of a new row. */
export const newCanaryRowId = (): CanaryRowId => readCanaryRowId(randomUUID())

/** An id read from a stored row. Whether the row exists is for the storage to say. */
export function readCanaryRowId(text: string): CanaryRowId {
  const id: unknown = text
  return id as CanaryRowId
}

/** The text of an id, for a database column, a receipt or a message. */
export const canaryRowIdText = (id: CanaryRowId): string => String(id)
