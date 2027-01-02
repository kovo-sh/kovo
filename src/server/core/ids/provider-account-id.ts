/**
 * The id of a model provider account (`model_providers.id`). A model id is another id: the compiler refuses one where
 * the other is asked. Only this file turns text into an account id.
 */
import { randomUUID } from 'node:crypto'
import { text } from 'drizzle-orm/sqlite-core'

declare const providerAccountIdTag: unique symbol

/** Text at run time. The type does not say so, so an account id never passes for a model id or any other text. */
export type ProviderAccountId = { readonly [providerAccountIdTag]: true }

/** A new account. */
export const newProviderAccountId = (): ProviderAccountId => readProviderAccountId(randomUUID())

/** An id from outside (form, command line, other database). Whether the account exists is for the storage to say. */
export function readProviderAccountId(raw: string): ProviderAccountId {
  const id: unknown = raw
  return id as ProviderAccountId
}

/** A text column that holds account ids. */
export const providerAccountIdColumn = (name: string) => text(name).$type<ProviderAccountId>()

/** The text of an id, for a public record or a message. */
export const providerAccountIdText = (id: ProviderAccountId): string => String(id)
