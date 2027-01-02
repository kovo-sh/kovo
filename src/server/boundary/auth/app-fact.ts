// Types alone and no import, so the CLI checks its own code against them.

/** What a check page says of the account; no facts when it says nothing that a signed-out visitor does not get too. */
export interface AppSays {
  readonly facts: readonly AppFact[]
  /** The page lists several people or things and names the account nowhere, so it does not tell who is signed in. */
  readonly listsOthers: boolean
  /** The tables and lists of the page that hold either several people or values of the account; their other entries are no facts. */
  readonly unclear: readonly UnclearList[]
}

/**
 * A table or list that names the account, where one page does not tell whether the other entries are about it too. Several accounts
 * do: they all see one list of people, but each sees its own values.
 */
export interface UnclearList {
  /** Equal for lists with the same texts. */
  readonly list: string
  /** Equal where the entries that do not name the account have the same texts. */
  readonly others: string
}

/** One thing the check page of an account says. */
export interface AppFact {
  /** Where a JSON answer has it (`org.name`, `[hidden]` for a key that may be a secret), `address` for where the page led to, null
   *  for a text of a page. */
  readonly name: string | null
  /** As the app words it, the account's sign-in name shown as its handle; null for a value that may be a secret. */
  readonly text: string | null
  /** Equal for equal values, so that two accounts can be compared by one that is not shown. */
  readonly digest: string
  /** It names the account itself: its sign-in name, its handle or its user id. */
  readonly own: boolean
}
