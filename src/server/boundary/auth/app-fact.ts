/** One thing the check page of an account says. Types alone and no import, so the CLI checks its own code against them. */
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
