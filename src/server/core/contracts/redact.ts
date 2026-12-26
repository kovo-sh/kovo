/**
 * Contract facts: the only diagnostic data a runtime contract may carry. No raw string is representable, because an
 * opaque key, cookie or token has no recognizable shape. A string is either masked to its length ({@link maskedFact}) or
 * a member of a closed list the call site spells out ({@link tokenFact}).
 */

/** A member of a closed literal list, minted only by {@link tokenFact} or re-admitted from a worker by shape. */
export type SafeEnumToken = string & { readonly __brand: 'SafeEnumToken' }

export type ContractFact =
  | number
  | boolean
  | null
  | { readonly kind: 'masked'; readonly chars: number }
  | { readonly kind: 'token'; readonly token: SafeEnumToken }

export type ContractFacts = Readonly<Record<string, ContractFact>>

// @syntactic-regex: redaction `SafeEnumToken` — one identifier; anything else is masked
const isIdentifier = (raw: string) => /^[A-Za-z][A-Za-z0-9_]*$/.test(raw)

/** `text` as its length only. */
export function maskedFact(text: string): ContractFact {
  return { kind: 'masked', chars: text.length }
}

/** `value` when it is one of the call site's own `allowed` literals, else its length only. */
export function tokenFact(allowed: readonly string[], value: string): ContractFact {
  return allowed.includes(value) && isIdentifier(value)
    ? { kind: 'token', token: value as SafeEnumToken }
    : maskedFact(value)
}

function sanitizeFact(value: unknown): ContractFact {
  if (value === null || typeof value === 'number' || typeof value === 'boolean') return value
  if (typeof value === 'string') return maskedFact(value)
  if (typeof value === 'object') {
    if ('chars' in value && typeof value.chars === 'number')
      return { kind: 'masked', chars: value.chars }
    if ('token' in value && typeof value.token === 'string')
      return tokenFact([value.token], value.token)
  }
  return maskedFact(typeof value)
}

/**
 * A private copy of `facts` holding only safe shapes, whatever a cast or a worker message put there: a raw string is
 * masked, and a key that is not a plain identifier (so possibly runtime data) is replaced by its position.
 */
export function sanitizeFacts(facts: object): ContractFacts {
  return Object.freeze(
    Object.fromEntries(
      Object.entries(facts).map(([key, value], at) => [
        isIdentifier(key) ? key : `unsafe_key_${at}`,
        Object.freeze(sanitizeFact(value)),
      ]),
    ),
  )
}

/** One fact as a single whitespace-free word. */
function renderFact(fact: ContractFact): string {
  if (fact === null || typeof fact !== 'object') return String(fact)
  return fact.kind === 'token' ? fact.token : `[masked:${fact.chars}]`
}

/** `key=value` words in declaration order. */
export function renderFacts(facts: ContractFacts): readonly string[] {
  return Object.entries(facts).map(([key, fact]) => `${key}=${renderFact(fact)}`)
}
