/**
 * The error that a page of the sign-in threw and nobody caught: a page that waits for its script then shows no control, or none
 * that does anything, and says why nowhere else. Diagnosis only.
 */
import type { AuthBrowserPage } from './auth-browser-driver.ts'
import { bearerCredentialValue, isTokenLike } from './credential-values.ts'
import { hideValues, type HiddenValues } from './login-observation.ts'

/** Watches `page` before it goes anywhere; the returned call gives the text of its first error, or null: later ones follow from it. */
export function watchPageError(page: Pick<AuthBrowserPage, 'on'>): () => string | null {
  let first: string | null = null
  page.on?.('pageerror', error => {
    first ??= error instanceof Error ? error.message : String(error)
  })
  return () => first
}

/** An address without its query and fragment, which may hold a code; any other word as it is. */
const withoutQuery = (word: string): string =>
  // @syntactic-regex: rfc RFC 3986 §3 — a query begins at the first `?`, a fragment at the first `#`
  word.includes('://') || word.includes('=') ? (word.split(/[?#]/, 1)[0] ?? '') : word

/** The first line of `text`, which the page wrote itself, without hidden values and without anything that looks like a token. */
export function shownPageError(
  text: string,
  { everywhere, asWords }: HiddenValues,
): string | null {
  const line = hideValues(text, everywhere, asWords)
    .split('\n')
    .find(some => some.trim() !== '')
  if (line === undefined) return null
  return (
    line
      // @syntactic-regex: wire-grammar Unicode General_Category Cc and White_Space — folded to one space
      .split(/[\s\p{Cc}]+/u)
      .filter(word => word !== '')
      .map(withoutQuery)
      .join(' ')
      // @syntactic-regex: rfc RFC 6750 §2.1 b64token characters, 16 or more
      .replace(/[A-Za-z0-9._~+/=|-]{16,}/g, run => {
        const value = bearerCredentialValue(run)
        return value !== null && isTokenLike(value) ? '[redacted]' : run
      })
  )
}
