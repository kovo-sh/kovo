/**
 * What an identity provider said to the secret Kovo typed last (`layer: boundary`), for `form-login-write-guard.ts`: whether it
 * answered without an HTTP error, which may still be a no in the body, and what it first gave with that answer or after it.
 * From that also follows which refused write of the page can have made nothing in the app.
 */
import { carriedForms } from './issued-session-headers.ts'
import {
  callsWithoutArgument,
  headerCarriedValues,
  type SignInRequest,
} from './sign-in-write-surface.ts'

type Answer =
  | { readonly kind: 'none' }
  | {
      readonly kind: 'answered'
      readonly given: Set<string>
      /** A write of the page to the app was refused since, and the page has not gone on to another document. */
      stopped: boolean
      /** The browser may hold a session that is not among `given`: an answer was not readable, or the app set a cookie. */
      mayHoldOther: boolean
    }

export class SecretAtProvider {
  #answer: Answer = { kind: 'none' }

  /** Whether it answered, without an error, what the host typed last. */
  get answered(): boolean {
    return this.#answer.kind === 'answered'
  }

  get stopped(): boolean {
    return this.#answer.kind === 'answered' && this.#answer.stopped
  }

  /** Another secret is asked for, or the app itself answered this one. */
  forget(): void {
    this.#answer = { kind: 'none' }
  }

  accepted(): void {
    this.#answer = { kind: 'answered', given: new Set(), stopped: false, mayHoldOther: false }
  }

  gave(values: readonly string[]): void {
    if (this.#answer.kind === 'answered') for (const value of values) this.#answer.given.add(value)
  }

  mayHoldOther(): void {
    if (this.#answer.kind === 'answered') this.#answer.mayHoldOther = true
  }

  /** A write of the page was refused, or the page went on. */
  stands(stopped: boolean): void {
    if (this.#answer.kind === 'answered') this.#answer.stopped = stopped
  }

  /** Whether it first gave one of `values` with its answer or after that. */
  gaveAny(values: readonly string[]): boolean {
    const answer = this.#answer
    if (answer.kind !== 'answered') return false
    return values.flatMap(carriedForms).some(value => answer.given.has(value))
  }

  /**
   * Whether `request`, a refused write to the app, can have made nothing of the person who signs in: it calls a function of the
   * app's server without any argument, and leaves before the page has stored what the provider gave, so nothing in it says who
   * that is. Clerk's library for Next.js ends each sign-in with such a call, to have the app's cached pages dropped. False
   * whenever Kovo does not know what a session would look like.
   */
  makesNothing(request: SignInRequest): boolean {
    const answer = this.#answer
    if (answer.kind !== 'answered' || answer.mayHoldOther || answer.given.size === 0) return false
    return callsWithoutArgument(request) && !this.gaveAny(headerCarriedValues(request))
  }
}
