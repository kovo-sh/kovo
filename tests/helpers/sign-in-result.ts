/** How a test reads a sign-in or a renewal (`Result`): its value, or its failure as an error that `assert.rejects` can look at. */
import { isErr, type Result } from '../../src/server/core/fx/result.ts'
import type { GrantUnanswered } from '../../src/server/boundary/auth/persona-auth-types.ts'
import type { SignInFailure } from '../../src/server/boundary/auth/sign-in-failure.ts'
import type { SignInObservation } from '../../src/server/boundary/auth/sign-in-seen.ts'

/** A failure with a name. Whatever a sign-in throws is never one of these. */
export class SignInFailed extends Error {
  readonly failure: SignInFailure

  constructor(failure: SignInFailure) {
    super(failure.message)
    this.name = 'SignInFailed'
    this.failure = failure
  }

  get kind(): SignInFailure['kind'] {
    return this.failure.kind
  }

  /** What the app asked for that Kovo does not have; null for every other failure. */
  get by(): 'second_factor' | 'captcha' | null {
    return this.failure.kind === 'blocked' ? this.failure.by : null
  }

  /** The wait a throttled one was asked for; undefined for every other failure. */
  get retryAfterSec(): number | null | undefined {
    return this.failure.kind === 'rate_limited' ? this.failure.retryAfterSec : undefined
  }

  /** What the browser saw; null for a sign-in without one. */
  get observation(): SignInObservation | null {
    return this.failure.kind === 'no_turn' ? null : this.failure.observation
  }
}

export function succeeded<T>(result: Result<T, SignInFailure | GrantUnanswered>): T {
  if (isErr(result)) {
    const { error } = result
    throw error.kind === 'grant_unanswered'
      ? new Error(`${error.why.kind}: ${error.why.message}`)
      : new SignInFailed(error)
  }
  return result.value
}
