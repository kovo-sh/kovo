/** The two arms of a `Result` a test reads. */
import assert from 'node:assert/strict'
import type { HostNotAsked } from '../../src/server/boundary/transport/origin-budget-breaker.ts'
import { isErr, type Result, unwrapOrThrow } from '../../src/server/core/fx/result.ts'

interface Failure {
  readonly kind: string
  readonly message: string
}

/** The value of a `Result` that must not have failed. */
export const valueOf = <T>(result: Result<T, { readonly kind: string }>): T =>
  unwrapOrThrow(result, failure => new Error(`unexpected ${JSON.stringify(failure)}`))

/** The failure of a `Result` that must have failed. */
export function failureOf<E>(result: Result<unknown, E>): E {
  assert.ok(isErr(result), 'it did not fail')
  return result.error
}

/** It failed as `kind`, with a message like `message`. */
export function assertFailure(
  result: Result<unknown, Failure>,
  kind: string,
  message: RegExp,
): void {
  const failure = failureOf(result)
  assert.equal(failure.kind, kind)
  assert.match(failure.message, message)
}

/** `send` for a test whose every address must be asked: it resolves to the answer itself. */
export const answering =
  <A extends unknown[], T>(send: (...args: A) => Promise<Result<T, HostNotAsked>>) =>
  async (...args: A): Promise<T> =>
    unwrapOrThrow(await send(...args), why => new Error(`${why.origin} not asked: ${why.reason}`))
