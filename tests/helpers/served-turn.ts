import assert from 'node:assert/strict'
import { isErr, type Result, unwrapOrThrow } from '../../src/server/core/fx/result.ts'
import type { TurnResult } from '../../src/server/engine/engine-contracts.ts'
import type { UnansweredTurn } from '../../src/server/runtime/agent/agent-session.ts'

/** The actions of a turn that must have been served: any failure fails the test. */
export async function servedBy(turn: TurnResult | Promise<TurnResult>) {
  const result = await turn
  if (isErr(result)) {
    const { error } = result
    throw error.kind === 'provider_failed' ? error.failure : new Error(`not served: ${error.kind}`)
  }
  assert.ok(result.value.length > 0, 'a served turn has an action')
  return result.value
}

/** The provider failure a turn ended with: a turn that was served, stopped or not paid fails the test. */
export async function providerFailureOf(turn: TurnResult | Promise<TurnResult>) {
  const result = await turn
  assert.ok(isErr(result), 'the turn was served')
  assert.ok(result.error.kind === 'provider_failed', `the turn is ${result.error.kind}`)
  return result.error.failure
}

/** The text of a coordinator turn that must have been answered. */
export const answerOf = async (turn: Promise<Result<string, UnansweredTurn>>): Promise<string> =>
  unwrapOrThrow(await turn, ({ message }) => new Error(message))
