/**
 * A provider account id and a model id never pass for each other, checked by `tsc` only (never executed, never a
 * `node --test` file). If one fits again, its `@ts-expect-error` goes unused and `tsc` fails with TS2578. Every
 * refusal sits beside the right id, which is accepted.
 */
import type {
  providerAccountIdText,
  readProviderAccountId,
} from '../../src/server/core/ids/provider-account-id.ts'
import type { ProviderCircuitBreakerRouter } from '../../src/server/runtime/llm/provider-circuit.ts'
import type { Store } from '../../src/server/store.ts'

declare const store: Store
declare const circuit: ProviderCircuitBreakerRouter
declare const read: typeof readProviderAccountId
declare const textOf: typeof providerAccountIdText
declare const text: string

const model = store.modelProfileRows.list()[0]!

store.modelProviderRows.find(model.providerId)
store.modelProfileRows.listByProvider(model.providerId)
// @ts-expect-error a model id is not an account id
store.modelProviderRows.find(model.id)
// @ts-expect-error nor does it name the account whose models are listed
store.modelProfileRows.listByProvider(model.id)

circuit.getProviderState(model.id)
// @ts-expect-error the circuit pauses models, not accounts
circuit.getProviderState(model.providerId)

store.modelProviderRows.find(read(text))
// @ts-expect-error plain text is not an account id until it is read as one
store.modelProviderRows.find(text)
// @ts-expect-error nor may it be stored as the account of a model
store.modelProfileRows.update(model.id, { providerId: text })

export const shown: string = textOf(model.providerId)
// @ts-expect-error an account id is not text until it is given out as text
export const leaked: string = model.providerId
