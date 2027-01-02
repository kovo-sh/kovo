/**
 * Engine and discovery write a run event through a port that takes fixed words or `HiddenText`, checked by `tsc` only (never
 * executed, never a `node --test` file). If plain text fits again, its `@ts-expect-error` goes unused and `tsc` fails with
 * TS2578. Every refusal sits beside the call that is accepted. The seam of the whole engine: `run-event-writer-negative.ts`.
 */
import type { hiddenText, HiddenText } from '../../src/server/core/redact/hidden-text.ts'
import type { stampFocusEndpointsIntake } from '../../src/server/discovery/focus-endpoints-intake.ts'
import type { runSpendMeter } from '../../src/server/engine/llm-spend-ledger.ts'
import type { Store } from '../../src/server/store.ts'

declare const port: Parameters<typeof runSpendMeter>[0]
declare const store: Store
declare const stampFocus: typeof stampFocusEndpointsIntake
declare const words: typeof hiddenText
declare const plain: string
declare const hidden: HiddenText
declare const isLast: boolean

// --- Words that stand in our source ---
port.event('run', 'kind', 'Fork checkout settled.')
port.event(null, 'kind', isLast ? 'Last call.' : 'Next call.', { isLast })
// @ts-expect-error plain text may hold a secret
port.event('run', 'kind', plain)
// @ts-expect-error nor may one of two texts be plain
port.event('run', 'kind', isLast ? 'Last call.' : plain)

// --- A text with a value in it ---
port.event('run', 'kind', hidden)
port.event('run', 'kind', words`Not stored: ${hidden}.`, {})
// @ts-expect-error a plain template hides nothing that is put into it
port.event('run', 'kind', `Not stored: ${plain}.`)
// @ts-expect-error nor does fixing the type of that template
port.event('run', 'kind', `Not stored: ${plain}.` as const)
// @ts-expect-error two hidden texts joined are plain text
port.event('run', 'kind', hidden + hidden)

// --- The whole store goes where the port is asked for ---
stampFocus(store, 'run', [])
export const fromStore: Parameters<typeof runSpendMeter>[0] = store
