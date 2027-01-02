/**
 * The message of a run event is fixed words or `HiddenText`, checked by `tsc` only (never executed, never a `node --test`
 * file). If plain text fits again, its `@ts-expect-error` goes unused and `tsc` fails with TS2578. Every refusal sits beside
 * the call that is accepted.
 */
import type { hiddenText, HiddenText } from '../../src/server/core/redact/hidden-text.ts'
import type { DbSession } from '../../src/server/storage/store-session-types.ts'

declare const session: DbSession
declare const words: typeof hiddenText
declare const plain: string
declare const hidden: HiddenText
declare const resumed: boolean
declare const count: number
declare const status: 'pending' | 'confirmed'

// --- Words that stand in our source ---
session.event('run', 'kind', 'Run paused.')
session.event('run', 'kind', 'Run paused.', { count })
session.event(null, 'kind', resumed ? 'Run resumed.' : 'Run paused.')
// @ts-expect-error plain text may hold a secret
session.event('run', 'kind', plain)
// @ts-expect-error nor may one of two texts be plain
session.event('run', 'kind', resumed ? 'Run resumed.' : plain)

// @ts-expect-error nor may one of them have a value in it
session.event('run', 'kind', resumed ? `Renamed to "${plain}".` : 'Name cleared.')
session.event('run', 'kind', resumed ? hidden : 'Name cleared.')

// --- A text with a value in it ---
session.event('run', 'kind', hidden)
session.event('run', 'kind', words`Queued "${hidden}".`)
// @ts-expect-error a plain template hides nothing that is put into it
session.event('run', 'kind', `Queued "${plain}".`)
// @ts-expect-error nor does fixing the type of that template
session.event('run', 'kind', `Queued "${plain}".` as const)
// @ts-expect-error two hidden texts joined are plain text
session.event('run', 'kind', hidden + hidden)

// --- What goes into a hidden sentence ---
session.event(
  'run',
  'kind',
  words`The finding is ${status}, seen ${count} times${resumed ? ' again' : ''}.`,
)
// @ts-expect-error plain text may hold a secret
words`The finding is ${plain}.`
// @ts-expect-error one plain value among good ones is refused too
words`The finding is ${status}: ${plain}.`
// @ts-expect-error so is a choice between fixed words and a text with a value in it
words`The finding is ${resumed ? `seen by ${plain}` : 'new'}.`
