/**
 * An answer of the model is stored in the chat only as `HiddenText`, checked by `tsc` only (never executed, never a
 * `node --test` file). If plain text fits again, its `@ts-expect-error` goes unused and `tsc` fails with TS2578. Every
 * refusal sits beside the call that is accepted.
 */
import type {
  clipHidden,
  hiddenText,
  HiddenText,
  hideSecrets,
} from '../../src/server/core/redact/hidden-text.ts'
import type { agentTurn, UnansweredTurn } from '../../src/server/runtime/agent/agent-session.ts'
import type { DbSession } from '../../src/server/storage/store-session-types.ts'
import type { Store } from '../../src/server/store.ts'
import type { RedactedWireBody } from '../../src/shared/brands.ts'

declare const store: Store
declare const session: DbSession
declare const hide: typeof hideSecrets
declare const words: typeof hiddenText
declare const clip: typeof clipHidden
declare const plain: string
declare const wireBody: RedactedWireBody
declare const hidden: HiddenText

// --- The store takes an answer of the model only with its secrets hidden ---
store.message('run', 'thread', 'coordinator', hidden, 'question')
session.message('run', 'thread', 'coordinator', hidden, 'question')
// @ts-expect-error plain text may hold a secret
store.message('run', 'thread', 'coordinator', plain, 'question')
// @ts-expect-error nor does the session under the store take it
session.message('run', 'thread', 'coordinator', plain, 'question')
// @ts-expect-error a wire body was made without the secrets of the run
store.message('run', 'thread', 'coordinator', wireBody, 'question')
// @ts-expect-error two hidden texts joined are plain text
store.message('run', 'thread', 'coordinator', hidden + hidden, 'question')
// @ts-expect-error an answer names its question
store.message('run', 'thread', 'coordinator', hidden)

// --- What the operator typed is stored as typed ---
store.message('run', 'thread', 'operator', plain)
store.message('run', 'thread', 'kovo', plain, 'question')
store.message('run', 'thread', 'worker', plain, undefined, ['evidence'], [])

// --- Ways to make one ---
store.message('run', 'thread', 'coordinator', hide(plain, []), 'question')
store.message('run', 'thread', 'coordinator', words`${hidden} and ${2}`, 'question')
store.message('run', 'thread', 'coordinator', clip(hidden, 5), 'question')
// @ts-expect-error who hides says which secrets
hide(plain)
// @ts-expect-error the template does not hide what is put into it
words`${plain}`
// @ts-expect-error clipping hides nothing
clip(plain, 5)

// --- A turn of the model gives nothing else ---
declare const turn: Awaited<ReturnType<typeof agentTurn>>
declare const unanswered: UnansweredTurn
export const shown: HiddenText = turn.ok ? turn.value : turn.error.message
export const why: HiddenText = unanswered.message
