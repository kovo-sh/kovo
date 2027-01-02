/**
 * A message of the model, a worker or Kovo is stored only as `HiddenText`, checked by `tsc` only (never executed, never a
 * `node --test` file). If plain text fits again, its `@ts-expect-error` goes unused and `tsc` fails with TS2578. Every
 * refusal sits beside the call that is accepted.
 */
import type {
  clipHidden,
  hiddenText,
  HiddenText,
  hideSecrets,
} from '../../src/server/core/redact/hidden-text.ts'
import type { StepAttempt } from '../../src/server/observability/run-timeline-tracer.ts'
import type { noteLifecycleWarning } from '../../src/server/orchestration/planner/lifecycle-warning.ts'
import type { recordVerificationOrRetestFailure } from '../../src/server/run-actor.ts'
import type { agentTurn, UnansweredTurn } from '../../src/server/runtime/agent/agent-session.ts'
import type { DbSession } from '../../src/server/storage/store-session-types.ts'
import type { Assignment, Run, Store } from '../../src/server/store.ts'
import type { ExecVerifyHost } from '../../src/server/verify/inline/exec-verify.ts'
import type { RedactedWireBody } from '../../src/shared/brands.ts'

declare const store: Store
declare const session: DbSession
declare const hide: typeof hideSecrets
declare const words: typeof hiddenText
declare const clip: typeof clipHidden
declare const plain: string
declare const wireBody: RedactedWireBody
declare const hidden: HiddenText
declare const role: 'operator' | 'kovo'
declare const verifier: ExecVerifyHost
declare const worker: Assignment
declare const run: Run
declare const recordFailure: typeof recordVerificationOrRetestFailure
declare const warn: typeof noteLifecycleWarning
declare const Attempt: typeof StepAttempt
declare const brief: StepAttempt<'root_brief'>
declare const unhidden: (text: string) => string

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

// --- A message of Kovo or of a worker is stored only with its secrets hidden ---
store.message('run', 'thread', 'kovo', hidden, 'question')
store.message('run', 'thread', 'worker', hidden, undefined, ['evidence'])
// @ts-expect-error plain text may hold a secret
store.message('run', 'thread', 'kovo', plain, 'question')
// @ts-expect-error plain text may hold a secret
store.message('run', 'thread', 'worker', plain, undefined, ['evidence'])
// @ts-expect-error nor does the session under the store take it
session.message('run', 'thread', 'kovo', plain)
// @ts-expect-error the text is hidden before it comes here, not by a list beside it
store.message('run', 'thread', 'worker', hidden, undefined, ['evidence'], [])
// @ts-expect-error the role must be known to be the operator's
store.message('run', 'thread', role, plain)

// --- So is the result of a worker ---
verifier.completeWorker(worker, run, hidden, ['evidence'])
// @ts-expect-error plain text may hold a secret
verifier.completeWorker(worker, run, plain, ['evidence'])

// --- So is the reason why a check or a hook of the planner failed ---
recordFailure(store, run, worker, 'worker', hidden, hidden)
// @ts-expect-error the reason may quote a secret
recordFailure(store, run, worker, 'worker', hidden, plain)
// @ts-expect-error nor is the label plain text
recordFailure(store, run, worker, 'worker', plain, hidden)
warn(store, 'run', 'hook', hidden)
// @ts-expect-error the reason may quote a secret
warn(store, 'run', 'hook', plain)
// @ts-expect-error an error is not shown as it is
warn(store, 'run', 'hook', new Error(plain))

// --- So is the error of a step of the timeline: its attempt hides the secrets ---
new Attempt(store, 'run', 'root_brief', text => hide(text, []))
// @ts-expect-error a function that gives plain text hid nothing
new Attempt(store, 'run', 'root_brief', unhidden)
// @ts-expect-error nobody hides the secrets
new Attempt(store, 'run', 'root_brief')
const read = { atom: { kind: 'surface_snapshot_read' }, run: () => 1, failed: () => null } as const
brief.trace({ ...read, succeeded: () => ({ kind: 'surface_snapshot_read' }) })
// @ts-expect-error a traced call has no way of its own to hide them
brief.trace({ ...read, succeeded: () => ({ kind: 'surface_snapshot_read' }), scrub: unhidden })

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
