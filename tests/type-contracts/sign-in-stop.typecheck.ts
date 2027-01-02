/**
 * How a step of a browser sign-in may end is said by name, checked by `tsc` only (never executed, never a `node --test` file).
 * If a stop without its words or of an unknown kind fits again, its `@ts-expect-error` goes unused and `tsc` fails with TS2578.
 */
import type { NamedStop } from '../../src/server/boundary/auth/sign-in-cause.ts'
import type { StoppedBy } from '../../src/server/boundary/auth/sign-in-failure.ts'

declare const message: string
const stopped = (stop: NamedStop): StoppedBy => ({ kind: 'stopped', stop })

// --- Each ending has its name ---
stopped({ kind: 'headers_unproven', message })
stopped({ kind: 'told', ended: 'without_session', code: 'INVALID_CREDENTIALS', message })
stopped({ kind: 'failed_return', message, answer: null })
stopped({ kind: 'change_unanswered', message })
stopped({ kind: 'mail_not_requested', message })
stopped({ kind: 'covered', message })
stopped({ kind: 'button_off', message })
stopped({ kind: 'form_not_sent', message })

// --- And says what a person reads ---
// @ts-expect-error a stop has its words
stopped({ kind: 'covered' })
// @ts-expect-error a stop has its words
stopped({ kind: 'mail_not_requested' })
// @ts-expect-error what the app answered is said, also when it is nothing
stopped({ kind: 'failed_return', message })
// @ts-expect-error whether the sign-in had come to its end is said
stopped({ kind: 'told', code: 'AUTH_FAILED', message })

// --- Nothing else is a named stop ---
// @ts-expect-error a kind nobody knows
stopped({ kind: 'other', message })
// @ts-expect-error what the browser threw is no named stop: it is handed on as thrown
stopped({ kind: 'browser_error', message })
// @ts-expect-error nor is a throttled answer, which has an arm of its own
stopped({ kind: 'rate_limited', limit: { message, retryAfterSec: null } })
