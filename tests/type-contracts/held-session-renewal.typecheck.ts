/**
 * A renewal that Kovo holds back says why, and never passes for a place a browser may go to. Checked by `tsc` only (never
 * executed, never a `node --test` file): if one of these fits again, its `@ts-expect-error` goes unused (TS2578).
 */
import {
  admitRefreshTarget,
  type RefreshTargetCandidate,
} from '../../src/server/boundary/auth/browser-session-auth-refresh.ts'
import type { RefreshBrowserSessionOptions } from '../../src/server/boundary/auth/browser-session-auth-types.ts'
import type { FailedSessionRefresh } from '../../src/server/boundary/auth/session-liveness-refusal.ts'
import type { FailedOnPage } from '../../src/server/boundary/auth/sign-in-failure.ts'
import { isErr } from '../../src/server/core/fx/result.ts'

declare const message: string
declare const candidate: RefreshTargetCandidate
const failed = (failure: FailedSessionRefresh): FailedSessionRefresh => failure
const opens = (target: RefreshBrowserSessionOptions['target']): typeof target => target

failed({ kind: 'renewal_held', why: 'check_page_changed', message, observation: null })
failed({ kind: 'renewal_held', why: 'no_check_page', message, observation: null })
// @ts-expect-error a renewal held back says why
failed({ kind: 'renewal_held', message, observation: null })
// @ts-expect-error for a reason somebody named
failed({ kind: 'renewal_held', why: 'other', message, observation: null })

const admitted = admitRefreshTarget(candidate)
// @ts-expect-error what was asked for may have been held back
opens(admitted)
if (isErr(admitted)) {
  // @ts-expect-error no page of a sign-in ends with a renewal held back
  const onPage: FailedOnPage = admitted.error
  void onPage
} else opens(admitted.value)
