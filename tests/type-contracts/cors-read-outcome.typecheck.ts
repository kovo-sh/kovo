/**
 * Compile-time contract (type-only; never executed; checked by `tsconfig.json`): a cross-site read nobody answered says
 * why, and only a body the page read can become a witness. If an arm is ever dropped, the directives go unused and `tsc`
 * fails with TS2578.
 */
import type { CorsCrossOriginReadOutcome } from '../../src/server/boundary/browser/cross-site-origin-read.ts'
import type { witnessOfRead } from '../../src/server/verify/coding-prove/prove-cors-browser-witness.ts'

const counts = { seededCookies: 1, attachedCookies: 1 }

export const named: CorsCrossOriginReadOutcome = {
  ...counts,
  kind: 'unanswered',
  cause: { kind: 'own_proxy', why: 'connection_refused' },
}

// @ts-expect-error an unanswered read names its cause
export const unnamed: CorsCrossOriginReadOutcome = { ...counts, kind: 'unanswered' }

type Arm<K extends CorsCrossOriginReadOutcome['kind']> = Extract<
  CorsCrossOriginReadOutcome,
  { kind: K }
>
declare const mint: typeof witnessOfRead
declare const leaves: ReadonlySet<string>

export const ofRead = (read: Arm<'read'>) => mint(read, 'https://canary.invalid', leaves)
// @ts-expect-error Chromium refused the page this answer
export const ofBlocked = (read: Arm<'blocked'>) => mint(read, 'https://canary.invalid', leaves)
// @ts-expect-error no whole answer came
export const ofUnanswered = (read: Arm<'unanswered'>) => mint(read, 'https://canary.invalid', leaves)
// @ts-expect-error nothing was sent
export const ofNoCookie = (read: Arm<'no_cookie'>) => mint(read, 'https://canary.invalid', leaves)
