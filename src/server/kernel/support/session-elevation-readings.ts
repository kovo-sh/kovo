/**
 * Pure R3-05 readings of the login-stage `step_up_bypass` effect `session_elevation` (sync, zero-I/O, fail-closed; no
 * clock, randomness or regexes): which other exchange may have opened or approved the elevated session.
 * `loginElevated` (`../oracles/protocol-state.ts`) owns the arms and the reject codes, and passes the family's request
 * readings in ({@link MinterReadings}).
 */
import type { ProtocolStateSealExchange } from '../evidence-view/types.ts'
import { HTTP_NOT_MODIFIED } from '../evidence-view/wire-completeness.ts'
import { sealedWriteAccepted, type ArmsView } from './protocol-state-arms-view.ts'
import { foldStatus, outcomeIsRedirect } from './typed-outcome.ts'

/** The oracle family's readings of one request. */
export interface MinterReadings<X> {
  /** A state-changing method, or a target that does not parse. */
  readonly mutates: (x: X) => boolean
  readonly signedIn: (x: X) => boolean
  /** `x` repeats `read` on every sealed request plane but the session. */
  readonly repeats: (x: X, read: X) => boolean
}

/**
 * A signed-in read may approve a waiting login (a mailed link, a device approval, a consent click) though its method is
 * safe. It counts when it was redirected, or was served and carried an argument (query or body) or set a cookie (or its
 * `Set-Cookie` lines are unrecorded or cut). A repeat of the readback itself is a plain read: the denied readbacks bind
 * that very request.
 */
function mayApprove<X extends ProtocolStateSealExchange>(
  x: X,
  readback: X,
  av: ArmsView<X>,
  r: MinterReadings<X>,
): boolean {
  // A revalidated cached read is no redirect.
  if (x.status !== HTTP_NOT_MODIFIED && outcomeIsRedirect(foldStatus(x.status))) return true
  if (!sealedWriteAccepted(x, av, 'veto') || r.repeats(x, readback)) return false
  const argued = x.pathAndQuery.includes('?') || av.requestPayload(x) !== undefined
  return argued || av.maySetCookie(x)
}

/**
 * R3-05: an exchange not provably before the probe (and not provably after the after-readback), or an earlier accepted
 * mutating / credential-less call or possible approval ({@link mayApprove}), may mint. `universe` holds the cited arms
 * and the transcript. The probe and the after-readback, the transition under proof, are exempt, and so is `enrollment`
 * once it precedes the probe: the caller's `readGroup` decoded it as one non-batch read that repeats the readback on
 * every plane, though its method may be `POST` (a GraphQL / tRPC query). Arm aliases are already `windowMutation`'s
 * `missing_transcript`.
 */
export function competingMinter<X extends ProtocolStateSealExchange>(
  universe: readonly (X | null | undefined)[],
  enrollment: X,
  probe: X,
  after: X,
  av: ArmsView<X>,
  r: MinterReadings<X>,
): boolean {
  return universe.some(x => {
    if (!x || av.precedes(after, x)) return false
    if (x.exchangeId === probe.exchangeId || x.exchangeId === after.exchangeId) return false
    if (!av.precedes(x, probe)) return true
    if (x.exchangeId === enrollment.exchangeId) return false
    // C-02: an earlier PRG login mints a session just as a `2xx` one does.
    if (r.mutates(x) || !r.signedIn(x)) return sealedWriteAccepted(x, av, 'veto')
    return mayApprove(x, after, av, r)
  })
}
