/**
 * THE wire reading of a write that may still commit after its own exchange ended. Pure, sync, zero-I/O.
 *
 * Host order places an exchange, never the effect of an unsettled one: a write acknowledged `202 Accepted` (RFC 9110
 * 15.3.3: processing not completed) or never answered (no HTTP status observed) before a proof window opened may still
 * land inside it. Only a write sent after the window closed is excluded; every other status is a completed answer, so
 * the exchange's own host span bounds its effect.
 */
import { wireStatus } from '../../protocol/wire-outcome.ts'

const HTTP_ACCEPTED = 202

/** The write behind `status` has no completed answer on the wire: its effect may land after the exchange ended. */
export function isUnsettledWriteStatus(status: number | null): boolean {
  const observed = wireStatus(status)
  return observed === null || observed === HTTP_ACCEPTED
}
