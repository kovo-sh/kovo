/**
 * WC-W1-A frame-budget horizon of a raw broker WebSocket script (`broker-ws.ts`): a script that stopped reading because
 * it received `maxFrames` messages has not seen the server end the conversation. One registered quiet window
 * (`STREAM_CAPTURE_BUDGETS.ws.replyQuietMs`, the same silence that settles every raw probe) tells the two apart:
 *  - the server stays silent, or the socket is already closed: the conversation settled, the capture is whole;
 *  - another message arrives, the frame log refuses one, or no time is left to listen on an open socket: unread frames
 *    may follow, so the capture is a cut (`captureTruncated`), never a silent clean settle.
 */
import { STREAM_CAPTURE_BUDGETS } from '../../core/budgets/run-safety-budgets-transport.ts'
import type { BrokerWsSession } from './broker-ws-session.ts'

/** True when the script's `maxFrames` stop cut a still-talking conversation (module doc). */
export async function wsFrameBudgetCut(
  session: BrokerWsSession,
  maxFrames: number,
  endsAt: number,
  signal: AbortSignal,
): Promise<boolean> {
  const received = session.log.frames.filter(f => f.direction === 'received').length
  if (received < maxFrames || !session.isOpen) return false
  const remaining = endsAt - Date.now()
  if (remaining <= 0 || signal.aborted) return true
  const next = await session.recv(Math.min(remaining, STREAM_CAPTURE_BUDGETS.ws.replyQuietMs))
  return next.kind !== 'idle'
}
