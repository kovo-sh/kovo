/**
 * WC-W1-A stream stop of a raw broker WebSocket script (`broker-ws.ts`), in the shared stream-horizon vocabulary
 * (`core/http/stream-horizon.ts`): only a conversation the script saw settle is `eof`; every other stop is a cut.
 *  - `event_budget`: the script stopped reading because it received `maxFrames` messages, and one registered quiet
 *    window (`STREAM_CAPTURE_BUDGETS.ws.replyQuietMs`, the same silence that settles every raw probe) either drew
 *    another message (counted uncaptured, never logged past `maxFrames`) or had no time left on an open socket;
 *  - `duration_window`: the caller deadline (`timeoutMs`) ran out on a still-open socket before the conversation
 *    settled (a quiet window the deadline clipped is no settle either), so unread frames may follow;
 *  - `eof`: the socket is closed, or the server stayed silent for a full quiet window inside the deadline.
 */
import { STREAM_CAPTURE_BUDGETS } from '../../core/budgets/run-safety-budgets-transport.ts'
import type { StreamCaptureStop } from '../../core/http/stream-horizon.ts'
import type { BrokerWsSession } from './broker-ws-session.ts'

/** How a raw script that returned without error stopped reading (module doc); never `byte_budget` / `idle_window`. */
export async function wsScriptStop(
  session: BrokerWsSession,
  maxFrames: number,
  endsAt: number,
  signal: AbortSignal,
): Promise<StreamCaptureStop> {
  if (!session.isOpen) return 'eof'
  const received = session.log.frames.filter(f => f.direction === 'received').length
  const remaining = endsAt - Date.now()
  if (received >= maxFrames) {
    if (remaining <= 0 || signal.aborted) return 'event_budget'
    const talking = await session.recvUncaptured(
      Math.min(remaining, STREAM_CAPTURE_BUDGETS.ws.replyQuietMs),
    )
    return talking ? 'event_budget' : 'eof'
  }
  return remaining <= 0 || signal.aborted ? 'duration_window' : 'eof'
}
