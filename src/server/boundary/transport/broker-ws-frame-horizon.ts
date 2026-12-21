/**
 * WC-W1-A stream stop of a raw broker WebSocket script (`broker-ws.ts`), in the shared stream-horizon vocabulary
 * (`core/http/stream-horizon.ts`): only a conversation the script saw settle is `eof`; every other stop is a cut.
 *  - `event_budget`: the script stopped reading because it received `maxFrames` messages, and one registered quiet
 *    window (`STREAM_CAPTURE_BUDGETS.ws.replyQuietMs`, the same silence that settles every raw probe) either drew
 *    another message (counted uncaptured, never logged past `maxFrames`), was clipped by the deadline, or had no time
 *    left on an open socket;
 *  - `duration_window`: the caller deadline (`timeoutMs`) bounded the reader's last wait on a still-open socket before
 *    the conversation settled (a quiet window the deadline clipped is no settle either), so unread frames may follow;
 *  - `eof`: the socket is closed, or the server stayed silent for a full quiet window inside the deadline.
 * The reader reports which bound ended its last wait ({@link WsReaderStop}); the stop is never re-derived from a
 * clock read after the wait (a timer can fire a few ms before `Date.now()` reaches the deadline).
 */
import { STREAM_CAPTURE_BUDGETS } from '../../core/budgets/run-safety-budgets-transport.ts'
import type { StreamCaptureStop } from '../../core/http/stream-horizon.ts'
import { assertNever } from '../../../shared/run-status.ts'
import type { BrokerWsSession } from './broker-ws-session.ts'

/** Why a raw script stopped reading without error, decided by the bound on its last wait. */
export type WsReaderStop =
  | { readonly kind: 'frame_budget' }
  | { readonly kind: 'full_quiet_window' }
  | { readonly kind: 'deadline' }

/** How a raw script that returned without error stopped reading (module doc); never `byte_budget` / `idle_window`. */
export async function wsScriptStop(
  session: BrokerWsSession,
  reader: WsReaderStop,
  endsAt: number,
  signal: AbortSignal,
): Promise<StreamCaptureStop> {
  if (!session.isOpen) return 'eof'
  switch (reader.kind) {
    case 'frame_budget': {
      const remaining = endsAt - Date.now()
      if (remaining <= 0 || signal.aborted) return 'event_budget'
      const quietMs = STREAM_CAPTURE_BUDGETS.ws.replyQuietMs
      const clipped = remaining < quietMs
      const talking = await session.recvUncaptured(Math.min(remaining, quietMs))
      return talking || clipped ? 'event_budget' : 'eof'
    }
    case 'full_quiet_window':
      return signal.aborted ? 'duration_window' : 'eof'
    case 'deadline':
      return 'duration_window'
    default:
      return assertNever(reader)
  }
}
