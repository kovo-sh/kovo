/**
 * WC-W1-A stream stop of a raw broker WebSocket script (`broker-ws.ts`), in the shared stream-horizon vocabulary
 * (`core/http/stream-horizon.ts`): only a conversation the script saw settle is `eof`; every other stop is a cut.
 *  - `event_budget`: the script stopped reading because it received `maxFrames` messages, and one registered quiet
 *    window (`STREAM_CAPTURE_BUDGETS.ws.replyQuietMs`, the same silence that settles every raw probe) either drew
 *    another message (counted uncaptured, never logged past `maxFrames`), was clipped by the deadline, or had no time
 *    left on an open socket;
 *  - `duration_window`: the caller deadline (`timeoutMs`) bounded the reader's last wait on a still-open socket before
 *    the conversation settled (a quiet window the deadline clipped is no settle either), so unread frames may follow;
 *  - `eof`: the socket is closed with no message left unread, or the server stayed silent for a full quiet window
 *    inside the deadline.
 * A closed socket may still hold messages the server sent before its close: each one is counted uncaptured, and any of
 * them makes the stop the cut of the bound that stopped the reader.
 * The reader reports which bound ended its last wait ({@link WsReaderStop}); the stop is never re-derived from a
 * clock read after the wait (a timer can fire a few ms before `Date.now()` reaches the deadline).
 */
import { STREAM_CAPTURE_BUDGETS } from '../../core/budgets/run-safety-budgets-transport.ts'
import type { StreamCaptureStop } from '../../core/http/stream-horizon.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { isErr, ok, type Result } from '../../core/fx/result.ts'
import type { BrokerWsSession } from './broker-ws-session.ts'
import type { WsSessionFailure } from './transport-websocket.ts'

/** Why a raw script stopped reading without error, decided by the bound on its last wait. */
export type WsReaderStop =
  | { readonly kind: 'frame_budget' }
  | { readonly kind: 'full_quiet_window' }
  | { readonly kind: 'deadline' }

/** How a raw script that returned without error stopped reading (module doc); never `byte_budget` / `idle_window`.
 *  What the target sent after the script's last read can still fail the session. */
export async function wsScriptStop(
  session: BrokerWsSession,
  reader: WsReaderStop,
  endsAt: number,
  signal: AbortSignal,
): Promise<Result<StreamCaptureStop, WsSessionFailure>> {
  if (!session.isOpen) {
    let unread = false
    // A closed session never waits: each read takes one queued message, until none is left.
    for (;;) {
      const more = await session.recvUncaptured(0)
      if (isErr(more)) return more
      if (!more.value) break
      unread = true
    }
    if (!unread) return ok('eof')
    return ok(reader.kind === 'frame_budget' ? 'event_budget' : 'duration_window')
  }
  switch (reader.kind) {
    case 'frame_budget': {
      const remaining = endsAt - Date.now()
      if (remaining <= 0 || signal.aborted) return ok('event_budget')
      const quietMs = STREAM_CAPTURE_BUDGETS.ws.replyQuietMs
      const clipped = remaining < quietMs
      const talking = await session.recvUncaptured(Math.min(remaining, quietMs))
      if (isErr(talking)) return talking
      return ok(talking.value || clipped ? 'event_budget' : 'eof')
    }
    case 'full_quiet_window':
      return ok(signal.aborted ? 'duration_window' : 'eof')
    case 'deadline':
      return ok('duration_window')
    default:
      return assertNever(reader)
  }
}
