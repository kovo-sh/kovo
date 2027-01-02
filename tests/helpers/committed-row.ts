/** Hand-built exchanges as a round commit leaves them: on a host plane that says their request can be sent again. */
import { unwrapOrThrow } from '../../src/server/core/fx/result.ts'
import { HostHop, withHostHop } from '../../src/server/verify/coding-prove/prove-host-hop.ts'
import type { RecordedProveExchange } from '../../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { SendableRequest } from '../../src/server/verify/coding-prove/prove-sendable-request.ts'

export const committedRow = <E extends object>(row: E) =>
  withHostHop(row, new HostHop({ kind: 'stamped', sentOrder: 1, doneOrder: 2 }, 'can_be_sent'))

/** `ex` to be sent again; a refusal fails the test. */
export const sendableRow = (ex: RecordedProveExchange): SendableRequest =>
  unwrapOrThrow(SendableRequest.of(ex), refusal => new Error(refusal.kind))
