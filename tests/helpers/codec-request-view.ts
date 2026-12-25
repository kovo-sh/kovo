/**
 * The one builder of a codec-level request view for tests that drive a single codec: the recorded body goes through the
 * real `wireBodyOf` reading (raw text, or a value the recorder already parsed) and the query through `queryPlaneOf`.
 */
import type { ProtocolRequestView } from '../../src/server/protocol/operation-types.ts'
import { queryPlaneOf, wireBodyOf } from '../../src/server/protocol/wire-payload.ts'

export const codecRequestView = (
  req: Pick<ProtocolRequestView, 'method' | 'pathTemplate'> & {
    readonly origin?: string
    readonly headers?: Readonly<Record<string, string>>
    readonly query?: Readonly<Record<string, string>>
    readonly body?: unknown
  },
): ProtocolRequestView => ({
  origin: req.origin ?? '',
  method: req.method,
  pathTemplate: req.pathTemplate,
  headers: req.headers ?? {},
  query: queryPlaneOf('exact', Object.entries(req.query ?? {})),
  body: wireBodyOf(req.body),
})
