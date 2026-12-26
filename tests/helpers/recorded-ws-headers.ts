/** The one test factory of `BrokerWebsocketResult` header sections: the production normalize + redact path. */
import { normalizeHeaders } from '../../src/server/boundary/transport/broker-types.ts'
import {
  type RedactedWsHeaders,
  redactWsHeaders,
} from '../../src/server/boundary/transport/broker-ws-redaction.ts'
import type { HeaderBag } from '../../src/server/core/http/header-read.ts'

export const recordedWsHeaders = (headers: HeaderBag = {}): RedactedWsHeaders =>
  redactWsHeaders(normalizeHeaders(headers), [])
