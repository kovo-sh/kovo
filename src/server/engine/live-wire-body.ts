/**
 * The exact-value agent view of a live response (split from `live-egress.ts`; request bodies: `broker-wire-body.ts`).
 *
 * The agent view is projected from the pre-heuristic raw capture through exact-value scrubbing of Kovo's own
 * broker-injected persona secrets ONLY: target-returned CSRF tokens, JWTs, reset tokens, signed URLs and cookies stay
 * readable. Persisted surfaces (store, transcripts, UI, receipts) keep their full heuristic `redact()`.
 */
import { exactScrubbedWireView } from '../boundary/transport/broker-exact-wire-view.ts'
import type { NamedSecret } from '../redact.ts'
import { attachRawCapture, readRawCapture, type EngineHttpResponse } from './engine-contracts.ts'

/**
 * The live agent view of a response carrying a raw capture: body and headers from the pre-heuristic capture with only
 * the capture's exact secrets scrubbed. Responses without a capture are returned unchanged.
 */
export function projectExactScrubbedWireView(res: EngineHttpResponse): EngineHttpResponse {
  const raw = readRawCapture(res)
  if (!raw) return res
  const secrets: readonly NamedSecret[] = raw.secrets ?? []
  const view = exactScrubbedWireView(raw, secrets)
  return attachRawCapture({ ...res, headers: view.headers, bodyText: view.body }, raw)
}
