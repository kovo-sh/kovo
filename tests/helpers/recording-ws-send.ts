/**
 * A test `kovo.ws` transport that records each conversation into the run fact log exactly as the production live
 * egress does: through the shared `sendRecordedWsConversation` primitive (one `WS` fact under the prove host's
 * host-minted id, full upgrade headers, dispatch-ordered on the run ledger). `send` stands in for the broker call.
 */
import type {
  BrokerWebsocketRequest,
  BrokerWebsocketResult,
} from '../../src/server/boundary/transport/broker-ws.ts'
import type { HostFactLog } from '../../src/server/host-fact-log.ts'
import type { NamedSecret } from '../../src/server/redact.ts'
import type { CodingProveWsSend } from '../../src/server/verify/coding-prove/prove-ws-external.ts'
import { sendRecordedWsConversation } from '../../src/server/verify/coding-prove/prove-ws-fact.ts'

export interface RecordingWsActor {
  readonly tenant?: string | null
}

export function recordingWsSend(
  factLog: HostFactLog,
  send: (persona: string | null, req: BrokerWebsocketRequest) => Promise<BrokerWebsocketResult>,
  actors: Readonly<Record<string, RecordingWsActor>> = {},
  /** The attested credential secrets an anonymous conversation is blanked of (the egress's custody set). */
  credentialSecrets: readonly NamedSecret[] = [],
): CodingProveWsSend {
  return (persona, req, _quiesce, exchangeId) => {
    const actor = persona && persona !== 'anonymous' ? persona : null
    return sendRecordedWsConversation(
      {
        factLog,
        universe: { kind: 'canonical' },
        exchangeId,
        actor,
        actorTenant: (actor && actors[actor]?.tenant) ?? null,
        actorPrivilege: null,
        clean: t => t,
        credentialSecrets,
        onAnonCredentialBlanked: () => {},
        onRecordedUnadmitted: () => {},
      },
      req,
      sent => send(persona, sent),
    )
  }
}
