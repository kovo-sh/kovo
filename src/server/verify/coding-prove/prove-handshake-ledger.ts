/**
 * C104a Edge E2: the handshake ledger. Every login / handshake hop the host sends on a round's behalf (an
 * `external_flow` step, a `persona_login` generation's liveness read and its anonymous control) is recorded onto the
 * round's `RoundState.exchanges` under the host-owned `auth_handshake` role tag, so the auth handshake is wire
 * evidence of the round (seq + host order + exchange id) instead of an invisible side channel.
 *
 * Custody: the record never carries a credential value. Every value in `secrets` (substituted vault secrets, captured
 * flow credentials, minted session values) and every cookie value the response sets is masked out of the recorded
 * request and response, in every encoding the shared exact-secret matcher knows (percent-encoded, form, JSON-escaped, ...),
 * before the exchange lands on the round. The broker's attested credential fingerprint is copied
 * verbatim (never derived, never remembered as the persona's latest: a generation's credential is not the persona's).
 */
import type {
  RoundlessHttpRequest,
  RuntimeHttpResponse,
} from '../../core/ports/kovo-scan-runtime.ts'
import { headerCI } from '../../core/http/header-read.ts'
import type { HostExchangeFact, HostFactLog } from '../../host-fact-log.ts'
import { type NamedSecret, redactExactValues } from '../../redact.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { setCookieValuesOf } from './prove-host-persona-sessions.ts'
import { nextHostTick } from './prove-host-order.ts'
import { commitRoundExchange } from './prove-round-exchange-ledger.ts'
import type { RoundState } from './prove-round-state.ts'
import { EXCHANGE_ID_HEADER } from '../../boundary/egress/gateway-headers.ts'
import { queryPairsOf, queryRecordOf } from './prove-exchange-views.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'

/** Live counter (Edge E2): one handshake hop was recorded onto the round's exchanges. */
export const HANDSHAKE_LEDGER_RECORDED_COUNTER = 'coding_prove.auth_handshake.ledger_recorded'

/** The host-owned role tag of every handshake ledger exchange (never a script role). */
export const HANDSHAKE_HOP_ROLE = 'auth_handshake'

const REDACTED_HANDSHAKE_SECRET = '[redacted:auth-handshake-ledger]'

/**
 * Shortest value masked: a shorter value is not credential-grade, and masking it would rewrite unrelated evidence
 * bytes (a masked record can only lose content, so this never admits a verdict).
 */
const LEDGER_SECRET_MIN_CHARS = 8

/**
 * The sealed run fact of a round exchange. A handshake hop sits on the round under its own ledger id, so its fact is the
 * one the recording transport stamped on the answer, on the same operation; every other exchange is its own fact id.
 */
export function sealedRoundFactOf(
  ex: RecordedProveExchange,
  factLog: Pick<HostFactLog, 'getExchange'>,
): Readonly<HostExchangeFact> | undefined {
  if (ex.roleTag !== HANDSHAKE_HOP_ROLE) return factLog.getExchange(ex.exchangeId)
  const fact = factLog.getExchange(headerCI(ex.responseHeaders, EXCHANGE_ID_HEADER))
  return fact?.method === ex.method && fact.origin === ex.origin ? fact : undefined
}

/** One answered handshake hop: who sent it, the request as sent, the response, and its host order stamps. */
export interface HandshakeHop {
  readonly persona: string
  readonly req: RoundlessHttpRequest
  readonly res: RuntimeHttpResponse
  readonly sentOrder: number
  readonly doneOrder: number
  /** Credential values the hop may carry (request or response); masked out of the record. */
  readonly secrets: ReadonlySet<string>
}

/** A ledger exchange's id + status: what a handshake outcome cites as its wire evidence. */
export interface HandshakeLedgerRef {
  readonly exchangeId: string
  readonly status: number
}

/** The credential-grade values of `values`, each under the ledger's one mask label. */
const ledgerSecretsOf = (values: Iterable<string>): readonly NamedSecret[] =>
  [...values]
    .filter(value => value.length >= LEDGER_SECRET_MIN_CHARS)
    .map(value => ({ value, placeholder: REDACTED_HANDSHAKE_SECRET }))

/** `text` without any of `secrets`, raw or encoded: a form or JSON body carries the value as its media type spells it. */
const masked = (text: string, secrets: readonly NamedSecret[]): string =>
  redactExactValues(text, secrets, { minLength: LEDGER_SECRET_MIN_CHARS })

const maskedRecord = (
  rec: Readonly<Record<string, string>>,
  secrets: readonly NamedSecret[],
): Record<string, string> =>
  Object.fromEntries(Object.entries(rec).map(([k, v]) => [k, masked(v, secrets)]))

/** One host order stamp of a handshake hop: taken before it reaches the wire and again once answered (BH83). */
export function handshakeHopTick(state: RoundState): number {
  return nextHostTick(state)
}

/** The ledger actor of a host handshake hop that rides no registered persona (never `anonymous`: no script control). */
export const handshakeActorOf = (scope: string): string => `${HANDSHAKE_HOP_ROLE}:${scope}`

/** Record one answered handshake hop on `state` (seq, exchange id, host order) and count it. */
export function recordHandshakeHop(
  core: ProveHostCore,
  state: RoundState,
  hop: HandshakeHop,
): HandshakeLedgerRef {
  const { req, res } = hop
  const secrets = ledgerSecretsOf([...hop.secrets, ...setCookieValuesOf(res).map(([, v]) => v)])
  // Masked before any decode: a credential riding the query never reaches the recorded path, query or URL.
  const url = new URL(masked(req.url, secrets))
  const pathAndQuery = `${url.pathname}${url.search}`
  const keys = queryPairsOf(url).map(([k]) => k)
  // A repeated query key cannot ride the single-value `query` record: the path then carries the raw query losslessly.
  const singleValued = new Set(keys).size === keys.length
  const requestHeaders = maskedRecord(req.headers ?? {}, secrets)
  const requestBody = typeof req.body === 'string' ? masked(req.body, secrets) : undefined
  const responseHeaders = maskedRecord(res.headers ?? {}, secrets)
  const responseBody = typeof res.body === 'string' ? masked(res.body, secrets) : ''
  const { exchangeId } = commitRoundExchange(core, state, {
    channel: 'handshake',
    sentOrder: hop.sentOrder,
    doneOrder: hop.doneOrder,
    build: stamp => ({
      ...stamp,
      origin: url.origin,
      method: (req.method ?? 'GET').toUpperCase(),
      path: singleValued ? url.pathname : pathAndQuery,
      pathAndQuery,
      query: queryRecordOf(url),
      rawRequestUrl: url.href,
      rawRequestHeaders: requestHeaders,
      rawRequestBody: requestBody,
      requestHeaders,
      requestBody,
      requestJson: undefined,
      status: res.status,
      responseHeaders,
      responseBody,
      responseJson: undefined,
      actorPersona: hop.persona,
      actorTenant: null,
      actorRole: null,
      credentialFingerprint: res.credentialFingerprint ?? null,
      roleTag: HANDSHAKE_HOP_ROLE,
      usedHandles: [],
    }),
  })
  core.onCounter?.(HANDSHAKE_LEDGER_RECORDED_COUNTER)
  return { exchangeId, status: res.status }
}

/**
 * Re-mask the ledger hops `exchangeIds` once their handshake settled: a credential the flow captured from a hop's own
 * response (a token in its body) is known only after that hop was recorded, so it is masked out retroactively.
 */
export function remaskHandshakeHops(
  state: RoundState,
  exchangeIds: ReadonlySet<string>,
  secrets: ReadonlySet<string>,
): void {
  const live = ledgerSecretsOf(secrets)
  if (live.length === 0 || exchangeIds.size === 0) return
  state.choreography.transcript.rewrite(state, e => {
    if (!exchangeIds.has(e.exchangeId)) return e
    return {
      ...e,
      requestHeaders: maskedRecord(e.requestHeaders, live),
      rawRequestHeaders: maskedRecord(e.rawRequestHeaders, live),
      ...(e.requestBody === undefined ? {} : { requestBody: masked(e.requestBody, live) }),
      ...(e.rawRequestBody === undefined ? {} : { rawRequestBody: masked(e.rawRequestBody, live) }),
      responseHeaders: maskedRecord(e.responseHeaders, live),
      responseBody: masked(e.responseBody, live),
    }
  })
}
