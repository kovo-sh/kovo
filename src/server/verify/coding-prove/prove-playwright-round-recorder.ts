/**
 * Live page -> round exchange ledger bridge (`layer: verify`): the {@link LiveRoundTap} a proof / explore round hands
 * every `user.newPage()` lease it opens. The lease's hops ride the round's OWN broker jar (`scopeRef`: the round
 * session's broker handle, the very jar its `kovo.http` hops ride), so a page's `Set-Cookie` rotation is the round's
 * and a `kovo.http` rotation is re-mirrored into the page; every operation-bearing page hop (never a passive static
 * resource or asset hydration) is committed through the SAME `commitRoundExchange` a `kovo.http` hop uses: one `seq`,
 * one exchange id (the run recorder's), canary attribution, and host order ticks on the round's one causal axis (sent
 * when the hop was admitted to the broker, done when its response landed, before Chromium was fulfilled).
 *
 * Fail closed: a hop whose request body is not lossless UTF-8 (raw bytes, e.g. a binary multipart upload), or whose
 * query repeats a key (the ledger's single-value `query` record would fold it last-wins), has no faithful projection in
 * the ledger and is never committed (counted), so no kernel ever reads a re-encoded body or a folded query.
 */
import type {
  LiveRoundHop,
  LiveRoundJarAssignment,
  LiveRoundTap,
} from '../../boundary/browser/scoped-browser-live-page-types.ts'
import { assertNever } from '../../run-status.ts'
import { roundSessionBrokerHandle } from '../../broker-session-isolation.ts'
import { ANONYMOUS_PERSONA } from './persona-aliases.ts'
import { queryPairsOf } from './prove-exchange-views.ts'
import { extractHandles, tryParseJson } from './prove-handle-subst.ts'
import {
  exchangeCredentialFingerprintOf,
  personaInfoOf,
  type ProveHostCore,
} from './prove-host-core.ts'
import { commitRoundExchange, onRoundJarRotated } from './prove-host-dispatch.ts'
import { nextHostTick } from './prove-host-order.ts'
import { scrubMintedSecretsFromBody, type RoundState } from './prove-round-state.ts'
import { parseStructuredProveResponse } from './prove-sandbox-api.ts'

/** Counter: a round-bound page hop carried a non-UTF-8 request body and was kept out of the round ledger. */
const LIVE_ROUND_BYTES_BODY_UNRECORDED = 'coding_prove.live_round.bytes_body_unrecorded'
/** Counter: a round-bound page hop's query repeated a key and was kept out of the round ledger. */
const LIVE_ROUND_REPEATED_QUERY_UNRECORDED = 'coding_prove.live_round.repeated_query_unrecorded'
/** Counter: one page hop committed into the round's exchange ledger. */
const LIVE_ROUND_HOP_COMMITTED = 'coding_prove.live_round.hop_committed'

/**
 * The broker assignment the round's jar is keyed under: the origin quiesce port's mint for the round's caller (the one
 * its `kovo.http` hops and `user.loginAs` mints ride). Without round custody the key is unknown: pages fail closed.
 */
function roundJarAssignmentOf(core: ProveHostCore, state: RoundState): LiveRoundJarAssignment {
  const port = core.originQuiesce
  switch (port.kind) {
    case 'bound':
      return { kind: 'bound', assignmentId: port.assignmentOf(state.caller) }
    case 'unavailable':
      return { kind: 'unavailable', reason: port.reason }
    default:
      return assertNever(port, 'ProveOriginQuiescePort')
  }
}

/** The round tap every live page of `state` binds (`jar: 'round'`). */
export function openPlaywrightRoundRecorder(core: ProveHostCore, state: RoundState): LiveRoundTap {
  const mask = (text: string): string => scrubMintedSecretsFromBody(text, state)
  return Object.freeze({
    scopeRef: roundSessionBrokerHandle(state.session),
    assignment: roundJarAssignmentOf(core, state),
    tick: () => nextHostTick(state),
    onJarRotated: (listener: (origin: string) => void) => onRoundJarRotated(state, listener),
    commit: (hop: LiveRoundHop) => {
      const { request, exchange, url } = hop
      if (request.body.kind === 'bytes') {
        core.onCounter?.(LIVE_ROUND_BYTES_BODY_UNRECORDED)
        return
      }
      const pairs = queryPairsOf(url)
      if (new Set(pairs.map(([k]) => k)).size !== pairs.length) {
        core.onCounter?.(LIVE_ROUND_REPEATED_QUERY_UNRECORDED)
        return
      }
      // Every key is unique: the single-value record holds every wire pair (lossless).
      const query: Readonly<Record<string, string>> = Object.fromEntries(pairs)
      const body = request.body.kind === 'text' ? request.body.text : undefined
      const rawUrl = mask(url.href)
      const rawHeaders = Object.fromEntries(
        Object.entries(request.headers).map(([k, v]) => [k, mask(v)]),
      )
      const rawBody = body === undefined ? undefined : mask(body)
      const usedHandles = new Set([
        ...extractHandles(rawUrl, state.mints),
        ...extractHandles(rawBody, state.mints),
        ...Object.values(rawHeaders).flatMap(v => extractHandles(v, state.mints)),
      ])
      // The broker-attested principal of the hop (a hop the WireTap sent with no persona is anonymous on the wire).
      const persona = exchange.personaHandle ?? ANONYMOUS_PERSONA
      const pInfo = personaInfoOf(core, persona)
      const attested = exchange.credentialFingerprint
      const credentialFingerprint = exchangeCredentialFingerprintOf(core, persona, {
        kind: 'http',
        attested,
      })
      commitRoundExchange(core, state, {
        recorderExchangeId: hop.exchangeRef,
        persona,
        usedHandles,
        status: exchange.status,
        roleTag: null,
        sentOrder: hop.sentOrder,
        doneOrder: hop.doneOrder,
        build: ({ exchangeId, seq }) => ({
          exchangeId,
          seq,
          origin: url.origin,
          method: request.method,
          path: url.pathname,
          pathAndQuery: `${url.pathname}${url.search}`,
          query,
          rawRequestUrl: rawUrl,
          rawRequestHeaders: rawHeaders,
          rawRequestBody: rawBody,
          requestHeaders: request.headers,
          requestBody: body,
          requestJson: tryParseJson(body),
          status: exchange.status,
          responseHeaders: exchange.respHeaders,
          responseBody: exchange.body,
          responseJson: parseStructuredProveResponse(exchange.body, exchange.respHeaders),
          ...(typeof exchange.egressIp === 'string' ? { egressIp: exchange.egressIp } : {}),
          actorPersona: persona,
          actorTenant: pInfo.tenant,
          actorRole: pInfo.role,
          credentialFingerprint,
          usedHandles: [...usedHandles],
        }),
      })
      core.onCounter?.(LIVE_ROUND_HOP_COMMITTED)
    },
  })
}
