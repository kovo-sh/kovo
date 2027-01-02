/**
 * Prove-host brokered WebSocket dispatch (`layer: verify`): one `kovo.ws` conversation (scope pinning, persona gate,
 * mint substitution on egress, scrubbing on ingress, round recording) and a `kovo.ws` probe's anonymous control (an
 * anonymous upgrade of the probe's own conversation plan). Split from `prove-host-dispatch.ts` (the `kovo.http` hop).
 */
import { err, isErr, ok, type Result, unwrapOrThrow } from '../../core/fx/result.ts'
import { graphqlWsAdmissionFrames } from '../../boundary/transport/ws-broker.ts'
import { encodeWsFramesJson, joinWsFrameTexts } from '../../protocol/operation-ir.ts'
import { assertNever } from '../../run-status.ts'
import { ANONYMOUS_PERSONA } from './persona-aliases.ts'
import type { AnonControlPlan } from './choreography/control-arm-builders.ts'
import {
  captureRenderSweepTwinsBeforeWrite,
  roundRenderSweepOf,
} from './prove-browser-exec-settlement.ts'
import { scriptAnonReplayHeaders } from './prove-anon-replay-headers.ts'
import { queryRecordOf } from './prove-exchange-views.ts'
import {
  dispatchPersonaOf,
  exchangeCredentialFingerprintOf,
  nonceRecipientOf,
  personaInfoOf,
  type ProveHostCore,
} from './prove-host-core.ts'
import {
  blankedJsonText,
  recordNonceRelease,
  settleNonceReleases,
  type NonceRelease,
} from './prove-handle-subst.ts'
import { recordedTargetOf } from './prove-host-dispatch.ts'
import { assertPasswordCanaryOnFork } from './prove-host-mints-nonauthz.ts'
import { nextHostTick } from './prove-host-order.ts'
import { snapshotRealmInput } from './prove-realm-snapshot.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from './prove-rejection-diagnostics.ts'
import type { WriteAcceptance } from './prove-host-hop.ts'
import { commitRoundExchange } from './prove-round-exchange-ledger.ts'
import { effectiveRoundSignal } from './prove-round-lifecycle.ts'
import {
  hopDialOf,
  recordForkScope,
  ROUND_DIAL,
  type HopDial,
  type HopDialSource,
} from './prove-fork-universe.ts'
import { UNREAD_FORK_SESSION } from './prove-fork-round-ledger.ts'
import { admitRoundHop } from './prove-round-quiesce.ts'
import { UNPLANTED_HOP } from './prove-quiet-window.ts'
import {
  blankSecretsExcept,
  hostMintedExchangeId,
  hostReasonCodeOf,
  scrubMintedSecretsFromBody,
  type RoundState,
} from './prove-round-state.ts'
import {
  extractHandles,
  jsonStringSpelling,
  ProveSandboxApiMisuseError,
  replaceHandlesJson,
  replaceHandlesRaw,
} from './prove-sandbox-api.ts'
import { holdsSecretPlaceholder, roundSecretCustodyOf } from './prove-secret-placeholders.ts'
import {
  noAnswer,
  type NoAnswer,
  noAnswerError,
  noTurnAnswer,
  proveSendFailureOf,
} from './prove-transport-error.ts'
import {
  KOVO_WS_USAGE,
  normalizeProveWsCall,
  outboundMessageOf,
  planProveWebsocket,
  ProveWsRequestError,
  projectProveWebsocket,
  type CodingProveWsInput,
  type CodingProveWsOutcome,
  type CodingProveWsSend,
  type WsHandleResolver,
  type WsRequestRefusal,
  wsPlanScope,
} from './prove-ws-external.ts'
import { WS_CALL_HANDLES, WsMessageHandler, WsReplyTurns } from './prove-ws-interactive.ts'
import { WS_EXCHANGE_METHOD as WS_METHOD } from '../../core/http/request-method.ts'
import {
  wsAttestedFingerprintOf,
  wsFrameTexts,
  wsUpgradeRequestHeaders,
  wsUnattestedCustodyOf,
  wsUpgradeResponseHeaders,
} from './prove-ws-fact.ts'

const wsMisuse = (problem: string) =>
  new ProveSandboxApiMisuseError(`kovo.ws: ${problem}`, KOVO_WS_USAGE)

/**
 * One brokered WebSocket / GraphQL-over-WS conversation (sandbox `kovo.ws`). Scope and same-origin
 * `Origin` are host-pinned; persona auth + credential scrubbing ride the runtime port; minted secrets
 * are substituted on egress and scrubbed on ingress. `scriptArgs` is `(user, req, onMessage?)`: the handler answers what the
 * target sends after the `101` (`prove-ws-interactive.ts`), inside the one conversation and its one recorded exchange.
 */
export async function runProveWebsocket(
  core: ProveHostCore,
  scriptArgs: unknown[],
  state: RoundState,
): Promise<CodingProveWsOutcome> {
  core.onCounter?.('coding_prove.ws.calls')
  const usedHandles = new Set<string>()
  const planes: string[] = []
  // Every outbound piece (URL, headers, frames) resolves here: its handles are the conversation's custody set.
  const takeCustody = (t: string): void => {
    if (roundSecretCustodyOf(state).some(c => holdsSecretPlaceholder(c, t)))
      throw wsMisuse(
        'user.secret() / stepUpFactor values never ride a WebSocket; send them over fetch',
      )
    for (const handle of extractHandles(t, state.mints)) usedHandles.add(handle)
  }
  // The substituted text is kept too: a nonce an app echoed back encoded rides it with no handle to name it.
  const outbound = <T extends string>(resolved: T): T => {
    planes.push(resolved)
    return resolved
  }
  const resolver: WsHandleResolver = {
    text: t => {
      takeCustody(t)
      return outbound(replaceHandlesRaw(t, state.mints))
    },
    jsonText: t => {
      takeCustody(t)
      return outbound(replaceHandlesJson(t, state.mints))
    },
  }
  // Host queue, outside the realm watchdog: only a script-free host snapshot of the arguments is ever normalized.
  const args = snapshotRealmInput(scriptArgs, 'args', WS_CALL_HANDLES, wsMisuse) as unknown[]
  const [user, request, onMessage, ...extra] = args
  const handler = messageHandlerOf(onMessage)
  const input = normalizeProveWsCall(user, request, ...extra) // (user, req); misuse fails closed
  // Same persona gate as `kovo.http`: unknown personas fail closed before any wire write.
  const persona = wsPersonaOf(core, state, input.persona ?? ANONYMOUS_PERSONA, 'round_dial')
  const refused = ({ kind, message }: WsRequestRefusal): Error => {
    core.onCounter?.(`coding_prove.ws.${kind}`)
    return new ProveWsRequestError(kind, message)
  }
  const wsSend = unwrapOrThrow(boundWebsocketSendOf(core.ws), refused)
  const scope = wsPlanScope(core, state.mints.values())
  const req = unwrapOrThrow(planProveWebsocket({ ...input, persona }, scope, resolver), refused)
  if (handler !== null && req.graphqlSubscription)
    throw wsMisuse('untilFirstNext runs the broker conversation; onMessage cannot ride it')
  const dial = await wsHopDialOf(core, state, req.origin, ROUND_DIAL)
  // An explore hop on the shared live target re-checks its persona on the recon lane (`kovo.http` parity).
  if (state.explore && dial.kind === 'canonical')
    wsPersonaOf(core, state, persona, 'canonical_only')
  assertPasswordCanaryOnFork(state, usedHandles, dial)
  // As before a `kovo.http` write: the viewers' clean twins render before a frame can change or plant anything.
  const hop = writeHopOf(req, persona, usedHandles)
  await captureRenderSweepTwinsBeforeWrite(state, hop, () => roundRenderSweepOf(core, state))
  const exchangeId = nextWsExchangeId(core, state)
  if (effectiveRoundSignal(state.signal).aborted)
    throw noAnswerError(noAnswer(`kovo.ws: round ${state.round} aborted`, 'ws_transport_error'))
  const turns =
    handler === null
      ? null
      : new WsReplyTurns(handler, {
          scrub: t => scrubbedFrameText(state, t),
          outbound: async answer => {
            const from = planes.length
            const message = outboundMessageOf(answer, resolver)
            assertPasswordCanaryOnFork(state, usedHandles, dial)
            const write = writeHopOf({ ...req, sendMessages: [message] }, persona, usedHandles)
            await captureRenderSweepTwinsBeforeWrite(state, write, () =>
              roundRenderSweepOf(core, state),
            )
            const recipient = nonceRecipientOf(core, persona)
            const sent = planes.slice(from)
            const releases = recordNonceRelease(state, sent, recipient, 'ws', core.onCounter)
            return { message, releases }
          },
        })
  const live = turns === null ? req : { ...req, onMessage: turns.hook }
  const wirePersona = req.persona ?? null
  const planned = { persona, wirePersona, exchangeId, req: live, dial, planes, turns }
  // Broker refusals (scope, admission, tarpit circuit) are catchable script errors with a structured code.
  const sent = unwrapOrThrow(await sendConversation(core, state, wsSend, planned), noAnswerError)
  const recorded = unwrapOrThrow(
    recordWebsocketExchange(core, state, persona, input, sent, usedHandles),
    noAnswerError,
  )
  // Only a planned conversation can be replayed as anyone else: an answer to this one's server is no answer to another's
  // (a stale token would read as a refusal), and the host runs no script once the script phase ended.
  if (turns === null)
    state.wsLedger.inputs.set(recorded.exchangeId, { input: { ...input, persona }, dial })
  else {
    core.onCounter?.('coding_prove.ws.interactive_recorded')
    if (turns.outcome.kind === 'failed') throw turns.outcome.cause
  }
  const scrub = (t: string): string => scrubbedFrameText(state, t)
  return projectProveWebsocket(sent.res, scrub, recorded.exchangeId)
}

/** The script's `onMessage` argument (`null`: none was given); anything but a function is a misuse. */
function messageHandlerOf(onMessage: unknown): WsMessageHandler | null {
  if (onMessage === undefined) return null
  if (!(onMessage instanceof WsMessageHandler)) throw wsMisuse('"onMessage" must be a function')
  return onMessage
}

/** Frame text as a script reads it: every minted secret stripped, in its JSON spelling too. */
const scrubbedFrameText = (state: RoundState, text: string): string =>
  scrubMintedSecretsFromBody(scrubMintedSecretsFromBody(text, jsonSpelledRoundOf(state)), state)

/** One planned conversation, ready for the transport. */
interface PlannedWsConversation {
  readonly persona: string
  /** Whose credentials the upgrade carries (`null`: nobody's). */
  readonly wirePersona: string | null
  readonly exchangeId: string
  readonly req: BrokerWsRequest
  readonly dial: HopDial
  /** Every text the conversation puts on the wire: the nonces it releases are read off them. */
  readonly planes: readonly string[]
  /** The handler answering the target's messages (`null`: the conversation sends only what it planned). */
  readonly turns: WsReplyTurns | null
}

/** Hand `planned` to the transport under the round's quiesce admission: the settled conversation, or why there is none. */
async function sendConversation(
  core: ProveHostCore,
  state: RoundState,
  wsSend: CodingProveWsSend,
  planned: PlannedWsConversation,
): Promise<Result<SettledWsConversation, NoAnswer>> {
  const { persona, wirePersona, exchangeId, req, dial, planes, turns } = planned
  const signal = effectiveRoundSignal(state.signal)
  try {
    const admission = await admitRoundHop(core, state, req.origin, signal, UNPLANTED_HOP, dial)
    if (isErr(admission)) return err(noTurnAnswer(admission.error, 'ws'))
    const sentOrder = nextHostTick(state)
    const recipient = nonceRecipientOf(core, persona)
    const releases = recordNonceRelease(state, planes, recipient, 'ws', core.onCounter)
    const fork = wsForkDialOf(dial)
    const { session, caller } = state
    const res = await wsSend(wirePersona, req, admission.value, exchangeId, session, fork, caller)
    return ok({ exchangeId, req, res, sentOrder, dial, releases, turns })
  } catch (cause) {
    return err(proveSendFailureOf(cause, 'ws'))
  }
}

/** Every client frame `req` plans, as the recorded conversation would show it. */
const plannedFrameTexts = (req: BrokerWsRequest): string[] =>
  req.graphqlSubscription
    ? graphqlWsAdmissionFrames(req.graphqlSubscription)
    : (req.sendMessages ?? []).map(m => (typeof m === 'string' ? m : m.binaryBase64))

/** A planned conversation as the write hop a pre-write twin capture reads, its frames in the one recorded encoding. */
function writeHopOf(req: BrokerWsRequest, persona: string, usedHandles: ReadonlySet<string>) {
  const resolvedUrl = new URL(req.pathAndQuery, req.origin)
  const frames = plannedFrameTexts(req)
  const json = encodeWsFramesJson(frames)
  return {
    ...{ persona, method: WS_METHOD, resolvedUrl, usedHandles },
    query: recordedTargetOf(resolvedUrl).query,
    resolvedHeaders: wsUpgradeRequestHeaders(req),
    resolvedBody: json === undefined ? joinWsFrameTexts(frames) : JSON.stringify(json),
  }
}

/** `state` with every mint plaintext in its JSON string spelling: how a JSON frame carries it on the wire. */
const jsonSpelledRoundOf = (state: RoundState): RoundState => ({
  ...state,
  mints: new Map(
    [...state.mints].map(([h, m]) => [h, { ...m, plaintext: jsonStringSpelling(m.plaintext) }]),
  ),
})

/** The conversation's persona on `plane`; an unknown or reserved one fails closed as a structured `ws_*` error. */
function wsPersonaOf(
  core: ProveHostCore,
  state: RoundState,
  persona: string,
  plane: Parameters<typeof dispatchPersonaOf>[3],
): string {
  try {
    return dispatchPersonaOf(core, state, persona, plane)
  } catch (cause) {
    const code = hostReasonCodeOf(cause) ?? 'unknown_persona'
    throw noAnswerError(noAnswer(`kovo.ws: ${(cause as Error).message}`, `ws_${code}`))
  }
}

/** The universe one conversation dials, captured once: its quiesce lane, socket, run fact and fork scope all read it. */
async function wsHopDialOf(
  core: ProveHostCore,
  state: RoundState,
  origin: string,
  source: HopDialSource,
): Promise<HopDial> {
  const dial = await hopDialOf(core, state, origin, source)
  if (dial.kind === 'fork') core.onCounter?.('coding_prove.fork.ws_hop_dialed')
  return dial
}

/** The transport's fork dial of `dial` (`null`: the live target). */
const wsForkDialOf = (dial: HopDial) => (dial.kind === 'fork' ? dial.fork : null)

/**
 * A round's next `kovo.ws` exchange id, minted BEFORE the send: the transport records the conversation's one run fact
 * under it (dispatch-ordered, `prove-ws-fact.ts`), and the round exchange carries the same id.
 */
function nextWsExchangeId(core: ProveHostCore, state: RoundState): string {
  return hostMintedExchangeId(core.runId, state, `ws${++state.wsLedger.ordinal}`)
}

/** One settled `kovo.ws` conversation: its host-minted id, the planned request and the broker result. */
interface SettledWsConversation {
  readonly exchangeId: string
  readonly req: Parameters<CodingProveWsSend>[1]
  readonly res: Awaited<ReturnType<CodingProveWsSend>>
  /** BH83: host order stamp taken when the conversation was handed to the transport. */
  readonly sentOrder: number
  readonly dial: HopDial
  /** The sink nonces the conversation released, recorded before it was handed to the transport. */
  readonly releases: readonly NonceRelease[]
  readonly turns: WsReplyTurns | null
}

type WsAcceptance = Exclude<WriteAcceptance, { readonly kind: 'http' }>

/** Nobody answered the upgrade (a lost or refused dial, no readable status line): the target neither took nor refused it. */
const isUnanswered = (res: SettledWsConversation['res']): boolean =>
  !res.connected && res.upgradeStatus === null

/**
 * How the target settled a conversation: a refused upgrade, a `101` whose GraphQL-over-WS conversation failed or was cut
 * or whose raw script broke, or an accepted conversation. A `client_stop` is accepted: the server served the operation
 * before the client ended it (what it would have sent later is the capture's extent, not its acceptance). A raw script
 * whose planned frames were not all sent is unsettled: the target never saw what the unsent ones carried. So is one that
 * ended before its `onMessage` handler did, and an upgrade nobody answered.
 */
function wsAcceptanceOf({
  req,
  res,
  turns,
}: Pick<SettledWsConversation, 'req' | 'res' | 'turns'>): WsAcceptance {
  if (isUnanswered(res)) return { kind: 'ws_unsettled', end: { kind: 'transport_error' } }
  if (!res.connected) return { kind: 'ws_refused', status: res.upgradeStatus ?? 0 }
  const settled: WsAcceptance =
    res.error === null
      ? { kind: 'ws_conversation' }
      : { kind: 'ws_unsettled', end: { kind: 'transport_error' } }
  if (res.graphqlWs === null) {
    const planned = (req.sendMessages ?? []).length
    const unsent =
      turns === null ? wsFrameTexts(res, 'sent').length < planned : !turns.settledIn(res, planned)
    return settled.kind === 'ws_conversation' && unsent
      ? { kind: 'ws_unsettled', end: { kind: 'frames_unsent' } }
      : settled
  }
  const { end } = res.graphqlWs
  switch (end.kind) {
    case 'server_complete':
    case 'client_stop':
      return settled
    case 'cut':
    case 'server_error':
    case 'connection_error':
    case 'socket_closed':
    case 'not_started':
      return { kind: 'ws_unsettled', end }
    default:
      return assertNever(end, 'GraphqlWsEnd')
  }
}

/**
 * Record a `kovo.ws` conversation as a round exchange (`method: 'WS'`, upgrade status, the upgrade headers it sent,
 * frames, role tag) carrying the handles its outbound pieces substituted; a canary it carried is owner-attributed
 * exactly like a `kovo.http` write. Bodies are the joined frame texts; `requestJson` / `responseJson` carry the frame
 * boundaries (`encodeWsFramesJson`). The run fact is the transport's (`sendRecordedWsConversation`), never recorded here.
 */
function recordWebsocketExchange(
  core: ProveHostCore,
  state: RoundState,
  persona: string,
  input: CodingProveWsInput,
  { exchangeId, req, res, sentOrder, dial, releases, turns }: SettledWsConversation,
  usedHandles: ReadonlySet<string>,
): Result<RecordedRoundExchange, NoAnswer> {
  const unattested = unattestedConversationOf(core, persona, res)
  if (unattested !== null) return err(unattested)
  const fingerprint = exchangeCredentialFingerprintOf(core, persona, {
    kind: 'ws',
    attested: wsAttestedFingerprintOf(res),
  })
  if (isErr(fingerprint)) return fingerprint
  const doneOrder = nextHostTick(state)
  const [sentFrames, receivedFrames] = [wsFrameTexts(res, 'sent'), wsFrameTexts(res, 'received')]
  const [sent, received] = [joinWsFrameTexts(sentFrames), joinWsFrameTexts(receivedFrames)]
  const pInfo = personaInfoOf(core, persona)
  const url = new URL(req.pathAndQuery, req.origin)
  const status = res.upgradeStatus ?? 0
  const acceptance = wsAcceptanceOf({ req, res, turns })
  // The upgrade response is target-authored: its `x-kovo-exchange-id` is never a host fact-log id (SL4-04), so the
  // id is always host-minted and the header is dropped from the recorded view.
  const rawHeaders = Object.entries(input.headers ?? {}).map(([k, v]) => [k, String(v)] as const)
  const recorded = commitRoundExchange(core, state, {
    channel: 'ws',
    exchangeId,
    persona,
    usedHandles,
    acceptance,
    roleTag: input.role ? input.role : null,
    sentOrder,
    doneOrder,
    build: stamp => ({
      ...stamp,
      origin: req.origin,
      method: WS_METHOD,
      path: url.pathname,
      pathAndQuery: req.pathAndQuery,
      query: queryRecordOf(url),
      rawRequestUrl: input.url,
      // The script's upgrade headers (handles unresolved) and the headers the broker put on the wire (handles resolved,
      // persona credentials redacted): never the planned request, which the egress and broker rewrite.
      rawRequestHeaders: wsUpgradeRequestHeaders({
        headers: Object.fromEntries(rawHeaders),
        ...(req.originHeader ? { originHeader: req.originHeader } : {}),
      }),
      rawRequestBody: sent || undefined,
      requestHeaders: res.requestHeaders,
      requestBody: sent || undefined,
      requestJson: encodeWsFramesJson(sentFrames),
      status,
      responseHeaders: wsUpgradeResponseHeaders(res),
      responseBody: received,
      responseJson: encodeWsFramesJson(receivedFrames),
      actorPersona: persona,
      actorTenant: pInfo.tenant,
      actorRole: pInfo.role,
      credentialFingerprint: fingerprint.value,
      ...(input.role ? { roleTag: input.role } : {}),
      usedHandles: [...usedHandles],
    }),
  })
  recordForkScope(state, recorded.exchangeId, { dial }, UNREAD_FORK_SESSION)
  // A refused or broken conversation may still have delivered a frame: its release stays unsettled.
  if (acceptance.kind === 'ws_conversation')
    settleNonceReleases([...releases, ...(turns?.releases ?? [])], recorded.exchangeId)
  return ok(recorded)
}

/**
 * A conversation the broker downgraded to `unattested` (a `c2s` frame presented a custody credential the upgrade did
 * not) is attributable to no persona: an anonymous upgrade that authenticated in a frame is never anonymous, and a
 * persona upgrade that switched credentials is never that persona. It never becomes round evidence under the dialing
 * persona's identity: it is no answer (`ws_credential_unattested`), exactly like an authenticated
 * `kovo.http` hop with no attested fingerprint. The run fact stays the transport's (foreign-mutation accounting).
 */
function unattestedConversationOf(
  core: ProveHostCore,
  persona: string,
  res: SettledWsConversation['res'],
): NoAnswer | null {
  const downgrade = wsUnattestedCustodyOf(res)
  if (downgrade === null) return null
  core.onCounter?.('coding_prove.ws.credential_unattested')
  return noAnswer(
    `kovo.ws: the broker downgraded this "${persona}" conversation to unattested custody ` +
      `(${downgrade.reason} at client frame seq ${downgrade.frameSeq}): a frame carried a credential the upgrade ` +
      `did not present, so no persona is attributable; send each persona's credential only on its own upgrade`,
    'ws_credential_unattested',
  )
}

/**
 * How one anonymous replay settled: `recorded` as a round exchange, `unplanned` (the round holds no plan of the probe, so
 * no retry can succeed) or `failed`: it holds no answer (a later settlement call may retry it).
 */
export type WsAnonReplayOutcome =
  | { readonly kind: 'recorded'; readonly exchange: RecordedRoundExchange }
  | { readonly kind: 'unplanned' }
  | {
      readonly kind: 'failed'
      readonly cause: 'transport' | 'error'
      readonly code: string | null
    }

/**
 * Replay a `kovo.ws` probe's own conversation anonymously (`kovo.http` control parity; the dedup decision is
 * `prove-stream-controls.ts`'): re-planned without persona, its URL and framing headers byte-identical (credential /
 * circumvention header names stripped), every host-minted secret blanked from its frames (except the plan's `keepSecrets`),
 * upgraded via `wsSend(null, ...)` (the egress blanks attested credential bytes from anonymous frames) and recorded as an
 * `anon` WS exchange. A send without an answer is returned typed, never silent; settlement still judges the missing
 * control.
 */
export async function sendWsAnonReplay(
  core: ProveHostCore,
  state: RoundState,
  probe: RecordedRoundExchange,
  plan: AnonControlPlan,
): Promise<WsAnonReplayOutcome> {
  const planned = state.wsLedger.inputs.get(probe.exchangeId)
  if (planned === undefined) {
    core.onCounter?.('coding_prove.anon_control_failed.ws_unplanned')
    return { kind: 'unplanned' }
  }
  const { persona: actor, role: _role, headers, ...conversation } = planned.input
  const stripped = scriptAnonReplayHeaders(core, actor ?? ANONYMOUS_PERSONA, headers ?? {})
  const input: CodingProveWsInput = {
    ...conversation,
    ...(Object.keys(stripped).length > 0 ? { headers: stripped } : {}),
    role: 'anon',
  }
  const scope = wsPlanScope(core, state.mints.values())
  const resolver: WsHandleResolver = {
    text: t => replaceHandlesRaw(t, state.mints),
    jsonText: t => replaceHandlesJson(t, state.mints),
  }
  // A JSON frame carries a secret in its JSON spelling, so it is blanked in that spelling.
  const spelled = jsonSpelledRoundOf(state)
  const spelledKeep = plan.keepSecrets.map(jsonStringSpelling)
  // What the frames still say once blanked: a kept secret, or a nonce in an encoding blanking does not read.
  const blanked: string[] = []
  const outbound = <T extends string>(text: T): T => {
    blanked.push(text)
    return text
  }
  const blank: WsHandleResolver = {
    text: t => outbound(blankSecretsExcept(resolver.text(t), state, plan.keepSecrets) ?? ''),
    jsonText: t =>
      outbound(
        blankedJsonText(resolver.jsonText(t), text =>
          blankSecretsExcept(text, spelled, spelledKeep),
        ),
      ),
  }
  core.onCounter?.('coding_prove.anon_control.ws_upgrade')
  const failed = (cause: 'transport' | 'error', code: string | null) =>
    ({ kind: 'failed', cause, code }) as const
  const refused = ({ kind }: WsRequestRefusal) => failed('transport', `ws_${kind}`)
  try {
    const wsSend = boundWebsocketSendOf(core.ws)
    if (isErr(wsSend)) return refused(wsSend.error)
    const plain = planProveWebsocket(input, scope, resolver)
    if (isErr(plain)) return refused(plain.error)
    const blankedPlan = planProveWebsocket(input, scope, blank)
    if (isErr(blankedPlan)) return refused(blankedPlan.error)
    const { origin, pathAndQuery, headers: framing } = plain.value
    const req: BrokerWsRequest = {
      ...blankedPlan.value,
      origin,
      pathAndQuery,
      ...(framing ? { headers: framing } : {}),
    }
    const exchangeId = nextWsExchangeId(core, state)
    // The control meets the state its probe met: it inherits the probe's dial, never the round's current one.
    const dial = await wsHopDialOf(core, state, origin, { kind: 'inherit', dial: planned.dial })
    if (effectiveRoundSignal(state.signal).aborted) return failed('transport', 'round_aborted')
    const sent = await sendConversation(core, state, wsSend.value, {
      ...{ persona: ANONYMOUS_PERSONA, wirePersona: null, exchangeId, req, dial },
      planes: [`${origin}${pathAndQuery}`, ...Object.values(framing ?? {}), ...blanked],
      turns: null,
    })
    if (isErr(sent)) return failed('transport', sent.error.reasonCode)
    const exchange = recordWebsocketExchange(
      ...([core, state, ANONYMOUS_PERSONA, input, sent.value, new Set<string>()] as const),
    )
    if (isErr(exchange)) return failed('transport', exchange.error.reasonCode)
    // The round keeps the record of the attempt, which is no control.
    if (isUnanswered(sent.value.res)) return failed('transport', 'ws_upgrade_unanswered')
    return { kind: 'recorded', exchange: exchange.value }
  } catch (cause) {
    return failed('error', hostReasonCodeOf(cause) ?? null)
  }
}

type BrokerWsRequest = Parameters<CodingProveWsSend>[1]

/** The bound brokered WebSocket send; an `unavailable` port refuses the call with its reason. */
function boundWebsocketSendOf(
  port: ProveHostCore['ws'],
): Result<CodingProveWsSend, WsRequestRefusal> {
  switch (port.kind) {
    case 'bound':
      return ok(port.send)
    case 'unavailable':
      return err({
        kind: 'unavailable',
        message: `kovo.ws: no brokered WebSocket port (${port.reason})`,
      })
    default:
      return assertNever(port, 'ProveWebsocketPort')
  }
}
