/**
 * Prove-host brokered WebSocket dispatch (`layer: verify`): one `kovo.ws` conversation (scope pinning, persona gate,
 * mint substitution on egress, scrubbing on ingress, round recording) and a `kovo.ws` probe's anonymous control (an
 * anonymous upgrade of the probe's own conversation plan). Split from `prove-host-dispatch.ts` (the `kovo.http` hop).
 */
import { encodeWsFramesJson, joinWsFrameTexts } from '../../protocol/operation-ir.ts'
import { assertNever } from '../../run-status.ts'
import { ANONYMOUS_PERSONA } from './persona-aliases.ts'
import type { AnonControlPlan } from './choreography/control-arm-builders.ts'
import { scriptAnonReplayHeaders } from './prove-anon-replay-headers.ts'
import { queryRecordOf } from './prove-exchange-views.ts'
import {
  dispatchPersonaOf,
  exchangeCredentialFingerprintOf,
  personaInfoOf,
  type ProveHostCore,
} from './prove-host-core.ts'
import { nextHostTick } from './prove-host-order.ts'
import { NO_REALM_HANDLES, snapshotRealmInput } from './prove-realm-snapshot.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from './prove-rejection-diagnostics.ts'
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
import { roundHopQuiesceOf, type ProveHopQuiesce } from './prove-round-quiesce.ts'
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
  ProveSandboxApiMisuseError,
  replaceHandlesRaw,
} from './prove-sandbox-api.ts'
import { holdsSecretPlaceholder, roundSecretCustodyOf } from './prove-secret-placeholders.ts'
import { ProveHttpTransportError, proveSendFailureOf } from './prove-transport-error.ts'
import {
  KOVO_WS_USAGE,
  normalizeProveWsCall,
  planProveWebsocket,
  ProveWsRequestError,
  projectProveWebsocket,
  type CodingProveWsInput,
  type CodingProveWsOutcome,
  type CodingProveWsSend,
  wsPlanScope,
} from './prove-ws-external.ts'
import {
  WS_EXCHANGE_METHOD as WS_METHOD,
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
 * are substituted on egress and scrubbed on ingress.
 */
export async function runProveWebsocket(
  core: ProveHostCore,
  scriptArgs: unknown[],
  state: RoundState,
): Promise<CodingProveWsOutcome> {
  core.onCounter?.('coding_prove.ws.calls')
  const usedHandles = new Set<string>()
  // Every outbound piece (URL, headers, frames) resolves here: its handles are the conversation's custody set.
  const resolve = (t: string): string => {
    if (roundSecretCustodyOf(state).some(c => holdsSecretPlaceholder(c, t)))
      throw wsMisuse(
        'user.secret() / stepUpFactor values never ride a WebSocket; send them over fetch',
      )
    for (const handle of extractHandles(t, state.mints)) usedHandles.add(handle)
    return replaceHandlesRaw(t, state.mints)
  }
  // Host queue, outside the realm watchdog: only a script-free host snapshot of the arguments is ever normalized.
  const args = snapshotRealmInput(scriptArgs, 'args', NO_REALM_HANDLES, wsMisuse) as unknown[]
  const input = normalizeProveWsCall(...args) // (persona, req) | ({ persona?, ... }); misuse fails closed
  // Same persona gate as `kovo.http`: unknown personas fail closed before any wire write.
  const persona = wsPersonaOf(core, state, input.persona ?? ANONYMOUS_PERSONA, 'round_dial')
  let req: ReturnType<typeof planProveWebsocket>
  let wsSend: CodingProveWsSend
  try {
    wsSend = boundWebsocketSendOf(core.ws)
    req = planProveWebsocket(
      { ...input, persona },
      wsPlanScope(core, state.mints.values()),
      resolve,
    )
  } catch (err) {
    if (err instanceof ProveWsRequestError) core.onCounter?.(`coding_prove.ws.${err.code}`)
    throw err
  }
  const dial = await wsHopDialOf(core, state, req.origin, ROUND_DIAL)
  // An explore hop on the shared live target re-checks its persona on the recon lane (`kovo.http` parity).
  if (state.explore && dial.kind === 'canonical')
    wsPersonaOf(core, state, persona, 'canonical_only')
  let res: Awaited<ReturnType<CodingProveWsSend>>
  let sentOrder = 0
  const exchangeId = nextWsExchangeId(core, state)
  try {
    const quiesce = await wsQuiesceOf(core, state, req.origin, dial)
    sentOrder = nextHostTick(state)
    res = await wsSend(
      req.persona ?? null,
      req,
      quiesce,
      exchangeId,
      state.session,
      wsForkDialOf(dial),
      state.caller,
    )
  } catch (err) {
    // Broker refusals (scope, admission, tarpit circuit) are catchable script errors with a structured code.
    throw proveSendFailureOf(err, 'ws')
  }
  const recorded = recordWebsocketExchange(
    core,
    state,
    persona,
    input,
    { exchangeId, req, res, sentOrder, dial },
    usedHandles,
  )
  state.wsLedger.inputs.set(recorded.exchangeId, { input: { ...input, persona }, dial })
  return projectProveWebsocket(res, t => scrubMintedSecretsFromBody(t, state), recorded.exchangeId)
}

/** The conversation's persona on `plane`; an unknown or reserved one fails closed as a structured `ws_*` error. */
function wsPersonaOf(
  core: ProveHostCore,
  state: RoundState,
  persona: string,
  plane: Parameters<typeof dispatchPersonaOf>[3],
): string {
  try {
    return dispatchPersonaOf(core, state, persona, plane)
  } catch (err) {
    const code = hostReasonCodeOf(err) ?? 'unknown_persona'
    throw new ProveHttpTransportError(`kovo.ws: ${(err as Error).message}`, `ws_${code}`)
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
  { exchangeId, req, res, sentOrder, dial }: SettledWsConversation,
  usedHandles: ReadonlySet<string>,
): RecordedRoundExchange {
  refuseUnattestedConversation(core, persona, res)
  const doneOrder = nextHostTick(state)
  const [sentFrames, receivedFrames] = [wsFrameTexts(res, 'sent'), wsFrameTexts(res, 'received')]
  const [sent, received] = [joinWsFrameTexts(sentFrames), joinWsFrameTexts(receivedFrames)]
  const pInfo = personaInfoOf(core, persona)
  const url = new URL(req.pathAndQuery, req.origin)
  const status = res.upgradeStatus ?? 0
  // The upgrade response is target-authored: its `x-kovo-exchange-id` is never a host fact-log id (SL4-04), so the
  // id is always host-minted and the header is dropped from the recorded view.
  const rawHeaders = Object.entries(input.headers ?? {}).map(([k, v]) => [k, String(v)] as const)
  const recorded = commitRoundExchange(core, state, {
    channel: 'ws',
    exchangeId,
    persona,
    usedHandles,
    // A 101 upgrade is the accepted conversation; a refused upgrade keeps its status (never owner-attributed).
    refusedStatus: res.connected ? null : status,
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
      credentialFingerprint: exchangeCredentialFingerprintOf(core, persona, { kind: 'ws' }),
      ...(input.role ? { roleTag: input.role } : {}),
      usedHandles: [...usedHandles],
    }),
  })
  recordForkScope(state, recorded.exchangeId, { dial }, UNREAD_FORK_SESSION)
  return recorded
}

/**
 * A conversation the broker downgraded to `unattested` (a `c2s` frame presented a custody credential the upgrade did
 * not) is attributable to no persona: an anonymous upgrade that authenticated in a frame is never anonymous, and a
 * persona upgrade that switched credentials is never that persona. It never becomes round evidence under the dialing
 * persona's identity: a catchable structured script error (`ws_credential_unattested`), exactly like an authenticated
 * `kovo.http` hop with no attested fingerprint. The run fact stays the transport's (foreign-mutation accounting).
 */
function refuseUnattestedConversation(
  core: ProveHostCore,
  persona: string,
  res: SettledWsConversation['res'],
): void {
  const downgrade = wsUnattestedCustodyOf(res)
  if (downgrade === null) return
  core.onCounter?.('coding_prove.ws.credential_unattested')
  throw new ProveHttpTransportError(
    `kovo.ws: the broker downgraded this "${persona}" conversation to unattested custody ` +
      `(${downgrade.reason} at client frame seq ${downgrade.frameSeq}): a frame carried a credential the upgrade ` +
      `did not present, so no persona is attributable; send each persona's credential only on its own upgrade`,
    'ws_credential_unattested',
  )
}

/**
 * Replay a `kovo.ws` probe's own conversation anonymously (`kovo.http` control parity; the dedup decision is
 * `prove-stream-controls.ts`'): re-planned without persona, its URL and framing headers byte-identical (credential /
 * circumvention header names stripped), every host-minted secret blanked from its frames (except the plan's `keepSecrets`),
 * upgraded via `wsSend(null, ...)` (the egress blanks attested credential bytes from anonymous frames) and recorded as an
 * `anon` WS exchange. A failed upgrade is counted, never silent; settlement still judges the missing control.
 */
export async function sendWsAnonReplay(
  core: ProveHostCore,
  state: RoundState,
  probe: RecordedRoundExchange,
  plan: AnonControlPlan,
): Promise<void> {
  const planned = state.wsLedger.inputs.get(probe.exchangeId)
  if (planned === undefined) {
    core.onCounter?.('coding_prove.anon_control_failed.ws_unplanned')
    return
  }
  const { persona: actor, role: _role, headers, ...conversation } = planned.input
  const stripped = scriptAnonReplayHeaders(core, actor ?? ANONYMOUS_PERSONA, headers ?? {})
  const input: CodingProveWsInput = {
    ...conversation,
    ...(Object.keys(stripped).length > 0 ? { headers: stripped } : {}),
    role: 'anon',
  }
  const scope = wsPlanScope(core, state.mints.values())
  const resolve = (t: string): string => replaceHandlesRaw(t, state.mints)
  const blank = (t: string): string => blankSecretsExcept(resolve(t), state, plan.keepSecrets) ?? ''
  core.onCounter?.('coding_prove.anon_control.ws_upgrade')
  try {
    const wsSend = boundWebsocketSendOf(core.ws)
    const { origin, pathAndQuery, headers: framing } = planProveWebsocket(input, scope, resolve)
    const req: BrokerWsRequest = {
      ...planProveWebsocket(input, scope, blank),
      origin,
      pathAndQuery,
      ...(framing ? { headers: framing } : {}),
    }
    const exchangeId = nextWsExchangeId(core, state)
    // The control meets the state its probe met: it inherits the probe's dial, never the round's current one.
    const dial = await wsHopDialOf(core, state, origin, { kind: 'inherit', dial: planned.dial })
    const quiesce = await wsQuiesceOf(core, state, origin, dial)
    const sentOrder = nextHostTick(state)
    const res = await wsSend(
      null,
      req,
      quiesce,
      exchangeId,
      state.session,
      wsForkDialOf(dial),
      state.caller,
    )
    recordWebsocketExchange(
      core,
      state,
      ANONYMOUS_PERSONA,
      input,
      { exchangeId, req, res, sentOrder, dial },
      new Set(),
    )
  } catch (err) {
    const transport = err instanceof ProveHttpTransportError || err instanceof ProveWsRequestError
    core.onCounter?.(`coding_prove.anon_control_failed.${transport ? 'transport' : 'error'}`)
  }
}

type BrokerWsRequest = Parameters<CodingProveWsSend>[1]

/**
 * A `kovo.ws` hop's origin quiesce admission (probe or its anonymous control): the round's shared
 * {@link roundHopQuiesceOf}, after an aborted round fails the hop closed.
 */
async function wsQuiesceOf(
  core: ProveHostCore,
  state: RoundState,
  origin: string,
  dial: HopDial,
): Promise<ProveHopQuiesce> {
  const signal = effectiveRoundSignal(state.signal)
  if (signal.aborted) {
    throw new ProveHttpTransportError(`round ${state.round} aborted`, 'round_aborted')
  }
  return roundHopQuiesceOf(core, state, origin, signal, UNPLANTED_HOP, dial)
}

/** The bound brokered WebSocket send; an `unavailable` port fails the call closed with its reason. */
function boundWebsocketSendOf(port: ProveHostCore['ws']): CodingProveWsSend {
  switch (port.kind) {
    case 'bound':
      return port.send
    case 'unavailable':
      throw new ProveWsRequestError(
        'unavailable',
        `kovo.ws: no brokered WebSocket port (${port.reason})`,
      )
    default:
      return assertNever(port, 'ProveWebsocketPort')
  }
}
