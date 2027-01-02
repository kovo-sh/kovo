/**
 * Port assembly for the production seam bridge (`seam-runtime-bridge.ts`): the per-run helpers that bind one
 * `V9Option7ExecutionSeam` onto the engine-facing `KovoScanRuntime` ports —
 *
 *   - approved origins + credentialed personas (grant personas + seam principals; `anonymous` is never credentialed);
 *   - `broker.send` / the prove host's single-hop send over the run's ONE broker transport, with structured refusals
 *     (`SeamBrokerRefusal`) and the exact-scrubbed agent wire view;
 *   - the durable transcript binding (commit-ordered `turnsExecuted`, writer-ACK durability);
 *   - the sandbox / per-worker workspace ports over the required `RunWorkspacePort` (`docker_pool` | `unavailable`).
 *
 * Every helper takes the bridge's `SeamBridgeState`; the bridge's `close()` releases what they allocate.
 */
import { hasUnsafeAdmissionPath } from '../../core/scope/policy.ts'
import { circuitScopeText, isBrokerDenied } from '../../boundary/transport/broker-denial.ts'
import { BrokerCircuitOpen, BrokerThrottled } from '../../boundary/transport/broker-types.ts'
import type {
  HopCustody,
  ProveHopRequest,
  RuntimeHttpRequest,
  RuntimeHttpResponse,
  RuntimeSandboxPort,
  RuntimeTranscriptPort,
  RuntimeTranscriptTurn,
} from '../../core/ports/kovo-scan-runtime.ts'
import type { ResolvedPersona } from '../../boundary/custody/vault.ts'
import { personaTotpSeed } from '../../boundary/custody/vault-persona-slots.ts'
import { parseTotpSeed } from '../../boundary/auth/totp.ts'
import { declaredParentTenantOf } from '../../../domain.ts'
import type { CodingProvePersonaInfo } from '../../verify/coding-prove/index.ts'
import type { ProveExchangeStamper } from '../../verify/coding-prove/prove-exchange-custody.ts'
import { ANONYMOUS_PERSONA, canonicalPersonaId } from '../../verify/coding-prove/persona-aliases.ts'
import { rosterPersonasOf } from '../../verify/coding-prove/support/host-persona-directory.ts'
import { personaCustodyOf } from '../../verify/coding-prove/support/boot-persona-custody.ts'
import { roundCancelOf } from './seam-worker-identity.ts'
import {
  disposableLifecycleOf,
  grantProvePersonaAttestationsOf,
} from '../../verify/coding-prove/support/host-tenancy-helpers.ts'
import { bodyTruncatedMark as truncationMark } from '../../verify/coding-prove/prove-web-response.ts'
import { readRawCapture, type EngineHttpResponse } from '../engine-contracts.ts'
import { compileSecretMatcher, redactJsonValue, redactWithMatcher } from '../../redact.ts'
import { normalizeOriginAllowlist, V9BrokerPolicyRejection } from '../broker-policy.ts'
import { isErr } from '../../core/fx/result.ts'
import { socketLossOf } from '../../core/coverage/prove-outcome-classifier.ts'
import type { V9BrokerHttpTransport, V9Option7ExecutionSeam } from '../index.ts'
import type { V9EngineHttpRequest, V9QuiesceHold } from '../live-egress.ts'
import { projectExactScrubbedWireView } from '../live-wire-body.ts'
import {
  createV9DurableTranscriptWriter,
  type Option7TurnEntry,
  type Option7TurnRecord,
  type TranscriptDurability,
  type V9DurableTranscriptWriter,
} from '../live-transcript-writer.ts'
import type { LoopTimeline } from '../../observability/loop-timeline.ts'
import { readTurnUsage } from '../../core/usage/turn-usage.ts'
import { stripSyntheticOperationFragment } from '../../protocol/wire-target.ts'
import { setContentType, wireBodyTextOf } from '../../protocol/request-body-encoder.ts'
import { type RequestCustody, type SentParams, sentParamsOf } from '../../protocol/sent-params.ts'
import {
  anonymousCarriersOf,
  requestAuthCarrierOf,
  requestCustodyOf,
} from './prove-probed-input.ts'
import { encodeWireMultipart } from '../../core/http/multipart-rfc2046.ts'
import { notAskedRefusal, recordSharedReconRefusal, SeamBrokerRefusal } from './broker-refusal.ts'
import { forkFactOf } from './refused-write-lead.ts'
import {
  resendingExploreReset,
  resendScopeOf,
  resolveOriginRecoveryPolicies,
  sendThroughOriginRecovery,
} from '../../boundary/transport/origin-outage-recovery.ts'
import {
  assertNever,
  runWorkspaceCounter,
  type RunWorkspacePort,
  type RunWorkspaceUnavailableReason,
} from './seam-contracts.ts'
import type { SeamProveSend } from './seam-kernel-port.ts'
import { createSeamSandbox, type SeamSandbox, type SeamSandboxDeps } from './seam-workspace.ts'
import { personaLabelOf } from './seam-surface.ts'
import {
  type CredentialLinkReader,
  credentialLinkReader,
} from '../../core/http/credential-bearing-links.ts'
import { personaCustodyIdentifiers } from '../../boundary/auth/vault-auth-custody-facts.ts'
import type { HostFactLog } from '../../host-fact-log.ts'
import { originDispatchLedgerOf } from '../../verify/coding-prove/prove-origin-dispatch-ledger.ts'
import { universeStampOf } from '../../verify/coding-prove/prove-prior-run-grants.ts'
import { servedIdParamsReader, type ServedIdParamsOf } from './served-id-params.ts'
import { type RouteHop, routeHopOf, scrubWireRoute } from './swarm-hop-tap.ts'
import { personaSignInSurfaceOf } from './host-signin-seed-read.ts'
import { EXCHANGE_ID_HEADER } from '../../boundary/egress/gateway-headers.ts'
import type { SwarmFloorPersona } from './swarm-floor.ts'
import { readTranscriptToolCalls, type TranscriptTurnCalls } from './transcript-tool-calls.ts'
import type { MinimalSwarmRuntime } from './worker-loop.ts'

/** Persona summary engines read off the runtime (`rt.personas`): the prompt shape, tenant + role kept. */
export type SeamSwarmPersona = SwarmFloorPersona

/** Per-run bridge state shared by every assembled port (released by the bridge's `close()`). */
export interface SeamBridgeState {
  readonly runId: string
  readonly seam: V9Option7ExecutionSeam
  readonly counters: Map<string, number>
  readonly refusals: Map<string, number>
  readonly visited: Set<string>
  bump(name: string, delta?: number): void
}

function normalizedOrigin(raw: string): string | null {
  return URL.canParse(raw) ? new URL(raw).origin.toLowerCase() : null
}

/** Approved in-scope origins: the seam's approved set, else the routes' origins (fail fast when none). */
export function resolveAllowedOrigins(seam: V9Option7ExecutionSeam, runId: string): string[] {
  const raw =
    seam.allowedOrigins && seam.allowedOrigins.length > 0
      ? seam.allowedOrigins
      : (seam.routes ?? []).map(r => r.origin)
  const out = [...new Set(raw.map(normalizedOrigin).filter((o): o is string => o !== null))]
  if (out.length === 0)
    throw new Error(`coding-swarm seam bridge: run ${runId} has no approved in-scope origin.`)
  return out
}

/** Credentialed personas = the run grant's personas (the broker's credential authority) + seam principals. */
export function resolvePersonas(seam: V9Option7ExecutionSeam): {
  summaries: SeamSwarmPersona[]
  prove: CodingProvePersonaInfo[]
} {
  // The grid's synthetic unauthenticated principal (`privilegeTier: 'anon'`, or any unauthenticated alias id) is the
  // `anonymous` persona, never a credentialed one: kept as such, it was an "authenticated" actor outside the grant
  // whose differentials cite only unapproved terminals (`terminal_actor_unapproved`).
  const principals = new Map(
    (seam.principals ?? []).filter(p => p.privilegeTier !== 'anon').map(p => [p.id, p]),
  )
  const grantPersonas = seam.swarmRuntime?.personas
  const sorted = rosterPersonasOf(grantPersonas, principals.keys())
  // Grant-attested seed markers + routing headers per persona (the ONE projection the retests share).
  const attestationsOf = grantProvePersonaAttestationsOf(grantPersonas)
  const prove = sorted.map((id): CodingProvePersonaInfo => {
    const p = principals.get(id)
    const tenant = p && p.tenantId !== 'unresolved' ? p.tenantId : null
    const grant = grantPersonas?.get(id)
    // The operator's role label, sanitized ONCE here for both `kovo.personas` and `/kovo-shared/personas.json`.
    const label = personaLabelOf(grant?.roleLabel, [grant?.secret, ...(grant?.secretHistory ?? [])])
    const { seedMarkers, seedRows, routingHeaders, lifecycle } = attestationsOf(id, tenant)
    const parentTenant = declaredParentTenantOf(p?.parentTenantId)
    return {
      id,
      tenant,
      role: p?.role ?? null,
      authenticated: true,
      ...(p?.privilege ? { privilege: p.privilege } : {}),
      ...(p?.platformScope === true ? { platformScope: true } : {}),
      ...(parentTenant ? { parentTenant } : {}),
      label,
      ...(seedMarkers.length > 0 ? { seedMarkers } : {}),
      ...(seedRows.length > 0 ? { seedRows } : {}),
      routingHeaders,
      ...disposableLifecycleOf(lifecycle),
      // Recon custody (`sendablePersonasOf`): an explore round sends only as the lane the boot crawls as.
      ...(grant ? { custody: personaCustodyOf(grant) } : {}),
    }
  })
  // Summaries keep the prove host's (tenant, role) topology so prompts can attribute every persona.
  const summaries = [
    { id: ANONYMOUS_PERSONA, authenticated: false, tenant: null, role: null },
    ...prove.map(({ id, tenant, role, privilege, platformScope }): SeamSwarmPersona => {
      const grant = grantPersonas?.get(id)
      const originAllowlist = normalizeOriginAllowlist(
        grant?.originAllowlist ?? principals.get(id)?.originAllowlist,
      )
      const canaryMarkers = registeredCanaryMarkers(grant)
      const signIn = personaSignInSurfaceOf(grant)
      return {
        id,
        authenticated: true,
        tenant,
        role,
        ...(privilege ? { privilege } : {}),
        ...(platformScope === true ? { platformScope } : {}),
        ...(originAllowlist ? { originAllowlist } : {}),
        ...(canaryMarkers.length > 0 ? { canaryMarkers } : {}),
        ...(signIn.kind === 'none' ? {} : { signIn }),
        // Lane custody (`exploreReconPersonasOf`): the recon lane explores, prove-lane / pool accounts stay out.
        ...(grant ? { custody: personaCustodyOf(grant) } : {}),
        hasStepUpFactor: holdsStepUpFactor(grant),
      }
    }),
  ]
  return { summaries, prove }
}

/** Whether the vault can sign step-up codes for the persona (what `kovo.mint('stepUpFactor')` needs); never the seed. */
function holdsStepUpFactor(grant: ResolvedPersona | undefined): boolean {
  const seed = grant ? personaTotpSeed(grant) : null
  return seed !== null && parseTotpSeed(seed) !== null
}

/**
 * A grant persona's registered canary markers as prompt-safe metadata: trimmed, deduplicated, and any marker that
 * overlaps the persona's current or historical credential value (exact substring either way) withheld — the
 * credential never reaches a prompt even when an operator registered it as a marker by mistake.
 */
function registeredCanaryMarkers(
  persona: Pick<ResolvedPersona, 'canaryMarkers' | 'secret' | 'secretHistory'> | undefined,
): string[] {
  // A persona without a registered marker list (no grant entry, a roster-only summary) has nothing to surface.
  if (!persona || !Array.isArray(persona.canaryMarkers)) return []
  const markers = persona.canaryMarkers.map(m => m.trim()).filter(m => m.length > 0)
  if (markers.length === 0) return []
  const secrets = [persona.secret, ...(persona.secretHistory ?? [])].filter(
    (s): s is string => typeof s === 'string' && s.length > 0,
  )
  return [...new Set(markers)].filter(m => !secrets.some(s => s.includes(m) || m.includes(s)))
}

function classifyRefusal(err: unknown, origin: string): SeamBrokerRefusal | null {
  // A rate-limit deferral is admission pacing (zero wire bytes), never a hard circuit: it propagates as the typed
  // `BrokerThrottled` fact (`code: 'BROKER_THROTTLED'`, `retryAfterMs`) so callers wait out the cooldown.
  if (err instanceof BrokerThrottled) return null
  if (err instanceof BrokerCircuitOpen)
    return new SeamBrokerRefusal(
      'BROKER_CIRCUIT_OPEN',
      origin,
      err.reason,
      err,
      circuitScopeText(err),
    )
  if (isBrokerDenied(err))
    return new SeamBrokerRefusal('BROKER_DENIED', origin, err.reasonCode ?? null, err)
  // Pre-broker admission (zero wire bytes): a persona outside its origin scope is a principal-scope refusal; a
  // caller-set broker-owned header is a broker denial. Enforcement is unchanged — only the throw is structured.
  if (err instanceof V9BrokerPolicyRejection) {
    const code =
      err.reason === 'origin_not_in_persona_allowlist' ? 'PRINCIPAL_SCOPE_DENIED' : 'BROKER_DENIED'
    return new SeamBrokerRefusal(code, origin, err.reason, err)
  }
  return null
}

/**
 * The engine-facing response: projected from the transport's pre-heuristic raw capture through the shared exact-value
 * scrub of the capture's persona secrets. A response without a capture keeps the transport's redacted view (counted).
 */
function toRuntimeResponse(st: SeamBridgeState, res: EngineHttpResponse): RuntimeHttpResponse {
  const hasRaw = readRawCapture(res) !== null
  st.bump(hasRaw ? 'seam.raw_exact_scrub_projected' : 'seam.raw_capture_absent')
  const view: EngineHttpResponse = projectExactScrubbedWireView(res)
  return {
    status: view.status,
    headers: { ...view.headers, ...truncationMark(view), [EXCHANGE_ID_HEADER]: view.exchangeId },
    body: view.bodyText ?? '',
    // Broker-captured raw bytes (clean binary only): the prove host seals them for byte-exact kernels (ZIP entries).
    ...(view.binaryCustody ? { binaryCustody: view.binaryCustody } : {}),
    ...(view.trailers ? { trailers: view.trailers } : {}),
    ...(view.headerCustody ? { headerCustody: view.headerCustody } : {}),
    ...(view.credentialFingerprint ? { credentialFingerprint: view.credentialFingerprint } : {}),
    ...(view.jarLineage ? { jarLineage: view.jarLineage } : {}),
    ...(view.jarSnapshot ? { jarSnapshot: view.jarSnapshot } : {}),
    ...(view.derivedJws ? { derivedJws: view.derivedJws } : {}),
    ...(view.forkSession ? { forkSession: view.forkSession } : {}),
    ...(view.responseSetCookieHeaderTruncated ? { responseSetCookieHeaderTruncated: true } : {}),
    ...(view.wireRequest ? { wireRequest: view.wireRequest } : {}),
    ...(view.egressIp ? { egressIp: view.egressIp } : {}),
    ...(view.evidenceInvalid ? { evidenceInvalid: view.evidenceInvalid } : {}),
    ...(view.sessionDoubt ? { sessionDoubt: true } : {}),
    ...(view.personaSession ? { personaSession: view.personaSession } : {}),
  }
}

type SeamSend = (persona: string, req: RuntimeHttpRequest) => Promise<RuntimeHttpResponse>

/**
 * Fail closed on unconfigured personas (BH27 parity with the hosted adapter): a configured run persona passes as-is,
 * an explicit unauthenticated alias canonicalises to `anonymous`, anything else is refused BEFORE the broker so an
 * invented id is never sent uncredentialed while recorded as an authenticated actor.
 */
function resolveSendPersona(
  personaIds: ReadonlySet<string>,
  requested: string,
  origin: string,
  refuse: (refusal: SeamBrokerRefusal) => never,
): string {
  if (personaIds.has(requested)) return requested
  const canonical = canonicalPersonaId(requested)
  if (canonical === ANONYMOUS_PERSONA) return canonical
  const valid = [...personaIds, ANONYMOUS_PERSONA].sort().join(', ')
  return refuse(
    new SeamBrokerRefusal(
      'UNKNOWN_PERSONA',
      origin,
      requested,
      undefined,
      `valid personas: ${valid}`,
    ),
  )
}

/**
 * The transport path of `url`. A synthetic operation-key fragment (`#next-action:<id>`, `#gql:<opId>`, ...) stays on it:
 * the egress (`translateSyntheticWireTarget`) turns it into the header / mount it names, or refuses a malformed one. Any
 * other fragment (`/docs#section`) is dropped, as standard `fetch` does; the broker would refuse the whole request.
 */
function transportPathOf(url: URL): string {
  const target = `${url.pathname}${url.search}`
  const split = stripSyntheticOperationFragment(`${target}${url.hash}`)
  return split.ok && split.suffix === null ? target : `${target}${url.hash}`
}

const SENT_PARAMS_BOUNDARY = 'kovo-sent-params'

/** The body text and headers the codecs read a hop by; `null`: its bytes are no text they could name a field in. */
function readableBodyOf(
  req: RuntimeHttpRequest,
): { readonly headers: Record<string, string>; readonly body: string | undefined } | null {
  const headers = { ...(req.headers ?? {}) }
  if (req.multipartParts !== undefined) {
    // A file's content names no parameter; it is left out, so a large upload stays readable. So are its header values.
    const parts = req.multipartParts.map(({ name, value, filename, contentType }) => ({
      ...{ name, contentType: contentType === undefined ? null : 'text/plain' },
      ...(filename === undefined ? {} : { filename: 'file' }),
      content: value ?? '',
    }))
    const form = encodeWireMultipart(parts, SENT_PARAMS_BOUNDARY)
    const body = form.kind === 'encoded' ? wireBodyTextOf(form.body) : null
    setContentType(headers, `multipart/form-data; boundary=${SENT_PARAMS_BOUNDARY}`, true)
    return body === null ? null : { headers, body }
  }
  if (req.bodyBase64 === undefined) return { headers, body: req.body }
  const body = wireBodyTextOf(Buffer.from(req.bodyBase64, 'base64'))
  return body === null ? null : { headers, body }
}

/**
 * The parameter names one answered hop sent (never a value). A name that spells a round mint is left out and its entry
 * reads `unread`. Never throws: the target already served the hop, so a failed reading is counted, not retried.
 */
function sentParamsOfHop(
  req: RuntimeHttpRequest,
  url: URL,
  custody: RequestCustody,
  bump: SeamBridgeState['bump'],
): readonly SentParams[] {
  try {
    const readable = readableBodyOf(req)
    const mints = req.roundMints ?? []
    const request = {
      ...{ origin: url.origin, method: req.method, path: `${url.pathname}${url.search}` },
      ...(readable ?? { headers: req.headers }),
    }
    const sent = sentParamsOf(request, custody).map((entry): SentParams => {
      const names = entry.names.filter(({ name }) => scrubWireRoute(name, mints) === name)
      const isWhole = readable !== null && names.length === entry.names.length
      return { ...entry, names, unread: entry.unread || !isWhole }
    })
    for (const { rootField, names, unread } of sent) {
      if (unread) bump('sent_params.unread')
      if (rootField !== null) bump(`sent_params.root_field.${rootField.opType}`)
      for (const { plane } of names) bump(`sent_params.${plane}`)
    }
    return sent
  } catch {
    bump('sent_params.read_failed')
    return [{ rootField: null, names: [], unread: true }]
  }
}

/** The run's one reader of which write set the value a later exchange signed in with, off its fact log. */
const runCredentialLinksOf = (
  factLog: HostFactLog | null | undefined,
  personas: ReadonlyMap<string, ResolvedPersona> | undefined,
): CredentialLinkReader =>
  credentialLinkReader(
    factLog
      ? {
          size: () => factLog.size,
          ordered: () => factLog.orderedExchanges(),
          universeOf: fact => universeStampOf(factLog, fact).stateUniverse,
          sentAfterSeq: fact => originDispatchLedgerOf(factLog).dispatchedAfterSeq(fact),
          known: [...(personas?.values() ?? [])].flatMap(personaCustodyIdentifiers),
        }
      : null,
  )

/**
 * `broker.send` over a run broker transport (approval grant, origin budget breaker): the scan's
 * `seam.v9Transport`.
 * `personaIds`: every configured persona id (any other but anonymous is refused). `observe` taps every answered hop with its
 * scrubbed `RouteHop` (`null`: a host-internal hop, which no route ledger may see) and, beside it, the parameter names
 * the hop sent. `servedIdParamsOf`: the run's one
 * reader of served-id parameters, which the verdict intake shares with the tap. `newCredentialLinks`: the links the hops
 * answered since its last call show.
 */
export function createSeamSend(
  st: SeamBridgeState,
  personaIds: ReadonlySet<string>,
  observe: (hop: RouteHop, sent: readonly SentParams[]) => void,
  transport: V9BrokerHttpTransport,
): {
  send: SeamSend
  proveSend: SeamProveSend
  servedIdParamsOf: ServedIdParamsOf
  newCredentialLinks: CredentialLinkReader
} {
  const { factLog, personas } = st.seam.swarmRuntime ?? {}
  const servedIdParamsOf = servedIdParamsReader(factLog)
  const recoveryFor = resolveOriginRecoveryPolicies(st.runId, st.seam.hostRuntime)
  const refuse = (refusal: SeamBrokerRefusal): never => {
    st.refusals.set(refusal.error, (st.refusals.get(refusal.error) ?? 0) + 1)
    st.bump(`broker.refused.${refusal.error}`)
    const { circuit } = refusal
    if (circuit !== null) st.bump(`broker.circuit_open.${circuit.scope}.${circuit.sentState}`)
    throw refusal
  }
  const dispatch = async (
    requested: string,
    req: RuntimeHttpRequest,
    proveHop: boolean,
    hopCustody: HopCustody,
    signal?: AbortSignal,
    custody?: ProveExchangeStamper,
    hold?: V9QuiesceHold,
  ): Promise<RuntimeHttpResponse> => {
    const url = new URL(req.url)
    // Prove-host hops are single-hop unless an explore hop opts in; a custody-stamped (proof) exchange never follows.
    const follow = proveHop && req.followRedirects === true
    // A path the target may read differently than the host goes out verbatim, on one hop (`admitted-request-target.ts`).
    const singleHop = hasUnsafeAdmissionPath(url.pathname)
    if (follow && custody) {
      throw new TypeError(
        'coding-swarm seam bridge: a custody-stamped proof exchange is single-hop.',
      )
    }
    if (follow) st.bump('broker.explore_follow_redirects')
    const persona = resolveSendPersona(personaIds, requested, url.origin, refuse)
    const anonymous = persona === ANONYMOUS_PERSONA
    // A timed-out prove round never starts a new wire write; an in-flight one settles and is drained by the host.
    signal?.throwIfAborted()
    st.bump('broker.exchanges')
    const wire: V9EngineHttpRequest = {
      origin: url.origin,
      method: req.method.toUpperCase(),
      path: transportPathOf(url),
      headers: { ...(req.headers ?? {}) },
      ...(req.body !== undefined ? { body: req.body } : {}),
      // In-memory bytes ride the broker byte staging verbatim; `live-egress` rejects conflicting body shapes.
      ...(req.multipartParts !== undefined ? { multipartParts: req.multipartParts } : {}),
      ...(req.bodyBase64 !== undefined ? { bodyBase64: req.bodyBase64 } : {}),
      ...(req.session !== undefined ? { session: req.session } : {}),
      round: req.round,
      // `csrf: 'omit'`: no host anti-forgery token / same-origin Origin binding (a differential csrf_bypass probe).
      ...(req.csrf === 'omit' ? { csrfMode: 'omit' as const } : {}),
      ...(anonymous ? {} : { principalId: persona }),
      // A shared send follows by the broker default; an explicit `followRedirects: false` keeps it single-hop.
      ...(proveHop
        ? { followRedirects: follow && !singleHop }
        : singleHop || req.followRedirects === false
          ? { followRedirects: false }
          : {}),
      ...(proveHop && req.authMutation ? { authMutation: req.authMutation } : {}),
      ...(proveHop && req.disableAutoReauth === true ? { disableAutoReauth: true } : {}),
      ...(proveHop && req.rawRateLimitProbe === true ? { rawRateLimitProbe: true } : {}),
      ...(proveHop && req.discardResponseCookies ? { discardResponseCookies: true } : {}),
      // DJ-AFL S3b: the prove host's own readback-bracket cookie custody; an explore hop never carries it.
      ...(proveHop && req.hostCookieCustody ? { hostCookieCustody: req.hostCookieCustody } : {}),
      // P5C: a `kovo.fork` round's hop dials its lab fork universe (canonical URL); an explore hop never carries it.
      ...(proveHop && req.forkDial ? { forkDial: req.forkDial } : {}),
      ...(custody ? { hostCustody: custody } : {}),
      // The agent's shared send is always recon; a prove-host hop carries its round's required host-stamped custody.
      hopCustody,
      // The round's host canary ledger: the egress attests exactly these values inside a binary upload's bytes.
      ...(req.roundMints !== undefined ? { roundMints: req.roundMints } : {}),
      ...(proveHop && req.hostVaultSecrets ? { hostVaultSecrets: req.hostVaultSecrets } : {}),
      ...(req.execMints !== undefined ? { execMints: req.execMints } : {}),
      // The prove round's held exclusive quiesce lease (its worker + token ride the broker request).
      ...(hold ? { quiesce: hold } : {}),
      // C93 M1: the hop's caller (a swarm worker sends under its own worker-scoped broker assignment).
      ...(req.caller !== undefined ? { caller: req.caller } : {}),
      originKind: proveHop ? 'prove_round' : 'explore', // EP-W1 M4c telemetry (never a verdict input)
    }
    let sent: Awaited<ReturnType<V9BrokerHttpTransport>>
    try {
      // A prove hop (round signal) or an explore send (run signal) waits out a transient origin open / restart connect
      // refusal on the run's shared recovery gate instead of surfacing a raw `BROKER_CIRCUIT_OPEN`. An explore send
      // follows redirects by default, so only a pre-wire admission refusal is ever re-sent for it.
      const bump = (err: unknown) =>
        st.bump(socketLossOf(err) === null ? 'broker.circuit_open_wait' : 'broker.socket_loss_wait')
      const scope = resendScopeOf(proveHop ? follow : true)
      const dialed = { origin: wire.origin, forkDial: wire.forkDial ?? null }
      // A swarm worker's own stop (`roundCancelOf`) also ends the wait, not just the run / round signal.
      const waitSignal = roundCancelOf(signal ?? st.seam.signal ?? null, req.caller) ?? undefined
      const exchange = resendingExploreReset(
        () => transport(wire),
        { method: wire.method, hopCustody },
        waitSignal,
        () => st.bump('broker.explore_reset_resent'),
      )
      sent = await (waitSignal === undefined
        ? exchange()
        : sendThroughOriginRecovery(exchange, scope, waitSignal, recoveryFor(dialed), bump, r =>
            isErr(r) ? r.error : null,
          ))
    } catch (err) {
      const refusal = classifyRefusal(err, url.origin)
      if (refusal) {
        const fork = forkFactOf(st.seam.v9ForkUniverse)
        recordSharedReconRefusal(refusal, req.caller, wire.method, url.pathname, fork)
      }
      if (refusal) refuse(refusal)
      if (err instanceof BrokerThrottled) st.bump('broker.throttled')
      throw err
    }
    if (isErr(sent)) return refuse(notAskedRefusal(sent.error, url.origin))
    const res = sent.value
    st.visited.add(url.origin.toLowerCase())
    const { status, headers = {} } = res
    const { exchangeId } = res
    const operationKeyOf = (id: string): string | null =>
      st.seam.swarmRuntime?.factLog?.getExchange(id)?.operation.operationKey ?? null
    const answered = { persona, req, proveHop, status, responseHeaders: headers, exchangeId }
    const page = { pageUrl: res.landedUrl ?? req.url, responseBody: res.bodyText ?? '' }
    const fact = st.seam.swarmRuntime?.factLog?.getExchange(exchangeId)
    const anonymousCarriers = anonymous ? anonymousCarriersOf(fact) : null
    const requestAuth = requestAuthCarrierOf(fact)
    const read = { operationKeyOf, servedIdParamsOf, requestAuth, anonymousCarriers }
    const hop = routeHopOf({ ...answered, ...page, ...read }, st.bump)
    if (hop !== null) observe(hop, sentParamsOfHop(req, url, requestCustodyOf(fact), st.bump))
    return toRuntimeResponse(st, res)
  }
  return {
    servedIdParamsOf,
    newCredentialLinks: runCredentialLinksOf(factLog, personas),
    send: (persona, req) => dispatch(persona, req, false, 'shared_explore'),
    proveSend: (
      persona: string,
      req: ProveHopRequest,
      signal: AbortSignal,
      custody?: ProveExchangeStamper,
      hold?: V9QuiesceHold,
    ) => dispatch(persona, req, true, req.hopCustody, signal, custody, hold),
  }
}

const stringField = (
  meta: Readonly<Record<string, unknown>> | undefined,
  key: string,
): string | undefined => {
  const v = meta?.[key]
  return typeof v === 'string' && v.trim().length > 0 ? v : undefined
}

export interface SeamTranscriptBinding {
  readonly port: RuntimeTranscriptPort
  turnsExecuted(): number
  durability(): TranscriptDurability
  close(): Promise<void>
}

/**
 * Engine transcript turns -> durable v9 turn records. An assistant turn opens one record per engine session; the tool
 * results that follow pair with its calls (`readTranscriptToolCalls`: provider id, else deterministic
 * `${turnId}:${callIndex}`); the next turn of that session (or `flush`) commits it, entries in call order, to the durable
 * writer AND `seam.onTurn`. System / user prompts are not investigator turns. A record's `turnsExecuted` is its COMMIT
 * sequence, not its open order: concurrent sessions (and each worker's final text-only turn, which stays open until
 * `flush`) commit out of open order, and the durable rows + `onTurn` stream must stay strictly increasing (1, 2, ...).
 * Host messages go, scrubbed, to `loop` (the run timeline's one copy of them) and never to the writer or `onTurn`.
 * Durability is the writer's commit ACK (`durability()`), never the enqueue count.
 */
export function createSeamTranscript(
  st: SeamBridgeState,
  writer: V9DurableTranscriptWriter,
  loop: Pick<LoopTimeline, 'hostMessage'>,
): SeamTranscriptBinding {
  const open = new Map<string, { record: Option7TurnRecord; calls: TranscriptTurnCalls }>()
  /** Assistant turns executed (opened). */
  let turnsExecuted = 0
  /** Assistant turns committed to the writer + `onTurn` (the emitted `turnsExecuted` sequence). */
  let turnsCommitted = 0
  let closed = false
  const secrets = st.seam.transcript?.secrets ?? []
  // Compiled per use (cached while the list is unchanged): a login made during the run adds its secrets to the list.
  const clean = (text: string): string =>
    redactWithMatcher(
      text,
      secrets.length > 0 ? compileSecretMatcher(secrets, { minLength: 4 }) : undefined,
    )
  /** Exact + heuristic scrub of every turn string: `onTurn` observers get the same scrubbed record the writer persists. */
  const sanitize = (record: Option7TurnRecord): Option7TurnRecord => ({
    ...record,
    ...(record.text !== undefined ? { text: clean(record.text) } : {}),
    ...(record.thinking !== undefined ? { thinking: clean(record.thinking) } : {}),
    entries: record.entries.map(entry => ({
      ...entry,
      arguments: redactJsonValue(entry.arguments, secrets),
      result: clean(entry.result),
    })),
  })
  const seal = (calls: TranscriptTurnCalls): Option7TurnEntry[] => {
    const entries = calls.finish()
    for (const d of calls.diagnostics) st.bump(`transcript.${d.defect}`)
    return entries
  }
  const commit = (sessionId: string): void => {
    const held = open.get(sessionId)
    if (!held) return
    open.delete(sessionId)
    const { record } = held
    record.entries = seal(held.calls)
    record.turnsExecuted = ++turnsCommitted
    if (!record.text && !record.thinking && record.entries.length === 0)
      record.text = '(no assistant text)'
    const sanitized = sanitize(record)
    writer.recordTurn(sanitized)
    st.seam.onTurn?.(sanitized)
  }
  const recordTurn = (turn: RuntimeTranscriptTurn): void => {
    if (closed) return void st.bump('transcript.turn_after_close')
    const assetId = stringField(turn.metadata, 'area') ?? turn.sessionId
    if (turn.role === 'tool') {
      const pending = open.get(turn.sessionId)
      const calls =
        pending?.calls ?? readTranscriptToolCalls(undefined, `${turn.sessionId}:${turn.turnIndex}`)
      const toolCallId = stringField(turn.metadata, 'toolCallId')
      calls.addResult({
        ...(toolCallId !== undefined ? { toolCallId } : {}),
        ...(turn.toolName ? { toolName: turn.toolName } : {}),
        content: turn.content,
        isError: turn.metadata?.['isError'] === true,
      })
      if (pending) return
      st.bump('transcript.orphan_tool_result')
      const entries = seal(calls)
      writer.recordTurn(
        sanitize({
          assetId,
          branchId: turn.sessionId,
          turn: turn.turnIndex,
          turnsExecuted: turnsCommitted,
          entries,
        }),
      )
      return
    }
    commit(turn.sessionId)
    if (turn.role !== 'assistant') {
      const { sessionId, role, content } = turn
      loop.hostMessage({ sessionId, role, text: () => clean(content) })
      return
    }
    // LLM usage (`llm.cached_input_tokens`, ...) is metered once, by the seam LLM port off the turn driver.
    turnsExecuted += 1
    const thinking =
      stringField(turn.metadata, 'thinking') ?? stringField(turn.metadata, 'reasoning')
    const usage = readTurnUsage(turn.metadata)
    open.set(turn.sessionId, {
      calls: readTranscriptToolCalls(turn.metadata, `${turn.sessionId}:${turn.turnIndex}`),
      record: {
        assetId,
        branchId: turn.sessionId,
        turn: turn.turnIndex,
        turnsExecuted: 0, // assigned on commit
        ...(turn.content.trim() ? { text: turn.content } : {}),
        ...(thinking ? { thinking } : {}),
        ...(usage ? { usage } : {}),
        entries: [],
      },
    })
  }
  const flush = async (): Promise<void> => {
    for (const sessionId of [...open.keys()]) commit(sessionId)
    await writer.flush()
  }
  return {
    port: { recordTurn, flush },
    turnsExecuted: () => turnsExecuted,
    durability: () => writer.durability(),
    close: async () => {
      if (closed) return
      await flush()
      closed = true
      open.clear()
      await writer.close()
    },
  }
}

export function openSeamTranscriptWriter(
  seam: V9Option7ExecutionSeam,
  runId: string,
): V9DurableTranscriptWriter {
  const t = seam.transcript
  if (!t || !t.directory || !t.sessionId) {
    throw new Error(
      `coding-swarm seam bridge: run ${runId} has no durable transcript binding (seam.transcript).`,
    )
  }
  return createV9DurableTranscriptWriter({
    runtime: seam.hostRuntime,
    directory: t.directory,
    sessionId: t.sessionId,
    ...(t.secrets ? { secrets: t.secrets } : {}),
    onError: message =>
      seam.storage.event(
        runId,
        'v9.option7.transcript_error',
        `Durable transcript degraded: ${message}`,
        {
          sessionId: t.sessionId,
        },
      ),
  })
}

/** The run's `RunWorkspacePort` bound to live sandbox ports (`docker_pool`), or its named absence. */
export type SeamWorkspaceBinding =
  | { readonly kind: 'docker_pool'; readonly sandbox: SeamSandbox }
  | { readonly kind: 'unavailable'; readonly reason: RunWorkspaceUnavailableReason }

/** Bind the workspace port once per run (counted `seam.workspace.*`); an `unavailable` port allocates nothing. */
export function bindSeamWorkspace(
  st: Pick<SeamBridgeState, 'bump'> & {
    readonly seam: Pick<V9Option7ExecutionSeam, 'signal'>
  },
  port: RunWorkspacePort,
  seedSharedPlane: SeamSandboxDeps['seedSharedPlane'],
  timeline: SeamSandboxDeps['timeline'],
): SeamWorkspaceBinding {
  st.bump(runWorkspaceCounter(port))
  switch (port.kind) {
    case 'docker_pool': {
      const { signal } = st.seam
      const sandbox = createSeamSandbox({
        pool: port.pool,
        leaseMode: 'lazy_shared_pool',
        runScratchDir: port.runScratchDir,
        ...(signal ? { runSignal: signal } : {}),
        bump: st.bump,
        seedSharedPlane,
        timeline,
      })
      return { kind: 'docker_pool', sandbox }
    }
    case 'unavailable':
      return port
    default:
      return assertNever(port, 'RunWorkspacePort')
  }
}

type WorkspacesOf<K extends MinimalSwarmRuntime['workspaces']['kind']> = Extract<
  MinimalSwarmRuntime['workspaces'],
  { readonly kind: K }
>

/** Engine-facing sandbox fields of a workspace binding: a run sandbox comes with its workspaces, or neither exists. */
export type SeamWorkspaceFields =
  | { readonly sandbox: RuntimeSandboxPort; readonly workspaces: WorkspacesOf<'provisioned'> }
  | { readonly workspaces: WorkspacesOf<'host_only'> }

/** The run sandbox + per-worker workspace provider. */
export function seamWorkspaceFields(binding: SeamWorkspaceBinding): SeamWorkspaceFields {
  switch (binding.kind) {
    case 'docker_pool': {
      const { sandbox } = binding
      return {
        sandbox: sandbox.port,
        workspaces: {
          kind: 'provisioned',
          open: (workerId, signal) => sandbox.openWorkspace(workerId, signal),
          leaseModeOf: workerId => sandbox.leaseModeOf(workerId),
          containerOpen: workerId => sandbox.containerOpen(workerId),
        },
      }
    }
    case 'unavailable':
      return { workspaces: { kind: 'host_only', reason: binding.reason } }
    default:
      return assertNever(binding, 'SeamWorkspaceBinding')
  }
}

/** Release the workspace binding's containers + shared plane (bridge `close()`); `unavailable` holds nothing. */
export async function disposeSeamWorkspace(binding: SeamWorkspaceBinding): Promise<void> {
  switch (binding.kind) {
    case 'docker_pool':
      return binding.sandbox.dispose()
    case 'unavailable':
      return
    default:
      return assertNever(binding, 'SeamWorkspaceBinding')
  }
}
