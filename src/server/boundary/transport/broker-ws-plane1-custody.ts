/**
 * C91 M3: pre-redaction WebSocket Plane-1 credential custody.
 *
 * A WebSocket upgrade's credential headers are redacted (`authorization: "[redacted]"`) before any fact leaves the
 * broker, so two personas over WS collide on the redacted plane. {@link attestWsUpgradeCredentials} runs on the
 * PRE-redaction upgrade request and projects, under the run's broker HMAC ({@link BrokerWireAuthCustody}):
 *
 * - `wireCredentialAtoms` / `wireBindingHmac`: per-value run-scoped HMACs and one binding over the sorted atoms, so
 *   distinct personas never compare equal and the same persona compares equal across exchanges of one run;
 * - `credentialFingerprint`: the broker's alias-invariant principal fingerprint (`computeCredentialFingerprint`),
 *   `null` when the upgrade carried no principal credential;
 * - `wireCredentialFingerprint`: the 64-hex fingerprint an HTTP hop of the same persona attests (one shared plane,
 *   `scrubOutboundRequestPlane`), so the two transports of one persona read as one credential;
 * - `wireCredentialProvenance` (names only) and `wireRequest.hostAddedHeaders` (names the host injected).
 *
 * {@link joinWsMidstreamCredentialCustody} folds the conversation's client-to-server frames in: a `c2s` frame that
 * carries a host-custody secret value the upgrade did not present (value provenance, never name or keyword matching)
 * changes the conversation's principal mid-stream, so the attestation downgrades to `unattested`
 * (`mid_stream_credential_change`) — an anonymous upgrade that authenticates inside a frame is never anonymous, and
 * a persona upgrade that switches credentials is never that persona. Fail closed: the downgrade is terminal.
 */
import { randomUUID } from 'node:crypto'
import type { IncomingHttpHeaders } from 'node:http'
import { assertNever } from '../../../shared/run-status.ts'
import { headerCI, type HeaderBag } from '../../core/http/header-read.ts'
import type {
  StampedWireCredentialAtom,
  WireCredentialProvenance,
} from '../../core/ports/kernel-host-ports.ts'
import {
  wireDigest,
  type HostWireEventLog,
  type WireLogTick,
  type RunWireEventLogs,
} from '../../host-wire-event-log.ts'
import type { NamedSecret } from '../../redact.ts'
import type { SecondOrderStore } from './canary-broker-types.ts'
import { scrubOutboundRequestPlane } from './broker-outbound-request-plane.ts'
import { parseCookieHeaderPairs } from './broker-jar-cookies.ts'
import { buildWireCredentialProvenance } from './broker-wire-credential-provenance.ts'
import { computeCredentialFingerprint } from './credential-fingerprint.ts'
import type { WsWireFrame } from './transport-websocket.ts'
import {
  type BrokerWireAuthCustody,
  projectWireAuthCustody,
  vaultCredentialValuesOf,
  type WireAuthCustody,
  type WireBindingHmac,
} from './wire-auth-atoms.ts'

/** Storage event: a WS upgrade attested a principal credential pre-redaction (live counter). */
export const WS_CREDENTIAL_ATTESTED_EVENT = 'broker.ws.credential_attested'
/** Storage event: a `c2s` frame changed the conversation's credential (attestation downgraded to `unattested`). */
export const WS_MID_STREAM_CREDENTIAL_CHANGE_EVENT = 'broker.ws.mid_stream_credential_change'

/**
 * Run event sink: the broker's structured storage sink (shared with the wire-auth atom projection, which accepts the
 * same `undefined` when neither the broker nor the grant configured storage — custody is computed either way).
 */
export type WsCustodyEventSink = SecondOrderStore | undefined

/** Principal custody of one WS conversation. */
export type WsCredentialAttestation =
  | { readonly kind: 'anonymous' }
  | {
      readonly kind: 'attested'
      readonly credentialFingerprint: string
      readonly wireBindingHmac: WireBindingHmac
    }
  | {
      readonly kind: 'unattested'
      readonly reason: 'mid_stream_credential_change'
      /** Frame sequence number of the first `c2s` frame that carried the new credential. */
      readonly frameSeq: number
    }

export interface WsUpgradeCustodyInput {
  readonly runKey: string
  /** Final upgrade URL (query credential plane). */
  readonly url: URL
  /** PRE-redaction upgrade request headers exactly as sent. */
  readonly outboundHeaders: HeaderBag
  /** Lowercased header names the host (persona vault) injected onto the upgrade. */
  readonly hostAddedHeaderNames: readonly string[]
  /** Cookie names the persona vault contributed. */
  readonly vaultCookieNames: readonly string[]
  /** Cookie names the session jar contributed. */
  readonly jarCookieNames: readonly string[]
  readonly personaHandle: string | null
  readonly session: string | null
  /** True when broker auth mutation rewrote the transmitted credential. */
  readonly authMutated: boolean
  /** Host-custody secrets of the exchange (value provenance for query atoms and mid-stream frames). */
  readonly secrets: readonly NamedSecret[]
  /** PRE-redaction upgrade response headers (`Set-Cookie` transitions). */
  readonly rawResponseHeaders: IncomingHttpHeaders
  readonly nowMs: number
}

export interface WsPlane1Custody {
  readonly runKey: string
  readonly attestation: WsCredentialAttestation
  readonly wireCredentialAtoms: readonly StampedWireCredentialAtom[]
  /** The same atoms with their vault stamps, as an HTTP hop of the same credentials projects them. */
  readonly wireAuth: WireAuthCustody
  /** `null` when the upgrade carried no credential atom. */
  readonly wireBindingHmac: WireBindingHmac | null
  /** `null` when the upgrade carried no principal credential. */
  readonly credentialFingerprint: string | null
  /** The fingerprint an HTTP hop with these headers attests; `null` when a repeated header name makes it ambiguous. */
  readonly wireCredentialFingerprint: string | null
  readonly wireCredentialProvenance: WireCredentialProvenance
  readonly wireRequest: { readonly hostAddedHeaders: readonly string[] }
  /** Run HMACs of the custody secrets the upgrade itself presented (a frame repeating one is no change). */
  readonly presentedSecretHmacs: readonly WireBindingHmac[]
}

const BINDING_DOMAIN = 'kovo-ws-upgrade-binding:v1\0'

const sortedUnique = (values: Iterable<string>): string[] =>
  [...new Set(values)].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))

function headerText(value: string | readonly string[] | undefined): string {
  if (value === undefined) return ''
  return typeof value === 'string' ? value : value.join(', ')
}

/**
 * The upgrade's wire provenance as an HTTP hop of the same credentials has it. The merged `Cookie` is no vault header:
 * its vault and jar cookies are named apart.
 */
const wireProvenance = (input: WsUpgradeCustodyInput): WireCredentialProvenance =>
  buildWireCredentialProvenance({
    outboundHeaders: input.outboundHeaders,
    vaultHeaderNames: input.hostAddedHeaderNames.filter(n => n.trim().toLowerCase() !== 'cookie'),
    vaultCookieNames: input.vaultCookieNames,
    jarCookieNames: input.jarCookieNames,
    mergedCookieNames: [...input.vaultCookieNames, ...input.jarCookieNames],
    personaHandle: input.personaHandle,
    session: input.session,
    authMutated: input.authMutated,
  })

/**
 * The persona vault's own values on the upgrade. `vaultCookieNames` holds only the cookies whose vault value won the jar
 * merge (`mergeHopCookies`), and a vault header always replaces the caller's, so the value under such a name on the
 * pre-redaction wire is the vault's. A cookie the server rotated is a jar cookie and is never stamped.
 */
const wsVaultValuesOf = (
  input: WsUpgradeCustodyInput,
  provenance: WireCredentialProvenance,
): ReturnType<typeof vaultCredentialValuesOf> =>
  vaultCredentialValuesOf({
    includePersona: !input.authMutated,
    personaHandle: input.personaHandle,
    personaHeaderValue: name => headerCI(input.outboundHeaders, name),
    vaultCookies: parseCookieHeaderPairs(headerCI(input.outboundHeaders, 'cookie')),
    provenance,
  })

function emit(
  sink: WsCustodyEventSink,
  runKey: string,
  kind: string,
  message: string,
  detail: Record<string, unknown>,
): void {
  if (sink === undefined) return
  try {
    sink.event(runKey === 'default' ? null : runKey, kind, message, { runId: runKey, ...detail })
  } catch {
    /* telemetry sink failures never alter custody (the attestation is already computed) */
  }
}

/**
 * Attest one WS upgrade's credentials BEFORE header redaction (module doc). Emits `broker.ws.credential_attested`
 * when a principal credential was attested.
 */
export function attestWsUpgradeCredentials(
  custody: BrokerWireAuthCustody,
  sink: WsCustodyEventSink,
  input: WsUpgradeCustodyInput,
): WsPlane1Custody {
  const wireCredentialProvenance = wireProvenance(input)
  const wireAuth = projectWireAuthCustody(custody, sink, input.runKey, {
    outboundHeaders: input.outboundHeaders,
    attestedHeaderNames: input.hostAddedHeaderNames,
    url: input.url,
    secrets: input.secrets,
    rawResponseHeaders: input.rawResponseHeaders,
    nowMs: input.nowMs,
    vault: wsVaultValuesOf(input, wireCredentialProvenance),
    // A WebSocket upgrade never rides a round-ephemeral guest jar: no atom is ever a guest stamp here.
    jar: { kind: 'other' },
    callerAuthHeaderNames: [],
    authMutated: false,
    hostCookieSlotSwapped: false,
  })
  const { wireCredentialAtoms } = wireAuth
  const wireBindingHmac =
    wireCredentialAtoms.length === 0
      ? null
      : custody.bind(
          input.runKey,
          BINDING_DOMAIN +
            JSON.stringify(wireCredentialAtoms.map(a => [a.carrier, a.name, a.valueHmac])),
        )
  const fingerprint = computeCredentialFingerprint(
    Object.fromEntries(
      Object.entries(input.outboundHeaders ?? {}).map(([k, v]) => [k, headerText(v)]),
    ),
    input.hostAddedHeaderNames,
  )
  const credentialFingerprint = fingerprint === 'anon' ? null : fingerprint
  const { credentialFingerprint: wireCredentialFingerprint } = scrubOutboundRequestPlane({
    outboundHeaders: input.outboundHeaders,
    effectiveSecrets: input.secrets,
    injectedCsrfHeaderName: undefined,
    personaHandle: input.personaHandle,
    provenance: wireCredentialProvenance,
  })
  const presentedText =
    Object.values(input.outboundHeaders ?? {})
      .map(headerText)
      .join('\n') +
    '\n' +
    input.url.search
  const presentedSecretHmacs = sortedUnique(
    input.secrets
      .map(s => s.value.trim())
      .filter(v => v.length > 0 && presentedText.includes(v))
      .map(v => custody.bind(input.runKey, v)),
  ) as WireBindingHmac[]
  const attestation: WsCredentialAttestation =
    credentialFingerprint !== null && wireBindingHmac !== null
      ? { kind: 'attested', credentialFingerprint, wireBindingHmac }
      : { kind: 'anonymous' }
  if (attestation.kind === 'attested') {
    emit(
      sink,
      input.runKey,
      WS_CREDENTIAL_ATTESTED_EVENT,
      'WebSocket upgrade credential attested.',
      {
        atoms: wireCredentialAtoms.length,
      },
    )
  }
  return {
    runKey: input.runKey,
    attestation,
    wireCredentialAtoms,
    wireAuth,
    wireBindingHmac,
    credentialFingerprint,
    wireCredentialFingerprint,
    wireCredentialProvenance,
    wireRequest: {
      hostAddedHeaders: sortedUnique(input.hostAddedHeaderNames.map(n => n.trim().toLowerCase())),
    },
    presentedSecretHmacs,
  }
}

/** One recorded WS frame as the frame log captured it (pre-redaction bytes). */
export type WsCustodyFrame = Pick<WsWireFrame, 'seq' | 'direction' | 'rawBytes'>

/**
 * Join the conversation's `c2s` frames into the upgrade's custody (module doc). A frame carrying a custody secret the
 * upgrade did not present downgrades the attestation to `unattested`; an already `unattested` custody stays so.
 */
export function joinWsMidstreamCredentialCustody(
  custody: BrokerWireAuthCustody,
  sink: WsCustodyEventSink,
  plane1: WsPlane1Custody,
  frames: readonly WsCustodyFrame[],
  secrets: readonly NamedSecret[],
): WsPlane1Custody {
  switch (plane1.attestation.kind) {
    case 'unattested':
      return plane1
    case 'anonymous':
    case 'attested':
      break
    default:
      return assertNever(plane1.attestation)
  }
  const presented = new Set<string>(plane1.presentedSecretHmacs)
  const foreign = sortedUnique(secrets.map(s => s.value.trim()).filter(v => v.length > 0))
    .filter(v => !presented.has(custody.bind(plane1.runKey, v)))
    .map(v => Buffer.from(v, 'utf8'))
  if (foreign.length === 0) return plane1
  const first = [...frames]
    .filter(f => f.direction === 'sent')
    .sort((a, b) => a.seq - b.seq)
    .find(f => foreign.some(secret => f.rawBytes.includes(secret)))
  if (first === undefined) return plane1
  emit(
    sink,
    plane1.runKey,
    WS_MID_STREAM_CREDENTIAL_CHANGE_EVENT,
    'WebSocket credential changed mid-stream.',
    {
      frameSeq: first.seq,
      from: plane1.attestation.kind,
    },
  )
  return {
    ...plane1,
    attestation: {
      kind: 'unattested',
      reason: 'mid_stream_credential_change',
      frameSeq: first.seq,
    },
  }
}

/** Storage event: one WS conversation's sealed wire events were recorded (live `HostWireEventLog` counters). */
const WS_WIRE_EVENTS_RECORDED_EVENT = 'broker.ws.wire_events_recorded'

/** One settled WS conversation as the broker's wire returned it (pre-redaction frames + upgrade metadata). */
export interface WsConversationWire {
  readonly upgradeStatus: number | null
  /** Upgrade response headers (`Set-Cookie` transitions) when the live session never reported the upgrade. */
  readonly upgradeHeaders: IncomingHttpHeaders
  readonly frames: readonly WsWireFrame[]
}

/** The custody a WS exchange projects for downstream consumers (`websocketResultToExchange`). */
export interface WsResultCredentialCustody {
  readonly attestation: WsCredentialAttestation
  readonly wireCredentialProvenance: WireCredentialProvenance
  /** `computeCredentialFingerprint` of the pre-redaction upgrade headers; `null` when anonymous. */
  readonly principalCredentialFingerprint: string | null
  /** The 64-hex fingerprint an HTTP hop of the same credentials attests ({@link WsPlane1Custody}). */
  readonly wireCredentialFingerprint: string | null
  /**
   * The upgrade's credential atoms ({@link WsPlane1Custody.wireAuth}); void once `attestation` is `unattested`. Absent: no
   * broker projected them (as `BrokerExchangeResult.wireAuth`), so the hop names no persona.
   */
  readonly wireAuth?: WireAuthCustody
}

/** Upgrade custody input known before the wire (the upgrade response fields arrive with the handshake). */
type WsUpgradeRequestCustody = Omit<WsUpgradeCustodyInput, 'rawResponseHeaders' | 'nowMs'>

/**
 * C107 W0: the live Plane-1 recorder of ONE conversation (`broker-ws-session.ts` `WsLiveTimeline`). The upgrade is
 * attested and its `ws_open` event recorded the moment the upgrade response settles, and every frame takes its own
 * {@link HostWireEventLog} tick as it crosses the wire (never flattened into a batch at close); a `c2s` frame carrying
 * a foreign custody secret downgrades the conversation live, at that frame (terminal). `ws_open` carries the
 * upgrade-time attestation of its tick; the conversation's final attestation is the one {@link settle} returns.
 * Frames a wire returned without reporting them live (an injected wire, the GraphQL-over-WS conversation) are
 * recorded at settle through the same {@link frame}, in seq order, and counted (`settledFrames`), never dropped.
 */
class LiveWsConversation {
  readonly #wireAuth: BrokerWireAuthCustody
  readonly #sink: WsCustodyEventSink
  readonly #log: HostWireEventLog
  readonly #request: WsUpgradeRequestCustody
  readonly #redactedUrl: string
  readonly #now: () => number
  readonly #connectionId = randomUUID()
  readonly #recordedSeqs = new Set<number>()
  #plane1: WsPlane1Custody | null = null
  #openTick: WireLogTick | null = null

  constructor(
    wireAuth: BrokerWireAuthCustody,
    wireEvents: RunWireEventLogs,
    sink: WsCustodyEventSink,
    request: WsUpgradeRequestCustody,
    redactedUrl: string,
    now: () => number,
  ) {
    this.#wireAuth = wireAuth
    this.#sink = sink
    this.#log = wireEvents.logFor(request.runKey)
    this.#request = request
    this.#redactedUrl = redactedUrl
    this.#now = now
  }

  /** The upgrade response settled: attest the upgrade pre-redaction and record `ws_open` (once). */
  upgraded(handshake: { readonly status: number; readonly headers: IncomingHttpHeaders }): void {
    if (this.#plane1 !== null) return
    const plane1 = attestWsUpgradeCredentials(this.#wireAuth, this.#sink, {
      ...this.#request,
      rawResponseHeaders: handshake.headers,
      nowMs: this.#now(),
    })
    this.#plane1 = plane1
    this.#openTick = this.#log.recordWsOpenEvent({
      connectionId: this.#connectionId,
      url: this.#redactedUrl,
      status: handshake.status,
      attestation: plane1.attestation,
    }).tick
  }

  /** Record one frame on the run's wire timeline now (once per seq); a `c2s` frame is joined into custody live. */
  frame(f: WsWireFrame): void {
    const plane1 = this.#plane1
    if (plane1 === null)
      throw new Error('WebSocket frame recorded before its upgrade was attested.')
    if (this.#recordedSeqs.has(f.seq)) return
    this.#recordedSeqs.add(f.seq)
    this.#log.recordWsFrameEvent({
      connectionId: this.#connectionId,
      frameSeq: f.seq,
      direction: f.direction === 'sent' ? 'c2s' : 's2c',
      opcode: f.opcode === 'binary' ? 'binary' : 'text',
      byteLength: f.rawBytes.length,
      sha256: wireDigest(f.rawBytes),
    })
    if (f.direction !== 'sent') return
    this.#plane1 = joinWsMidstreamCredentialCustody(
      this.#wireAuth,
      this.#sink,
      plane1,
      [f],
      this.#request.secrets,
    )
  }

  /** Settle the conversation: record what the wire did not report live, emit the counters, project custody. */
  settle(wire: WsConversationWire): WsResultCredentialCustody {
    this.upgraded({ status: wire.upgradeStatus ?? 0, headers: wire.upgradeHeaders })
    const liveFrames = this.#recordedSeqs.size
    const late = wire.frames.filter(f => !this.#recordedSeqs.has(f.seq))
    for (const f of late.sort((a, b) => a.seq - b.seq)) this.frame(f)
    const plane1 = this.#plane1!
    emit(
      this.#sink,
      this.#request.runKey,
      WS_WIRE_EVENTS_RECORDED_EVENT,
      'WebSocket wire events recorded.',
      {
        openTick: this.#openTick,
        epoch: this.#log.epoch.id,
        liveFrames,
        settledFrames: late.length,
        counters: this.#log.counters(),
      },
    )
    return {
      attestation: plane1.attestation,
      wireCredentialProvenance: plane1.wireCredentialProvenance,
      principalCredentialFingerprint: plane1.credentialFingerprint,
      wireCredentialFingerprint: plane1.wireCredentialFingerprint,
      wireAuth: plane1.wireAuth,
    }
  }
}

/**
 * Broker-scoped WS conversation custody: opens each conversation's {@link LiveWsConversation} on the run's
 * single-axis {@link HostWireEventLog}, shared with the broker's HTTP exchanges ({@link RunWireEventLogs}: one log per
 * run, per-run signing key, released by the broker's `disposeRun`).
 */
export class WsConversationCustody {
  readonly #wireAuth: BrokerWireAuthCustody
  readonly #wireEvents: RunWireEventLogs

  constructor(wireAuth: BrokerWireAuthCustody, wireEvents: RunWireEventLogs) {
    this.#wireAuth = wireAuth
    this.#wireEvents = wireEvents
  }

  begin(
    sink: WsCustodyEventSink,
    request: WsUpgradeRequestCustody,
    redactedUrl: string,
    now: () => number,
  ): LiveWsConversation {
    return new LiveWsConversation(this.#wireAuth, this.#wireEvents, sink, request, redactedUrl, now)
  }
}

/**
 * Exchange credential fields of a WS result: provenance + principal fingerprint for an attested or anonymous
 * conversation; NONE for `unattested` (the principal changed mid-stream, so no persona is attributable — fail closed)
 * or for a WS result no broker upgrade projected.
 */
export function wsExchangeCredentialFields(custody: WsResultCredentialCustody | undefined): {
  readonly wireCredentialProvenance?: WireCredentialProvenance
  readonly principalCredentialFingerprint?: string
} {
  if (custody === undefined) return {}
  switch (custody.attestation.kind) {
    case 'unattested':
      return {}
    case 'anonymous':
      return {
        wireCredentialProvenance: custody.wireCredentialProvenance,
        principalCredentialFingerprint: 'anon',
      }
    case 'attested':
      return {
        wireCredentialProvenance: custody.wireCredentialProvenance,
        principalCredentialFingerprint: custody.attestation.credentialFingerprint,
      }
    default:
      return assertNever(custody.attestation)
  }
}
