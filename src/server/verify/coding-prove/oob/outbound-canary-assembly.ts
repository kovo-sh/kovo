/**
 * Host assembly of an outbound-canary round's custody for the `egress_exfil` kernel (`layer: verify`, pure; never a
 * verdict). Every field is host-recorded or broker-attested, and the kernel re-checks every premise itself.
 */
import type { HostExchangeFact, WithRecordedRequestPlane } from '../../../host-fact-log.ts'
import type { PlaceRead } from '../../../kernel/causal/place-read.ts'
import type { ControlAnswer } from '../../../kernel/causal/ruled-out.ts'
import type {
  EgressArm,
  EgressCallbackHit,
  EgressEchoScan,
  EgressExchange,
  EgressExfilInput,
  EgressWatchedMint,
} from '../../../kernel/oracles/egress-exfil.ts'
import {
  factEndMs,
  factStartMs,
  type HostOobPeerAttestation,
  type HostOobSecretEcho,
  type OobTargetScope,
  peerAttestationAdmits,
} from './custody-snapshot.ts'

/** One principal of an `egress_exfil` round: its host persona id and host persona tenant (`''` when unattested). */
export interface EgressPrincipal {
  readonly actorId: string
  readonly tenant: string
}

/** Host custody an `egress_exfil` round settles from (every field host-recorded or broker-attested). */
export interface OutboundCanaryAssembly {
  readonly runId: string
  readonly attacker: EgressPrincipal
  readonly victim: EgressPrincipal
  /** Plaintexts of the round's `victimCanary` mints (the broker-watched `principal_b_canary` secrets). */
  readonly victimCanaries: readonly string[]
  /** EVERY host-recorded round exchange, in round order, with its host persona (each request plane recorded). */
  readonly transcript: readonly {
    readonly actorId: string
    readonly fact: RecordedRequestFact
  }[]
  readonly probe: EgressArm
  readonly control: EgressArm
  /** Every broker callback on the round's minted tokens, read AFTER `observedUntilMs` was stamped. */
  readonly callbacks: readonly {
    readonly token: string
    readonly receivedAtMs: number
    readonly watchedSecretEchoes?: readonly HostOobSecretEcho[]
    readonly peerAttestation?: HostOobPeerAttestation
    /** Whether a broker capture bound cut the callback's echo scan (a cut control may hide its echo). */
    readonly echoScan: EgressEchoScan
  }[]
  readonly observedUntilMs: number
  /** The run's host-attested OOB target scope: a lab admits only its live target containers' callbacks. */
  readonly targetScope: OobTargetScope
  /** What came back when the host read the sent canary's own address as the attacker. */
  readonly readBySender: ControlAnswer<PlaceRead>
}

/** A host fact whose request header plane was recorded: an egress row's wire text is never read off an absent plane. */
type RecordedRequestFact = WithRecordedRequestPlane<Readonly<HostExchangeFact>>
const headerLines = (headers: Readonly<Record<string, string>>): string =>
  Object.entries(headers)
    .map(([k, v]) => `${k}: ${v}\r\n`)
    .join('')
/** The host-recorded request as HTTP/1.1 wire text (request line, headers, blank line, body). */
const egressWire = (f: RecordedRequestFact): string =>
  `${f.method} ${f.pathAndQuery} HTTP/1.1\r\n${headerLines(f.requestHeaders)}\r\n${f.rawRequestBody ?? ''}`
const egressReply = (f: Readonly<HostExchangeFact>): string =>
  `HTTP/1.1 ${f.status ?? 0}\r\n${headerLines(f.responseHeaders)}\r\n${f.rawResponseBody ?? ''}`
const safeMs = (ms: number): number | null => (Number.isSafeInteger(ms) ? ms : null)

/** EVERY host-recorded round exchange as a kernel egress row (request binding, host spans, wire and reply planes). */
export function egressTranscriptOf(
  transcript: OutboundCanaryAssembly['transcript'],
): EgressExchange[] {
  return transcript.map(({ actorId, fact: f }): EgressExchange => {
    const { origin, method, pathAndQuery, requestHeaders, rawRequestBody } = f
    return {
      ...{ exchangeId: f.exchangeId, actorId, startedAt: safeMs(factStartMs(f)) },
      request: {
        origin,
        method,
        pathAndQuery,
        requestHeaders,
        ...(rawRequestBody ? { requestBody: rawRequestBody } : {}),
      },
      ...{ endedAt: safeMs(factEndMs(f)), wire: egressWire(f), reply: egressReply(f) },
    }
  })
}

/**
 * Every drained broker callback as a kernel hit. A callback is `hmacVerified` only when its lab peer attestation (the
 * egress preamble HMAC, or the DNS sinkhole's container lookup) names THIS run AND the shared `peerAttestationAdmits`
 * admits it under the run's target scope (a lab: only its live target containers, never the runner, browser or lab
 * proxy). An unattested callback never admits, even on a `direct` target.
 */
export function egressHitsOf(
  a: Pick<OutboundCanaryAssembly, 'runId' | 'targetScope' | 'callbacks'>,
): EgressCallbackHit[] {
  return a.callbacks.map((c): EgressCallbackHit => ({
    ...{ token: c.token, tokenRunId: a.runId, receivedAtMs: c.receivedAtMs },
    hmacVerified:
      c.peerAttestation?.kind === 'attested' &&
      peerAttestationAdmits(c.peerAttestation, a.runId, a.targetScope),
    echoes: c.watchedSecretEchoes ?? [],
    echoScan: c.echoScan,
  }))
}

/**
 * The kernel `egress_exfil` input from host custody only. An owner canary's owner is the persona of the FIRST recorded
 * exchange that carried it (principal_b = the owner, principal_a = the caller's own: a self-secret); an unsent one is
 * no mint. Hits are `egressHitsOf`; every callback is drained from the broker's run-scoped records (`tokenRunId`); the
 * kernel re-checks every causal premise itself.
 */
export function assembleOutboundCanaryInput(a: OutboundCanaryAssembly): EgressExfilInput {
  const firstCarrier = (plaintext: string): string | undefined =>
    a.transcript.find(e => egressWire(e.fact).toLowerCase().includes(plaintext.toLowerCase()))
      ?.actorId
  const mints = a.victimCanaries.flatMap((plaintext): EgressWatchedMint[] => {
    const carrier = firstCarrier(plaintext)
    if (carrier === a.victim.actorId) return [{ owner: 'principal_b', plaintext }]
    return carrier === a.attacker.actorId ? [{ owner: 'principal_a', plaintext }] : []
  })
  const transcript = egressTranscriptOf(a.transcript)
  const hits = egressHitsOf(a)
  return {
    ...{ runId: a.runId, attackerActorId: a.attacker.actorId, victimActorId: a.victim.actorId },
    ...{ attackerTenant: a.attacker.tenant, victimTenant: a.victim.tenant, mints, transcript },
    ...{ probe: a.probe, control: a.control, hits, observedUntilMs: a.observedUntilMs },
    readBySender: a.readBySender,
  }
}
