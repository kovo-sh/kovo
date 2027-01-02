/**
 * Atomic host custody over one OOB round (`layer: verify`): the run's canary broker read ONCE for every round token.
 *
 * `hostOobCollectorFromBroker` stamps one `capturedAtMs` on the broker's receipt clock, then reads every token the
 * round minted or its recorded requests carried in the same synchronous turn. Probe, control, sentinel receipts and
 * the watch close all come from that one instant: a settlement never compares a probe read at one time with a control
 * read at another. A later settlement takes a new snapshot; a snapshot never changes.
 *
 * Also here: the run's OOB target scope and the one callback-admission rule over the broker's egress preamble verdict.
 */
import { randomBytes } from 'node:crypto'
import type { LabRunId } from '../../../../shared/brands.ts'
import { tokenPattern } from '../../../boundary/transport/canary-broker-callback.ts'
import { callbackEchoScanCut } from '../../../boundary/transport/canary-broker-egress-capture.ts'
import type { CanaryCallbackCapture } from '../../../boundary/transport/canary-broker-types.ts'
import { err, isErr, ok, type Result } from '../../../core/fx/result.ts'
import { pollUntil, SYSTEM_POLL_CLOCK } from '../../../core/async/poll-until.ts'
import { textOf } from '../../../core/ids/lab-ids.ts'
import type { HostExchangeFact } from '../../../host-fact-log.ts'
import type { OobAddressClass } from '../../../kernel/support/oob-custody-trigger.ts'
import { assertNever } from '../../../run-status.ts'
import type { ProveOobCallback } from '../prove-host-ports.ts'
import { type BodyTooDeep, scalarLeaves, tryParseJson } from '../support/json-leaves.ts'

/**
 * Host topology of a run's OOB callback peers. `lab`: the run's target is a lab this host booted (`LabRunner`): its
 * host-loopback forwarder origins, the live ids of its app + worker sidecar containers (never the runner, browser or
 * lab proxy containers), and whether the lab egress sink relays container callbacks to the broker. `labRunId` is the id
 * the lab was booted under, which its callbacks are signed with; absent: the run's own. `direct`: a remote
 * or host-local target with no host container attribution.
 */
export type OobTargetScope =
  | {
      readonly kind: 'lab'
      readonly labRunId?: LabRunId
      readonly origins: ReadonlySet<string>
      readonly targetContainers: () => ReadonlySet<string>
      readonly relay: 'bound' | 'absent'
    }
  | { readonly kind: 'direct' }

/** The scope of a run whose target is not a lab this host booted. */
export const OOB_DIRECT_TARGET: OobTargetScope = { kind: 'direct' }

/**
 * Whether a live arm's callback stays HMAC-admitted under its lab egress preamble verdict and the run's target scope.
 * A `lab` target admits ONLY a preamble MAC-bound to the run's lab (`labRunId`) from one of the lab's live target
 * containers: a forged, foreign-run, other-lab, non-target-container (runner, browser, lab proxy) or missing
 * preamble, or no verdict at all,
 * never admits (fail closed). A `direct` target (no host container attribution) keeps a preamble-less callback
 * admitted on the kernel token's own HMAC binding; a forged / foreign verdict never admits.
 */
export function peerAttestationAdmits(
  peer: HostOobPeerAttestation | undefined,
  runId: string,
  scope: OobTargetScope,
): boolean {
  switch (scope.kind) {
    case 'lab':
      return (
        peer?.kind === 'attested' &&
        peer.runId === (scope.labRunId === undefined ? runId : textOf(scope.labRunId)) &&
        scope.targetContainers().has(peer.containerId)
      )
    case 'direct':
      if (peer === undefined) return true
      return peer.kind === 'attested' ? peer.runId === runId : peer.reason === 'missing'
    default:
      return assertNever(scope, 'OobTargetScope')
  }
}

/**
 * Mint-time custody role: `live` / `inert` kernel arms, or an `internal` sentinel root (a boundary target whose
 * `internal_hit` receipts feed Tier A / Tier B, never a probe or control arm).
 */
export type HostOobCarrierRole = 'live' | 'inert' | 'internal'

/** Collector custody over one host-minted carrier token (never worker prose). */
export interface HostOobCarrierCustody {
  /** Mint-time carrier role from the broker's custody record (an inert twin may ride a non-routable URL). */
  readonly role: HostOobCarrierRole
  /** Earliest host-recorded send of the carrier (it provably existed by then): the kernel token's issued-at. */
  readonly issuedAtMs: number
  /** Host-recorded exchanges that carried the carrier; a live callback is attributable only when exactly one did. */
  readonly sends: number
  /** Collector watch over the carrier closed at this time (every receipt up to it is in `hits`). */
  readonly observedUntilMs: number
  /** Broker callbacks on the carrier, with their digest echoes + lab egress preamble verdict as recorded. */
  readonly hits: readonly Omit<ProveOobCallback, 'token'>[]
  /** Broker boundary receipts on this token (`readback_served` / `internal_hit` / `imds_hit`) with attested digests. */
  readonly receipts?: readonly HostOobBoundaryReceipt[]
  /** A live `redirect` carrier's host-held internal sentinel (never carried: resolved via the broker's redirect plan). */
  readonly redirectSentinel?: {
    readonly token: string
    readonly receipts: readonly HostOobBoundaryReceipt[]
  }
}

/** Why the collector holds no custody over a token (each one fails closed; none reads as target silence). */
export type OobCustodyAbsence =
  | 'not_minted'
  | 'request_plane_unrecorded'
  | 'never_sent'
  | 'send_untimed'

/** One token's collector custody, or the named reason there is none. */
export type HostOobCustodyRead =
  | { readonly kind: 'held'; readonly custody: HostOobCarrierCustody }
  | { readonly kind: 'absent'; readonly reason: OobCustodyAbsence }

/** One broker-attested secret-serving receipt (never the raw secret: only its sha256). */
export interface HostOobBoundaryReceipt {
  readonly kind: string
  readonly protocol: string
  readonly receivedAtMs: number
  readonly servedSecretSha256: string
}

/** Host OOB collector custody: host-only HMAC key, run binding, carrier recognition and run-scoped receipts. */
export interface HostOobCollectorCustody {
  readonly runId: string
  readonly hmacKey: Uint8Array
  readonly graceMs?: number
  readonly consumedTokens?: ReadonlySet<string>
  /** Host-minted carrier tokens appearing in one request-plane value, left to right. */
  readonly carriersIn: (value: string) => readonly string[]
  /** Custody over one carrier, or why the collector holds none. */
  readonly custodyOf: (token: string) => HostOobCustodyRead
  /** Host-verified address class of the external callback / internal sentinel bases (blind `internal_hit` premise). */
  readonly addressClass: () => OobAddressClass
  /** The run's host-attested OOB target scope: a `lab` callback admits only from a live target container. */
  readonly targetScope: OobTargetScope
  /** Listener receipts the broker dropped over `[openMs, closeMs]` (a silence check over that watch fails closed). */
  readonly listenerDropsBetween: (openMs: number, closeMs: number) => readonly HostOobListenerDrop[]
}

/** One coalesced run of listener receipts the broker dropped (`CanaryBroker.listenerDropsBetween`), never silence. */
export interface HostOobListenerDrop {
  readonly cause: string
  readonly atMs: number
  readonly count: number
}

/** A registered run secret a broker callback echoed pre-redaction: its kind and sha256 only (never the raw value). */
export interface HostOobSecretEcho {
  readonly secretKind: string
  readonly secretSha256: string
}

/** The broker's verdict on a callback's host-HMAC'd lab egress preamble (`attested`: the HMAC-bound run + container). */
export type HostOobPeerAttestation =
  | { readonly kind: 'attested'; readonly runId: string; readonly containerId: string }
  | { readonly kind: 'unattested'; readonly reason: 'missing' | 'forged' | 'foreign_run' }

/** Run-scoped view of the host canary broker (`CanaryBroker.checkCanary`). */
export interface HostOobBrokerView {
  checkCanary(
    token: string,
    options?: { runId?: string },
  ): {
    readonly found: boolean
    readonly hits: readonly {
      readonly protocol: string
      readonly timestamp?: number
      readonly receiptKind?: string
      readonly responseSecretSha256?: string
      readonly imdsCanaryTokenSha256?: string
      readonly redirectSentinelTokenSha256?: string
      readonly watchedSecretEchoes?: readonly HostOobSecretEcho[]
      readonly peerAttestation?: HostOobPeerAttestation
      /**
       * Broker capture bounds of an HTTP callback (`CanaryHit.capture`; absent: nothing was captured or cut), or
       * `legacy_lossy`: a stored hit read back without them (`LegacyCanaryHit`), whose echo scan is unknown.
       */
      readonly capture?: CanaryCallbackCapture | 'legacy_lossy'
    }[]
  }
  /** Mint-time carrier role of a token `runId` minted (`CanaryBroker.carrierRoleOf`), else null. */
  carrierRoleOf(token: string, runId: string): HostOobCarrierRole | null
  /** Host-held sentinel a live `redirect` carrier of `runId` names (`CanaryBroker.redirectSentinelOf`), else null. */
  redirectSentinelOf(token: string, runId: string): string | null
  /** Raw address class of the external callback base and the internal-route base (`CanaryBroker.addressClass`). */
  addressClass(): OobAddressClass
  /** Listener receipts the broker dropped over a window (`CanaryBroker.listenerDropsBetween`). */
  listenerDropsBetween(openMs: number, closeMs: number): readonly HostOobListenerDrop[]
}

/** Every round token's custody as of one instant (see the module doc). */
export interface OobCustodySnapshot extends HostOobCollectorCustody {
  /** The one broker-clock instant every token was read at (each carrier's `observedUntilMs`). */
  readonly capturedAtMs: number
  /** The captured callbacks on `tokens` (each one a round token or a carried one; any other is a host wiring bug). */
  readonly callbacksOn: (tokens: readonly string[]) => readonly ProveOobCallback[]
}

/**
 * THE host copy of the kernel `oob_custody` confirming callback-protocol set (HTTP(S) relay + TCP carriers; DNS-only
 * never confirms): it gates which broker callbacks the host drains / records and bounds the control watch latency.
 * Drift only fails closed: a broader set under-extends the watch (window too short), a narrower one over-extends it.
 */
export const OOB_CONFIRMING_PROTOCOLS: ReadonlySet<string> = new Set(['http', 'https', 'tcp'])

const HMAC_KEY_BYTES = 32
/** One host-only signing key per collector (stable across verify_finding calls, never sent to a worker). */
const collectorKeys = new WeakMap<object, Uint8Array>()

export const pathOnly = (pathAndQuery: string): string => pathAndQuery.split('?')[0] ?? pathAndQuery

/** One request-plane value under its structural slot. */
export type RequestSlot = readonly [slot: string, value: string]

/** The body nests too deep to be read by field; the query, path and header slots beside it are readable. */
export interface RequestBodyTooDeep extends BodyTooDeep {
  readonly besideBody: readonly RequestSlot[]
}

/** Every request-plane value of an exchange, keyed by its structural slot. */
export function requestSlots(
  fact: Readonly<HostExchangeFact>,
): Result<readonly RequestSlot[], RequestBodyTooDeep> {
  const out: RequestSlot[] = []
  const q = fact.pathAndQuery.indexOf('?')
  if (q >= 0)
    for (const [k, v] of new URLSearchParams(fact.pathAndQuery.slice(q + 1)))
      out.push([`query:${k}`, v])
  out.push(['path', pathOnly(fact.pathAndQuery)])
  // systemic-7f3a7c1298: an unrecorded header plane yields no header slots and no declared form body (fewer carriers:
  // a carrier is evidence, so the round fails closed rather than reading an absent plane as empty).
  const headers = fact.requestHeaders
  if (headers !== null)
    for (const [k, v] of Object.entries(headers)) out.push([`header:${k.toLowerCase()}`, v])
  const body = fact.rawRequestBody ?? ''
  if (!body) return ok(out)
  const json = tryParseJson(body)
  const form = (headers?.['content-type'] ?? '').includes('x-www-form-urlencoded')
  if (json !== null && typeof json === 'object') {
    const leaves = scalarLeaves(json)
    if (isErr(leaves)) return err({ ...leaves.error, besideBody: out })
    for (const [path, v] of leaves.value) out.push([`json:${path.join('.')}`, String(v)])
  } else if (form) for (const [k, v] of new URLSearchParams(body)) out.push([`form:${k}`, v])
  else out.push(['body', body])
  return ok(out)
}

/** Host wall-clock window of one live exchange, as stamped on `HostExchangeFact.startedAt` / `endedAt`. */
export interface LiveExchangeWallClock {
  readonly startedAt: number
  readonly endedAt: number
}

/**
 * The one host primitive every live HTTP recording path uses to stamp `startedAt` / `endedAt` on the fact log:
 * `custodyOf` / `armOf` bind carrier sends and callback receipts to this clock, so a fact without it can never carry
 * OOB custody. `sentAtMs` is a host reading taken immediately before the request left (a sound lower bound: no
 * callback can precede it); without one the start is derived from the transport-measured duration. Always returns
 * safe integers with `startedAt <= endedAt` (never NaN timing).
 */
export function liveExchangeWallClock(input: {
  readonly durationMs?: number
  readonly sentAtMs?: number
  readonly endedAtMs?: number
}): LiveExchangeWallClock {
  const now = input.endedAtMs ?? Date.now()
  const endedAt = Number.isFinite(now) ? Math.max(0, Math.round(now)) : Date.now()
  const sent = input.sentAtMs
  if (sent !== undefined && Number.isSafeInteger(sent) && sent >= 0 && sent <= endedAt)
    return { startedAt: sent, endedAt }
  const d = input.durationMs
  const duration = d !== undefined && Number.isFinite(d) ? Math.max(0, Math.ceil(d)) : 0
  return { startedAt: Math.max(0, endedAt - duration), endedAt }
}

/** Host send / end instants of a recorded exchange (NaN when the fact carries no host timing). */
export const factStartMs = (f: Readonly<HostExchangeFact>): number =>
  f.startedAt ?? f.timestampMs ?? Number.NaN
export const factEndMs = (f: Readonly<HostExchangeFact>): number =>
  f.endedAt ?? factStartMs(f) + f.durationMs

/** Broker receipts with an attested served-secret digest (legacy OOB hits carry none). */
function boundaryReceipts(
  hits: ReturnType<HostOobBrokerView['checkCanary']>['hits'],
): HostOobBoundaryReceipt[] {
  return hits.flatMap(h => {
    const digest =
      h.receiptKind === 'imds_hit'
        ? h.imdsCanaryTokenSha256
        : h.receiptKind === 'redirect_served'
          ? h.redirectSentinelTokenSha256
          : h.responseSecretSha256
    if (!h.receiptKind || typeof digest !== 'string' || typeof h.timestamp !== 'number') return []
    if (!Number.isSafeInteger(h.timestamp)) return []
    return [
      {
        kind: h.receiptKind,
        protocol: h.protocol,
        receivedAtMs: h.timestamp,
        servedSecretSha256: digest,
      },
    ]
  })
}

function collectorKey(broker: object): Uint8Array {
  let key = collectorKeys.get(broker)
  if (!key) collectorKeys.set(broker, (key = randomBytes(HMAC_KEY_BYTES)))
  return key
}

/** Every broker-minted carrier in one value (the broker's own non-global token grammar, scanned left to right). */
function brokerCarriers(value: string): string[] {
  const out: string[] = []
  for (let at = 0; at < value.length;) {
    const m = tokenPattern.exec(value.slice(at))
    if (!m) break
    out.push(m[0].toLowerCase())
    at += m.index + m[0].length
  }
  return out
}

/** The recorded request text of `f`, one string per plane (an unrecorded header plane adds none). */
const requestText = (f: Readonly<HostExchangeFact>): string[] => [
  f.pathAndQuery,
  ...Object.values(f.requestHeaders ?? {}),
  f.rawRequestBody ?? '',
]

/** Whether `f`'s request carried `token`; `null` when its header plane is unrecorded (unknowable). */
const carries = (f: Readonly<HostExchangeFact>, token: string): boolean | null =>
  f.requestHeaders === null ? null : requestText(f).some(v => v.toLowerCase().includes(token))

/**
 * A broker hit's digest-only echo + egress preamble verdict, carried as recorded (absent stays absent), and whether a
 * capture bound cut its echo scan (`echoScan`; a `legacy_lossy` stored hit lost its bounds, so it is never `whole`).
 */
export const oobEchoFields = (h: ReturnType<HostOobBrokerView['checkCanary']>['hits'][number]) => ({
  ...(h.watchedSecretEchoes ? { watchedSecretEchoes: h.watchedSecretEchoes } : {}),
  ...(h.peerAttestation ? { peerAttestation: h.peerAttestation } : {}),
  echoScan:
    h.capture === 'legacy_lossy' || callbackEchoScanCut(h.capture)
      ? ('cut' as const)
      : ('whole' as const),
})

type BrokerHits = ReturnType<HostOobBrokerView['checkCanary']>['hits']

/** The host-timed callbacks among a token's broker hits. */
const callbackHits = (hits: BrokerHits): HostOobCarrierCustody['hits'] =>
  hits.flatMap(h =>
    typeof h.timestamp === 'number' && Number.isSafeInteger(h.timestamp)
      ? [{ protocol: h.protocol, receivedAtMs: h.timestamp, ...oobEchoFields(h) }]
      : [],
  )

/** Broker poll interval while awaiting callbacks (the broker records them in memory; polling is a local read). */
const BROKER_POLL_INTERVAL_MS = 25

/** Await a confirming-protocol callback on EVERY token (deadline / abort bounded); returns what the broker saw. */
export async function awaitBrokerCallbacks(
  broker: HostOobBrokerView,
  runId: string,
  tokens: readonly string[],
  bound: { readonly deadlineMs: number; readonly signal: AbortSignal },
): Promise<readonly ProveOobCallback[]> {
  const { value } = await pollUntil({
    read: (): ProveOobCallback[] =>
      tokens.flatMap(token =>
        callbackHits(broker.checkCanary(token, { runId }).hits).map(h => ({ token, ...h })),
      ),
    done: seen =>
      tokens.every(t => seen.some(c => c.token === t && OOB_CONFIRMING_PROTOCOLS.has(c.protocol))),
    intervalMs: BROKER_POLL_INTERVAL_MS,
    ...bound,
    clock: SYSTEM_POLL_CLOCK,
  })
  return value
}

const absent = (reason: OobCustodyAbsence): HostOobCustodyRead => ({ kind: 'absent', reason })

/** One token's broker records as captured. */
interface CapturedToken {
  readonly found: boolean
  readonly role: HostOobCarrierRole | null
  readonly hits: HostOobCarrierCustody['hits']
  readonly receipts: readonly HostOobBoundaryReceipt[]
  readonly redirectSentinel: HostOobCarrierCustody['redirectSentinel'] | null
}

/**
 * Snapshot the run's canary broker over `roundTokens` plus every broker-minted token `sessionExchanges` carried:
 * carriers are tokens the broker attributes to `runId`; issued-at / attribution come from the host-recorded exchange
 * log. `nowMs` is the broker's receipt clock: it stamps `capturedAtMs` before the first read, so every callback up to
 * that instant is in hand.
 */
export function hostOobCollectorFromBroker(
  broker: HostOobBrokerView,
  runId: string,
  sessionExchanges: () => readonly Readonly<HostExchangeFact>[],
  targetScope: OobTargetScope,
  nowMs: () => number = Date.now,
  roundTokens: readonly string[] = [],
): OobCustodySnapshot {
  const session = sessionExchanges()
  // Read from the recorded text `carries` attributes sends on, never the slot projection: a session body nested past
  // the leaf-depth ceiling has no slots, yet the kernel still judges its round.
  const carried = session.flatMap(f => requestText(f).flatMap(brokerCarriers))
  const capturedAtMs = nowMs()
  const captured = new Map(
    [...new Set([...roundTokens, ...carried])].map((token): [string, CapturedToken] => {
      const check = broker.checkCanary(token, { runId })
      const sentinel = broker.redirectSentinelOf(token, runId)
      return [
        token,
        {
          found: check.found,
          role: broker.carrierRoleOf(token, runId),
          hits: callbackHits(check.hits),
          receipts: boundaryReceipts(check.hits),
          redirectSentinel: sentinel
            ? {
                token: sentinel,
                receipts: boundaryReceipts(broker.checkCanary(sentinel, { runId }).hits),
              }
            : null,
        },
      ]
    }),
  )
  return {
    ...{ runId, targetScope, capturedAtMs, hmacKey: collectorKey(broker) },
    carriersIn: brokerCarriers,
    addressClass: () => broker.addressClass(),
    listenerDropsBetween: (openMs, closeMs) => broker.listenerDropsBetween(openMs, closeMs),
    callbacksOn: tokens =>
      tokens.flatMap(token => {
        const c = captured.get(token)
        if (!c) throw new Error('OOB custody snapshot read for a token outside its round')
        return c.hits.map(h => ({ token, ...h }))
      }),
    custodyOf: token => {
      const c = captured.get(token)
      if (!c || c.role === null || !c.found) return absent('not_minted')
      // An unrecorded request plane may have sent the token at any time: its send window is unattested.
      if (session.some(f => carries(f, token) === null)) return absent('request_plane_unrecorded')
      const carriedBy = session.filter(f => carries(f, token) === true)
      if (carriedBy.length === 0) return absent('never_sent')
      const sent = carriedBy.map(factStartMs).filter(Number.isSafeInteger)
      // One untimed send among timed ones would pass for a single send: a callback names no one of them.
      if (sent.length !== carriedBy.length) return absent('send_untimed')
      return {
        kind: 'held',
        custody: {
          role: c.role,
          issuedAtMs: Math.min(...sent),
          sends: sent.length,
          observedUntilMs: capturedAtMs,
          hits: c.hits,
          receipts: c.receipts,
          ...(c.redirectSentinel ? { redirectSentinel: c.redirectSentinel } : {}),
        },
      }
    },
  }
}

/** The minted token an `egress_exfil` arm carries, or why it names no single one (never a guess). */
export type EgressArmTokenRead =
  | { readonly kind: 'token'; readonly token: string }
  | { readonly kind: 'exchange_unrecorded' | 'request_plane_unrecorded' | 'no_token' }
  | { readonly kind: 'several_tokens'; readonly count: number }

export function egressArmToken(
  f: Readonly<HostExchangeFact> | undefined,
  tokens: readonly string[],
): EgressArmTokenRead {
  if (!f) return { kind: 'exchange_unrecorded' }
  if (f.requestHeaders === null) return { kind: 'request_plane_unrecorded' }
  const [token, ...others] = tokens.filter(t => carries(f, t) === true)
  if (token === undefined) return { kind: 'no_token' }
  return others.length > 0
    ? { kind: 'several_tokens', count: others.length + 1 }
    : { kind: 'token', token }
}
