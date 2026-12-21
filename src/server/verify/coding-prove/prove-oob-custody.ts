/**
 * Host OOB custody for `CodingProveHost` rounds (`layer: verify`).
 *
 *   - `kovo.mint('oobCanary')` under a `bound` port mints a REAL run-bound canary on the run's canary broker: the
 *     handle substitutes to a routable broker callback URL (`<broker>/r/<token>`, with a per-token readback secret),
 *     `carrier: 'json'` to the same live token's JSON readback route (`<broker>/r/<token>.json`), and
 *     `kovo.mint('oobCanary', { carrier: 'inert' })` to a second token inside a non-routable `https://<token>.invalid/`
 *     URL, recorded `inert` in the broker's mint custody record (the non-fetching control twin), and `carrier: 'imds'`
 *     to a live token riding the run's internal metadata sentinel (`<imds>/i/<imdsToken>/<token>/latest/...`): a
 *     blind fetcher that echoes nothing still proves the K4 Tier-B `internal_imds_boundary` via the broker `imds_hit`.
 *   - 2-step readback: a target that stores the fetched body and only serves it on a later read is settled with the
 *     round's `role: 'afterRead'` response bodies: every read after the probe pairs to the probe, a read between a
 *     preceding inert control and the probe pairs to the control.
 *   - After an OOB-rule round (the kernel's own receipt rule for the route's vulnClass is `oob`), the host drains the
 *     broker for a bounded window, then settles the round's recorded exchanges through the causal `oob_custody` kernel
 *     (`assembleOobCustodyFromTrace` + `settleRoundOobCausal`: live carrier, control-first inert twin, kernel-derived
 *     K4 boundary tier). Only a CONFIRMED kernel verdict lets the host record the carrier's observed callback into the run
 *     fact log (`recordOobEvent`, stamped with the kernel-attested boundary bound to the kernel's probe exchange); its id
 *     is then cited as `oobEventIds` on the `single_hop` receipt, which the kernel re-verifies from the fact log.
 *
 * Nothing is synthesized: callbacks come only from the broker's run-scoped records, and a rejected kernel verdict is
 * relayed verbatim (its reason code), so a silent target / missing twin / blind webhook confirms nothing (0 FP).
 */
import { toReadbackJsonUrl } from '../../boundary/transport/canary-broker-listeners.ts'
import type { DeclaredReadbackReply } from '../../boundary/transport/canary-broker-readback-reply.ts'
import type { ReadbackReplyBody } from '../../boundary/transport/canary-broker-types.ts'
import { isLoopbackLiteral } from '../../core/ports/floor-and-load.ts'
import { receiptRuleFor } from '../../proof-receipt.ts'
import type { HostExchangeFact } from '../../host-fact-log.ts'
import {
  assembleOobCustodyFromTrace,
  factStartMs,
  hostOobCollectorFromBroker,
  type HostOobBrokerView,
  OOB_CONFIRMING_PROTOCOLS,
  oobEchoFields,
  type OobReadbackBodies,
  scrubRelayedHex,
} from './support/oob-custody-assembly.ts'
import {
  bindStoredTriggerLineage,
  carriedMints,
  inertMintDiagnostic,
  oobProbeReadbackOf,
  type OobTriggerLineage,
  oobTriggerLineageFact,
  probeLatencyMs,
  requestPlanes,
} from './support/oob-trigger-lineage.ts'
import {
  blindWebhookDiagnostic,
  handWrittenInternalUrlFact,
  IMDS_BASE_ENV,
  internalAddressClassDiagnostic,
} from './prove-oob-escalation.ts'
import { OOB_CUSTODY_GRACE_DEFAULT_MS } from '../../run-safety-budgets.ts'
import { assertNever } from '../../run-status.ts'
import {
  evidenceFactLog,
  type InternalSentinelPort,
  type ProveEvidenceBinding,
  type ProveOobCallback,
  type ProveOobCarrier,
  type ProveOobCustodyPort,
  type ProveOobMint,
} from './prove-host-ports.ts'
import { ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'
import {
  drainOobRound,
  oobRoundDrainReject,
  waitWithinDrain,
  type OobRoundDrainIncomplete,
  type OobTargetScope,
} from './oob-round-drain.ts'
import type { CausalKisCore } from './prove-causal-authz-settlement.ts'
import type { OobCustodyInput } from './support/oob-round-input.ts'
import { causalOobReason, settleRoundOobCausal } from './prove-causal-oob-producer.ts'
import { wireAuthCustodyPlane } from './prove-prior-run-custody.ts'
import type { HostOrderFields } from './prove-host-order.ts'

/**
 * Wall-clock a settling OOB round waits for an async broker callback: the registered host OOB custody grace
 * ({@link OOB_CUSTODY_GRACE_DEFAULT_MS}, the kernel `oob_custody` fallback grace), so the host never drops a slow
 * callback the kernel would accept; the drain returns as soon as every carried live token has called back.
 */
export const PROVE_OOB_DRAIN_MS = OOB_CUSTODY_GRACE_DEFAULT_MS
/** This process's drain window: always `PROVE_OOB_DRAIN_MS` in production (only a test suite narrows it). */
let proveOobDrainWindowMs = PROVE_OOB_DRAIN_MS

/**
 * The drain window an OOB round settles under (`ms`, read on every round). `narrowForTests(drainMs)` is test-only: it
 * narrows THIS process's window so a loopback matrix suite's silent clean twin rejects after `drainMs` instead of the
 * full 15s, returning a `Disposable` that restores the previous window. It can only narrow
 * (`0 < drainMs <= PROVE_OOB_DRAIN_MS`), never widen or disable the drain, and production never calls it; `node --test`
 * runs each test file in its own process, so a narrowed window cannot leak into another suite. The canonical full-15s
 * control stays `tests/seam-oob-custody-and-arena-listener.test.ts`.
 */
export const PROVE_OOB_DRAIN_WINDOW = Object.freeze({
  get ms(): number {
    return proveOobDrainWindowMs
  },
  narrowForTests(drainMs: number): Disposable {
    if (!Number.isSafeInteger(drainMs) || drainMs <= 0 || drainMs > PROVE_OOB_DRAIN_MS) {
      throw new RangeError(
        `OOB drain window can only narrow to (0, ${PROVE_OOB_DRAIN_MS}] ms, got ${drainMs}`,
      )
    }
    const previous = proveOobDrainWindowMs
    proveOobDrainWindowMs = drainMs
    return {
      [Symbol.dispose]: () => {
        proveOobDrainWindowMs = previous
      },
    }
  },
})
/** One settling round's OOB drain window (see `openOobDrainWindow`). */
export interface OobDrainWindow {
  readonly bound: { readonly deadlineMs: number; readonly signal: AbortSignal }
  readonly reread: { readonly deadlineMs: 0; readonly signal: AbortSignal }
  readonly remainingMs: () => number
}
/**
 * One settling round's OOB drain window: one clock anchor (`deadlineMs`, read once; `remainingMs` reads the same
 * clock) and one signal (the drain window raced with the round's effective signal) shared by the bounded drain, the
 * post-watch `reread` (deadline already passed) and every in-window wait: no settlement re-derives its own deadline.
 */
export function openOobDrainWindow(roundSignal: AbortSignal): OobDrainWindow {
  const drainMs = PROVE_OOB_DRAIN_WINDOW.ms
  const signal = AbortSignal.any([AbortSignal.timeout(drainMs), roundSignal])
  const deadlineMs = Date.now() + drainMs
  return {
    bound: { deadlineMs, signal },
    reread: { deadlineMs: 0 as const, signal },
    remainingMs: () => deadlineMs - Date.now(),
  }
}
/** Broker poll interval while draining (the broker records callbacks in memory; polling is a local read). */
const PROVE_OOB_POLL_INTERVAL_MS = 25
/** The default `oob_custody` class, and the closed class set the causal `oob_callback` leaf settles. */
const OOB_CUSTODY_DEFAULT_CLASS = 'ssrf'
const OOB_CUSTODY_CLASSES: ReadonlySet<string> = new Set(['ssrf', 'xxe', 'blind_oob'])

/** The live handle is already the whole URL; agents that prefix a made-up host send the canary nowhere. */
const OOB_VERBATIM_URL_HINT =
  'kovo.mint("oobCanary") already returns a complete live http://... callback URL: pass it verbatim as the whole ' +
  'URL value (never prepend http://oob.test/ or any other scheme / hostname / path).'

/**
 * Host reject code when the broker observed >= 1 callback the round could not bind to the kernel's probe carrier: a
 * causal `oob_no_connection_hit` with host-observed callbacks, or a kernel-confirmed callback the carrier re-drain no
 * longer sees. Outbound reachability was observed, so this must never read as a target refutation (`integrity`).
 */
export const OOB_CALLBACK_UNATTRIBUTED = 'oob_callback_unattributed'
/** The causal `oob_callback` leaf's reason for a probe canary no connecting listener receipt carried. */
export const OOB_NO_CONNECTION_HIT = 'oob_no_connection_hit'

/** The round's reject code: a no-hit is a refutation only when the broker drain observed no callback at all. */
export function oobRejectCodeOf(kernelCode: string, observedCallbacks: number): string {
  return kernelCode === OOB_NO_CONNECTION_HIT && observedCallbacks >= 1
    ? OOB_CALLBACK_UNATTRIBUTED
    : kernelCode
}

export const OOB_MINT_USAGE =
  "kovo.mint('oobCanary', { carrier?: 'live' | 'json' | 'inert' | 'imds' | 'internal' | 'https' | 'internal_https' | " +
  "'internal_tcp' | 'redirect' }) -> handle string. " +
  "live (default) substitutes to the run's broker callback URL (<broker>/r/<token>; a full-read fetch returns a per-token secret); " +
  'json substitutes to the same kind of live callback served as JSON (<broker>/r/<token>.json -> ' +
  '{"kovo_readback":"<secret>"}) for targets that only import JSON; ' +
  "carrier: 'imds' substitutes to a live callback inside the run's internal cloud-metadata credentials URL " +
  '(<imds>/i/<sentinel>/<token>/latest/meta-data/iam/...), so a blind server-side fetch that echoes nothing back ' +
  "still proves the internal boundary; carrier: 'internal' substitutes to a live callback under a fresh internal " +
  'service sentinel (<internal>/s/<sentinel>/<token>, any method / appended path; it serves a secret the probe ' +
  'response may echo) for fetchers that POST / append their own path; https / internal_https are live / internal over ' +
  "TLS (self-signed: only for fetchers that skip certificate checks); carrier: 'internal_tcp' substitutes to " +
  'tcp://<internal>:<port>/<sentinel>/<token>, a private raw-TCP port whose first line is a secret banner (a target ' +
  'echoing it proves a readback; a connection that also sends the URL proves the blind internal boundary); ' +
  "carrier: 'redirect' substitutes to a live callback the broker answers with a 3xx into a host-held private " +
  'sentinel (a webhook that follows it proves the internal redirect boundary; one that does not stays blind; a ' +
  "co-hosted broker also needs a refused direct twin: a carrier: 'internal' URL in the SAME slot / route, sent before the probe); " +
  'inert substitutes to a non-routable twin ' +
  'URL (https://<token>.invalid/, recorded inert at mint, it never calls back) — send it verbatim in ' +
  'the SAME slot / route as the probe, as the kovo.diff control arm. When the target stores the fetched body and only ' +
  'returns it on a later read, bind that read with kovo.bind({ afterRead: res }) (after the probe, and after the ' +
  'control for its twin). ' +
  OOB_VERBATIM_URL_HINT

/** The run's canary broker surface the bound port needs (`CanaryBroker` satisfies it structurally). */
export interface ProveOobBroker extends HostOobBrokerView {
  issueReadbackToken(runId: string, label: string, origin?: string): ReadbackIssue
  /** Swap a fresh live readback token to its declared reply (`CanaryBroker.declareReadbackReply`); false = refused. */
  declareReadbackReply(token: string, runId: string, reply: DeclaredReadbackReply): boolean
  /** Inert control twin recorded `inert` at mint (`CanaryBroker.issueInertToken`), as a `.invalid` URL. */
  issueInertToken(runId: string, label: string, origin?: string): InertIssue
  /** The socket-verified internal sentinel (`CanaryBroker.internalSentinelPort`; side-effect free). */
  internalSentinelPort(): InternalSentinelPort
  /** A fresh per-probe simulated IMDS sentinel (`CanaryBroker.issueImdsCarrierSentinel`), else null without a base. */
  issueImdsCarrierSentinel(runId: string, label: string, origin?: string): ImdsIssue
  /** A fresh any-method internal service sentinel (`CanaryBroker.issueInternalSentinel`), else null without a base. */
  issueInternalSentinel(runId: string, label: string, origin?: string): SentinelIssue
  /** Readback token on the external TLS listener (`CanaryBroker.issueHttpsReadbackToken`), else null. */
  issueHttpsReadbackToken(runId: string, label: string, origin?: string): ReadbackIssue | null
  /** `issueInternalSentinel` on the private internal TLS listener (`CanaryBroker.issueInternalHttpsSentinel`). */
  issueInternalHttpsSentinel(runId: string, label: string, origin?: string): SentinelIssue
  /** A live callback answered by a 3xx into a host-held sentinel (`CanaryBroker.issueRedirectCarrier`), else null. */
  issueRedirectCarrier(runId: string, label: string, origin?: string): ReadbackIssue | null
  /** A private raw-TCP sentinel port bound to live `carrier` (`CanaryBroker.issueInternalTcpSentinel`), else null. */
  issueInternalTcpSentinel(
    run: string,
    label: string,
    carrier: string,
    origin?: string,
  ): SentinelIssue
}
type ReadbackIssue = { readonly token: string; readonly httpUrl: string }
type InertIssue = { readonly token: string; readonly url: string }
type ImdsIssue = { readonly metadataBaseUrl: string; readonly credentialsUrl: string } | null
type SentinelIssue = { readonly sentinelBaseUrl: string } | null

const INTERNAL_BASE_FIX = `(set ${IMDS_BASE_ENV} to a private/internal listener URL); use carrier: 'json' / readback`
/** A carrier this run's broker cannot mint: API misuse naming the missing base and the fix. */
const noMintBase = (carrier: ProveOobCarrier, base: string, fix: string): Error =>
  new ProveSandboxApiMisuseError(
    `kovo.mint("oobCanary", { carrier: '${carrier}' }): this run's canary broker has no ${base} ${fix} instead.`,
    OOB_MINT_USAGE,
  )

/**
 * A live readback token carried under a fresh IMDS sentinel (`/i/<sentinel>/<token>/latest/meta-data/...`): one per
 * mint, so the replay round's probe never inherits round 1's `imds_hit` (the kernel voids any out-of-window hit).
 */
function mintImdsCarrier(
  broker: ProveOobBroker,
  runId: string,
  targetOrigin: string | undefined,
): ProveOobMint {
  const t = broker.issueImdsCarrierSentinel(runId, 'coding-prove-oob-imds-sentinel', targetOrigin)
  if (t === null || !t.credentialsUrl.startsWith(`${t.metadataBaseUrl}/`)) {
    throw noMintBase('imds', 'isolated internal metadata base', INTERNAL_BASE_FIX)
  }
  const m = broker.issueReadbackToken(runId, 'coding-prove-oob-imds', targetOrigin)
  const subpath = t.credentialsUrl.slice(t.metadataBaseUrl.length)
  return { token: m.token, carrier: 'imds', value: `${t.metadataBaseUrl}/${m.token}${subpath}` }
}

/**
 * A live readback token carried under a fresh internal service sentinel (`<internal>/s/<sentinel>/<token>`, over TLS
 * for `internal_https`; `tcp://<internal>:<port>/<sentinel>/<token>` for `internal_tcp`, whose port is bound to the
 * token, so the token is minted first): the sentinel's receipts are the kernel's Tier A / Tier B boundary evidence.
 */
function mintInternalCarrier(
  broker: ProveOobBroker,
  runId: string,
  targetOrigin: string | undefined,
  carrier: Extract<ProveOobCarrier, 'internal' | 'internal_https' | 'internal_tcp'>,
): ProveOobMint {
  const label = 'coding-prove-oob-internal-sentinel'
  const tcpCarrier =
    carrier === 'internal_tcp'
      ? broker.issueReadbackToken(runId, 'coding-prove-oob-internal', targetOrigin)
      : null
  const t = tcpCarrier
    ? broker.issueInternalTcpSentinel(runId, label, tcpCarrier.token, targetOrigin)
    : carrier === 'internal_https'
      ? broker.issueInternalHttpsSentinel(runId, label, targetOrigin)
      : broker.issueInternalSentinel(runId, label, targetOrigin)
  if (t === null) {
    throw noMintBase(carrier, 'isolated internal base', INTERNAL_BASE_FIX)
  }
  const m =
    tcpCarrier ?? broker.issueReadbackToken(runId, 'coding-prove-oob-internal', targetOrigin)
  return { token: m.token, carrier, value: `${t.sentinelBaseUrl}/${m.token}` }
}

/**
 * Bind the run's canary broker as the prove host's OOB custody port. `nowMs` is the clock that stamps the broker's
 * receipts (`CanaryBroker` `now`): collector watches close on it, so the kernel's control-window comparison never
 * mixes the receipt clock with another clock domain.
 */
export function bindBrokerOobCustody(
  broker: ProveOobBroker,
  runId: string,
  targetOrigin: string | undefined,
  targetScope: OobTargetScope,
  nowMs: () => number = Date.now,
): ProveOobCustodyPort {
  return {
    kind: 'bound',
    targetScope,
    internalSentinel: () => broker.internalSentinelPort(),
    mintOobCallback: (carrier, reply) => {
      if (reply.kind === 'declared' && !isReadbackReplyCarrier(carrier)) {
        throw new ProveSandboxApiMisuseError(
          `kovo.mint.callback: reply is served only by a readback carrier (${READBACK_REPLY_CARRIERS.join(', ')}), not '${carrier}'`,
          OOB_MINT_USAGE,
        )
      }
      const declare = (m: ProveOobMint): ProveOobMint => {
        if (reply.kind === 'secret' || broker.declareReadbackReply(m.token, runId, reply)) return m
        throw new ProveSandboxApiMisuseError(
          'kovo.mint.callback: the canary broker refused the declared reply',
          OOB_MINT_USAGE,
        )
      }
      return declare(mintBrokerCarrier(carrier))
    },
    drainOobEvents: (tokens, bound) => drainBrokerCallbacks(broker, runId, tokens, bound),
    collector: sessionExchanges =>
      hostOobCollectorFromBroker(broker, runId, sessionExchanges, targetScope, nowMs),
  }

  function mintBrokerCarrier(carrier: ProveOobCarrier): ProveOobMint {
    switch (carrier) {
      case 'live':
      case 'json': {
        const m = broker.issueReadbackToken(runId, 'coding-prove-oob', targetOrigin)
        return {
          token: m.token,
          carrier,
          value: carrier === 'json' ? toReadbackJsonUrl(m.httpUrl) : m.httpUrl,
        }
      }
      case 'inert': {
        const m = broker.issueInertToken(runId, 'coding-prove-oob-inert', targetOrigin)
        return { token: m.token, carrier, value: m.url }
      }
      case 'https': {
        const m = broker.issueHttpsReadbackToken(runId, 'coding-prove-oob-https', targetOrigin)
        if (m === null) {
          throw noMintBase(carrier, 'TLS listener', '(a public base fronts it); use live')
        }
        return { token: m.token, carrier, value: m.httpUrl }
      }
      case 'imds':
        return mintImdsCarrier(broker, runId, targetOrigin)
      case 'redirect': {
        // Only the external callback URL reaches the script: the 3xx target sentinel stays host-held.
        const m = broker.issueRedirectCarrier(runId, 'coding-prove-oob-redirect', targetOrigin)
        if (m === null) throw noMintBase(carrier, 'isolated internal base', INTERNAL_BASE_FIX)
        return { token: m.token, carrier, value: m.httpUrl }
      }
      case 'internal':
      case 'internal_https':
      case 'internal_tcp':
        return mintInternalCarrier(broker, runId, targetOrigin, carrier)
      default:
        return assertNever(carrier, 'ProveOobCarrier')
    }
  }
}

/** Carriers whose live token is served by the broker's `/r/<token>` readback route (the only ones a reply rides). */
const READBACK_REPLY_CARRIERS = ['live', 'json', 'https'] as const
const isReadbackReplyCarrier = (
  c: ProveOobCarrier,
): c is (typeof READBACK_REPLY_CARRIERS)[number] =>
  (READBACK_REPLY_CARRIERS as readonly string[]).includes(c)

function observedCallbacks(
  broker: HostOobBrokerView,
  runId: string,
  tokens: readonly string[],
): ProveOobCallback[] {
  return tokens.flatMap(token =>
    broker
      .checkCanary(token, { runId })
      .hits.flatMap(h =>
        typeof h.timestamp === 'number' && Number.isSafeInteger(h.timestamp)
          ? [{ token, protocol: h.protocol, receivedAtMs: h.timestamp, ...oobEchoFields(h) }]
          : [],
      ),
  )
}

/** Poll until EVERY token has a confirming-protocol callback, the deadline passes, or `signal` aborts. */
async function drainBrokerCallbacks(
  broker: HostOobBrokerView,
  runId: string,
  tokens: readonly string[],
  bound: { readonly deadlineMs: number; readonly signal: AbortSignal },
): Promise<readonly ProveOobCallback[]> {
  for (;;) {
    const seen = observedCallbacks(broker, runId, tokens)
    const called = new Set(
      seen.filter(c => OOB_CONFIRMING_PROTOCOLS.has(c.protocol)).map(c => c.token),
    )
    if (tokens.every(t => called.has(t))) return seen
    if (bound.signal.aborted || Date.now() >= bound.deadlineMs) return seen
    await waitWithinDrain(PROVE_OOB_POLL_INTERVAL_MS, bound.signal)
  }
}

/** Every `kovo.mint('oobCanary')` carrier (exhaustive over `ProveOobCarrier`). */
const OOB_CARRIERS: Readonly<Record<ProveOobCarrier, true>> = {
  ...{ live: true, json: true, inert: true, imds: true, internal: true },
  ...{ https: true, internal_https: true, internal_tcp: true, redirect: true },
}
const isOobCarrier = (v: unknown): v is ProveOobCarrier =>
  typeof v === 'string' && Object.hasOwn(OOB_CARRIERS, v)

/** The `carrier` option of `kovo.mint('oobCanary', opts?)` (unknown keys / values fail fast as API misuse). */
export function oobMintCarrierOf(mintOpts: Record<string, unknown> | undefined): ProveOobCarrier {
  const extra = Object.keys(mintOpts ?? {}).filter(k => k !== 'carrier')
  const carrier = mintOpts?.['carrier'] ?? 'live'
  if (extra.length > 0 || !isOobCarrier(carrier)) {
    throw new ProveSandboxApiMisuseError(
      `kovo.mint("oobCanary"): unsupported options ${JSON.stringify(mintOpts)}`,
      OOB_MINT_USAGE,
    )
  }
  return carrier
}

/** Mint a real broker canary for a proof round, or `null` when no broker backs the host (legacy opaque handle). */
export function mintRoundOobCanary(
  port: ProveOobCustodyPort,
  carrier: ProveOobCarrier,
  reply: ReadbackReplyBody,
): ProveOobMint | null {
  switch (port.kind) {
    case 'bound':
      return port.mintOobCallback(carrier, reply)
    case 'unavailable':
      return null
    default:
      return assertNever(port, 'ProveOobCustodyPort')
  }
}

/** Host attestation of one OOB-rule round (an ADT: `none` = the receipt carries no OOB citation). */
export type ProveOobRoundAttestation =
  | { readonly kind: 'none' }
  | {
      readonly kind: 'attested'
      readonly oobEventIds: readonly string[]
      /** The kernel's live-carrier probe exchange (the receipt target). */
      readonly carrierExchangeId: string
    }
  | { readonly kind: 'rejected'; readonly reasonCode: string; readonly hint: string }
  /** The round-close drain did not complete (`oob_callback_base_unroutable`): the kernel never ran. */
  | { readonly kind: 'drain_rejected'; readonly witness: OobRoundDrainIncomplete }

export const NO_OOB_ATTESTATION: ProveOobRoundAttestation = Object.freeze({ kind: 'none' })

/** True iff the kernel's own receipt rule for `vulnClass` is the out-of-band rule (needs cited OOB events). */
export function isOobReceiptClass(vulnClass: string): boolean {
  return receiptRuleFor(vulnClass, { oobEventIds: ['oob'] }).rule === 'oob'
}

/**
 * `oob_no_connection_hit` (0 broker callbacks): raw host facts about the round, never a verdict input.
 *
 *   - `probeRejectedHttpStatus=4xx, mintedCarrierScheme=<scheme>` when the kernel's probe exchange itself drew a 4xx:
 *     the target refused the request carrying the live URL, so the silence may be input rejection (e.g. URL / scheme
 *     validation) before any outbound fetch, not a fetch that never happened.
 *   - The live callback bases: the secret-free origin of each live mint's substituted URL (the broker's effective
 *     callback base; token + path stripped), flagged when host-loopback, plus `loopbackFallback=true` when that loopback
 *     base was handed to a probe whose own target origin is NOT loopback (a containerized / remote target cannot route
 *     to it; a target on host loopback alongside the broker is the legitimate local case and gets no such fact).
 *   - `carrier: 'imds'` only when this broker can mint it.
 */
function noHitCallbackBaseDiagnostic(
  live: readonly ProveOobMint[],
  sentinel: InternalSentinelPort,
  probe: Readonly<HostExchangeFact> | undefined,
): string {
  // `protocol//host`, not `origin`: a non-special scheme (`tcp://`) has an opaque `'null'` origin.
  const baseOf = (u: URL): string => `${u.protocol}//${u.host}`
  const origins = [
    ...new Set(live.flatMap(m => (URL.canParse(m.value) ? [baseOf(new URL(m.value))] : []))),
  ]
  const loopback = origins.filter(o => isLoopbackLiteral(new URL(o).hostname))
  const probeHost = probe && URL.canParse(probe.origin) ? new URL(probe.origin).hostname : null
  const fallback = loopback.length > 0 && probeHost !== null && !isLoopbackLiteral(probeHost)
  const baseFact =
    `Live callback base(s) the target was given: ${origins.join(', ') || 'none recorded'}` +
    (loopback.length > 0
      ? ` (${loopback.join(', ')} is host-loopback: a containerized or remote target cannot reach it).`
      : '.') +
    (fallback
      ? ` loopbackFallback=true: the probe's target origin ${probe?.origin} is not loopback, so this broker has no ` +
        'routable callback base for it; configure KOVO_CANARY_PUBLIC_URL to a base the target can reach.'
      : '')
  const unminted = handWrittenInternalUrlFact(live, probe, sentinel)
  const facts = `${probeRejectionFact(live, probe)}${unminted}${baseFact}`
  if (sentinel.kind === 'unavailable')
    return (
      `${facts} This broker has no isolated internal metadata base (${IMDS_BASE_ENV}), so carrier: 'imds' is ` +
      'unavailable: confirm the target fetches at all (e.g. a readback the target echoes) before re-running.'
    )
  const internal = live.find(
    m => m.carrier === 'imds' || m.carrier === 'redirect' || m.carrier.startsWith('internal'),
  )
  return internal
    ? `${facts} The round's carrier: '${internal.carrier}' canary also drew no callback.`
    : `${facts} This broker has an isolated internal metadata base: re-run the probe with ` +
        "kovo.mint('oobCanary', { carrier: 'imds' }) (internal metadata sentinel, Tier B)."
}

/** The 4xx probe-rejection fact (`''` unless the kernel's probe exchange drew a 4xx), naming the carried URL scheme. */
function probeRejectionFact(
  live: readonly ProveOobMint[],
  probe: Readonly<HostExchangeFact> | undefined,
): string {
  if (!probe || probe.status === null || probe.status < 400 || probe.status > 499) return ''
  const carried = carriedMints(live, probe)
  const schemes = [
    ...new Set(
      (carried.length > 0 ? carried : live).flatMap(m =>
        URL.canParse(m.value) ? [new URL(m.value).protocol.replace(/:$/, '')] : [],
      ),
    ),
  ]
  return (
    `probeRejectedHttpStatus=${probe.status}, mintedCarrierScheme=${schemes.join('|') || 'unknown'}: the target ` +
    `answered the probe request itself with HTTP ${probe.status} and the broker saw 0 callbacks, so it may have ` +
    'rejected the input (e.g. URL / scheme validation) before any outbound fetch. Retrying the same carrier will not ' +
    'help: read the handler for the accepted URL shape before re-running. '
  )
}

/**
 * 2-step readback bodies in round order: every recorded `role: 'afterRead'` response starting after the probe pairs
 * to the probe (`probeReadback`), even past a later inert control (`probe -> control -> afterRead` is the probe's read);
 * only a read between a preceding inert control and the probe pairs to the control (`controlReadbackBody`). Fail
 * closed: a 128-bit hex value the round requests carried, whole or split, is blanked (a relay proves no fetch).
 */
function afterReadBodies(
  facts: readonly Readonly<HostExchangeFact>[],
  readbackRefs: readonly string[],
  probeId: string,
  controlId: string | undefined,
): OobReadbackBodies {
  const readbacks = new Set(readbackRefs)
  const planes = facts.flatMap(requestPlanes)
  const probe: Readonly<HostExchangeFact>[] = []
  const control: Readonly<HostExchangeFact>[] = []
  let arm: Readonly<HostExchangeFact>[] | null = null
  for (const f of facts) {
    if (f.exchangeId === probeId) arm = probe
    else if (arm !== probe && controlId !== undefined && f.exchangeId === controlId) arm = control
    else if (arm && readbacks.has(f.exchangeId) && f.rawResponseBody) arm.push(f)
  }
  const bodies = (fs: readonly Readonly<HostExchangeFact>[]): string =>
    fs.map(f => scrubRelayedHex(f.rawResponseBody ?? '', planes)).join('\n')
  return {
    probeReadback: oobProbeReadbackOf(probe, bodies(probe)),
    controlReadbackBody: control.length > 0 ? bodies(control) : null,
  }
}

/** The per-round trigger-lineage counter (`stored_trigger_bound` only when the kernel input was re-anchored). */
function lineageCounter(lineage: OobTriggerLineage): string {
  switch (lineage.kind) {
    case 'first_order':
      return 'coding_prove.oob.first_order'
    case 'stored_trigger_bound':
      return 'coding_prove.oob.stored_trigger_bound'
    case 'control_silence_pending':
      return 'coding_prove.oob.stored_trigger_unbound.control_silence_pending'
    case 'unbound':
      return `coding_prove.oob.stored_trigger_unbound.${lineage.reason}`
    default:
      return assertNever(lineage, 'OobTriggerLineage')
  }
}

/**
 * The control-watch time (ms > 0) an assembled OOB round still needs before it can settle: an asymmetric stored
 * trigger's control silence (`control_silence_pending`), or the causal leaf's latency coverage (the broker watch must
 * outlive the probe's first callback by that callback's own latency, else `oob_control_window_too_short`); else null.
 */
function pendingControlWatchMs(settled: {
  readonly input: OobCustodyInput
  readonly lineage: OobTriggerLineage
}): number | null {
  const { probe } = settled.input
  const ms =
    settled.lineage.kind === 'control_silence_pending'
      ? settled.lineage.waitMs
      : probe.startedAtMs + 2 * probeLatencyMs(probe) - probe.observedUntilMs
  return Number.isFinite(ms) && ms > 0 ? Math.ceil(ms) : null
}

/**
 * Attest an OOB-rule round: drain the broker, settle the round's recorded exchanges through the causal `oob_custody`
 * kernel (`settleRoundOobCausal`) and, ONLY on a confirmed `oob_callback` discharge, record the carrier's first
 * post-send broker callback into the fact log with the kernel-derived boundary tier. An `oob_custody` round that minted no live canary rejects with
 * `oob_missing_live_mint` (+ mint usage); any other OOB-rule oracle yields `none` (its own receipt rule settles it).
 */
export async function attestRoundOobCustody(args: {
  readonly port: ProveOobCustodyPort
  readonly evidence: ProveEvidenceBinding
  readonly runId: string
  /** The round's terminal oracle (`oob_custody` rounds must mint a live canary). */
  readonly oracle: string
  readonly mode: string | undefined
  readonly mints: readonly ProveOobMint[]
  readonly recordedRefs: readonly string[]
  /** Recorded `role: 'afterRead'` exchange ids of the round (2-step readback reads; may be empty). */
  readonly readbackRefs: readonly string[]
  /** The round's ONE drain window (`openOobDrainWindow`, opened once at round close): every attest shares it. */
  readonly drain: OobDrainWindow
  /** The run's KIS-tapped causal evaluator (`evaluateCausalProofWithKis`): the round's causal settlement persists too. */
  readonly causalCore: CausalKisCore
  /** The round's monotonic host order stamps (`roundHostOrder`): the causal ledger's order, never wall-clock ms. */
  readonly hostOrder: (exchangeId: string) => HostOrderFields
  readonly onCounter?: ((name: string, delta?: number) => void) | undefined
}): Promise<ProveOobRoundAttestation> {
  const { port } = args
  if (port.kind === 'unavailable') {
    return {
      kind: 'rejected',
      reasonCode: 'verify_backend_unavailable',
      hint:
        `No host OOB broker backs this prove host (${port.reason}): kovo.mint('oobCanary') is an opaque handle ` +
        'here and an out-of-band callback cannot be observed. Prove this lead on a run with a canary broker.',
    }
  }
  const factLog = evidenceFactLog(args.evidence)
  const live = args.mints.filter(m => m.carrier !== 'inert')
  if (args.oracle === 'oob_custody' && live.length === 0) {
    args.onCounter?.('coding_prove.oob.missing_live_mint')
    return {
      kind: 'rejected',
      reasonCode: 'oob_missing_live_mint',
      hint:
        'kovo-run --prove oob_custody needs a live out-of-band canary minted in the proof script: call ' +
        'kovo.mint("oobCanary") and send it in the probe request (plus an inert control twin). ' +
        OOB_MINT_USAGE,
    }
  }
  if (!factLog || live.length === 0) return NO_OOB_ATTESTATION
  const facts = factLog.orderedExchanges(args.recordedRefs)
  // Drain every live token the round actually sent (a minted-but-unsent token never calls back); none sent => all.
  const sent = live.filter(m => facts.some(f => carriedMints([m], f).length > 0))
  const armMints = sent.length > 0 ? sent : live
  // The carriers' one target origin (several origins: no unroutable inference, the round drains normally).
  const origins = new Set(facts.filter(f => carriedMints(sent, f).length > 0).map(f => f.origin))
  const { drain } = args
  const vulnClass = args.mode ?? OOB_CUSTODY_DEFAULT_CLASS
  if (!OOB_CUSTODY_CLASSES.has(vulnClass)) {
    args.onCounter?.('coding_prove.oob.custody_rejected.oob_unsupported_class')
    return {
      kind: 'rejected',
      reasonCode: 'oob_unsupported_class',
      hint:
        `oob_custody settles only ${[...OOB_CUSTODY_CLASSES].join(' / ')} rounds (mode=${vulnClass}). ` +
        OOB_MINT_USAGE,
    }
  }
  const assemble = (readbackBodies?: OobReadbackBodies) =>
    assembleOobCustodyFromTrace(
      vulnClass,
      facts,
      port.collector(() => facts),
      args.runId,
      readbackBodies,
    )
  const settle = () => {
    const arms = assemble().request.input
    const { request, inertControl, controlWatchUntilMs } =
      args.readbackRefs.length > 0
        ? assemble(
            afterReadBodies(
              facts,
              args.readbackRefs,
              arms.probe.exchangeId,
              arms.inertControl?.exchangeId,
            ),
          )
        : assemble()
    // C94 M3: a stored create -> trigger probe re-anchors to its trigger hop (afterRead, 204s kept) or fails closed.
    const { input, lineage } = bindStoredTriggerLineage({
      ...{ input: request.input, facts, triggerRefs: args.readbackRefs, controlWatchUntilMs },
      graceMs: request.input.graceMs ?? OOB_CUSTODY_GRACE_DEFAULT_MS,
    })
    return { input, lineage, inertControl }
  }
  // The drain owns the ONE in-window wait path: it re-assembles while the control watch still needs drain time.
  const drained = await drainOobRound({
    ...{ port, armMints, roundTokens: armMints.map(m => m.token), drain },
    probeOrigin: origins.size === 1 ? [...origins][0]! : '',
    closeWatch: () => port.collector(() => facts),
    settle: { run: settle, pendingMs: pendingControlWatchMs },
  })
  if (drained.kind !== 'drained') {
    args.onCounter?.(`coding_prove.oob.custody_rejected.${oobRoundDrainReject(drained)[0]}`)
    return { kind: 'drain_rejected', witness: drained }
  }
  const { callbacks, settled } = drained
  args.onCounter?.(`coding_prove.oob.drain_${callbacks.length > 0 ? 'hit' : 'silent'}`)
  args.onCounter?.(lineageCounter(settled.lineage))
  // P2-2B-5: the causal `oob_custody` settlement is the round's ONE verdict (KIS-tapped on every evaluation).
  const causal = await settleRoundOobCausal(
    {
      ...{ port, runId: args.runId, mints: args.mints, facts, settled },
      ...{ readbackRefs: args.readbackRefs, hostOrder: args.hostOrder },
      wireAuthCustody: id => wireAuthCustodyPlane(factLog, factLog.getExchange(id), args.onCounter),
    },
    {
      reread: drain.reread,
      ...{ onCounter: args.onCounter, causalCore: args.causalCore },
    },
  )
  const tier =
    causal.kind === 'settled' && causal.result.ok && causal.result.evidence.effect === 'oob_callback'
      ? causal.result.evidence.oobBoundaryTier
      : null
  if (causal.kind === 'unarmed' || tier === null) {
    const { probe } = settled.input
    const kernelCode =
      causal.kind === 'unarmed' ? `oob_causal_unarmed_${causal.reason}` : causalOobReason(causal)
    const l = settled.lineage
    // A stored control that never ran its own trigger keeps the host lineage code (its `principal_b` re-trigger arm).
    const reasonCode =
      causal.kind === 'unarmed' && causal.reason === 'probe_carrier_unbound'
        ? 'oob_probe_carrier_unbound'
        : causal.kind === 'unarmed'
          ? 'oob_causal_unarmed'
          : l.kind === 'unbound' && l.reason === 'control_trigger_missing'
            ? 'oob_control_trigger_missing'
            : oobRejectCodeOf(kernelCode, callbacks.length)
    args.onCounter?.(`coding_prove.oob.custody_rejected.${reasonCode}`)
    const diagnostic =
      oobTriggerLineageFact(settled.lineage) +
      (kernelCode === 'oob_control_missing'
        ? inertMintDiagnostic(args.mints, settled.inertControl)
        : kernelCode === 'control_twin_unordered'
          ? 'Send the inert control BEFORE the probe: the kernel credits only a control-first twin.'
          : reasonCode === OOB_CALLBACK_UNATTRIBUTED
            ? 'The broker saw a callback, so outbound reachability is real: send the request that carried the ' +
              'live canary as the kovo.diff probe arm (or kovo.bind({ probe: res })) and re-run.'
            : kernelCode === 'oob_external_blind_webhook_only'
              ? blindWebhookDiagnostic(port.internalSentinel())
              : kernelCode === 'oob_internal_address_class_unattested'
                ? internalAddressClassDiagnostic(settled.input.boundary?.addressClass)
                : kernelCode === OOB_NO_CONNECTION_HIT
                  ? noHitCallbackBaseDiagnostic(
                      live,
                      port.internalSentinel(),
                      facts.find(f => f.exchangeId === probe.exchangeId),
                    )
                  : '')
    const settledHint =
      causal.kind === 'unarmed'
        ? `the round never armed a causal request (${causal.reason})`
        : causal.result.ok
          ? `confirmed an unexpected ${causal.result.evidence.effect} effect`
          : `${causal.result.rejectCode} (${kernelCode}); next move: ${causal.result.unsat.nextMove}`
    return {
      kind: 'rejected',
      reasonCode,
      hint:
        `Kernel oob_custody rejected the round: ${settledHint}. ${diagnostic} ` +
        `Host-observed broker callbacks on this round's live canaries: ${callbacks.length}. ${OOB_MINT_USAGE}`,
    }
  }
  const carrier = facts.find(f => f.exchangeId === causal.request.probe)
  const sentAt = carrier ? factStartMs(carrier) : Number.NaN
  const carried = carrier ? carriedMints(live, carrier) : []
  // One fresh read (deadline already passed) of the kernel-selected carrier's tokens: the pre-settlement drain
  // snapshot may predate its callback when the round minted several live canaries.
  const carrierCallbacks =
    carried.length > 0
      ? await port.drainOobEvents(
          carried.map(m => m.token),
          drain.reread,
        )
      : []
  const hit = carrierCallbacks
    .filter(c => OOB_CONFIRMING_PROTOCOLS.has(c.protocol) && carried.some(m => m.token === c.token))
    .filter(c => !Number.isFinite(sentAt) || c.receivedAtMs >= sentAt)
    .sort((a, b) => a.receivedAtMs - b.receivedAtMs)[0]
  if (!carrier || !hit) {
    // The kernel confirmed on a callback the drain no longer sees: never cite an event the host did not observe.
    return {
      kind: 'rejected',
      reasonCode: OOB_CALLBACK_UNATTRIBUTED,
      hint:
        'The confirming broker callback is no longer observable on the kernel-selected carrier exchange. ' +
        OOB_VERBATIM_URL_HINT,
    }
  }
  const event = factLog.recordOobEvent({
    id: `oob:${hit.token}:${hit.receivedAtMs}`,
    token: hit.token,
    targetOrigin: carrier.origin,
    delivered: true,
    stage: 'immediate',
    receivedAtMs: hit.receivedAtMs,
    ...(Number.isFinite(sentAt)
      ? { injectedAtMs: sentAt, latencyMs: Math.max(0, hit.receivedAtMs - sentAt) }
      : {}),
    custodyBoundary: { tier, probeExchangeId: carrier.exchangeId },
  })
  args.onCounter?.('coding_prove.oob.event_recorded')
  return { kind: 'attested', oobEventIds: [event.id], carrierExchangeId: carrier.exchangeId }
}
