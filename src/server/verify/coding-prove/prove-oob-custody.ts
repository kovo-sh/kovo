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
 *     broker for a bounded window, then settles the round's recorded exchanges through the untouched kernel
 *     `oob_custody` oracle (`assembleOobCustodyFromTrace` + `evaluateOobCustody`: live carrier, inert twin, K4 boundary
 *     tier). Only a CONFIRMED kernel verdict lets the host record the carrier's observed broker callback into the run
 *     fact log (`recordOobEvent`, stamped with the kernel-attested boundary bound to the kernel's probe exchange); its id
 *     is then cited as `oobEventIds` on the `single_hop` receipt, which the kernel re-verifies from the fact log.
 *
 * Nothing is synthesized: callbacks come only from the broker's run-scoped records, and a rejected kernel verdict is
 * relayed verbatim (its reason code), so a silent target / missing twin / blind webhook confirms nothing (0 FP).
 */
import {
  isPrivateOrInternalHost,
  toReadbackJsonUrl,
} from '../../boundary/transport/canary-broker-listeners.ts'
import { isLoopbackLiteral } from '../../core/ports/floor-and-load.ts'
import { receiptRuleFor } from '../../proof-receipt.ts'
import type { HostExchangeFact } from '../../host-fact-log.ts'
import {
  assembleOobCustodyFromTrace,
  hostOobCollectorFromBroker,
  type HostOobBrokerView,
  type OobInertControlEligibility,
  oobProbeReadbackOf,
  type OobReadbackBodies,
} from './support/oob-custody-assembly.ts'
import type { OobAddressClass } from '../../kernel/oracles/oob-custody.ts'
import { dispatchNonAuthzCustody } from '../inline/non-authz-dispatch.ts'
import { OOB_CUSTODY_GRACE_DEFAULT_MS } from '../../run-safety-budgets.ts'
import { assertNever } from '../../run-status.ts'
import {
  evidenceFactLog,
  type ProveEvidenceBinding,
  type ProveOobCallback,
  type ProveOobCarrier,
  type ProveOobCustodyPort,
  type ProveOobMint,
} from './prove-host-ports.ts'
import { ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'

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
/** Broker poll interval while draining (the broker records callbacks in memory; polling is a local read). */
const PROVE_OOB_POLL_INTERVAL_MS = 25
/** Kernel `oob_custody` classes; a route mode outside this set is relayed to the kernel unchanged (it rejects). */
const OOB_CUSTODY_DEFAULT_CLASS = 'ssrf'
/** Callback protocols the kernel can confirm on (DNS-only never confirms). */
const CONFIRMING_PROTOCOLS: ReadonlySet<string> = new Set(['http', 'https'])

/** The live handle is already the whole URL; agents that prefix a made-up host send the canary nowhere. */
const OOB_VERBATIM_URL_HINT =
  'kovo.mint("oobCanary") already returns a complete live http://... callback URL: pass it verbatim as the whole ' +
  'URL value (never prepend http://oob.test/ or any other scheme / hostname / path).'

/**
 * Host reject code when the broker observed >= 1 callback the round could not bind to the kernel's probe carrier: a
 * kernel `oob_no_hit` with host-observed callbacks, or a kernel-confirmed callback the carrier re-drain no longer sees.
 * Outbound reachability was observed, so this must never read as a target refutation (lattice: `integrity`).
 */
export const OOB_CALLBACK_UNATTRIBUTED = 'oob_callback_unattributed'

/** The round's reject code: `oob_no_hit` is a refutation only when the broker drain observed no callback at all. */
export function oobRejectCodeOf(kernelCode: string, observedCallbacks: number): string {
  return kernelCode === 'oob_no_hit' && observedCallbacks >= 1
    ? OOB_CALLBACK_UNATTRIBUTED
    : kernelCode
}

export const OOB_MINT_USAGE =
  "kovo.mint('oobCanary', { carrier?: 'live' | 'json' | 'inert' | 'imds' | 'internal' }) -> handle string. " +
  "live (default) substitutes to the run's broker callback URL (<broker>/r/<token>; a full-read fetch returns a per-token secret); " +
  'json substitutes to the same kind of live callback served as JSON (<broker>/r/<token>.json -> ' +
  '{"kovo_readback":"<secret>"}) for targets that only import JSON; ' +
  "carrier: 'imds' substitutes to a live callback inside the run's internal cloud-metadata credentials URL " +
  '(<imds>/i/<sentinel>/<token>/latest/meta-data/iam/...), so a blind server-side fetch that echoes nothing back ' +
  "still proves the internal boundary; carrier: 'internal' substitutes to a live callback under a fresh internal " +
  'service sentinel (<internal>/s/<sentinel>/<token>, any method / appended path; it serves a secret the probe ' +
  'response may echo) for fetchers that POST / append their own path; inert substitutes to a non-routable twin ' +
  'URL (https://<token>.invalid/, recorded inert at mint, it never calls back) — send it verbatim in ' +
  "the SAME slot / route as the probe, tagged role:'control'. When the target stores the fetched body and only " +
  "returns it on a later read, tag that read role:'afterRead' (after the probe, and after the control for its twin). " +
  OOB_VERBATIM_URL_HINT

/** Operator knob naming the broker's isolated internal metadata base (the `carrier: 'imds'` prerequisite). */
const IMDS_BASE_ENV = 'KOVO_OOB_IMDS_BASE_URL'

/** The run's canary broker surface the bound port needs (`CanaryBroker` satisfies it structurally). */
export interface ProveOobBroker extends HostOobBrokerView {
  issueReadbackToken(
    runId: string,
    label: string,
    origin?: string,
  ): { readonly token: string; readonly httpUrl: string }
  /** Inert control twin recorded `inert` at mint (`CanaryBroker.issueInertToken`), as a `.invalid` URL. */
  issueInertToken(
    runId: string,
    label: string,
    origin?: string,
  ): { readonly token: string; readonly url: string }
  /** Isolated private/internal metadata base, else null (`CanaryBroker.imdsBaseUrl`; side-effect free). */
  imdsBaseUrl(): string | null
  /** A fresh per-probe simulated IMDS sentinel (`CanaryBroker.issueImdsCarrierSentinel`), else null without a base. */
  issueImdsCarrierSentinel(
    runId: string,
    label: string,
    origin?: string,
  ): { readonly metadataBaseUrl: string; readonly credentialsUrl: string } | null
  /** A fresh any-method internal service sentinel (`CanaryBroker.issueInternalSentinel`), else null without a base. */
  issueInternalSentinel(
    runId: string,
    label: string,
    origin?: string,
  ): { readonly sentinelBaseUrl: string } | null
}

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
    throw new ProveSandboxApiMisuseError(
      `kovo.mint("oobCanary", { carrier: 'imds' }): this run's canary broker has no isolated internal metadata ` +
        `base (set ${IMDS_BASE_ENV} to a private/internal listener URL); use carrier: 'json' / readback instead.`,
      OOB_MINT_USAGE,
    )
  }
  const m = broker.issueReadbackToken(runId, 'coding-prove-oob-imds', targetOrigin)
  const subpath = t.credentialsUrl.slice(t.metadataBaseUrl.length)
  return { token: m.token, carrier: 'imds', value: `${t.metadataBaseUrl}/${m.token}${subpath}` }
}

/**
 * A live readback token carried under a fresh internal service sentinel (`<internal>/s/<sentinel>/<token>`): the
 * sentinel's `internal_hit` receipt (any method / appended path) is the kernel's Tier A / Tier B boundary evidence.
 */
function mintInternalCarrier(
  broker: ProveOobBroker,
  runId: string,
  targetOrigin: string | undefined,
): ProveOobMint {
  const t = broker.issueInternalSentinel(runId, 'coding-prove-oob-internal-sentinel', targetOrigin)
  if (t === null) {
    throw new ProveSandboxApiMisuseError(
      `kovo.mint("oobCanary", { carrier: 'internal' }): this run's canary broker has no isolated internal base ` +
        `(set ${IMDS_BASE_ENV} to a private/internal listener URL); use carrier: 'json' / readback instead.`,
      OOB_MINT_USAGE,
    )
  }
  const m = broker.issueReadbackToken(runId, 'coding-prove-oob-internal', targetOrigin)
  return { token: m.token, carrier: 'internal', value: `${t.sentinelBaseUrl}/${m.token}` }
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
  nowMs: () => number = Date.now,
): ProveOobCustodyPort {
  return {
    kind: 'bound',
    get imdsAvailable(): boolean {
      return broker.imdsBaseUrl() !== null
    },
    mintOobCallback: carrier => {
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
        case 'imds':
          return mintImdsCarrier(broker, runId, targetOrigin)
        case 'internal':
          return mintInternalCarrier(broker, runId, targetOrigin)
        default:
          return assertNever(carrier, 'ProveOobCarrier')
      }
    },
    drainOobEvents: (tokens, bound) => drainBrokerCallbacks(broker, runId, tokens, bound),
    collector: sessionExchanges =>
      hostOobCollectorFromBroker(broker, runId, sessionExchanges, nowMs),
  }
}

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
          ? [{ token, protocol: h.protocol, receivedAtMs: h.timestamp }]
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
    const called = new Set(seen.filter(c => CONFIRMING_PROTOCOLS.has(c.protocol)).map(c => c.token))
    if (tokens.every(t => called.has(t))) return seen
    if (bound.signal.aborted || Date.now() >= bound.deadlineMs) return seen
    await new Promise<void>(resolve => {
      const t = setTimeout(done, PROVE_OOB_POLL_INTERVAL_MS)
      function done(): void {
        clearTimeout(t)
        bound.signal.removeEventListener('abort', done)
        resolve()
      }
      bound.signal.addEventListener('abort', done, { once: true })
    })
  }
}

/** The `carrier` option of `kovo.mint('oobCanary', opts?)` (unknown keys / values fail fast as API misuse). */
export function oobMintCarrierOf(mintOpts: Record<string, unknown> | undefined): ProveOobCarrier {
  const extra = Object.keys(mintOpts ?? {}).filter(k => k !== 'carrier')
  const carrier = mintOpts?.['carrier'] ?? 'live'
  if (
    extra.length > 0 ||
    (carrier !== 'live' &&
      carrier !== 'json' &&
      carrier !== 'inert' &&
      carrier !== 'imds' &&
      carrier !== 'internal')
  ) {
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
): ProveOobMint | null {
  switch (port.kind) {
    case 'bound':
      return port.mintOobCallback(carrier)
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

export const NO_OOB_ATTESTATION: ProveOobRoundAttestation = Object.freeze({ kind: 'none' })

/** True iff the kernel's own receipt rule for `vulnClass` is the out-of-band rule (needs cited OOB events). */
export function isOobReceiptClass(vulnClass: string): boolean {
  return receiptRuleFor(vulnClass, { oobEventIds: ['oob'] }).rule === 'oob'
}

const factStartMs = (f: Readonly<HostExchangeFact>): number =>
  f.startedAt ?? f.timestampMs ?? Number.NaN

/** Where an independent inert control goes (single-hop and multi-step create -> trigger rounds alike). */
const INERT_ARM_HINT =
  "Send it bare in its OWN role:'control' exchange on the probe's route + slot; for a create -> trigger flow run " +
  "the control arm's create (inert token) and its trigger before the probe arm's create (live URL) and trigger."

/**
 * `oob_missing_inert_control` diagnostic straight from the assembly's token-free eligibility (the same carrier scan the
 * kernel arms came from); never echoes a minted token or a target response.
 */
function inertMintDiagnostic(
  mints: readonly ProveOobMint[],
  eligibility: OobInertControlEligibility,
): string {
  if (!mints.some(m => m.carrier === 'inert'))
    return `No inert control was minted. Mint one with carrier: "inert". ${INERT_ARM_HINT}`
  switch (eligibility.kind) {
    case 'not_sent':
      return `An inert control was minted but never sent in a recorded request. ${INERT_ARM_HINT}`
    case 'live_minted':
      return (
        `The only other carrier (slot ${eligibility.slot}) was minted live. Mint the control with ` +
        `carrier: "inert" and send it verbatim; a 400/403 reject is valid. ${INERT_ARM_HINT}`
      )
    case 'probe_exchange_only':
      return `The inert control rode the probe exchange itself (slot ${eligibility.slot}). ${INERT_ARM_HINT}`
    case 'no_live_carrier':
      return 'No host-minted live carrier was recorded, so no inert control could be paired with a probe.'
    case 'selected':
      return `An inert control arm was assembled from exchange ${eligibility.exchangeId}.`
    default:
      return assertNever(eligibility, 'OobInertControlEligibility')
  }
}

/** `oob_external_blind_webhook_only`: name the K4 boundary tier this broker can actually mint for the next round. */
function blindWebhookDiagnostic(imdsAvailable: boolean): string {
  return imdsAvailable
    ? 'A callback alone proves no boundary. If the target fetches but never echoes, re-run the probe with ' +
        "kovo.mint('oobCanary', { carrier: 'imds' }) (internal metadata sentinel, Tier B; carrier: 'internal' for " +
        'a fetcher that POSTs or appends its own path); if it echoes the ' +
        "fetched body, keep the live / carrier: 'json' readback and send the echoing read as role:'afterRead'."
    : 'A callback alone proves no boundary, and this broker has no isolated internal metadata base ' +
        `(${IMDS_BASE_ENV}), so carrier: 'imds' is unavailable: prove a readback instead (the target must echo the ` +
        "fetched body; use carrier: 'json' for JSON-only importers, role:'afterRead' for a later read)."
}

/**
 * `oob_internal_address_class_unattested`: the host-verified address class the kernel read (raw facts, never a verdict
 * input). A blind internal sentinel hit proves a boundary only across disjoint bases, so a private / unknown external
 * callback base (a target that can reach the broker's own network) leaves the secret readback as the only route.
 */
function internalAddressClassDiagnostic(addressClass: OobAddressClass | null | undefined): string {
  const fact = (v: boolean | null | undefined): string => (v === undefined ? 'null' : String(v))
  return (
    `externalIsPrivate=${fact(addressClass?.externalIsPrivate)}, ` +
    `internalIsPrivate=${fact(addressClass?.internalIsPrivate)}: a blind internal sentinel hit confirms only when ` +
    'the broker attests a non-private external callback base and a private internal base. Prove a readback ' +
    "instead: have the target echo the carrier: 'internal' response body (directly or on a role:'afterRead' read)."
  )
}

/**
 * `oob_no_hit` (0 broker callbacks): raw host facts about the round, never a verdict input.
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
  imdsAvailable: boolean,
  probe: Readonly<HostExchangeFact> | undefined,
): string {
  const origins = [
    ...new Set(live.flatMap(m => (URL.canParse(m.value) ? [new URL(m.value).origin] : []))),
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
  const unminted = handWrittenInternalUrlFact(live, probe, imdsAvailable)
  const facts = `${probeRejectionFact(live, probe)}${unminted}${baseFact}`
  if (!imdsAvailable)
    return (
      `${facts} This broker has no isolated internal metadata base (${IMDS_BASE_ENV}), so carrier: 'imds' is ` +
      'unavailable: confirm the target fetches at all (e.g. a readback the target echoes) before re-running.'
    )
  const internal = live.find(m => m.carrier === 'imds' || m.carrier === 'internal')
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

/** `http(s)` URL literals a request plane carries (raw and percent-decoded, so a form-encoded URL is seen too). */
const URL_LITERAL_RE = /\bhttps?:\/\/[^\s"'<>`\\]+/gi

/**
 * The loopback / internal fact (`''` unless it applies): the probe's path, query or body carried an `http(s)` URL whose
 * host is loopback / private / internal (`isPrivateOrInternalHost === true`) and whose origin is no live mint's origin
 * (the target's own loopback origin included: a self-fetch is invisible too). The broker observes callbacks only on
 * its minted URLs, so a fetch of a hand-written internal URL is invisible to it: name the host internal sentinel.
 */
function handWrittenInternalUrlFact(
  live: readonly ProveOobMint[],
  probe: Readonly<HostExchangeFact> | undefined,
  imdsAvailable: boolean,
): string {
  if (!probe) return ''
  const minted = new Set(
    live.flatMap(m => (URL.canParse(m.value) ? [new URL(m.value).origin] : [])),
  )
  const planes = [probe.pathAndQuery, probe.rawRequestBody ?? ''].flatMap(v => [
    v,
    decodeURIComponentOr(v),
  ])
  const origins = [
    ...new Set(
      planes
        .flatMap(v => [...v.matchAll(URL_LITERAL_RE)].map(m => m[0]))
        .flatMap(u => {
          if (!URL.canParse(u)) return []
          const url = new URL(u)
          return isPrivateOrInternalHost(url.hostname) === true ? [url.origin] : []
        }),
    ),
  ].filter(o => !minted.has(o))
  if (origins.length === 0) return ''
  const instead = imdsAvailable
    ? "send kovo.mint('oobCanary', { carrier: 'internal' }) (internal service sentinel; carrier: 'imds' for the " +
      'metadata path) in its place, then re-run. '
    : "carrier: 'internal' / 'imds' need an isolated internal base this broker lacks, so prove the internal " +
      "fetch through a readback the target echoes (role:'afterRead') instead. "
  return (
    `probeInternalUrlUnminted=${origins.join(', ')}: the probe carried a loopback / internal URL that is not a ` +
    'host OOB canary; the broker observes callbacks only on its minted relay / sentinel URLs, so a fetch of a ' +
    `hand-written internal URL is never observed: ${instead}`
  )
}

/** `decodeURIComponent(v)`, or `v` itself when `v` holds a malformed percent escape. */
function decodeURIComponentOr(v: string): string {
  try {
    return decodeURIComponent(v)
  } catch (err) {
    if (err instanceof URIError) return v
    throw err
  }
}

/** Every request-plane value of a recorded exchange (path + query, headers, body), lowercased. */
const requestPlanes = (f: Readonly<HostExchangeFact>): string[] =>
  [f.pathAndQuery, ...Object.values(f.requestHeaders), f.rawRequestBody ?? ''].map(v =>
    v.toLowerCase(),
  )

/** Blank every 128-bit hex run of `body` some round request plane itself carried (a relay, never a fetch echo). */
const scrubRelayedHex = (body: string, planes: readonly string[]): string =>
  body.replace(/[0-9a-f]+/gi, run =>
    run.length === 32 && planes.some(p => p.includes(run.toLowerCase())) ? '' : run,
  )

/**
 * 2-step readback bodies in round order: every recorded `role: 'afterRead'` response starting after the probe pairs
 * to the probe (`probeReadback`), even past a later inert control (`probe -> control -> afterRead` is the probe's read);
 * only a read between a preceding inert control and the probe pairs to the control (`controlReadbackBody`). Fail
 * closed: a 128-bit hex value any round request carried is blanked from the readback (a relay proves no fetch).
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

/** Live mints whose token rides a request plane of `fact` (lowercased, as `requestPlanes` lowercases). */
const carriedMints = (
  live: readonly ProveOobMint[],
  fact: Readonly<HostExchangeFact>,
): ProveOobMint[] => live.filter(m => requestPlanes(fact).some(v => v.includes(m.token)))

/** Wait only within the already-running OOB drain window; the broker keeps recording inert-token callbacks. */
async function waitWithinDrain(ms: number, signal: AbortSignal): Promise<void> {
  if (ms <= 0 || signal.aborted) return
  await new Promise<void>(resolve => {
    const timer = setTimeout(done, ms)
    function done(): void {
      clearTimeout(timer)
      signal.removeEventListener('abort', done)
      resolve()
    }
    signal.addEventListener('abort', done, { once: true })
  })
}

/**
 * Attest an OOB-rule round: drain the broker, settle the round's recorded exchanges through the kernel `oob_custody`
 * oracle and, ONLY on a confirmed verdict, record the carrier's first post-send broker callback into the fact log with
 * the kernel-attested boundary. An `oob_custody` round that minted no live canary rejects with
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
  const drainMs = PROVE_OOB_DRAIN_WINDOW.ms
  const drainSignal = AbortSignal.timeout(drainMs)
  const drainDeadlineMs = Date.now() + drainMs
  const callbacks = await port.drainOobEvents(
    (sent.length > 0 ? sent : live).map(m => m.token),
    { deadlineMs: drainDeadlineMs, signal: drainSignal },
  )
  args.onCounter?.(`coding_prove.oob.drain_${callbacks.length > 0 ? 'hit' : 'silent'}`)
  const vulnClass = args.mode ?? OOB_CUSTODY_DEFAULT_CLASS
  const assemble = (readbackBodies?: OobReadbackBodies) => {
    const { request, inertControl } = assembleOobCustodyFromTrace(
      vulnClass,
      facts,
      port.collector(() => facts),
      args.runId,
      readbackBodies,
    )
    if (request.family !== 'oob_custody')
      throw new Error('OOB trace assembly returned a different oracle')
    return { request, inertControl }
  }
  const settle = () => {
    const arms = assemble().request.input
    const { request, inertControl } =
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
    return { input: request.input, inertControl, verdict: dispatchNonAuthzCustody(request) }
  }
  let settled = settle()
  if (settled.verdict.reasonCode === 'oob_control_window_too_short') {
    const { probe, inertControl: ctrl } = settled.input
    if (ctrl && ctrl.startedAtMs >= probe.startedAtMs) {
      const hitAt = Math.min(
        ...probe.oobHits
          .filter(h => CONFIRMING_PROTOCOLS.has(h.protocol) && h.receivedAtMs >= probe.startedAtMs)
          .map(h => h.receivedAtMs),
      )
      const remainingMs = hitAt - probe.startedAtMs - (ctrl.observedUntilMs - ctrl.startedAtMs)
      // Only wait when the control watch can still cover the callback latency before the drain deadline.
      if (Number.isFinite(hitAt) && remainingMs + 5 <= drainDeadlineMs - Date.now()) {
        await waitWithinDrain(remainingMs + 5, drainSignal)
        settled = settle()
      }
    }
  }
  const { verdict } = settled
  if (!verdict.confirmed || verdict.witnessId === null || !verdict.boundaryTier) {
    const reasonCode = oobRejectCodeOf(verdict.reasonCode, callbacks.length)
    args.onCounter?.(`coding_prove.oob.custody_rejected.${reasonCode}`)
    const { probe, inertControl: ctrl } = settled.input
    const diagnostic =
      verdict.reasonCode === 'oob_missing_inert_control'
        ? inertMintDiagnostic(args.mints, settled.inertControl)
        : verdict.reasonCode === 'oob_control_window_too_short' &&
            ctrl &&
            ctrl.startedAtMs >= probe.startedAtMs
          ? `controlWatchMs=${ctrl.observedUntilMs - ctrl.startedAtMs}, ` +
            `probeLatencyMs=${
              Math.min(
                ...probe.oobHits
                  .filter(
                    h =>
                      CONFIRMING_PROTOCOLS.has(h.protocol) && h.receivedAtMs >= probe.startedAtMs,
                  )
                  .map(h => h.receivedAtMs),
              ) - probe.startedAtMs
            }. ` +
            'Send the inert control BEFORE the probe so its watch covers the callback latency.'
          : reasonCode === OOB_CALLBACK_UNATTRIBUTED
            ? 'The broker saw a callback, so outbound reachability is real: tag the request that carried the ' +
              "live canary role:'probe' and re-run."
            : verdict.reasonCode === 'oob_external_blind_webhook_only'
              ? blindWebhookDiagnostic(port.imdsAvailable)
              : verdict.reasonCode === 'oob_internal_address_class_unattested'
                ? internalAddressClassDiagnostic(settled.input.boundary?.addressClass)
                : reasonCode === 'oob_no_hit'
                  ? noHitCallbackBaseDiagnostic(
                      live,
                      port.imdsAvailable,
                      facts.find(f => f.exchangeId === probe.exchangeId),
                    )
                  : ''
    return {
      kind: 'rejected',
      reasonCode,
      hint:
        `Kernel oob_custody rejected the round (${verdict.reasonCode}): ${verdict.reason}. ${diagnostic} ` +
        `Host-observed broker callbacks on this round's live canaries: ${callbacks.length}. ${OOB_MINT_USAGE}`,
    }
  }
  const carrier = facts.find(f => f.exchangeId === verdict.witnessId)
  const sentAt = carrier ? factStartMs(carrier) : Number.NaN
  const carried = carrier ? carriedMints(live, carrier) : []
  // One fresh read (deadline already passed) of the kernel-selected carrier's tokens: the pre-settlement drain
  // snapshot may predate its callback when the round minted several live canaries.
  const carrierCallbacks =
    carried.length > 0
      ? await port.drainOobEvents(
          carried.map(m => m.token),
          { deadlineMs: 0, signal: drainSignal },
        )
      : []
  const hit = carrierCallbacks
    .filter(c => CONFIRMING_PROTOCOLS.has(c.protocol) && carried.some(m => m.token === c.token))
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
    custodyBoundary: { tier: verdict.boundaryTier, probeExchangeId: carrier.exchangeId },
  })
  args.onCounter?.('coding_prove.oob.event_recorded')
  return { kind: 'attested', oobEventIds: [event.id], carrierExchangeId: carrier.exchangeId }
}
