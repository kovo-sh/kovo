/**
 * Canary broker contracts shared by the `canary-broker-*.ts` layers. `canary-broker.ts` re-exports
 * every public interface here, so callers keep importing from the facade.
 */
import type { HeaderBag } from '../../core/http/header-read.ts'
import type { CanaryRowId } from '../../core/ids/canary-row-id.ts'
import type { CanaryBroker } from './canary-broker.ts'
import type { OobDnsProvider } from './canary-broker-relay.ts'

// Storage types re-derived from the facade's public signatures (the facade itself names them only
// through `core/ports/storage-boundary-ports.ts`), so no canary layer imports `storage/**` or `store.ts`.
/** The full `Store` (`CanaryBroker.check` storage). */
export type CanaryStore = Parameters<CanaryBroker['check']>[0]
/** The durable `OobRelay`. */
export type CanaryRelay = CanaryBroker['oob']
/** `OobDnsProvider`. */
export type CanaryDnsProvider = OobDnsProvider
/** `OobDnsAnswer`. */
export type CanaryDnsAnswer = NonNullable<Awaited<ReturnType<CanaryDnsProvider['resolve']>>>

/** Required run-event sink used by broker telemetry consumers. */
export type SecondOrderTelemetryPort = Pick<SecondOrderStore, 'event'>

export interface SecondOrderCanaryRecord {
  id: string
  runId: string
  assignmentId: string
  marker: string
  injectedOrigin: string
  injectedEndpoint: string
  injectedParam: string
  injectedPersona: string | null
  surfacedOrigin: string | null
  surfacedEndpoint: string | null
  surfacedPersona: string | null
  surfacedExchangeId: string | null
  status: string
  createdAt: number
  surfacedAt: number | null
}

export interface SecondOrderStore {
  insertSecondOrderCanary(input: {
    runId: string
    assignmentId: string
    marker: string
    injectedOrigin: string
    injectedEndpoint: string
    injectedParam: string
    injectedPersona?: string | null
  }): SecondOrderCanaryRecord
  /**
   * Structured run event sink (required: the broker reports transport-level invariants such as persona scope
   * mismatches and canary stage degradation through it, so an embedding harness can never silently drop them).
   */
  event(
    runId: string | null,
    kind: string,
    message: string,
    detail?: Record<string, unknown>,
  ): unknown
}

/**
 * Host-verified raw address class (loopback / RFC1918 / link-local / ULA / `.internal`) of the external callback base
 * and the internal-route base; `null` when that base does not exist. Blind internal-boundary confirmation needs
 * `externalIsPrivate === false && internalIsPrivate === true`.
 */
export interface CanaryAddressClass {
  externalIsPrivate: boolean | null
  internalIsPrivate: boolean | null
}

/**
 * Topology that bound the broker's internal sentinel listener. `operator_configured`: explicit `imds` options /
 * `KOVO_OOB_IMDS_*` without a relay; `dedicated_private`: no public base, beside a private external bind host;
 * `auto_private_sibling`: co-bound beside a configured public base; `relay_internal_socket`: bound beside the attested
 * AF_UNIX relay. The two co-bound sources front a public base the host cannot prove disjoint from the internal network
 * (a co-hosted `198.18/15` relay), so they report `externalIsPrivate: null` (redirect + imds tiers only, never a blind
 * `internal` hit) and bind only on a verified private/loopback, non-wildcard OS address.
 */
export type CanaryInternalSentinelSource =
  | 'operator_configured'
  | 'dedicated_private'
  | 'auto_private_sibling'
  | 'relay_internal_socket'

/**
 * Why no internal sentinel is attested: none bound, the OS bound a wildcard (`0.0.0.0` / `::`) or a non-private
 * address, or the minted internal base is not private.
 */
export type InternalSentinelUnavailableReason =
  | 'not_bound'
  | 'wildcard_bind'
  | 'non_private_bind'
  | 'internal_base_not_private'

/**
 * The broker's socket-verified internal sentinel. `bound`: the internal listener's OS `server.address().address`
 * (never a configured or advertised name) is a non-wildcard loopback / private address and its minted base is private;
 * `tls` iff the private internal TLS listener is up (`internal_https`). `unavailable`: no Tier-B carrier can be minted
 * honestly (escalation and capability manifests treat it as absent).
 */
export type InternalSentinelPort =
  | {
      readonly kind: 'bound'
      readonly address: string
      readonly addressClass: 'loopback' | 'private'
      readonly tls: boolean
      readonly source: CanaryInternalSentinelSource
    }
  | { readonly kind: 'unavailable'; readonly reason: InternalSentinelUnavailableReason }

export interface CanaryListenerInfo extends CanaryAddressClass {
  running: boolean
  host: string | null
  port: number | null
  localBaseUrl: string | null
  publicBaseUrl: string | null
  effectiveBaseUrl: string | null
  dnsDomain: string
  dnsRunning: boolean
  dnsHost: string | null
  dnsPort: number | null
  /** Dedicated internal listener (own port; never the public/external callback listener). */
  imdsRunning?: boolean
  imdsPort?: number | null
  /** Validated private/internal base of the internal routes, or `null` when no isolated route exists. */
  imdsBaseUrl?: string | null
  /** HTTP(S) requests dispatched to the dedicated internal listeners over this broker's lifetime. */
  readonly internalHttpRequests: number
  /** The socket-verified internal sentinel (`CanaryBroker.internalSentinelPort`). */
  internalSentinel: InternalSentinelPort
}

export interface CanaryHit {
  /** Listener transport: plain / TLS HTTP callback, DNS query, or a raw internal TCP sentinel connection. */
  protocol: 'http' | 'https' | 'dns' | 'tcp'
  token: string
  method: string
  path: string
  query: string
  queryType?: string
  dnsHost?: string
  remoteIp: string
  userAgent: string
  headers: NonNullable<HeaderBag>
  /** Redacted preview of the decoded HTTP callback body (`CANARY_CALLBACK_CAPTURE_BUDGETS.maxBodyPreviewChars`). */
  bodyPreview?: string
  /** Total body bytes received on the wire (including bytes past the retained window). */
  bodyBytes?: number
  /** HTTP callback capture bounds: wire retention, decode outcome and every clipped display field. */
  capture?: CanaryCallbackCapture
  /**
   * Same-run served secrets found in the PRE-redaction callback (HTTP planes or DNS query name), attested by
   * sha256 only (joins the serving receipt's `responseSecretSha256` / `imdsCanaryTokenSha256`); never the raw secret.
   */
  servedSecretEchoes?: readonly CanaryServedSecretEcho[]
  /**
   * Lab peer verdict: the attested `{ runId, containerId, connId }` (the egress preamble's HMAC, or the DNS sinkhole's own
   * container attestation) or why it is unattested.
   */
  peerAttestation?: CanaryPeerAttestation
  /**
   * Registered Plane-1 run secrets (`WatchedRunSecret`) found in the PRE-redaction request, by kind + sha256 + plane
   * only; every stored field stays redacted of every registered value.
   */
  watchedSecretEchoes?: readonly CanaryWatchedSecretEcho[]
  /**
   * C94 M5: host-registered 192-bit `blind_exec` products (`registerEvaluatedProduct`) found digit-bounded in the
   * PRE-redaction callback (HTTP planes or the DNS query name), by plane + sha256 only; absent: none carried.
   */
  evaluatedProducts?: readonly CanaryEvaluatedProduct[]
  /** Causal artifact supplied by the verifier when it minted the callback URL. */
  artifact?: string
  /** Secret-bearing body served for this hit (`readback_served` / `internal_hit` / `imds_hit`); absent on legacy hits. */
  receiptKind?: CanaryReceiptKind
  responseBodyMode?: CanaryResponseBodyMode
  /** sha256(responseSecret) attesting the exact per-token secret served (never the raw secret). */
  responseSecretSha256?: string
  /** sha256(imdsCanaryToken) attesting the synthetic IMDS credential token served. */
  imdsCanaryTokenSha256?: string
  /** `redirect_served`: sha256(host-held internal sentinel token) the 3xx `Location` named (never the sentinel). */
  redirectSentinelTokenSha256?: string
  receivedAt: string
  timestamp: number
}

/**
 * A stored hit whose row does not hold every recorded field (an older writer's row, or a malformed one): display
 * fields only. No receipt, digest, echo or peer verdict is claimed, and `capture` says so instead of staying absent,
 * so no reader can take the unknown capture bounds for "nothing was cut".
 */
export type LegacyCanaryHit = Omit<CanaryHit, 'capture' | CanaryCustodyField> & {
  readonly [K in CanaryCustodyField]?: never
} & { readonly capture: 'legacy_lossy' }

/** Hit fields that claim custody (a receipt, digest, echo or peer verdict): never read from a legacy row. */
type CanaryCustodyField =
  | 'servedSecretEchoes'
  | 'watchedSecretEchoes'
  | 'evaluatedProducts'
  | 'peerAttestation'
  | 'receiptKind'
  | 'responseBodyMode'
  | 'responseSecretSha256'
  | 'imdsCanaryTokenSha256'
  | 'redirectSentinelTokenSha256'

/** One persisted hit read back: every recorded field intact (`exact`), or display fields only (`legacy_lossy`). */
export type StoredCanaryHitRead =
  | { readonly kind: 'exact'; readonly hit: CanaryHit }
  | { readonly kind: 'legacy_lossy'; readonly hit: LegacyCanaryHit }

/** Plane of a callback a host-held value was found in: an HTTP request plane or the DNS query name. */
export type CanaryCallbackPlane = 'path' | 'query' | 'header' | 'body' | 'dns_qname'

/** One evaluated-product witness: where the product arrived and sha256 of its canonical decimal bytes. */
export interface CanaryEvaluatedProduct {
  plane: CanaryCallbackPlane
  productSha256: string
}

/** One served-secret echo: the owning token, where it was echoed, and sha256 of the secret that token served. */
export interface CanaryServedSecretEcho {
  token: string
  plane: CanaryCallbackPlane
  servedSecretSha256: string
}

/** Plane-1 run secret kinds the callback capture watches for (beyond the broker's own served secrets). */
export type WatchedRunSecretKind =
  | 'fs_sentinel'
  | 'oidc_code'
  | 'principal_b_canary'
  | 'ephemeral_credential'

/** One host-held Plane-1 run secret registered for pre-redaction callback matching (raw value never stored). */
export interface WatchedRunSecret {
  secretKind: WatchedRunSecretKind
  value: string
}

/** A watched run secret echoed by a callback: its kind, sha256 and request plane (never the raw value). */
export interface CanaryWatchedSecretEcho {
  secretKind: WatchedRunSecretKind
  secretSha256: string
  plane: CanaryCallbackPlane
}

/** Lab peer attribution: bound into the relayed callback stream by the egress sink, or attested by the DNS sinkhole. */
export interface LabEgressPeerAttribution {
  /** The id the peer's lab was booted under (`LabRunId`); a scan that adopted the lab has another (`labRunIdOfScan`). */
  runId: string
  containerId: string
  connId: string
}

/**
 * Verdict on the host-HMAC'd egress preamble header. `missing`: no preamble (any non-lab-egress callback);
 * `forged`: present but malformed / MAC-invalid / duplicated; `foreign_run`: valid MAC naming a peer of a lab that does
 * not back the token's run.
 */
export type CanaryPeerAttestation =
  | ({ kind: 'attested' } & LabEgressPeerAttribution)
  | { kind: 'unattested'; reason: 'missing' | 'forged' | 'foreign_run' }

/**
 * Callback body decode outcome over the `Content-Encoding` layers (outermost listed last, decoded first). A
 * `ceiling_exceeded` layer (decompression bomb) or `failed` / `unsupported` decode yields no preview and no decoded
 * echo scan (fail closed: the raw wire bytes are still scanned, never stored).
 */
export type CanaryCallbackDecode =
  | { kind: 'identity' }
  | { kind: 'decoded'; encodings: readonly string[]; decodedBytes: number }
  | { kind: 'ceiling_exceeded'; encodings: readonly string[]; ceilingBytes: number }
  | { kind: 'failed'; encodings: readonly string[]; code: string }
  | { kind: 'unsupported'; encodings: readonly string[] }

/** Display field clipped to its registered window on the stored hit. */
export type CanaryCallbackClippedField = CanaryCallbackPlane | 'user_agent'

export interface CanaryCallbackCapture {
  wireBytes: number
  retainedWireBytes: number
  wireTruncated: boolean
  decode: CanaryCallbackDecode
  clippedFields: readonly CanaryCallbackClippedField[]
}

export interface MintedCanary {
  id: CanaryRowId
  token: string
  runId: string
  label: string
  origin: string | null
  httpUrl: string
  url: string
  dnsHost: string
  listenerActive: boolean
  dnsListenerActive: boolean
  synthetic: boolean
  /** Per-token 128-bit hex secret the listener returns ONLY when the target fetches `httpUrl`. */
  responseSecret?: string
  responseBodyMode?: CanaryResponseBodyMode
  /** Per-run synthetic IMDS credential `Token` canary (air-gapped responder; never a real credential). */
  imdsCanaryToken?: string
}

/**
 * Listener body served for a token: legacy `kovo-canary-ok`, a per-token secret (the default document, or a declared
 * reply that carries it), simulated IMDS JSON, or a script-declared Stage-1 reply (`declared_reply`: no secret is
 * served, so its receipt attests no digest).
 */
export type CanaryResponseBodyMode = 'secret_readback' | 'imds_json' | 'declared_reply' | 'default'
declare const readbackSecretHandle: unique symbol
/**
 * The opaque stand-in for a readback token's own secret inside its declared reply. The broker alone fills it, with the
 * secret of the token it is serving, so a handle never names another token's secret and never leaves as plaintext.
 */
export type ReadbackSecretHandle = string & { readonly [readbackSecretHandle]: true }
/** Types a freshly minted `READBACK_SECRET_SHAPE` handle as the stand-in for its token's secret. */
export const readbackSecretHandleOf = (handle: string): ReadbackSecretHandle =>
  handle as ReadbackSecretHandle

/** A declared reply's parts: exact bytes, content type and optional content disposition, fixed at mint. */
interface DeclaredReplyParts {
  readonly bodyBytes: Uint8Array
  readonly contentType: string
  /** The reply's `content-disposition`, served verbatim; absent: the script declared none. */
  readonly contentDisposition?: string
}
/**
 * The body a live readback token serves: its default per-token secret document, or a host-validated reply declared with
 * `kovo.mint('oobCanary', { reply })`. `declared_plain` is served byte for byte and attests no secret;
 * `declared_with_secret` holds `secretHandle` in its body, which the broker swaps for the token's secret as it serves it.
 */
export type ReadbackReplyBody =
  | { readonly kind: 'secret' }
  | ({ readonly kind: 'declared_plain' } & DeclaredReplyParts)
  | ({
      readonly kind: 'declared_with_secret'
      readonly secretHandle: ReadbackSecretHandle
    } & DeclaredReplyParts)
/**
 * `internal_hit`: the internal sentinel served its readback secret on the dedicated internal listener. `imds_hit`
 * stays the simulated-IMDS receipt until the OOB custody kernel consumes `internal_hit` for both. `redirect_served`:
 * the external listener answered a redirect carrier's callback with a 3xx into its host-held internal sentinel.
 */
export type CanaryReceiptKind = 'readback_served' | 'internal_hit' | 'imds_hit' | 'redirect_served'

/**
 * `carrier: 'redirect'` mint: a live token whose external callback the listener answers with a 3xx into a per-mint
 * host-held internal sentinel. Only the external callback URL leaves the broker; the sentinel never does.
 */
export interface CanaryRedirectCarrier {
  readonly token: string
  readonly httpUrl: string
}

/** Air-gapped simulated IMDS target: fetch `credentialsUrl` and read back `imdsCanaryToken` as `Token`. */
export interface CanaryImdsTarget extends MintedCanary {
  responseBodyMode: 'imds_json'
  imdsCanaryToken: string
  roleName: string
  /** IMDS root (`<listener>/i/<token>`) — v1 GET and v2 `PUT /latest/api/token` both work below it. */
  metadataBaseUrl: string
  credentialsUrl: string
}

/**
 * Internal sentinel minted on the dedicated internal listener: ANY method on `<sentinelBaseUrl>/<carrier>[/*]` (or
 * `Host: <token>.<carrier>.localhost`) with a same-run `carrier` token returns `responseSecret` and records an
 * `internal_hit` receipt attesting sha256(responseSecret), plus a plain hit on the carrier. The internal HTTPS listener
 * serves the same routes over TLS (`https` receipts); an internal TCP sentinel (`tcp://<host>:<port>/<token>/<carrier>`)
 * owns a private port whose server-first banner is `responseSecret` (`readback_served` receipt on connect, the
 * `internal_hit` receipt only once the connection's own bytes name its bound `carrier`).
 */
export interface CanaryInternalSentinel extends MintedCanary, CanaryAddressClass {
  responseSecret: string
  responseBodyMode: 'secret_readback'
  /** `<internal base>/s/<token>`. */
  sentinelBaseUrl: string
}

export interface CanaryCheckResult {
  found: boolean
  hit: boolean
  triggered: boolean
  hits: StoredCanaryHitRead['hit'][]
  detail: Record<string, unknown> | null
}

/** One callback the broker saw: the hit, its marker's latest hits, and the row of that marker. */
export interface OobSighting {
  readonly hit: CanaryHit
  readonly hitCount: number
  readonly hits: readonly CanaryHit[]
  /** `null`: this broker holds no such marker. */
  readonly minted: { readonly rowId: CanaryRowId; readonly runId: string } | null
}

export interface CanaryListenerOptions {
  host?: string
  /** Host minted into callback URLs when `host` is a wildcard bind (e.g. `host.docker.internal`). */
  advertiseHost?: string
  port?: number
  publicBaseUrl?: string
  dnsDomain?: string
  enableDns?: boolean
  dnsHost?: string
  dnsPort?: number
  dnsSinkIp?: string
  /** Optional authoritative DNS hook; consulted before the built-in token answers. */
  dnsProvider?: OobDnsProvider
  /** Internal metadata base URL (`KOVO_OOB_IMDS_BASE_URL`); honored only for private/internal hosts. */
  imdsBaseUrl?: string
  /**
   * Bind the separate internal metadata listener alongside the callback listener (env fallback:
   * `KOVO_OOB_IMDS_HOST` / `KOVO_OOB_IMDS_PORT` / `KOVO_OOB_IMDS_ADVERTISE_HOST`).
   */
  imds?: CanaryImdsListenerOptions
  /**
   * Host AF_UNIX path a warm-farm relay container dials (bind-mounted socket): the broker serves callbacks there as the
   * attested relay source class, the only transport the durable OOB ingest gate admits without an IP allowlist entry.
   */
  relaySocketPath?: string
}

/** Bind options for the separate internal metadata listener. */
export interface CanaryImdsListenerOptions {
  host?: string
  port?: number
  advertiseHost?: string
}

export interface CanaryDnsListenerOptions {
  dnsHost?: string | undefined
  dnsPort?: number | undefined
  dnsDomain?: string | undefined
  dnsSinkIp?: string | undefined
  dnsProvider?: OobDnsProvider | undefined
}
