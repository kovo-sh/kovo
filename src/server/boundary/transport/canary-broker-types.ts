/**
 * Canary broker contracts shared by the `canary-broker-*.ts` layers. `canary-broker.ts` re-exports
 * every public interface here, so callers keep importing from the facade.
 */
import type { NamedSecret } from '../../redact.ts'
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
   * Structured run event sink. Optional so embedding harnesses can supply only the canary API; the
   * broker uses it best-effort for transport-level invariants (e.g. persona scope mismatches).
   */
  event?(
    runId: string | null,
    kind: string,
    message: string,
    detail?: Record<string, unknown>,
  ): unknown
  runDetail?(runId: string): {
    run: { id: string; scopeRevision: number }
    assignments: Array<{ id: string; goalRevision: number; sourceOrigins: string[] }>
  }
  addFact?(
    run: never,
    assignment: never,
    input: {
      kind: 'note'
      origin: string
      summary: string
      data?: Record<string, unknown>
      evidenceIds?: string[]
      exchangeIds?: string[]
      sourceOrigins?: string[]
      secrets?: readonly NamedSecret[]
    },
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
}

export interface CanaryHit {
  protocol: 'http' | 'dns'
  token: string
  method: string
  path: string
  query: string
  queryType?: string
  dnsHost?: string
  remoteIp: string
  userAgent: string
  headers: Record<string, string>
  /** Bounded (<=4 KiB), redacted preview of an HTTP POST/webhook callback body. */
  bodyPreview?: string
  bodyBytes?: number
  /** Causal artifact supplied by the verifier when it minted the callback URL. */
  artifact?: string
  /** Secret-bearing body served for this hit (`readback_served` / `internal_hit` / `imds_hit`); absent on legacy hits. */
  receiptKind?: CanaryReceiptKind
  responseBodyMode?: CanaryResponseBodyMode
  /** sha256(responseSecret) attesting the exact per-token secret served (never the raw secret). */
  responseSecretSha256?: string
  /** sha256(imdsCanaryToken) attesting the synthetic IMDS credential token served. */
  imdsCanaryTokenSha256?: string
  receivedAt: string
  timestamp: number
}

export interface MintedCanary {
  id: string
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

/** Listener body served for a token: legacy `kovo-canary-ok`, a per-token secret, or simulated IMDS JSON. */
export type CanaryResponseBodyMode = 'secret_readback' | 'imds_json' | 'default'
/**
 * `internal_hit`: the internal sentinel served its readback secret on the dedicated internal listener. `imds_hit`
 * stays the simulated-IMDS receipt until the OOB custody kernel consumes `internal_hit` for both.
 */
export type CanaryReceiptKind = 'readback_served' | 'internal_hit' | 'imds_hit'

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
 * `internal_hit` receipt attesting sha256(responseSecret), plus a plain hit on the carrier.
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
  hits: CanaryHit[]
  detail: Record<string, unknown> | null
}

export interface MintedSecondOrderCanary {
  id?: string
  marker: string
  runId: string
  assignmentId: string
  injectedOrigin: string
  injectedEndpoint: string
  injectedParam: string
  injectedPersona: string | null
  httpUrl: string
  dnsHost: string
}

export interface ScanSecondOrderInput {
  text: string
  runId?: string | undefined
  assignmentId?: string | undefined
  origin: string
  endpoint: string
  persona?: string | null | undefined
  mediaType?: string | null | undefined
  exchangeId?: string | null | undefined
  storage?: SecondOrderStore | undefined
}

export interface SecondOrderSurface {
  origin: string
  endpoint: string
  persona: string | null
  mediaType: string | null
  exchangeId: string | null
  observedAt: number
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
