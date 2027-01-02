/**
 * HostFactLog — Dual-Plane Immutable Host Custody Log (Option 2, Move 1).
 *
 * Plane 1 (Host Kernel Truth): every brokered HTTP/HTTP2/race exchange, OOB callback, browser
 * trace, and async poll is stored once as a frozen `HostExchangeFact` carrying pre-redaction
 * payloads, monotonic host `seq`, and host-resolved actor/tenant/auth/SameSite metadata.
 * Plane 2 (Worker Egress View): worker views (`buildWorkerView`) are derived lazily through
 * `EgressSanitizer` without ever mutating the host fact plane.
 */
import * as Ports from './core/ports/kernel-host-ports.ts'
import { freezeHostArmIdentity, type HostArmIdentity } from './core/ports/arm-identity-port.ts'
import type { WireCredentialProvenance } from './core/ports/kernel-host-ports.ts'
import type { SessionCustody, WireFraming } from './core/ports/session-custody-port.ts'
import {
  HOST_CUSTODY_SEAL_KEYS,
  UNBOUND_SESSION_CUSTODY,
  projectScopedEntry,
  rebuiltCustodyFields,
  sealCustodyFields,
  sealSessionCustody,
  type HostEntrySigner,
  type ScopeEdits,
} from './host-fact-custody-seal.ts'
import { mintExchangeId, parseExchangeId } from './core/ids/custody-ids.ts'
import type { ExchangeId } from '../shared/brands.ts'
import type { ArmProvenance } from './evidence-provenance.ts'
import {
  resolvePersonaIdentity,
  type AmbientAuth,
  type ImpactStep,
  type RoleName,
} from './oracle-invariants.ts'
export type { ArmProvenance, HostStatePlaneBinding, WireCredentialProvenance }
import type { HostStatePlaneBinding } from './core/ids/state-plane.ts'
import {
  sha256Hex,
  signHostRecord,
  verifyHostRecordSignature,
} from './kernel/invariants/crypto-forgery.ts'
import type {
  HostTranscriptEntry as SignedEntry,
  HydratableEntry,
} from './kernel/ir/transcript-entry.ts'
import { creditReading, parseWireJsonText } from './core/json/wire-json.ts'
import type {
  HostAsyncPollRecord,
  HostBrowserTrace,
  HostCryptoAttestation,
  HostOobEvent,
  HostSignedTranscript,
} from './composite-receipt.ts'
import type { HostMintedWebhookKey } from './core/receipts/receipt-records.ts'
import type {
  HostMintedExpressionChallenge,
  HostMintedRedirectCanary,
  HostMintedTimingChallenge,
  HostStampedBooleanPair,
  ReceiptBrowserTrace,
  ReceiptOobEvent,
  ReceiptTranscript,
  ReceiptTranscriptEntry,
  ScriptProofExchange,
} from './proof-receipt.ts'
import { stampOperation, type OperationStamp } from './protocol/operation-stamp.ts'
import { decodeProtocolRequest } from './protocol/operation-ir.ts'
import type { ObservedAuthCustodyFacts } from './core/http/auth-custody-facts.ts'
import { CREDENTIAL_HEADERS, isNonCredentialShapingHeader } from './core/http/credential-headers.ts'
import { hasMediaType } from './core/http/header-read.ts'
import { RESERVED_PROTO_KEYS } from './core/js/proto-keys.ts'
import {
  foldSetCookieEntry,
  setCookieAttributes,
  setCookieDomain,
  setCookieEntries,
  setCookieExpiresAt,
  setCookiePrefixAdmits,
  type SetCookieIssue,
} from './core/http/html-wire-codec.ts'
import { BROKER_CUT_MARK_HEADER, carriesBrokerCutMark } from './core/http/stream-horizon.ts'
import {
  decodeRawWireJson,
  frameResponseWireBody,
} from './kernel/evidence-view/wire-completeness.ts'

/** CO-S1: the signed entry also carries the broker's `Set-Cookie` cut flag, so the HMAC covers it. */
type HostTranscriptEntry = SignedEntry<ReceiptTranscriptEntry, HostCryptoAttestation> & {
  responseSetCookieHeaderTruncated?: true
} & Pick<HydratableEntry, 'jarLineage' | 'wireFraming' | 'runSentOrder' | 'runDoneOrder'>

const BEARER_RE = /^bearer\s+/i

type UndefKeys<T> = { [K in keyof T]-?: undefined extends T[K] ? K : never }[keyof T]
type Compacted<T> = Omit<T, UndefKeys<T>> & { [K in UndefKeys<T>]?: Exclude<T[K], undefined> } // omitUndefined(T)
type Loose<T> = { [K in keyof T]?: T[K] | undefined } // optional keys that may still hold `undefined`
function omitUndefined<T extends object>(obj: T): Compacted<T> {
  return Object.fromEntries(
    Object.entries(obj).filter(([k, v]) => v !== undefined && !RESERVED_PROTO_KEYS.has(k)),
  ) as Compacted<T>
}

function pickKeys<T extends object, K extends keyof T>(
  src: T | null | undefined,
  keys: readonly K[],
): Partial<Pick<T, K>> {
  if (!src) return {}
  const picked = keys.filter(
    k => Object.hasOwn(src, k) && src[k] !== undefined && !RESERVED_PROTO_KEYS.has(String(k)),
  )
  return Object.fromEntries(picked.map(k => [k, src[k]])) as Partial<Pick<T, K>>
}

const freezeCompact = <T extends object>(obj: T) => Object.freeze(omitUndefined(obj))
const freezeShallow = <T extends object>(v: T | null | undefined): Readonly<T> | undefined =>
  v ? Object.freeze({ ...v }) : undefined
const freezeStringList = (values: readonly string[] | undefined): readonly string[] | undefined =>
  values ? Object.freeze([...values]) : undefined
const freezeArr = <T>(values: readonly T[] | undefined): T[] =>
  Object.freeze([...(values ?? [])]) as T[]
// ------------------------------------------------------------------------------------------------
// Arm-identity W1 R3 (systemic-7f3a7c1298 / c60-cd586bcd7f): request header plane + rebuilt arm identity sealing.
// An unrecorded request header plane is `null` (never an observed `{}`); a rebuilt identity is admitted only from a
// source entry whose host signature VERIFIES under the rebuild's own key (a keyless rebuild never admits one).
// ------------------------------------------------------------------------------------------------

type RequestHeaderPlane = Readonly<Record<string, string>>

/** A fact (or fact view) whose request header plane was recorded. */
export type WithRecordedRequestPlane<
  T extends { readonly requestHeaders: RequestHeaderPlane | null },
> = T & { readonly requestHeaders: RequestHeaderPlane }

/** Whether `f`'s request header plane was recorded: an unrecorded one is `null`, never read as an empty `{}`. */
export const hasRecordedRequestPlane = <
  T extends { readonly requestHeaders: RequestHeaderPlane | null },
>(
  f: T,
): f is WithRecordedRequestPlane<T> => f.requestHeaders !== null

/**
 * A recorded request header plane, frozen, or `null` when it is unrecorded: an omitted (`null` / `undefined`) or
 * non-map plane, or any entry whose value is not one string (a list, a number), leaves the WHOLE plane unrecorded.
 */
export function freezeRequestHeaderPlane(headers: unknown): RequestHeaderPlane | null {
  if (headers === null || headers === undefined || typeof headers !== 'object') return null
  if (Array.isArray(headers)) return null
  const entries: [string, string][] = []
  for (const [k, v] of Object.entries(headers)) {
    if (typeof v !== 'string') return null
    if (!RESERVED_PROTO_KEYS.has(k)) entries.push([k, v])
  }
  return Object.freeze(Object.fromEntries(entries))
}

/**
 * The response header plane keeps its observed-empty seal for an omitted plane (systemic-26b15aeae5 scoped the
 * unrecorded seal to the request plane: body framing and credit of json-only rebuilt fixtures are unchanged).
 */
export function freezeResponseHeaderPlane(
  headers: Readonly<Record<string, string>> | null | undefined,
): RequestHeaderPlane {
  const entries: [string, string][] = []
  if (headers && typeof headers === 'object') {
    for (const [k, v] of Object.entries(headers)) {
      if (typeof v === 'string' && !RESERVED_PROTO_KEYS.has(k)) entries.push([k, v])
    }
  }
  return Object.freeze(Object.fromEntries(entries))
}

/**
 * COUNCIL-ARM-IDENTITY W1 (systemic-800c810898): a recorded arm identity re-decoded by the port's fail-closed codec into
 * a fresh deep-frozen copy (the fact never aliases the caller's object; a malformed record seals `unattested`).
 */
export const sealArmIdentity = (
  identity: Readonly<HostArmIdentity> | undefined,
): Readonly<HostArmIdentity> | undefined =>
  identity === undefined ? undefined : freezeHostArmIdentity(identity)

/** Whether two sealed identities are the same record (both absent, or the same codec-canonical value). */
export const sameSealedArmIdentity = (
  a: Readonly<HostArmIdentity> | undefined,
  b: Readonly<HostArmIdentity> | undefined,
): boolean => JSON.stringify(a ?? null) === JSON.stringify(b ?? null)

const cloneList = (values: readonly string[] | undefined): string[] | undefined =>
  values ? [...values] : undefined
const cloneValues = <T extends object>(items: Iterable<T>): T[] => [...items].map(v => ({ ...v }))
const resolveEntrySessionId = (
  sessionId: string | null | undefined,
  wire?: WireCredentialProvenance,
): string | null | undefined => (sessionId !== undefined ? sessionId : wire?.session || undefined)
const stringifyJsonOrRaw = (value: unknown): string | null =>
  value === undefined ? null : typeof value === 'string' ? value : JSON.stringify(value)
const seqOrIndex = (seq: number | undefined, index: number): number =>
  typeof seq === 'number' && Number.isFinite(seq) ? seq : index + 1

function dedupNonEmpty(values: Iterable<string | null | undefined>): string[] {
  const out: string[] = []
  const seen = new Set<string>()
  for (const v of values) {
    if (v && !seen.has(v)) {
      seen.add(v)
      out.push(v)
    }
  }
  return out
}

function addTrimmedTokens(
  target: Set<string>,
  values: readonly string[] | undefined,
  opts?: { lower?: boolean; exclude?: (token: string) => boolean },
): void {
  if (!values) return
  for (const raw of values) {
    if (typeof raw !== 'string') continue
    const token = opts?.lower ? raw.trim().toLowerCase() : raw.trim()
    if (token && !opts?.exclude?.(token)) target.add(token)
  }
}

/**
 * R2-C-9 / R3-C-3: Redacted placeholder pattern (vault-scrubbed `[redacted:cap:...]` OR bare
 * `[redacted]` / `[redacted:...`) that MUST NEVER appear in an injection/markup kernel request plane.
 */
export const VAULT_SCRUBBED_TOKEN_RE = /\[redacted(?::[^\]]*)?\]|\[redacted\b/i

export function hasVaultScrubbedToken(value: string | null | undefined): boolean {
  return typeof value === 'string' && value.length > 0 && VAULT_SCRUBBED_TOKEN_RE.test(value)
}

export function hasVaultScrubbedRequestPlane(input: {
  pathAndQuery?: string | null
  requestHeaders?: Readonly<Record<string, string>> | null
  rawRequestBody?: string | null
  carrierText?: string | null
}): boolean {
  if (
    hasVaultScrubbedToken(input.pathAndQuery) ||
    hasVaultScrubbedToken(input.rawRequestBody) ||
    hasVaultScrubbedToken(input.carrierText)
  ) {
    return true
  }
  if (input.requestHeaders && typeof input.requestHeaders === 'object') {
    for (const [k, v] of Object.entries(input.requestHeaders)) {
      if (hasVaultScrubbedToken(k)) return true
      if (Array.isArray(v) ? v.some(hasVaultScrubbedToken) : hasVaultScrubbedToken(v)) return true
    }
  }
  return false
}

export function assertCleanKernelRequestPlane(
  input: {
    exchangeId?: string
    pathAndQuery?: string | null
    requestHeaders?: Readonly<Record<string, string>> | null
    rawRequestBody?: string | null
    carrierText?: string | null
  },
  context = 'HostFactLog',
): void {
  if (hasVaultScrubbedRequestPlane(input)) {
    const idTag = input.exchangeId ? ` for exchange "${input.exchangeId}"` : ''
    throw new Error(
      `${context}: kernel request plane${idTag} contains a vault-scrubbed/redacted placeholder ([redacted...]); ` +
        'kernel truth must remain pre-redaction.',
    )
  }
}

/** H-13: Host-only wire credential placement provenance. */
export interface HostCredentialPlacement {
  readonly personaAuthKind?: 'cookie' | 'bearer' | 'header' | 'none' | null
  readonly capabilityTargets?: readonly ('cookie' | 'bearer' | 'header' | 'query' | 'body')[]
  readonly jarCookieNames?: readonly string[]
  readonly vaultCookieNames?: readonly string[]
  readonly headerNames?: readonly string[]
  readonly wireAuthHeaders?: readonly string[]
  readonly authenticatingCookieName?: string | null
  readonly mixed?: boolean
  readonly authSources?: readonly string[]
  readonly capabilityAuthInjected?: boolean
  readonly basePersonaDropped?: boolean
}

export interface HostOobCallbackFact {
  readonly id: string
  readonly callbackId?: string
  readonly canaryId?: string
  readonly token?: string
  readonly targetOrigin?: string | null
  readonly delivered: boolean
  readonly stage?: 'immediate' | 'late'
  readonly receivedAtMs: number
  readonly injectedAtMs?: number
  readonly latencyMs?: number
  readonly emittedCapabilities?: readonly string[]
  readonly observedValueDigests?: readonly string[]
  readonly correlationIds?: readonly string[]
  readonly hostSignature?: string
  readonly callbackSignature?: string
}

interface HostExchangeCommonFields {
  op?: string
  binaryUploadCanariesCarried?: ReceiptTranscriptEntry['binaryUploadCanariesCarried']
  actorRoleLabel?: string | null
  credentialPlacement?: HostCredentialPlacement
  raceBatchId?: string | null
  hostRedirectCanary?: HostMintedRedirectCanary
  hostWebhookKey?: HostMintedWebhookKey
  startedAt?: number
  endedAt?: number
  timestampMs?: number
  /** The exchange's run-wide host order, read off the run's dispatch ledger as its response landed; absent = unstamped. */
  runSentOrder?: number
  runDoneOrder?: number
  /** The broker's own socket address for the hop, as the target saw its peer; absent = not observed. */
  egressIp?: string
  arm?: ImpactStep['arm']
  armProvenance?: ArmProvenance
  sessionRole?: string | null
  evidenceRole?: string
  sessionId?: string | null
  consumedCapabilityId?: string | null
  consumedCapabilities?: readonly string[]
  emittedCapabilities?: readonly string[]
  observedResponseDigests?: readonly string[]
  injectedRequestDigests?: readonly string[]
  cryptoAttestations?: readonly HostCryptoAttestation[]
  entityId?: string
  correlationIds?: readonly string[]
  cleanSession?: boolean
  replayAttempt?: 'mode_a' | 'ablation_control' | 'primary'
  hostSignature?: string
  carrierText?: string
  secretMatches?: readonly string[]
  artifact?: Loose<NonNullable<ScriptProofExchange['artifact']>> | null
  /** C104a W0-A2 (E1): broker wire-auth custody (run-scoped HMAC atoms, never values); absent when unprojected. */
  wireAuthCustody?: Readonly<Ports.HostWireAuthCustody>
  /** ABN R6: the broker CSRF binder's pre-redaction wire binding (names only); absent when it bound nothing. */
  csrfWireBinding?: Readonly<Ports.WireCsrfBinding>
  /** COUNCIL-ARM-IDENTITY W1 (E1): the broker's egress arm identity (codec-sealed at mint); absent = unprojected. */
  armIdentity?: Readonly<HostArmIdentity>
  /** DJ-RCP S0: the hop's session-jar lineage, sealed by `Ports.freezeJarLineage` on record; absent = none stamped. */
  jarLineage?: Readonly<Ports.JarLineage>
  /** L9-05 K1: the host-derived session custody; credit it only through `HostFactLog.sessionCustodyOf`. */
  sessionCustody?: Readonly<SessionCustody>
  /** L9-05 K1: the pre-redaction framing lines of the hop (name + run-scoped HMAC); absent = not recorded. */
  wireFraming?: Readonly<WireFraming>
  /** DJ-RCP S0 (CE-21): the broker cut a raw response `Set-Cookie` line; only `true` is recorded. */
  responseSetCookieHeaderTruncated?: true
}

export interface HostExchangeFact extends Readonly<HostExchangeCommonFields> {
  readonly seq: number
  readonly exchangeId: string
  readonly method: string
  readonly url: string
  readonly origin: string
  readonly pathAndQuery: string
  readonly status: number | null
  /**
   * systemic-7f3a7c1298: the recorded request header plane; `null` = unrecorded (an omitted plane, or a value that was not
   * one string), never an observed empty `{}` plane.
   */
  readonly requestHeaders: Readonly<Record<string, string>> | null
  readonly rawRequestBody: string | null
  readonly responseHeaders: Readonly<Record<string, string>>
  readonly rawResponseBody: string | null
  readonly actor: string | null
  readonly actorRole: RoleName | null
  readonly actorPrivilege?: RoleName | null
  readonly actorTenant: string | null
  readonly ambientAuth: AmbientAuth
  readonly sameSite: string | null
  /** H-14: Broker-observed wire credential provenance (header/cookie names & auth sources, never secret values). */
  readonly wireCredentialProvenance?: Readonly<WireCredentialProvenance>
  readonly setCookieSameSiteByName?: Readonly<Record<string, string | null>>
  readonly requestPlaneVaultScrubbed?: boolean
  readonly hostExpressionChallenge?: HostMintedExpressionChallenge
  readonly hostTimingChallenge?: HostMintedTimingChallenge
  readonly hostBooleanPair?: HostStampedBooleanPair
  readonly hostRedirectCanaryHost?: string | null
  readonly oobCallbacks: readonly HostOobCallbackFact[]
  readonly durationMs: number
  /** C42-W1-09: host-stamped once per exchange. */
  readonly operation: OperationStamp
}

export interface HostExchangeFactInput extends HostExchangeCommonFields {
  seq?: number
  exchangeId: string
  method: string
  url?: string
  origin: string
  pathAndQuery: string
  status: number | null
  requestHeaders?: Readonly<Record<string, string>> | null
  rawRequestBody?: string | null
  responseHeaders?: Readonly<Record<string, string>> | null
  rawResponseBody?: string | null
  actor?: string | null
  actorRole?: RoleName | null
  actorPrivilege?: RoleName | string | null
  actorTenant?: string | null
  ambientAuth?: AmbientAuth
  sameSite?: string | null
  wireCredentialProvenance?: WireCredentialProvenance
  hostExpressionChallenge?: HostMintedExpressionChallenge
  hostTimingChallenge?: HostMintedTimingChallenge
  hostBooleanPair?: HostStampedBooleanPair
  hostRedirectCanaryHost?: string | null
  oobCallbacks?: readonly HostOobCallbackFact[]
  durationMs?: number
}

export interface WorkerExchangeView extends Pick<
  HostExchangeFact,
  | 'seq'
  | 'exchangeId'
  | 'op'
  | 'method'
  | 'url'
  | 'origin'
  | 'pathAndQuery'
  | 'status'
  | 'requestHeaders'
  | 'responseHeaders'
  | 'actor'
  | 'actorRole'
  | 'actorTenant'
  | 'durationMs'
> {
  readonly requestBody: string | null
  readonly responseBody: string | null
}

export interface HostFactLogOptions {
  sanitizer?: Ports.EgressSanitizerPort
  /** R2-C-9: When true, `recordExchange` throws if the kernel request plane contains `[redacted:cap:...]`. */
  assertCleanRequestPlane?: boolean
  /** H-14: Optional HMAC-SHA256 signing key used to sign host fact entries (including `wireCredentialProvenance`). */
  signingKey?: string
  /** R3-16: Host run identifier propagated into transcripts for per-run HMAC nonce verification. */
  runId?: string
  /** C51: login-capture auth custody facts; must be deep-frozen (`freezeObservedAuthCustodyFacts`) or the log throws. */
  authCustodyFacts?: ObservedAuthCustodyFacts
  /** P2-2A1: the process's ONE shared host order clock (also stamping lab sensor records); absent = `unclocked`. */
  orderClock?: Ports.HostOrderClock
}

/**
 * L9-05 K1: rebuild options. `attestationKey` only VERIFIES source entries and is never kept on the rebuilt log, so an
 * unsigned entry stays unsigned; `signingKey` re-signs every entry. The two exclude each other.
 */
export type HostFactLogRebuildOptions =
  | (HostFactLogOptions & { attestationKey?: never })
  | (Omit<HostFactLogOptions, 'signingKey'> & { signingKey?: never; attestationKey: string })

/** P2-2A1: one exchange's shared host order stamp, or why it has none. */
export type HostExchangeOrderStamp =
  | { readonly kind: 'stamped'; readonly stamp: Ports.HostOrderStamp }
  | {
      readonly kind: 'unstamped'
      readonly reason: 'no_order_clock_bound' | 'rebuilt_not_restamped'
    }

/** C51: auth custody facts bound at construction, or the explicit reason none were. */
export type HostAuthCustody =
  | { readonly kind: 'observed'; readonly facts: ObservedAuthCustodyFacts }
  | { readonly kind: 'unobserved'; readonly reason: 'no_auth_custody_bound' }

/**
 * C60-S8a (D1): where this log's exchanges came from. `in_process` = recorded by this host; `rebuilt` = replayed from
 * a transcript, where only the source entries that carried a host signature can ever attest (never re-signed here).
 */
export type HostFactLogCustody =
  | { readonly kind: 'in_process' }
  | { readonly kind: 'rebuilt'; readonly sourceSigned: ReadonlyMap<string, HostTranscriptEntry> }

/** C51: host-stamped wall-clock window (`startedAt`/`endedAt`, ms epoch) of one exchange, or why it has none. */
export type HostExchangeTiming =
  | {
      readonly kind: 'windowed'
      readonly startedAtMs: number
      readonly endedAtMs: number
      readonly durationMs: number
    }
  | {
      readonly kind: 'unwindowed'
      readonly reason: 'start_unstamped' | 'end_unstamped' | 'non_monotonic_window'
    }

const UNOBSERVED_AUTH_CUSTODY: HostAuthCustody = Object.freeze({
  kind: 'unobserved',
  reason: 'no_auth_custody_bound',
})

/** Host-isolation M2: the only plane state the host can back today (JSON-stable `{ kind, reason }`). */
const UNATTESTED_SHARED_PLANE: HostStatePlaneBinding = Object.freeze({
  kind: 'unattested_shared_plane',
  reason: 'no_state_plane_attested',
})

function bindAuthCustody(facts: ObservedAuthCustodyFacts | undefined): HostAuthCustody {
  if (facts === undefined) return UNOBSERVED_AUTH_CUSTODY
  const lists: readonly (readonly unknown[])[] = Object.values(facts)
  const deepFrozen =
    Object.isFrozen(facts) &&
    lists.every(
      l => Object.isFrozen(l) && l.every(v => typeof v === 'string' || Object.isFrozen(v)),
    )
  if (!deepFrozen) throw new TypeError('HostFactLog: authCustodyFacts must be deep-frozen')
  return Object.freeze({ kind: 'observed', facts })
}

function exchangeTimingOf(fact: Readonly<HostExchangeFact>): HostExchangeTiming {
  const { startedAt, endedAt } = fact
  const stamped = (v: number | undefined): v is number =>
    typeof v === 'number' && Number.isFinite(v) && v >= 0
  if (!stamped(startedAt)) return Object.freeze({ kind: 'unwindowed', reason: 'start_unstamped' })
  if (!stamped(endedAt)) return Object.freeze({ kind: 'unwindowed', reason: 'end_unstamped' })
  if (endedAt < startedAt) {
    return Object.freeze({ kind: 'unwindowed', reason: 'non_monotonic_window' })
  }
  const durationMs = endedAt - startedAt
  return Object.freeze({ kind: 'windowed', startedAtMs: startedAt, endedAtMs: endedAt, durationMs })
}

const COMMON_EXCHANGE_KEYS = [
  'binaryUploadCanariesCarried',
  'credentialPlacement',
  'wireCredentialProvenance',
  'raceBatchId',
  'hostExpressionChallenge',
  'hostTimingChallenge',
  'hostBooleanPair',
  'hostRedirectCanaryHost',
  'hostWebhookKey',
  'startedAt',
  'endedAt',
  'runSentOrder',
  'runDoneOrder',
  'consumedCapabilityId',
] as const

/** ABN R6: broker wire custody projected onto every entry (the fact copies are frozen in `recordExchange`). */
const HOST_WIRE_BINDING_KEYS = ['wireAuthCustody', 'csrfWireBinding', 'armIdentity'] as const
type HostWireBindingKey = (typeof HOST_WIRE_BINDING_KEYS)[number]

const FACT_SCALAR_KEYS = [
  ...COMMON_EXCHANGE_KEYS, // the object-valued ones are re-set (frozen / derived) after the pick in `recordExchange`
  'actorRoleLabel',
  'timestampMs',
  'egressIp',
  'arm',
  'sessionRole',
  'evidenceRole',
  'entityId',
  'cleanSession',
  'replayAttempt',
  'hostSignature',
] as const

const BASE_ENTRY_KEYS = [
  ...COMMON_EXCHANGE_KEYS,
  ...HOST_WIRE_BINDING_KEYS,
  'sessionId',
  'hostRedirectCanary',
  'armProvenance',
] as const

const HOST_ENTRY_SCALAR_KEYS = [
  'actorRoleLabel',
  'actorPrivilege',
  'entityId',
  'cleanSession',
  'replayAttempt',
  'hostSignature',
] as const

const TRANSCRIPT_PASSTHROUGH_KEYS = [
  ...COMMON_EXCHANGE_KEYS,
  'hostRedirectCanary',
  'timestampMs',
  'armProvenance',
  'consumedCapabilities',
  'emittedCapabilities',
  'observedResponseDigests',
  'injectedRequestDigests',
  'cryptoAttestations',
  'entityId',
  'correlationIds',
  'cleanSession',
  'replayAttempt',
  'hostSignature',
  'carrierText',
] as const

const BROKER_META_KEYS = [
  'actorPrivilege',
  'actorRole',
  'actorRoleLabel',
  'actorTenant',
  'startedAt',
  'armProvenance',
  ...HOST_WIRE_BINDING_KEYS,
] as const

function freezeWireCredentialProvenance(
  prov: WireCredentialProvenance | undefined,
): Readonly<WireCredentialProvenance> | undefined {
  if (!prov) return undefined
  return Object.freeze({
    authenticated: Boolean(prov.authenticated),
    source: prov.source,
    sources: freezeArr(prov.sources) as WireCredentialProvenance['sources'],
    personaHandle: prov.personaHandle ?? null,
    session: prov.session ?? null,
    headerNames: freezeArr(prov.headerNames),
    cookieNames: freezeArr(prov.cookieNames),
    vaultCookieNames: freezeArr(prov.vaultCookieNames),
    jarCookieNames: freezeArr(prov.jarCookieNames),
    vaultHeaderNames: freezeArr(prov.vaultHeaderNames),
    callerAuthHeaderNames: freezeArr(prov.callerAuthHeaderNames),
    authMutated: Boolean(prov.authMutated),
    ...(prov.vaultCookieSameSite
      ? { vaultCookieSameSite: Object.freeze({ ...prov.vaultCookieSameSite }) }
      : {}),
  })
}

function headerValues(
  headers: Readonly<Record<string, string>> | null | undefined,
  name: string,
): string[] {
  if (!headers || typeof headers !== 'object') return []
  const wanted = name.toLowerCase()
  const out: string[] = []
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() !== wanted) continue
    if (typeof v === 'string' && v.length > 0) out.push(v)
    else if (Array.isArray(v)) {
      for (const item of v) if (typeof item === 'string' && item.length > 0) out.push(item)
    }
  }
  return out
}

function freezeHostEntry(entry: HostTranscriptEntry): HostTranscriptEntry {
  const freeze = (value: unknown): unknown => {
    if (Array.isArray(value)) return Object.freeze(value.map(freeze))
    if (value && typeof value === 'object') {
      for (const child of Object.values(value as Record<string, unknown>)) freeze(child)
      return Object.freeze(value)
    }
    return value
  }
  return freeze(entry) as HostTranscriptEntry
}

interface SideChannelLists {
  readonly emittedCapabilities?: readonly string[]
  readonly observedValueDigests?: readonly string[]
  readonly correlationIds?: readonly string[]
  readonly sinks?: readonly string[]
}

function freezeSideChannel<T extends object>(item: T): Readonly<T> {
  const s = item as T & SideChannelLists
  return freezeCompact({
    ...item,
    ...(s.sinks ? { sinks: freezeStringList(s.sinks) } : {}),
    emittedCapabilities: freezeStringList(s.emittedCapabilities),
    observedValueDigests: freezeStringList(s.observedValueDigests),
    correlationIds: freezeStringList(s.correlationIds),
  }) as Readonly<T>
}

function normalizeOriginKey(origin: string): string {
  try {
    return new URL(origin).origin.toLowerCase()
  } catch {
    return origin.trim().toLowerCase()
  }
}

export function parseCookieHeaderNames(cookieHeader: string | null | undefined): string[] {
  if (!cookieHeader) return []
  const names: string[] = []
  const seen = new Set<string>()
  for (const part of cookieHeader.split(';')) {
    const eq = part.indexOf('=')
    if (eq <= 0) continue
    const name = part.slice(0, eq).trim()
    const key = name.toLowerCase()
    if (!name || seen.has(key)) continue
    seen.add(key)
    names.push(name)
  }
  return names
}

/**
 * R3-05: the authenticating cookie is bound by custody, never by name: only a lone host-bound
 * (vault / session-jar) cookie is the carrier. Several bound cookies are ambiguous and fail closed to `null`.
 */
const custodyBoundCookieName = (bound: readonly string[]): string | null =>
  bound.length === 1 ? bound[0]! : null

const sameSiteRank = (v: string | null) =>
  v === 'Strict' ? 3 : v === 'Lax' ? 2 : v === null || v === 'omitted' ? 1 : v === 'None' ? 0 : 2
const stricterSameSite = (a: string | null, b: string): string =>
  a !== null && sameSiteRank(a) >= sameSiteRank(b) ? a : b
type SameSiteFact = { readonly sameSite: string | null; readonly scope: string }
type SettledSameSite = { readonly start: number; readonly end: number; readonly value: string }
/** The stricter of two SameSite readings; the conflicting scope (`''`) keeps the strictest value from then on. */
const stricterOf = <T extends string | null>(a: T, b: T): T =>
  sameSiteRank(b) > sameSiteRank(a) ? b : a
const stricterFact = (a: SameSiteFact, b: SameSiteFact): SameSiteFact => ({
  sameSite: stricterOf(a.sameSite, b.sameSite),
  scope: '',
})

/**
 * One `Set-Cookie` line through the shared RFC 6265 codec. Deletions (empty / `""` value, past expiry) and browser-
 * rejected lines (invalid `Domain`, broken `__Host-` / `__Secure-` prefix, `SameSite=None` without `Secure`) are
 * `dropped`: they never clobber an earlier issuance. An unrecognized `SameSite` fails closed to `Lax` (never `null`).
 */
function sameSiteIssue(line: string, refMs: number): SetCookieIssue<SameSiteFact> {
  const c = setCookieAttributes(line)
  const name = c?.name.toLowerCase() ?? ''
  if (!c || RESERVED_PROTO_KEYS.has(name)) return { kind: 'nameless' }
  const [domain, expiresAt, raw] = [
    setCookieDomain(c),
    setCookieExpiresAt(c, refMs),
    c.attributes.get('samesite'),
  ]
  const lower = raw?.toLowerCase()
  const sameSite =
    lower == null ? null : lower === 'strict' ? 'Strict' : lower === 'none' ? 'None' : 'Lax'
  const deleted = !c.value || c.value === '""' || (expiresAt ?? Infinity) <= refMs
  const rejected = domain.kind === 'invalid' || !setCookiePrefixAdmits(c)
  if (deleted || rejected || (sameSite === 'None' && !c.attributes.has('secure')))
    return { kind: 'dropped', name }
  const scope = `${domain.kind === 'domain' ? domain.domain : ''}\0${c.attributes.get('path') ?? ''}`
  return { kind: 'stored', name, value: { sameSite, scope } }
}

/**
 * H-13: `Set-Cookie` -> lowercase name -> SameSite (`Strict|Lax|None|null`) via the shared codec. One scope (`Domain`,
 * `Path`) is last-wins; distinct scopes and ambiguous comma folds ({@link foldSetCookieEntry}) keep the strictest.
 */
export function parseSetCookieSameSiteMap(
  headers: Readonly<Record<string, string>> | null | undefined,
): Record<string, string | null> {
  const [map, scopes]: [Record<string, string | null>, Record<string, string>] = [{}, {}]
  const parsedDate = Date.parse(headerValues(headers, 'date')[0] ?? '')
  const refMs = Number.isFinite(parsedDate) ? parsedDate : 1767225600000
  const issue = (line: string) => sameSiteIssue(line, refMs)
  for (const segments of headerValues(headers, 'set-cookie').flatMap(setCookieEntries)) {
    const one = segments.length === 1 ? issue(segments[0]!) : null
    const unbound = { sameSite: 'Strict', scope: '' }
    const facts = one
      ? one.kind === 'stored'
        ? [[one.name, one.value] as const]
        : []
      : foldSetCookieEntry(segments, issue, stricterFact, unbound)
    for (const [name, fact] of facts) {
      const keep = !Object.hasOwn(map, name) || (fact.scope !== '' && scopes[name] === fact.scope)
      const next = keep ? fact : stricterFact({ sameSite: map[name]!, scope: '' }, fact)
      ;[map[name], scopes[name]] = [next.sameSite, next.scope]
    }
  }
  return map
}

/**
 * C60-7D6E88756E: a broker-cut `Set-Cookie` plane (`responseSetCookieHeaderTruncated`, clipped at
 * `HEADER_VALUE_CEILING_CHARS`) lost an unknown attribute tail, so every SameSite it still shows is unobserved and fails
 * closed to `'Strict'` (never the CSRF-permissive `'omitted'` or a clipped-token `'Lax'`); an unattested `null` stays.
 */
const cutSameSite = (found: string | null, cut: boolean): string | null =>
  cut && found !== null ? 'Strict' : found
const sameSiteMapOfPlane = (map: Record<string, string | null>, cut: boolean) =>
  cut ? Object.fromEntries(Object.keys(map).map(name => [name, 'Strict'])) : map

/** Non-cookie wire credential headers present on `headers`, from the shared `CREDENTIAL_HEADERS` vocabulary. */
function wireCredentialHeaderNames(
  headers: Readonly<Record<string, string>> | null | undefined,
): string[] {
  return [...CREDENTIAL_HEADERS].filter(n => n !== 'cookie' && headerValues(headers, n).length > 0)
}

/** Never an auth-header placement: the cookie carrier (bound separately) or a never-credential shaping header. */
const isNonAuthPlacementHeader = (lower: string): boolean =>
  lower === 'cookie' || isNonCredentialShapingHeader(lower)
const CAPABILITY_INJECTED_COOKIE_RE = /(?:\[injected\]|\[redacted:cap:|cap:hop_)/i

export function deriveCredentialPlacement(
  headers: Readonly<Record<string, string>> | null | undefined,
  explicit?: HostCredentialPlacement,
  wireProvenance?: Readonly<WireCredentialProvenance>,
): HostCredentialPlacement {
  const authVals = headerValues(headers, 'authorization')
  const cookieVals = headerValues(headers, 'cookie')
  const cookieHeader = cookieVals.length > 0 ? cookieVals.join('; ') : null
  const cookieNamesFromHeader = parseCookieHeaderNames(cookieHeader)
  const capTargets = explicit?.capabilityTargets ? [...new Set(explicit.capabilityTargets)] : []
  const capAuthInjected =
    explicit?.capabilityAuthInjected === true ||
    capTargets.some(t => t === 'bearer' || t === 'cookie' || t === 'header') ||
    Boolean(cookieHeader && CAPABILITY_INJECTED_COOKIE_RE.test(cookieHeader))

  // R3-H-5: ALWAYS derive wire auth headers from signed `wireCredentialProvenance`, even with a `Cookie` header.
  const authHeaderSet = new Set<string>()
  const hdrOpts = { lower: true, exclude: isNonAuthPlacementHeader }
  addTrimmedTokens(authHeaderSet, explicit?.wireAuthHeaders, hdrOpts)
  addTrimmedTokens(authHeaderSet, explicit?.headerNames, hdrOpts)
  if (wireProvenance) {
    addTrimmedTokens(authHeaderSet, wireProvenance.headerNames, hdrOpts)
    addTrimmedTokens(authHeaderSet, wireProvenance.vaultHeaderNames, hdrOpts)
    addTrimmedTokens(authHeaderSet, wireProvenance.callerAuthHeaderNames, hdrOpts)
  }
  for (const name of wireCredentialHeaderNames(headers)) authHeaderSet.add(name)
  const headerNames = [...authHeaderSet].sort()

  // R3-H-5: Bind host cookie names strictly to persona-vault / session-jar cookies — NEVER
  // worker-chosen capability cookie names or arbitrary unverified wire cookie names.
  const vaultCookieSet = new Set<string>()
  const jarCookieSet = new Set<string>()
  if (!capAuthInjected) {
    addTrimmedTokens(vaultCookieSet, explicit?.vaultCookieNames)
    if (!explicit?.basePersonaDropped)
      addTrimmedTokens(vaultCookieSet, wireProvenance?.vaultCookieNames)
  }
  addTrimmedTokens(jarCookieSet, explicit?.jarCookieNames)
  addTrimmedTokens(jarCookieSet, wireProvenance?.jarCookieNames)
  const vaultCookieNames = [...vaultCookieSet].sort()
  let hostBoundCookies = [...new Set([...vaultCookieNames, ...jarCookieSet])].sort()
  // Legacy fallback ONLY with no explicit placement/wireProvenance and no capability-injected Cookie header.
  if (
    hostBoundCookies.length === 0 &&
    !explicit &&
    !wireProvenance &&
    !capAuthInjected &&
    cookieNamesFromHeader.length > 0
  ) {
    hostBoundCookies = [...cookieNamesFromHeader]
  }

  const hasBearer =
    explicit?.personaAuthKind === 'bearer' ||
    capTargets.includes('bearer') ||
    authVals.some(v => BEARER_RE.test(v))
  const hasHeaderAuth =
    explicit?.personaAuthKind === 'header' ||
    capTargets.includes('header') ||
    authVals.some(v => !BEARER_RE.test(v)) ||
    headerNames.some(h => h !== 'authorization' || !hasBearer)
  const hasCookie =
    explicit?.personaAuthKind === 'cookie' ||
    capTargets.includes('cookie') ||
    hostBoundCookies.length > 0 ||
    (wireProvenance?.cookieNames?.length ?? 0) > 0 ||
    cookieNamesFromHeader.length > 0 ||
    Boolean(cookieHeader)

  const mixed = explicit?.mixed === true || ((hasBearer || hasHeaderAuth) && hasCookie)
  const personaAuthKind: HostCredentialPlacement['personaAuthKind'] = hasBearer
    ? 'bearer'
    : hasHeaderAuth
      ? 'header'
      : explicit?.personaAuthKind !== undefined
        ? explicit.personaAuthKind
        : hasCookie
          ? 'cookie'
          : 'none'

  let authenticatingCookieName: string | null = null
  if (hasCookie && !mixed) {
    if (explicit?.authenticatingCookieName === null) {
      authenticatingCookieName = null
    } else if (explicit?.authenticatingCookieName && explicit.authenticatingCookieName.trim()) {
      const explicitName = explicit.authenticatingCookieName.trim()
      const boundMatches = hostBoundCookies.some(
        c => c.toLowerCase() === explicitName.toLowerCase(),
      )
      authenticatingCookieName =
        !capAuthInjected && (boundMatches || (!wireProvenance && hostBoundCookies.length === 0))
          ? explicitName
          : custodyBoundCookieName(hostBoundCookies)
    } else {
      authenticatingCookieName = custodyBoundCookieName(hostBoundCookies)
    }
  }

  const frozenHeaderNames = headerNames.length > 0 ? Object.freeze(headerNames) : undefined
  const rawSources = wireProvenance?.sources?.length
    ? wireProvenance.sources
    : explicit?.authSources
  return freezeCompact({
    personaAuthKind,
    capabilityTargets: capTargets.length > 0 ? Object.freeze(capTargets) : undefined,
    jarCookieNames: hostBoundCookies.length > 0 ? Object.freeze(hostBoundCookies) : undefined,
    vaultCookieNames:
      vaultCookieNames.length > 0 || explicit?.vaultCookieNames !== undefined
        ? Object.freeze(vaultCookieNames)
        : undefined,
    headerNames: frozenHeaderNames,
    wireAuthHeaders: frozenHeaderNames,
    authenticatingCookieName,
    mixed,
    authSources: rawSources?.length ? Object.freeze([...rawSources]) : undefined,
    capabilityAuthInjected: capAuthInjected ? true : undefined,
    basePersonaDropped: explicit?.basePersonaDropped ? true : undefined,
  })
}

export function deriveAmbientAuthFromHeaders(
  headers: Readonly<Record<string, string>> | null | undefined,
  explicit?: AmbientAuth,
  placement?: HostCredentialPlacement,
): AmbientAuth {
  const authVals = headerValues(headers, 'authorization')
  if (placement) {
    // H-13 / R3-H-5: Mixed auth (e.g. bearer persona + junk cookie capability) MUST NEVER classify as `cookie`.
    if (placement.mixed) {
      if (
        placement.personaAuthKind === 'bearer' ||
        placement.capabilityTargets?.includes('bearer') ||
        explicit === 'bearer'
      )
        return 'bearer'
      return authVals.some(v => BEARER_RE.test(v)) ? 'bearer' : 'header'
    }
    if (placement.personaAuthKind === 'bearer' || placement.capabilityTargets?.includes('bearer'))
      return 'bearer'
    if (placement.personaAuthKind === 'header' || placement.capabilityTargets?.includes('header')) {
      return explicit === 'bearer' ? 'bearer' : 'header'
    }
    if (placement.personaAuthKind === 'cookie') return 'cookie'
  }
  if (headers) {
    if (authVals.length > 0) return authVals.some(v => BEARER_RE.test(v)) ? 'bearer' : 'header'
    if (wireCredentialHeaderNames(headers).length > 0) return 'header'
    if (headerValues(headers, 'cookie').length > 0) return 'cookie'
  }
  return explicit && explicit !== 'unknown' ? explicit : 'unknown'
}

/**
 * EXP-UC-G1: a bound `Set-Cookie` for `key` with no `SameSite` attribute is `'omitted'` (never folded into `'Lax'`);
 * no bound `Set-Cookie` for `key` is `null` (unattested, never `'omitted'`).
 */
const lookupBoundSameSite = (
  map: Readonly<Record<string, string | null>> | undefined,
  key: string,
): string | null => (map && Object.hasOwn(map, key) ? (map[key] ?? 'omitted') : null)

/**
 * H-13 / R3-H-5: Extract SameSite strictly bound to `authenticatingCookieName`.
 * Drops the legacy unbound fallback that grabbed the first `SameSite=` token anywhere in `Set-Cookie`.
 */
export function extractSameSiteFromHeaders(
  headers: Readonly<Record<string, string>> | null | undefined,
  authenticatingCookieName?: string | null,
): string | null {
  if (!authenticatingCookieName || !authenticatingCookieName.trim()) return null
  return lookupBoundSameSite(
    parseSetCookieSameSiteMap(headers),
    authenticatingCookieName.trim().toLowerCase(),
  )
}

/**
 * EXP-B3A: the login-observed issued `SameSite` persona custody attested for `authCookie` (lowercased), only when the
 * vault, not the session jar, put that cookie on the wire; otherwise `null` (unattested, never `'omitted'`).
 */
function custodyAttestedSameSite(
  prov: Readonly<WireCredentialProvenance> | undefined,
  authCookie: string,
): string | null {
  const attested = prov?.vaultCookieSameSite
  if (!attested || !Object.hasOwn(attested, authCookie)) return null
  const named = (names: readonly string[]) => names.some(n => n.toLowerCase() === authCookie)
  if (!named(prov.vaultCookieNames) || named(prov.jarCookieNames)) return null
  const value = attested[authCookie]
  return value === 'Strict' || value === 'Lax' || value === 'None' || value === 'omitted'
    ? value
    : null
}

/** A SameSite binding side: the exchange's raw origin, actor and session. */
type SameSiteBindSide = readonly [string | null | undefined, string | null, string | null]
const sideOf = (f: HostExchangeFact) => [f.origin, f.actor, f.sessionId ?? null] as const
function isBoundSameSiteCandidate(
  [tO, tA, tS]: SameSiteBindSide,
  [cO, cA, cS]: SameSiteBindSide,
): boolean {
  const to = tO ? normalizeOriginKey(tO) : '',
    co = cO ? normalizeOriginKey(cO) : ''
  return Boolean(to && to !== 'null' && co === to && ((tS && tS === cS) || (tA && tA === cA)))
}

/** The sealed reading of one response body: a single value, no JSON value, or an envelope the host framed as cut. */
type SealedResponseReading =
  | { readonly kind: 'read'; readonly json: unknown }
  | { readonly kind: 'unread' }
  | { readonly kind: 'cut' }

/**
 * QA-05ED S6a: `ImpactStep.json` is the sealed reading of the response, never a last-wins `JSON.parse` fold: only a
 * complete (RFC 9110-framed, uncut), uniquely-keyed wire body yields a value. A repeated key, a cut / declared-length
 * mismatch or an unread status leaves `json` absent so kernel readers decode `body` and fail closed on the ambiguity.
 * A cut the host's framing sees (declared length, interim status, ceiling) is `cut`, so the projection can stamp it.
 */
function sealedResponseJson(fact: HostExchangeFact): SealedResponseReading {
  const text = fact.rawResponseBody
  if (text === null || fact.status === null || !text.trim()) return { kind: 'unread' }
  const decoded = decodeRawWireJson(
    frameResponseWireBody(
      text,
      undefined,
      {
        method: fact.method.toUpperCase(),
        status: fact.status,
        target: fact.pathAndQuery,
        // An unrecorded request plane frames as unrecorded (`null`), never as an observed empty one.
        requestHeaders: fact.requestHeaders === null ? null : Object.entries(fact.requestHeaders),
        responseHeaders: Object.entries(fact.responseHeaders),
      },
      false,
    ),
  )
  if (decoded.ok) return { kind: 'read', json: decoded.value }
  return decoded.reason === 'envelope_truncated' ? { kind: 'cut' } : { kind: 'unread' }
}

/**
 * P0 e13e4529d0c0: kernel readers decode `ImpactStep.body` alone (no framing), so a cut only the host's framing sees
 * (e.g. a declared length the body disagrees with) would read as a complete body and its json-less control would
 * drop out of every veto. The projection stamps the broker's one cut mark (the custody-plane contract) on such a step.
 */
function projectedResponseHeaders(
  fact: HostExchangeFact,
  reading: SealedResponseReading,
): Record<string, string> {
  return reading.kind === 'cut' && !carriesBrokerCutMark(fact.responseHeaders)
    ? { ...fact.responseHeaders, [BROKER_CUT_MARK_HEADER]: '1' }
    : { ...fact.responseHeaders }
}

function safeJsonParse(raw: string | null | undefined): unknown {
  if (typeof raw !== 'string' || !raw.trim()) return undefined
  try {
    return JSON.parse(raw)
  } catch {
    return undefined
  }
}
/** The `requestJson` a host entry records for a raw request body: the parsed JSON, else the raw text. */
const requestJsonOf = (raw: string): unknown => safeJsonParse(raw) ?? raw

/**
 * c79 K2 credit reading of a request JSON text via the lossless wire decoder: a repeated (or escape-colliding) key, a
 * double-folded numeral (QA-C3FFAE4CA) or an over-ceiling body is `ambiguous`; malformed / blank text is `not_json`.
 */
function requestJsonReading(
  text: string,
):
  | { readonly kind: 'json'; readonly value: unknown }
  | { readonly kind: 'not_json' | 'ambiguous' } {
  if (!text.trim()) return { kind: 'not_json' }
  const wj = parseWireJsonText(text),
    credit = wj.kind === 'unique' && wj.exactNumerals.size > 0 ? null : creditReading(wj)
  if (credit !== null) return { kind: 'json', value: credit.value }
  // R3-05: the codec fallback reads `String#trim` text (a BOM / NBSP / VT / FF prefix stripped), so a repeat there folds.
  const t = text.trim(),
    lenient = t === text ? wj : parseWireJsonText(t)
  const notJson = lenient.kind === 'invalid_or_truncated' && lenient.reason !== 'budget_exceeded'
  return { kind: notJson ? 'not_json' : 'ambiguous' }
}

const FORM_MEDIA = ['application/x-www-form-urlencoded', 'multipart/form-data'] as const
const decNum = (v: unknown): unknown =>
  typeof v === 'string' && /^-?\d+(?:\.\d+)?$/.test(v) && String(+v) === v ? +v : v
/**
 * BH35 THE request-body adapter for oracle field readers: a structured, JSON-text or blank body reads as JSON; any other
 * raw body is decoded through the Operation IR codec (form / multipart fields, query excluded; a strict decimal reads as
 * a number only when it prints back to its own text: `007` / `1.50` / `-0` stay strings, QA-C3FFAE4CA); a form-declared
 * JSON-object body, an undecodable, nested-keyed (`a[b]` / `a.b`), whitespace-keyed or `;`-split body stays opaque.
 */
export function decodeRequestFields(step: {
  method: string
  route?: string
  pathAndQuery?: string
  requestJson?: unknown
  requestBody?: string | null
  requestHeaders?: Readonly<Record<string, string>> | null
}): unknown {
  // c79 K2: a repeated key in the unfolded wire text (BH67 `requestBody`) or a string body never folds last-wins.
  const wire = step.requestBody
  if (typeof wire === 'string' && requestJsonReading(wire).kind === 'ambiguous') return wire
  const raw = step.requestJson,
    read = typeof raw === 'string' ? requestJsonReading(raw) : null,
    h = step.requestHeaders
  if (read?.kind === 'ambiguous') return raw
  const json = read === null ? raw : read.kind === 'json' ? read.value : undefined
  // R3-05: a form-declared body whose bytes also parse as a JSON object is split by the server as form, not JSON: opaque.
  if (json !== null && typeof json === 'object' && FORM_MEDIA.some(t => hasMediaType(h, t)))
    return typeof raw === 'string' ? raw : JSON.stringify(raw)
  if (typeof raw !== 'string' || json !== undefined || !raw.trim()) return json
  const path = (step.route ?? step.pathAndQuery ?? '/').split('?')[0] || '/'
  const { args } = decodeProtocolRequest({
    method: step.method,
    path,
    headers: step.requestHeaders ?? {},
    body: raw,
  })
  const kv = Object.entries(args)
  return kv.length > 0 && !kv.some(([k, v]) => /[[.;\s]/.test(k) || String(v).includes(';'))
    ? Object.fromEntries(kv.map(([k, v]) => [k, Array.isArray(v) ? v.map(decNum) : decNum(v)]))
    : raw
}

/**
 * `caller` without the headers `wire` carries under another letter case with the SAME value: one header, not a repeat
 * (RFC 9110 section 5.1). A value the broker redacted or replaced is not the one the caller sent, so that name keeps both
 * spellings and still reads as repeated; so does a name the caller or the wire repeated, a non-ASCII key, or a reserved
 * prototype key whose lowercase `wire` copy `freezeRequestHeaderPlane` strips (folding would erase the header instead of
 * deduplicating it).
 */
function withoutWireRespellings(
  caller: Readonly<Record<string, string>>,
  wire: Readonly<Record<string, string>>,
): Record<string, string> {
  const callerNames = Object.keys(caller).map(k => k.trim().toLowerCase())
  const wireNames = Object.keys(wire).map(k => k.trim().toLowerCase())
  return Object.fromEntries(
    Object.entries(caller).filter(([k, v]) => {
      const name = k.toLowerCase()
      const trimmed = name.trim()
      const isCallerRepeat = callerNames.indexOf(trimmed) !== callerNames.lastIndexOf(trimmed)
      const isWireRepeat = wireNames.indexOf(trimmed) !== wireNames.lastIndexOf(trimmed)
      const hasNonAscii = [...k].some(c => c.charCodeAt(0) > 127)
      return (
        isCallerRepeat ||
        isWireRepeat ||
        hasNonAscii ||
        RESERVED_PROTO_KEYS.has(name) ||
        !Object.hasOwn(wire, name) ||
        wire[name] !== v
      )
    }),
  )
}

function buildUrlString(origin: string, pathAndQuery: string, explicitUrl?: string): string {
  if (explicitUrl && explicitUrl.trim()) return explicitUrl.trim()
  const cleanOrigin = origin.replace(/\/+$/, '')
  const pq = pathAndQuery.startsWith('/') ? pathAndQuery : `/${pathAndQuery}`
  return cleanOrigin ? `${cleanOrigin}${pq}` : pq
}

function buildCarrierText(
  method: string,
  pathAndQuery: string,
  requestHeaders: Readonly<Record<string, string>> | null,
  rawRequestBody: string | null,
): string {
  const parts = [`${method.toUpperCase()} ${pathAndQuery}`]
  if (requestHeaders !== null && Object.keys(requestHeaders).length > 0)
    parts.push(JSON.stringify(requestHeaders))
  if (rawRequestBody) parts.push(rawRequestBody)
  return parts.join('\n')
}

/**
 * R3-05: exact inverse of the carrier encodings (`buildCarrierText` and the verify-RPC kernel carrier): line 1 is the
 * request line, then the header block for `requestHeaders` — one `JSON.stringify` line or one `name: value` line per
 * entry — then the raw body bytes. A header block that does not match `requestHeaders` exactly fails closed to `null`,
 * as does a body that is (or ends with) `rawResponseBody`: response bytes are never attributed to the request.
 */
export function parseBodyFromCarrierText(
  carrierText: string | undefined,
  requestHeaders?: Readonly<Record<string, string>> | null,
  rawResponseBody?: string | null,
): string | null {
  if (!carrierText) return null
  const lines = carrierText.split('\n')
  const entries = Object.entries(requestHeaders ?? {})
  const headerLines = entries.map(([k, v]) => `${k}: ${v}`)
  const blockLen =
    lines[1] === JSON.stringify(requestHeaders ?? {})
      ? 1
      : headerLines.every((h, i) => lines[i + 1] === h)
        ? headerLines.length
        : -1
  if (blockLen < 0 || lines.length <= blockLen + 1) return null
  const body = lines.slice(blockLen + 1).join('\n')
  if (!body) return null
  // Response bytes joined by any whitespace (legacy appended carriers, trailing newline) never count as request.
  const resp = rawResponseBody?.trim() ?? ''
  const tail = body.trimEnd()
  const at = tail.length - resp.length
  return resp && tail.endsWith(resp) && (at === 0 || /\s/.test(tail.charAt(at - 1))) ? null : body
}

/**
 * CO-S1 (R3-05): the request body a host transcript entry's own fields bind, never an unsigned side store: the unfolded
 * wire text (`requestBody`, BH67), else the verbatim carrier body when it re-reads to the entry's `requestJson`, else
 * `requestJson` re-serialized. A rebuilt log and the evidence seal both read a signed entry's body through this one
 * path, so the sealed request bytes are the bytes its HMAC covers.
 */
export function signedEntryRequestBody(
  entry: Pick<HostTranscriptEntry, 'carrierText' | 'step'>,
): string | null {
  const step = entry.step
  if (typeof step.requestBody === 'string') return step.requestBody
  const rawResp = typeof step.body === 'string' ? step.body : stringifyJsonOrRaw(step.json)
  const carried = parseBodyFromCarrierText(entry.carrierText, step.requestHeaders ?? null, rawResp)
  if (step.requestJson === undefined) return carried
  return carried !== null &&
    JSON.stringify(requestJsonOf(carried)) === JSON.stringify(step.requestJson)
    ? carried
    : stringifyJsonOrRaw(step.requestJson)
}

/**
 * Canonical `ImpactStep['arm']` derivation shared across `HostFactLog`, `verify-claims.ts`, and `verify-rpc.ts`:
 * preserves explicit arms and recognized session roles, defaulting unlabeled HTTP exchanges (`sessionRole == null`)
 * consistently to `'probe'`.
 */
export function resolveCanonicalArm(
  sessionRole: string | null | undefined,
  explicitArm?: ImpactStep['arm'],
): ImpactStep['arm'] {
  if (explicitArm) return explicitArm
  if (
    sessionRole === 'control' ||
    sessionRole === 'probe' ||
    sessionRole === 'setup' ||
    sessionRole === 'cleanup'
  ) {
    return sessionRole
  }
  return 'probe'
}

export interface ResolvedCanonicalArm {
  readonly arm: ImpactStep['arm']
  readonly provenance: ArmProvenance
}

/**
 * R3-16: Derive canonical `ImpactStep['arm']` together with explicit provenance (`'host_assigned'` vs
 * `'worker_selected'`) so host-assigned prove.* arms are distinguishable from worker-supplied `sessionRole` hints.
 */
export function resolveCanonicalArmWithProvenance(
  sessionRole: string | null | undefined,
  explicitArm?: ImpactStep['arm'],
  explicitProvenance?: ArmProvenance,
): ResolvedCanonicalArm {
  const arm = resolveCanonicalArm(sessionRole, explicitArm)
  return Object.freeze({
    arm,
    provenance: explicitProvenance ?? (explicitArm ? 'host_assigned' : 'worker_selected'),
  })
}

export interface HostExchangeCapabilityFlow {
  readonly exchangeId: string
  readonly seq: number
  readonly arm: ImpactStep['arm']
  readonly timestampMs: number | undefined
  readonly emitted: readonly string[]
  readonly consumed: readonly string[]
  readonly cryptoAttestations: readonly HostCryptoAttestation[]
}

/**
 * An exchange id names ONE observed exchange: re-recording it with the same wire content is idempotent, but a collision
 * carrying a different exchange throws instead of silently resolving the newcomer to the earlier, unrelated fact.
 */
function assertSameExchangeContent(
  existing: Readonly<HostExchangeFact>,
  input: HostExchangeFactInput,
): Readonly<HostExchangeFact> {
  const text = (v: unknown): string | null => (v != null ? String(v) : null)
  const differs = Object.entries({
    method: [existing.method, (input.method || 'GET').toUpperCase()],
    origin: [existing.origin, input.origin || ''],
    pathAndQuery: [existing.pathAndQuery, input.pathAndQuery || '/'],
    status: [existing.status ?? null, input.status ?? null],
    rawRequestBody: [text(existing.rawRequestBody), text(input.rawRequestBody)],
    rawResponseBody: [text(existing.rawResponseBody), text(input.rawResponseBody)],
    actor: [existing.actor ?? null, input.actor ?? null],
    // c60-cd586bcd7f: one exchange id carries ONE sealed arm identity (a re-record never swaps it silently).
    armIdentity: [
      sameSealedArmIdentity(existing.armIdentity, sealArmIdentity(input.armIdentity)),
      true,
    ],
    // L9-05 K1: a re-record never silently drops a differing custody stamp (a late `poisoned` over a kept `clean`).
    sessionCustody: [
      JSON.stringify(existing.sessionCustody ?? null),
      JSON.stringify(sealSessionCustody(input.sessionCustody) ?? null),
    ],
  }).filter(([, [was, now]]) => !Object.is(was, now))
  if (differs.length === 0) return existing
  const fields = differs.map(([k]) => k).join(',')
  throw new Error(
    `HostFactLog.recordExchange: exchange id collision ${existing.exchangeId} (${fields} differ)`,
  )
}

function recordOnce<T extends { readonly id: string }>(
  map: Map<string, T>,
  frozen: T,
): Readonly<T> {
  if (!map.has(frozen.id)) map.set(frozen.id, frozen)
  return map.get(frozen.id)!
}

export class HostFactLog {
  private readonly exchanges = new Map<ExchangeId, HostExchangeFact>()
  private readonly signedEntries = new Map<ExchangeId, HostTranscriptEntry>()
  private readonly oobEvents = new Map<string, HostOobCallbackFact>()
  private readonly browserTraces = new Map<string, HostBrowserTrace>()
  private readonly asyncPolls = new Map<string, HostAsyncPollRecord>()
  private readonly sanitizer: Ports.EgressSanitizerPort | undefined
  private readonly assertCleanRequestPlane: boolean
  private readonly signingKey: string | undefined
  readonly runId: string | undefined
  private readonly boundAuthCustody: HostAuthCustody
  private readonly boundOrder: Ports.HostOrderBinding
  private readonly orderStamps = new Map<ExchangeId, Ports.HostOrderStamp>()
  private nextSeq = 0
  /** C60-S8a: `null` = in-process custody; else the source-signed entries of a rebuilt log. */
  private rebuiltSourceSigned: Map<ExchangeId, HostTranscriptEntry> | null = null
  /** L9-05 K1: ids whose source entry verified under `attestationKey`; written by `fromTranscript` only, never exposed. */
  private readonly rebuildVerifiedIds = new Set<ExchangeId>()

  constructor(options: HostFactLogOptions = {}) {
    this.sanitizer = options.sanitizer
    this.assertCleanRequestPlane = options.assertCleanRequestPlane === true
    this.signingKey = options.signingKey
    this.runId = options.runId
    this.boundAuthCustody = bindAuthCustody(options.authCustodyFacts)
    this.boundOrder =
      options.orderClock === undefined
        ? { kind: 'unclocked', reason: 'no_order_clock_bound' }
        : { kind: 'clocked', clock: options.orderClock }
  }

  /** P2-2A1: the shared host order clock this log stamps exchanges with (`unclocked` when none was bound). */
  orderBinding(): Ports.HostOrderBinding {
    return this.boundOrder
  }

  /** P2-2A1: one exchange's shared order stamp; `undefined` for an unknown exchange id. */
  getExchangeOrderStamp(id: string): HostExchangeOrderStamp | undefined {
    const exchangeId = parseExchangeId(id)
    if (exchangeId === null || !this.exchanges.has(exchangeId)) return undefined
    const stamp = this.orderStamps.get(exchangeId)
    if (stamp !== undefined) return { kind: 'stamped', stamp }
    return this.boundOrder.kind === 'unclocked'
      ? { kind: 'unstamped', reason: 'no_order_clock_bound' }
      : { kind: 'unstamped', reason: 'rebuilt_not_restamped' }
  }

  /**
   * P2-2A1: admit one lab sensor envelope against this log's shared epoch. Trust follows custody: a keyed log verifies
   * the HMAC; a rebuilt keyless log reads replay-only; a live keyless or unclocked log rejects (never a `null` key).
   */
  admitSensorEnvelope(signed: Ports.SignedSensorFactEnvelope): Ports.SensorEnvelopeRead {
    const order = this.boundOrder
    if (order.kind === 'unclocked') return { kind: 'rejected', code: 'no_order_clock_bound' }
    const trust: Ports.SensorEnvelopeTrust | null = this.signingKey
      ? { kind: 'host_signed', signingKey: this.signingKey }
      : this.rebuiltSourceSigned !== null
        ? Ports.replayOnlyTrust()
        : null
    if (trust === null) return { kind: 'rejected', code: 'unsigned_live_log' }
    return Ports.readSensorFactEnvelope(signed, order.clock.orderEpochId, trust)
  }

  /** C51: the frozen auth custody facts this log was bound with (`unobserved` when none were captured). */
  authCustody(): HostAuthCustody {
    return this.boundAuthCustody
  }

  /** Host-isolation M2: the state plane this log's exchanges mutate (no host primitive attests one yet). */
  statePlane(): HostStatePlaneBinding {
    return UNATTESTED_SHARED_PLANE
  }

  /** C60-S8a: in-process or rebuilt custody (`host-fact-evidence-view.ts` seals only attested exchanges). */
  custody(): HostFactLogCustody {
    const sourceSigned = this.rebuiltSourceSigned
    return sourceSigned === null ? { kind: 'in_process' } : { kind: 'rebuilt', sourceSigned }
  }

  /**
   * L9-05 K1: one exchange's verified session custody. A recorded stamp counts only on a keyed in-process log or for a
   * rebuild-verified id; any other stamp reads `unattested`. `undefined` = no stamp recorded.
   */
  sessionCustodyOf(id: string): Readonly<SessionCustody> | undefined {
    const key = parseExchangeId(id)
    const stamp = key === null ? undefined : this.exchanges.get(key)?.sessionCustody
    if (key === null || stamp === undefined) return undefined
    const verified = this.inProcessKey() !== undefined || this.rebuildVerifiedIds.has(key)
    return verified ? stamp : UNBOUND_SESSION_CUSTODY
  }

  /** The signing key, only while this log holds in-process custody (`custody()` alone is `in_process` for a keyless log). */
  private inProcessKey(): string | undefined {
    return this.custody().kind === 'in_process' && this.signingKey ? this.signingKey : undefined
  }

  /** C51: host-stamped exchange window; `undefined` for an unknown exchange id. */
  getExchangeTiming(id: string): HostExchangeTiming | undefined {
    const fact = this.getExchange(id)
    return fact ? exchangeTimingOf(fact) : undefined
  }

  get size(): number {
    return this.exchanges.size
  }

  /** R2-C-9: Assert that recorded kernel request-plane fields never contain vault-scrubbed `[redacted:cap:...]` tokens. */
  assertKernelRequestPlaneClean(exchangeId?: string): void {
    if (exchangeId) {
      const fact = this.getExchange(exchangeId)
      if (fact) assertCleanKernelRequestPlane(fact, 'HostFactLog')
      return
    }
    for (const fact of this.exchanges.values()) assertCleanKernelRequestPlane(fact, 'HostFactLog')
  }

  /** Record one immutable host-observed exchange: an identical re-record is idempotent, a content collision throws. */
  recordExchange(input: HostExchangeFactInput): Readonly<HostExchangeFact> {
    const exchangeId = mintExchangeId(input.exchangeId)
    const existing = this.exchanges.get(exchangeId)
    if (existing) return assertSameExchangeContent(existing, input)
    const seq =
      typeof input.seq === 'number' && Number.isFinite(input.seq)
        ? ((this.nextSeq = Math.max(this.nextSeq, input.seq)), input.seq)
        : ++this.nextSeq

    const requestHeaders = freezeRequestHeaderPlane(input.requestHeaders)
    const responseHeaders = freezeResponseHeaderPlane(input.responseHeaders)
    const rawRequestBody = input.rawRequestBody != null ? String(input.rawRequestBody) : null
    const rawResponseBody = input.rawResponseBody != null ? String(input.rawResponseBody) : null

    const actor = input.actor ?? null
    const hasExplicitPrivilege = input.actorPrivilege !== undefined || input.actorRole !== undefined
    const hasExplicitTenant = input.actorTenant !== undefined
    const primaryIdentity = resolvePersonaIdentity({
      roleLabel: input.actorRoleLabel ?? null,
      tenantRef: input.actorTenant ?? null,
      privilege: input.actorPrivilege ?? input.actorRole ?? null,
      handle: actor,
    })
    const actorHasLabelSyntax = Boolean(actor && /[@()[\]]/.test(actor))
    // R3-05: only explicit label syntax on the handle is parsed; a bare handle spelling never mints a role.
    const actorIdentity =
      actor &&
      actorHasLabelSyntax &&
      ((primaryIdentity.role === null && !hasExplicitPrivilege) ||
        (primaryIdentity.tenant === null && !hasExplicitTenant))
        ? resolvePersonaIdentity({ roleLabel: actor, handle: actor })
        : null
    const actorRole: RoleName | null =
      primaryIdentity.role ?? (!hasExplicitPrivilege ? (actorIdentity?.role ?? null) : null)
    // B1: a derived (capability-sealed) credential's principal is the SERVER-BOUND identity the host recorded for
    // the minted credential (`actorTenant`), else unknown — never a tenant parsed from the minter's inherited role label.
    const actorTenant: string | null = actor?.startsWith('cap:')
      ? (input.actorTenant ?? null)
      : (primaryIdentity.tenant ??
        (!hasExplicitTenant && actorHasLabelSyntax ? (actorIdentity?.tenant ?? null) : null))

    const wireCredentialProvenance = freezeWireCredentialProvenance(input.wireCredentialProvenance)
    const credentialPlacement = deriveCredentialPlacement(
      requestHeaders,
      input.credentialPlacement,
      wireCredentialProvenance,
    )
    const ambientAuth = deriveAmbientAuthFromHeaders(
      requestHeaders,
      input.ambientAuth,
      credentialPlacement,
    )
    const resolvedSessionId =
      input.sessionId ??
      wireCredentialProvenance?.session ??
      (input.sessionId === null ? null : undefined)
    const setCookieCut = input.responseSetCookieHeaderTruncated === true
    const setCookieMap = sameSiteMapOfPlane(
      parseSetCookieSameSiteMap(responseHeaders),
      setCookieCut,
    )
    const sameSite =
      input.sameSite !== undefined
        ? credentialPlacement.mixed || ambientAuth !== 'cookie'
          ? null
          : input.sameSite
        : cutSameSite(
            extractSameSiteFromHeaders(
              responseHeaders,
              credentialPlacement.authenticatingCookieName,
            ),
            setCookieCut,
          )

    const method = (input.method || 'GET').toUpperCase()
    const pathAndQuery = input.pathAndQuery || '/'
    const origin = input.origin || ''
    const url = buildUrlString(origin, pathAndQuery, input.url)
    const carrierText =
      input.carrierText !== undefined
        ? input.carrierText
        : buildCarrierText(method, pathAndQuery, requestHeaders, rawRequestBody)
    const requestPlaneVaultScrubbed = hasVaultScrubbedRequestPlane({
      pathAndQuery,
      requestHeaders,
      rawRequestBody,
      carrierText,
    })
    if (this.assertCleanRequestPlane && requestPlaneVaultScrubbed) {
      assertCleanKernelRequestPlane(
        { exchangeId: input.exchangeId, pathAndQuery, requestHeaders, rawRequestBody, carrierText },
        'HostFactLog.recordExchange',
      )
    }

    const oobCallbacks = Object.freeze((input.oobCallbacks ?? []).map(freezeSideChannel))

    const fact: HostExchangeFact = freezeCompact({
      ...pickKeys(input, FACT_SCALAR_KEYS),
      seq,
      exchangeId,
      op: input.op || undefined,
      method,
      url,
      origin,
      pathAndQuery,
      status: input.status,
      requestHeaders,
      rawRequestBody,
      responseHeaders,
      rawResponseBody,
      actor,
      actorRole,
      actorPrivilege:
        primaryIdentity.source === 'typed' && actorRole !== null ? actorRole : undefined,
      actorTenant,
      ambientAuth,
      sameSite,
      credentialPlacement,
      wireCredentialProvenance,
      setCookieSameSiteByName:
        Object.keys(setCookieMap).length > 0 ? Object.freeze(setCookieMap) : undefined,
      requestPlaneVaultScrubbed: requestPlaneVaultScrubbed ? true : undefined,
      hostExpressionChallenge: freezeShallow(input.hostExpressionChallenge),
      hostTimingChallenge: freezeShallow(input.hostTimingChallenge),
      hostBooleanPair: freezeShallow(input.hostBooleanPair),
      hostRedirectCanary: freezeShallow(input.hostRedirectCanary),
      hostWebhookKey: freezeShallow(input.hostWebhookKey),
      oobCallbacks,
      operation: stampOperation({ origin, method, pathAndQuery, requestHeaders, rawRequestBody }),
      durationMs: Math.max(0, Number.isFinite(input.durationMs ?? 0) ? (input.durationMs ?? 0) : 0),
      armProvenance: resolveCanonicalArmWithProvenance(
        input.sessionRole,
        input.arm,
        input.armProvenance,
      ).provenance,
      sessionId: resolvedSessionId,
      consumedCapabilities: freezeStringList(input.consumedCapabilities),
      emittedCapabilities: freezeStringList(input.emittedCapabilities),
      observedResponseDigests: freezeStringList(input.observedResponseDigests),
      injectedRequestDigests: freezeStringList(input.injectedRequestDigests),
      cryptoAttestations: input.cryptoAttestations
        ? Object.freeze(input.cryptoAttestations.map(a => Object.freeze({ ...a })))
        : undefined,
      correlationIds: freezeStringList(input.correlationIds),
      carrierText,
      secretMatches: freezeStringList(input.secretMatches),
      artifact: input.artifact ? Object.freeze({ ...input.artifact }) : input.artifact,
      wireAuthCustody: Ports.freezeHostWireAuthCustody(input.wireAuthCustody),
      csrfWireBinding: Ports.freezeWireCsrfBinding(input.csrfWireBinding),
      armIdentity: sealArmIdentity(input.armIdentity),
      ...sealCustodyFields(input),
      responseSetCookieHeaderTruncated:
        input.responseSetCookieHeaderTruncated === true || undefined,
    })
    this.exchanges.set(exchangeId, fact)
    const signed = this.signingKey ? this.hostSigned(exchangeId, fact, this.signingKey) : fact
    for (const cb of oobCallbacks) recordOnce(this.oobEvents, cb)
    if (this.boundOrder.kind === 'clocked' && this.rebuiltSourceSigned === null)
      this.orderStamps.set(exchangeId, this.boundOrder.clock.stamp())
    return signed
  }

  /**
   * CO-S2 (R3-05): a keyed log signs every fact itself (the projection reads the recorded fact back); a caller-preset
   * `hostSignature` the host key does not verify un-records the exchange and throws (never kept as host-signed).
   */
  private hostSigned(exchangeId: ExchangeId, fact: HostExchangeFact, key: string) {
    const { hostSignature: preset, ...unsigned } = fact
    const entry = this.projectFactToHostEntry(unsigned)
    if (preset && !verifyHostRecordSignature({ ...entry, hostSignature: preset }, key)) {
      this.exchanges.delete(exchangeId)
      throw new Error(`HostFactLog.recordExchange: forged hostSignature on ${fact.exchangeId}`)
    }
    const hostSignature = signHostRecord(entry, key)
    const signedFact: HostExchangeFact = Object.freeze({ ...unsigned, hostSignature })
    this.exchanges.set(exchangeId, signedFact)
    this.signedEntries.set(exchangeId, freezeHostEntry({ ...entry, hostSignature }))
    return signedFact
  }

  recordOobEvent(
    event: HostOobCallbackFact | ReceiptOobEvent | HostOobEvent,
  ): Readonly<HostOobCallbackFact> {
    return recordOnce(this.oobEvents, freezeSideChannel(event))
  }

  recordBrowserTrace(trace: ReceiptBrowserTrace | HostBrowserTrace): Readonly<HostBrowserTrace> {
    return recordOnce(this.browserTraces, freezeSideChannel(trace as HostBrowserTrace))
  }

  recordAsyncPoll(poll: HostAsyncPollRecord): Readonly<HostAsyncPollRecord> {
    return recordOnce(this.asyncPolls, freezeSideChannel(poll))
  }

  private rememberSignedEntry(entry: HostTranscriptEntry | undefined): void {
    const key = entry?.hostSignature ? parseExchangeId(entry.exchangeId) : null
    if (!entry || key === null) return
    const frozen = freezeHostEntry(entry)
    // A rebuilt log keeps the source signature apart from any entry its own key signed on re-record.
    this.rebuiltSourceSigned?.set(key, frozen)
    if (!this.signedEntries.has(key)) this.signedEntries.set(key, frozen)
  }

  private recordSideChannels(
    src:
      | {
          oobEvents?: readonly (HostOobCallbackFact | ReceiptOobEvent | HostOobEvent)[]
          browserTraces?: readonly (ReceiptBrowserTrace | HostBrowserTrace)[]
          asyncPollRecords?: readonly HostAsyncPollRecord[]
        }
      | null
      | undefined,
  ): void {
    if (!src) return
    for (const oob of src.oobEvents ?? []) this.recordOobEvent(oob)
    for (const tr of src.browserTraces ?? []) this.recordBrowserTrace(tr)
    for (const poll of src.asyncPollRecords ?? []) this.recordAsyncPoll(poll)
  }

  /** Strictly read-only lookup of an immutable host fact. */
  getExchange(id: string): Readonly<HostExchangeFact> | undefined {
    const key = parseExchangeId(id)
    return key === null ? undefined : this.exchanges.get(key)
  }

  /** Host-authoritative capability emission/consumption summary for Auto-DAG causal inference. */
  getExchangeCapabilityFlow(id: string): HostExchangeCapabilityFlow | undefined {
    const fact = this.getExchange(id)
    if (!fact) return undefined
    const emitted = dedupNonEmpty([
      ...(fact.emittedCapabilities ?? []),
      ...(fact.cryptoAttestations ?? []).map(att => att.derivedCapabilityId),
    ])
    const consumed = dedupNonEmpty([
      ...(fact.consumedCapabilities ?? []),
      fact.consumedCapabilityId,
      fact.actor?.startsWith('cap:') ? fact.actor : undefined,
    ])
    return Object.freeze({
      exchangeId: fact.exchangeId,
      seq: fact.seq,
      arm: resolveCanonicalArm(fact.sessionRole, fact.arm),
      timestampMs: fact.timestampMs,
      emitted: Object.freeze(emitted),
      consumed: Object.freeze(consumed),
      cryptoAttestations: fact.cryptoAttestations ?? Object.freeze([]),
    })
  }

  getOobEvent(id: string): Readonly<HostOobCallbackFact> | undefined {
    return this.oobEvents.get(id)
  }
  getBrowserTrace(id: string): Readonly<HostBrowserTrace> | undefined {
    return this.browserTraces.get(id)
  }
  getAsyncPoll(id: string): Readonly<HostAsyncPollRecord> | undefined {
    return this.asyncPolls.get(id)
  }
  listOobEvents(): readonly Readonly<HostOobCallbackFact>[] {
    return [...this.oobEvents.values()]
  }
  listBrowserTraces(): readonly Readonly<HostBrowserTrace>[] {
    return [...this.browserTraces.values()]
  }
  listAsyncPolls(): readonly Readonly<HostAsyncPollRecord>[] {
    return [...this.asyncPolls.values()]
  }

  /** Exchanges sorted by host monotonic `seq` (`startedAt`/`timestampMs` tie-break); worker ID order is NEVER trusted. */
  orderedExchanges(ids?: readonly string[]): readonly Readonly<HostExchangeFact>[] {
    const list: HostExchangeFact[] = []
    if (ids) {
      for (const id of dedupNonEmpty(ids)) {
        const fact = this.getExchange(id)
        if (fact) list.push(fact)
      }
    } else {
      list.push(...this.exchanges.values())
    }
    list.sort((a, b) =>
      a.seq !== b.seq
        ? a.seq - b.seq
        : (a.startedAt ?? a.timestampMs ?? 0) - (b.startedAt ?? b.timestampMs ?? 0),
    )
    return Object.freeze(list)
  }

  /** H-13 / R3-H-5 / QA-A306F7B55 / R3-05: host-observed SameSite bound to the authenticating cookie (`'Lax'` default). */
  resolveSameSite(exchangeId: string): string | null {
    const fact = this.getExchange(exchangeId)
    if (!fact || fact.credentialPlacement?.mixed || fact.ambientAuth !== 'cookie') return null
    const authCookie = fact.credentialPlacement?.authenticatingCookieName?.trim().toLowerCase()
    if (!authCookie) return 'Lax'
    const fTime = exchangeTimingOf(fact),
      fUnstamped = fact.startedAt === undefined && fact.endedAt === undefined,
      factSide = sideOf(fact)
    const settledItems: SettledSameSite[] = []
    let settled: string | null = null,
      tighten: string | null = null
    for (const item of this.orderedExchanges()) {
      const bound =
        item.exchangeId !== fact.exchangeId && isBoundSameSiteCandidate(factSide, sideOf(item))
      const found = bound ? lookupBoundSameSite(item.setCookieSameSiteByName, authCookie) : null
      if (!found) continue
      const iTime = exchangeTimingOf(item),
        win = iTime.kind === 'windowed' && fTime.kind === 'windowed',
        priorSeq = item.seq < fact.seq,
        before = win
          ? iTime.endedAtMs < fTime.startedAtMs
          : fUnstamped && item.startedAt === undefined && item.endedAt === undefined && priorSeq
      if (before) {
        settledItems.push(
          win
            ? { start: iTime.startedAtMs, end: iTime.endedAtMs, value: found }
            : { start: item.seq, end: item.seq, value: found },
        )
      } else if (
        priorSeq ||
        (win && iTime.startedAtMs <= fTime.startedAtMs && iTime.endedAtMs >= fTime.startedAtMs)
      ) {
        tighten = stricterSameSite(tighten, found === 'Strict' ? 'Strict' : 'Lax')
      }
    }
    let maxStart = -Infinity
    for (const s of settledItems) if (s.start > maxStart) maxStart = s.start
    for (const s of settledItems)
      if (s.end >= maxStart) settled = stricterSameSite(settled, s.value)
    const custody = custodyAttestedSameSite(fact.wireCredentialProvenance, authCookie)
    const base =
      settled !== null && custody !== null
        ? stricterSameSite(settled, custody)
        : (settled ?? custody)
    const own = lookupBoundSameSite(fact.setCookieSameSiteByName, authCookie) ?? fact.sameSite
    return stricterSameSite(tighten, base ?? (own === 'Strict' ? 'Strict' : 'Lax'))
  }

  /** Plane-2: scrubbed worker-facing view of a host fact via `EgressSanitizer` (NEVER mutates the stored fact). */
  buildWorkerView(
    id: string,
    sanitizer: Ports.EgressSanitizerPort | undefined = this.sanitizer,
    channel: Ports.KernelEgressChannel = 'worker_rpc',
  ): WorkerExchangeView | undefined {
    const fact = this.getExchange(id)
    if (!fact) return undefined
    if (!sanitizer) {
      throw new Error(
        'HostFactLog.buildWorkerView requires an injected EgressSanitizer (fail-closed; no unsanitized fallback).',
      )
    }
    return freezeCompact({
      seq: fact.seq,
      exchangeId: fact.exchangeId,
      op: fact.op || undefined,
      method: fact.method,
      url: sanitizer.redactText(fact.url, channel),
      origin: fact.origin,
      pathAndQuery: sanitizer.redactText(fact.pathAndQuery, channel),
      status: fact.status,
      // systemic-7f3a7c1298: an unrecorded request header plane stays unrecorded in the worker view.
      requestHeaders:
        fact.requestHeaders === null
          ? null
          : Object.freeze(sanitizer.sanitizeHttpHeaders({ ...fact.requestHeaders }, channel)),
      requestBody:
        fact.rawRequestBody !== null ? sanitizer.redactText(fact.rawRequestBody, channel) : null,
      responseHeaders: Object.freeze(
        sanitizer.sanitizeHttpHeaders({ ...fact.responseHeaders }, channel),
      ),
      responseBody:
        fact.rawResponseBody !== null ? sanitizer.redactText(fact.rawResponseBody, channel) : null,
      actor: fact.actor,
      actorRole: fact.actorRole,
      actorTenant: fact.actorTenant,
      durationMs: fact.durationMs,
    })
  }

  /** Project one host fact onto `ImpactStep` strictly from host-recorded data. */
  toImpactStep(
    exchangeId: string,
    overrides?: { arm?: ImpactStep['arm']; evidenceRole?: string },
  ): ImpactStep | undefined {
    const fact = this.getExchange(exchangeId)
    if (!fact) return undefined
    const reading = sealedResponseJson(fact)
    const json = reading.kind === 'read' ? reading.json : undefined
    const requestJson =
      fact.rawRequestBody !== null ? requestJsonOf(fact.rawRequestBody) : undefined
    const evidenceRole = overrides?.evidenceRole ?? fact.evidenceRole
    return omitUndefined({
      id: fact.exchangeId,
      origin: fact.origin || undefined,
      arm: resolveCanonicalArm(fact.sessionRole, overrides?.arm ?? fact.arm),
      method: fact.method,
      route: (fact.pathAndQuery || '/').split('?')[0] || '/',
      pathAndQuery: fact.pathAndQuery || '/',
      status: fact.status,
      actor: {
        handle: fact.actor,
        role: fact.actorRole,
        tenant: fact.actorTenant,
        auth: fact.ambientAuth,
        sameSite: this.resolveSameSite(exchangeId),
      },
      json,
      body: fact.rawResponseBody !== null ? fact.rawResponseBody : undefined,
      requestJson,
      // BH67: `requestJson` folds a repeated key last-wins; the unfolded (ambiguous) wire text rides beside it.
      requestBody:
        fact.rawRequestBody !== null && requestJsonReading(fact.rawRequestBody).kind === 'ambiguous'
          ? fact.rawRequestBody
          : undefined,
      // systemic-26b15aeae5 / systemic-7f3a7c1298: an observed empty header plane stays `{}` (omitting it would rebuild
      // as unrecorded); an unrecorded plane is omitted, never signed as an observed `{}`.
      requestHeaders: fact.requestHeaders === null ? undefined : { ...fact.requestHeaders },
      responseHeaders: projectedResponseHeaders(fact, reading),
      secretMatches:
        fact.secretMatches && fact.secretMatches.length > 0 ? [...fact.secretMatches] : undefined,
      evidenceRole: evidenceRole || undefined,
      durationMs: fact.durationMs,
      startedAt: fact.startedAt,
      endedAt: fact.endedAt,
    })
  }

  private projectBaseEntry(
    fact: HostExchangeFact,
    overrides: Loose<{ arm: ImpactStep['arm']; evidenceRole: string }> | undefined,
    fallbackCapId: boolean,
  ): ReceiptTranscriptEntry {
    const evidenceRole =
      overrides?.evidenceRole ?? fact.evidenceRole ?? fact.sessionRole ?? undefined
    const step = this.toImpactStep(
      fact.exchangeId,
      omitUndefined({ arm: overrides?.arm, evidenceRole: evidenceRole || undefined }),
    )!
    const consumedCapabilities = fallbackCapId
      ? fact.consumedCapabilities?.length
        ? [...fact.consumedCapabilities]
        : fact.consumedCapabilityId
          ? [fact.consumedCapabilityId]
          : undefined
      : cloneList(fact.consumedCapabilities)
    return omitUndefined({
      ...pickKeys(fact, BASE_ENTRY_KEYS),
      exchangeId: fact.exchangeId,
      step,
      durationMs: fact.durationMs,
      op: fact.op || undefined,
      seq: fact.seq,
      origin: fact.origin || undefined,
      consumedCapabilities,
      carrierText: fact.carrierText || undefined,
      evidenceRole: evidenceRole || undefined,
      requestPlaneVaultScrubbed: fact.requestPlaneVaultScrubbed ? true : undefined,
    })
  }

  /** Project the host log onto a `ReceiptTranscript` ordered by host `seq`. */
  toReceiptTranscript(options?: {
    armOverrides?: ReadonlyMap<string, ImpactStep['arm']>
    evidenceRoleOverrides?: ReadonlyMap<string, string>
  }): ReceiptTranscript {
    const entries = this.orderedExchanges().map(fact =>
      this.projectBaseEntry(
        fact,
        {
          arm: options?.armOverrides?.get(fact.exchangeId),
          evidenceRole: options?.evidenceRoleOverrides?.get(fact.exchangeId),
        },
        false,
      ),
    )
    return omitUndefined({
      entries,
      oobEvents: cloneValues(this.oobEvents.values()),
      browserTraces: cloneValues(this.browserTraces.values()),
      runId: this.runId || undefined,
    })
  }

  private projectFactToHostEntry(
    fact: HostExchangeFact,
    overrides?: { arm?: ImpactStep['arm']; evidenceRole?: string },
  ): HostTranscriptEntry {
    const observedResponseDigests = fact.observedResponseDigests?.length
      ? [...fact.observedResponseDigests]
      : fact.rawResponseBody !== null
        ? [sha256Hex(fact.rawResponseBody)]
        : undefined
    return omitUndefined({
      ...this.projectBaseEntry(fact, overrides, true),
      ...pickKeys(fact, HOST_ENTRY_SCALAR_KEYS),
      ...pickKeys(fact, HOST_CUSTODY_SEAL_KEYS),
      // C60-S8a: a real host clock stamp or none (omitted); `seq` is an order rank, never a timestamp.
      timestampMs: fact.timestampMs ?? fact.startedAt,
      actorPersona: fact.actor,
      actorTenant: fact.actorTenant !== null ? fact.actorTenant : undefined,
      emittedCapabilities: cloneList(fact.emittedCapabilities),
      observedResponseDigests,
      injectedRequestDigests: cloneList(fact.injectedRequestDigests),
      cryptoAttestations: fact.cryptoAttestations?.map(a => ({ ...a })),
      correlationIds: cloneList(fact.correlationIds),
      // CO-S1: the broker's Set-Cookie cut flag rides inside the HMAC-covered entry.
      responseSetCookieHeaderTruncated: fact.responseSetCookieHeaderTruncated,
    })
  }

  /** Project the host log onto a `HostSignedTranscript` for unified 1-hop / multi-hop verification. */
  toHostSignedTranscript(options?: {
    armOverrides?: ReadonlyMap<string, ImpactStep['arm']>
    evidenceRoleOverrides?: ReadonlyMap<string, string>
    signingKey?: string
  }): HostSignedTranscript {
    const effectiveSigningKey = options?.signingKey ?? this.signingKey
    const entries: HostTranscriptEntry[] = this.orderedExchanges().map(fact => {
      // Signatures cover the signed entry: project only explicit overrides that differ from it.
      const signed = this.signedEntries.get(mintExchangeId(fact.exchangeId))
      const armOverride = options?.armOverrides?.get(fact.exchangeId)
      const roleOverride = options?.evidenceRoleOverrides?.get(fact.exchangeId)
      if (signed) {
        const armDiffers = armOverride !== undefined && armOverride !== signed.step.arm
        const roleDiffers =
          roleOverride !== undefined &&
          roleOverride !== (signed.evidenceRole ?? signed.step.evidenceRole)
        if (!armDiffers && !roleDiffers) return signed
        return {
          ...signed,
          ...(roleDiffers ? { evidenceRole: roleOverride } : {}),
          step: {
            ...signed.step,
            ...(armDiffers ? { arm: armOverride } : {}),
            ...(roleDiffers ? { evidenceRole: roleOverride } : {}),
          },
        }
      }
      const entry = this.projectFactToHostEntry(
        fact,
        omitUndefined({ arm: armOverride, evidenceRole: roleOverride }),
      )
      return effectiveSigningKey && !entry.hostSignature
        ? { ...entry, hostSignature: signHostRecord(entry, effectiveSigningKey) }
        : entry
    })
    return omitUndefined({
      entries,
      oobEvents: cloneValues(this.oobEvents.values()),
      browserTraces: cloneValues(this.browserTraces.values()),
      asyncPollRecords: cloneValues(this.asyncPolls.values()),
      runId: this.runId || undefined,
    })
  }

  /**
   * L9-05 K1: a scoped copy of this log under the closed `ScopeEdits`, built by the key holder. An entry is re-signed only
   * if it verified BEFORE the edit; a rebuilt or keyless log signs and attests nothing. The copy verifies, never signs.
   */
  scopedProjection(edits: ScopeEdits, opts: { readonly runId: string }): HostFactLog {
    const key = this.inProcessKey()
    const transcript = this.toHostSignedTranscript()
    const signer: HostEntrySigner<HostTranscriptEntry> | null =
      key === undefined
        ? null
        : { verify: e => verifyHostRecordSignature(e, key), sign: e => signHostRecord(e, key) }
    const entries = (transcript.entries ?? []).map(e =>
      projectScopedEntry(e as HostTranscriptEntry, edits, signer),
    )
    return HostFactLog.fromTranscript(
      { ...transcript, entries },
      key === undefined ? { runId: opts.runId } : { runId: opts.runId, attestationKey: key },
    )
  }

  /** Construct an immutable `HostFactLog` from a `ReceiptTranscript` or `HostSignedTranscript`. */
  static fromTranscript(
    transcript: ReceiptTranscript | HostSignedTranscript,
    options?: HostFactLogRebuildOptions,
  ): HostFactLog {
    const { attestationKey, ...logOptions } = options ?? {}
    if (attestationKey !== undefined && logOptions.signingKey !== undefined)
      throw new Error(
        'HostFactLog.fromTranscript: attestationKey and signingKey exclude each other',
      )
    const runId = logOptions.runId ?? transcript.runId
    const log = new HostFactLog(omitUndefined({ ...logOptions, runId: runId || undefined }))
    log.rebuiltSourceSigned = new Map()
    const seen = new Set<string>()
    ;(transcript.entries ?? []).forEach((rawEntry, index) => {
      const entry = rawEntry as HostTranscriptEntry
      // c60-cd586bcd7f: one exchange id names ONE source entry, so an earlier (forged) entry never shadows a later
      // verified one (the fact keeps the first record; the source map the last).
      if (seen.has(entry.exchangeId))
        throw new Error(`HostFactLog.fromTranscript: duplicate exchange id ${entry.exchangeId}`)
      seen.add(entry.exchangeId)
      // A keyed rebuild verifies the SOURCE entry's signature itself (a forged one throws, never re-signed); the log then
      // signs its own projection, so a verified source never fails against a re-projection of the rebuilt fact.
      // An `attestationKey` verifies the same way but signs nothing: an unsigned entry stays unsigned and unattested.
      const key = logOptions.signingKey
      const verifyKey = key ?? attestationKey
      const verified = Boolean(verifyKey && verifyHostRecordSignature(entry, verifyKey))
      if (verifyKey && entry.hostSignature && !verified)
        throw new Error(`HostFactLog.fromTranscript: forged hostSignature on ${entry.exchangeId}`)
      const step = entry.step
      const rawResp = typeof step.body === 'string' ? step.body : stringifyJsonOrRaw(step.json)
      // QA-A66FA24EF n4: the raw wire body (unfolded repeated keys) wins over `requestJson`.
      const rawReq = signedEntryRequestBody(entry)
      const hasActorPriv = entry.actorPrivilege !== undefined
      log.recordExchange(
        omitUndefined({
          ...pickKeys(entry, TRANSCRIPT_PASSTHROUGH_KEYS),
          ...pickKeys(
            rawEntry as Pick<HydratableEntry, HostWireBindingKey>,
            HOST_WIRE_BINDING_KEYS,
          ),
          seq: seqOrIndex(entry.seq, index),
          exchangeId: entry.exchangeId,
          op: entry.op || undefined,
          method: step.method,
          origin: entry.origin ?? '',
          pathAndQuery: step.pathAndQuery ?? step.route ?? '/',
          status: step.status,
          requestHeaders: step.requestHeaders ?? null,
          rawRequestBody: rawReq,
          responseHeaders: step.responseHeaders ?? null,
          rawResponseBody: rawResp,
          actor:
            entry.actorPersona !== undefined ? entry.actorPersona : (step.actor.handle ?? null),
          actorPrivilege: hasActorPriv ? entry.actorPrivilege : undefined,
          actorRole: !hasActorPriv ? step.actor.role : undefined,
          actorRoleLabel: entry.actorRoleLabel ?? null,
          actorTenant: entry.actorTenant !== undefined ? entry.actorTenant : step.actor.tenant,
          ambientAuth: step.actor.auth,
          sameSite: step.actor.sameSite ?? undefined,
          durationMs: entry.durationMs ?? step.durationMs ?? 0,
          arm: step.arm,
          evidenceRole: (entry.evidenceRole ?? step.evidenceRole) || undefined,
          sessionId: resolveEntrySessionId(entry.sessionId, entry.wireCredentialProvenance),
          secretMatches: step.secretMatches,
          responseSetCookieHeaderTruncated: entry.responseSetCookieHeaderTruncated,
          ...rebuiltCustodyFields(entry, verified),
          ...(key ? { hostSignature: undefined } : {}),
        }),
      )
      log.rememberSignedEntry(entry)
      if (attestationKey && verified) log.rebuildVerifiedIds.add(mintExchangeId(entry.exchangeId))
    })
    log.recordSideChannels(transcript)
    return log
  }

  /**
   * Record a brokered HTTP exchange + request into this log. REQUIRED `bodyTruncated` (broker's real cut flag): non-`false`
   * stamps reserved `x-kovo-truncated` so the seal reads a cut capture; kernel fails closed (FIX-QA-3E3142DEB-REQUIRED-BODY-TRUNCATED).
   */
  recordBrokerExchange(
    exchangeId: string,
    request: Ports.KernelBrokerRequestPort,
    exchange: Ports.KernelBrokerExchangePort & {
      readonly bodyTruncated: boolean
      readonly egressIp?: string | null
    },
    meta?: {
      arm?: ImpactStep['arm']
      armProvenance?: ArmProvenance
      actorRoleLabel?: string | null
      actorRole?: RoleName | null
      actorPrivilege?: RoleName | null
      actorTenant?: string | null
      evidenceRole?: string
      startedAt?: number
      wireAuthCustody?: Ports.HostWireAuthCustody
      csrfWireBinding?: Ports.WireCsrfBinding
      armIdentity?: HostArmIdentity
    },
  ): Readonly<HostExchangeFact> {
    return this.recordExchange(
      omitUndefined({
        ...pickKeys(meta, BROKER_META_KEYS),
        exchangeId,
        op: 'http',
        method: exchange.method || request.method,
        origin: exchange.origin || request.origin,
        pathAndQuery: exchange.pathAndQuery || request.pathAndQuery,
        status: exchange.status,
        requestHeaders: {
          ...withoutWireRespellings(request.headers ?? {}, exchange.reqHeaders ?? {}),
          ...(exchange.reqHeaders ?? {}),
        },
        rawRequestBody: request.body ?? null,
        responseHeaders:
          exchange.bodyTruncated === false
            ? (exchange.respHeaders ?? null)
            : { ...(exchange.respHeaders ?? {}), [BROKER_CUT_MARK_HEADER]: '1' },
        rawResponseBody: exchange.body,
        actor: exchange.personaHandle ?? request.persona ?? null,
        durationMs: exchange.durationMs,
        endedAt: meta?.startedAt !== undefined ? meta.startedAt + exchange.durationMs : undefined,
        timestampMs: Number.isFinite(meta?.startedAt) ? meta?.startedAt : undefined, // hop start; else unattested
        egressIp: exchange.egressIp || undefined,
        arm: meta?.arm || undefined,
        evidenceRole: meta?.evidenceRole || undefined,
        sessionId: request.session || undefined,
        // ABN R8: one stamp rule with the live seam (`factActorWitnessOf`): a persona hop's provenance only.
        wireCredentialProvenance: Ports.personaHopWireProvenance(
          Boolean(request.persona),
          exchange.wireCredentialProvenance,
        ),
        secretMatches: exchange.secretMatches?.length
          ? exchange.secretMatches.map(m => m.sha256Prefix)
          : undefined,
        jarLineage: exchange.jarLineage,
        // The broker's egress arm identity by default (as `jarLineage`); an explicit `meta.armIdentity` wins.
        armIdentity: meta?.armIdentity ?? exchange.armIdentity,
        responseSetCookieHeaderTruncated:
          exchange.responseSetCookieHeaderTruncated === true || undefined,
      }),
    )
  }
}
