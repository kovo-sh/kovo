/**
 * KIS sanitization: the secret-free projection of a Kernel-Input Snapshot that keeps kernel equality semantics.
 *
 * Sealing is keyed by VALUE, not by plane. A first walk reads every credential of the capsule out of the slot that names
 * it (a credential JSON member, form or multipart field, query parameter, auth header, cookie); a second walk writes the
 * same `kis-fp-<sha256/64>` fingerprint wherever that value is spelled: raw JSON text and its parsed copy, a path, a
 * `Location`, an HTML link, a header. Equal credentials stay equal and distinct ones distinct on every plane, so a veto
 * that ties an issued token to the request that presents it reads the same on replay. What no slot names still runs
 * through `redact()`; host-minted canaries and scrub placeholders are kept.
 *
 * Header credentials are judged by the canonical sensitive-header predicate plus the kernel's own per-exchange
 * principal-credential predicate (host-attested custody names). Every recorded exchange of every capsule family
 * (`kis-capsule-arms.ts`) runs through the one {@link sanitizeExchangePlanes}. Pure, idempotent, zero I/O.
 */
import { isSensitiveHttpHeaderName } from '../../../secret-redaction.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { carrierLine } from '../../kernel/causal/adapters/jwt-forgery-gate.ts'
import { isRequestSlot } from '../../kernel/support/jwt-wire-carrier.ts'
import { exchangeAuthHeaderPredicate } from '../../kernel/support/request-credentials.ts'
import type { WireHeadersLike } from '../../kernel/wire-leaves.ts'
import type { RawFactExchangeInput } from '../../kernel/fact-graph/types.ts'
import type {
  BindingLedgerEntry,
  BindingLedgerRefusal,
  HostOrderSpan,
} from '../../kernel/support/binding-ledger-types.ts'
import { setCookieLines } from '../../core/http/html-wire-codec.ts'
import {
  authzCoreCanariesOf,
  authzCoreOf,
  type KisAuthzCoreCapsule,
  type KisAuthzSighting,
} from './kis-authz-core-shape.ts'
import { mintWireSpellings } from '../coding-prove/prove-handle-subst.ts'
import { type KisArm, kisArmsOf, kisPayloadOf, mapKisArms } from './kis-capsule-arms.ts'
import type { KisCausalProofInput } from './kis-causal-capsule.ts'
import { type ClosedTags, closedTagOf } from './kis-closed-tags.ts'
import { sanitizeCausalLeaves, wireCopyRecordsOf } from './kis-causal-leaves.ts'
import {
  capsuleShieldedCanariesOf,
  type RecordedBodyPlanes,
  sanitizeKisBinaryCustody,
  syncDeclaredLength,
} from './kis-wire-fidelity.ts'
import { sanitizeKisRequestCustody } from './kis-request-custody.ts'
import {
  credentialSlotSeal,
  type CredentialSlotSeal,
  isKisCredentialKey,
} from './kis-credential-slot-seal.ts'
import { fieldScopeShieldsOf } from './kis-field-scope-capsule.ts'
import { withDistinctRedactions } from './kis-self-grant-capsule.ts'
import { sanitizeEnrollmentScenario } from './kis-enrollment-sanitize.ts'
import { declaredParametersOf } from './kis-declared-route-codec.ts'
import { fingerprintOf } from './kis-fingerprint.ts'
import { isCredentialNumber, sanitizeBodyText, sealCredentialFields } from './kis-body-seal.ts'
import {
  type CapsuleValueSeal,
  capsuleValueSealOf,
  type CollectedCredentials,
  collectingSeal,
  decodedPathSegmentsOf,
  type SealedCredentialText,
  sealedCredentialText,
} from './kis-value-seal.ts'
import { redactUrlText } from './kis-param-pair-seal.ts'
import { DIRECT_TEXT_WORK, type KisTextWork } from './kis-text-work.ts'
import { sanitizeCustodyPlane } from './kernel-input-custody-codec.ts'
import { sanitizeJarTakeovers } from './kis-takeover-db-codecs.ts'
import type { KernelInputSnapshotV1, KisFact, KisPolicyPremise } from './kernel-input-snapshot.ts'
import type { SealedHostBindingLedger } from '../../kernel/support/binding-ledger-types.ts'

/** One text no slot names. */
const sanitizeText = (v: string, shield: CapsuleValueSeal): string =>
  shield.redact(shield.sealText(v))

/** One named string field: a credential-keyed value -> its slot seal, any other -> {@link sanitizeText}. */
const sanitizeField = (k: string, v: string, shield: CapsuleValueSeal): string =>
  isKisCredentialKey(k) ? shield.sealSlot(v) : sanitizeText(v, shield)

/** Whether a header's value is one URL reference (RFC 9110 §8.7, §10.1.3, §10.2.2): its query pairs keep their names. */
const isUrlField = (name: string): boolean =>
  name === 'referer' || name === 'location' || name === 'content-location'

/** One non-credential header value. */
const sanitizePlainHeader = (name: string, v: string, shield: CapsuleValueSeal): string =>
  isUrlField(name.toLowerCase()) ? redactUrlText(v, shield) : sanitizeText(v, shield)

/** One decoded plane of an exchange, which every capsule of the run records as the same object. */
const sanitizeRecordedValue = (v: unknown, shield: CapsuleValueSeal): unknown =>
  v === null || typeof v !== 'object'
    ? sanitizeValue(v, shield)
    : shield.rewrite({ kind: 'value' }, v, own => sanitizeValue(v, own) as object)

/** Sanitizes every depth. `path` holds only the ancestors of `v`, so a shared (acyclic) reference is still sanitized. */
function sanitizeValue(
  v: unknown,
  shield: CapsuleValueSeal,
  path: WeakSet<object> = new WeakSet(),
): unknown {
  if (typeof v === 'string') return sanitizeText(v, shield)
  if (v === null || typeof v !== 'object') return v
  // A cycle has no sealable form: fail closed, never hand the raw (unredacted) ancestor back.
  if (path.has(v)) throw new TypeError('KIS sanitize: cyclic value cannot be sealed')
  path.add(v)
  const sanitized = sanitizeObject(v, shield, path)
  path.delete(v)
  return sanitized
}

function sanitizeObject(v: object, shield: CapsuleValueSeal, path: WeakSet<object>): unknown {
  const field = (k: unknown, x: unknown): unknown =>
    typeof x === 'string' && typeof k === 'string'
      ? sanitizeField(k, x, shield)
      : typeof k === 'string' && isCredentialNumber(k, x)
        ? shield.sealSlot(String(x))
        : sanitizeValue(x, shield, path)
  if (Array.isArray(v)) return v.map(x => sanitizeValue(x, shield, path))
  // Map / Set / byte values are persisted by `recordKernelCall`, so they are sanitized like plain objects / text.
  if (v instanceof Map) return new Map([...v].map(([k, x]) => [k, field(k, x)]))
  if (v instanceof Set) return new Set([...v].map(x => sanitizeValue(x, shield, path)))
  // Bytes are never rewritten (a redacted archive / PDF breaks its CRCs): secret-free bytes stay verbatim, else withheld.
  if (v instanceof Uint8Array) return shield.scanBytes(v).kind === 'clean' ? v : new Uint8Array(0)
  // `fromEntries` defines own properties: `out[k] = x` would run the `__proto__` setter and drop a recorded key.
  return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, field(k, x)]))
}
/**
 * The kernel's own masked-credential predicate (`credKey` yields no principal key, e.g. for a redaction placeholder).
 * A masked value stays verbatim: fingerprinting identical placeholders would mint ONE shared principal key for distinct
 * personas and break replay fidelity (`same_principal_credential_fingerprint`). Bound by `kernel-input-snapshot.ts`.
 */
type KisMaskedCredentialPredicate = (value: string) => boolean

/** A header that is a credential on its own exchange: a canonical sensitive header OR one the kernel's own
 * principal-credential predicate for that exchange accepts (forwarding vocabulary + host-attested custody names). */
const isCredentialHeader = (k: string, isPrincipalCredential: (name: string) => boolean): boolean =>
  isSensitiveHttpHeaderName(k) || isPrincipalCredential(k)

/** The broker / vault-attested custody header names of one exchange (a raw or query-differential arm may name none). */
interface AttestedPlane {
  readonly attestedAuthHeaders?: readonly string[] | null
}

/** What one capsule's exchanges are sanitized against. */
interface CapsuleShield extends CapsuleValueSeal {
  readonly masked: KisMaskedCredentialPredicate
}

/** One cookie `name=value` with its value sealed (quotes kept outside the seal); a nameless one is sealed whole. */
function sealCookiePair(pair: string, seal: CredentialSlotSeal): string {
  const eq = pair.indexOf('=')
  const raw = (eq < 0 ? pair : pair.slice(eq + 1)).trim()
  if (raw === '') return pair
  const isQuoted = raw.length > 1 && raw.startsWith('"') && raw.endsWith('"')
  const sealed = isQuoted ? `"${seal(raw.slice(1, -1))}"` : seal(raw)
  if (eq >= 0) return `${pair.slice(0, eq)}=${sealed}`
  return `${pair.slice(0, pair.length - pair.trimStart().length)}${sealed}`
}

/** A `Set-Cookie` value (every folded line of it) with each cookie's value sealed and its attributes verbatim. */
function sealSetCookie(v: string, seal: CredentialSlotSeal): string {
  let out = ''
  let at = 0
  for (const line of setCookieLines(v)) {
    const start = v.indexOf(line, at)
    const semi = line.indexOf(';')
    const pair = semi < 0 ? line : line.slice(0, semi)
    out += v.slice(at, start) + sealCookiePair(pair, seal)
    at = start + pair.length
  }
  return out + v.slice(at)
}

/** Whether a header holds RFC 9110 §11 credentials or challenges: `auth-scheme` then the secret. */
const isAuthField = (name: string): boolean =>
  name.endsWith('authorization') || name.endsWith('-authenticate')

/**
 * One credential header value sealed at the grain the kernels compare: each cookie value, or the credential past its auth
 * scheme, so the same token presented in a header, a cookie or a body keeps one fingerprint.
 */
function sealCredentialHeader(name: string, v: string, seal: CredentialSlotSeal): string {
  const n = name.trim().toLowerCase()
  if (n === 'cookie')
    return v
      .split(';')
      .map(pair => sealCookiePair(pair, seal))
      .join(';')
  if (n === 'set-cookie') return sealSetCookie(v, seal)
  const from = v.length - v.trimStart().length
  const space = v.indexOf(' ', from)
  const scheme = space < 0 ? '' : v.slice(from, space).toLowerCase()
  return scheme !== '' && (isAuthField(n) || scheme === 'bearer')
    ? `${v.slice(0, space)} ${seal(v.slice(space + 1).trim())}`
    : seal(v)
}

/**
 * One recorded header value, each string of it through `one`. A list keeps its shape and an unrecorded (non-string) value
 * stays verbatim: the kernel reads it as a partly recorded header plane, so its text spelling would fake a full one.
 */
function sealHeaderValue<V extends WireHeadersLike[string]>(
  v: V,
  one: (text: string) => string,
): V {
  const each = (x: unknown): unknown => (typeof x === 'string' ? one(x) : x)
  return (Array.isArray(v) ? v.map(each) : each(v)) as V
}

/** `h` with every value sealed. An own-property copy, like `sanitizeValue`: a header named `__proto__` survives. */
const sealHeaderValues = (
  h: WireHeadersLike,
  one: (name: string, text: string) => string,
): WireHeadersLike =>
  Object.fromEntries(Object.entries(h).map(([k, v]) => [k, sealHeaderValue(v, x => one(k, x))]))

/**
 * Credential headers -> fingerprints (masked placeholders verbatim), everything else -> {@link sanitizePlainHeader}. A
 * header is a credential when it is one on this exchange ({@link isCredentialHeader}), so replay keys principals
 * identically, OR its value is a credential elsewhere in the capsule (`isCredentialLine`), so equality survives. A
 * `Cookie` keeps its pair names: the kernel's guest-jar custody check reads them against the sealed wire atoms.
 */
function principalHeaderSealOf(
  attestedAuthHeaders: readonly string[],
  shield: CapsuleShield,
): (name: string, text: string) => string {
  const { masked: kernelMaskedCredential } = shield
  const isPrincipalCredential = exchangeAuthHeaderPredicate({ attestedAuthHeaders })
  return (k, v) =>
    !shield.isCredentialLine(v, isCredentialHeader(k, isPrincipalCredential))
      ? sanitizePlainHeader(k, v, shield)
      : kernelMaskedCredential(v)
        ? v
        : sealCredentialHeader(k, v, shield.sealSlot)
}

/**
 * Equality-preserving digest of a host credential fingerprint. A blank value (the kernel's "no fingerprint") stays
 * blank so sanitization never mints a principal identity; non-blank values hash over the kernel's `normStr` spelling
 * (trim + lowercase) so values the kernel compares equal stay equal and distinct ones stay distinct.
 */
function sanitizeCredentialFingerprint(v: string): string {
  const norm = v.trim().toLowerCase()
  return norm ? fingerprintOf(norm) : v
}

const sanitizeWireHeaders = (h: WireHeadersLike, shield: CapsuleValueSeal): WireHeadersLike =>
  sealHeaderValues(h, (k, v) =>
    isSensitiveHttpHeaderName(k)
      ? sealCredentialHeader(k, v, shield.sealSlot)
      : sanitizePlainHeader(k, v, shield),
  )

/** The recorded planes of one exchange, whichever arm shape carries them (`KisArm`); an absent plane stays absent. */
interface ExchangePlanes {
  readonly path?: string | null | undefined
  readonly pathAndQuery?: string | null | undefined
  readonly query?: Readonly<Record<string, string>> | undefined
  readonly queryPairs?: KisFact['queryPairs']
  readonly requestHeaders?: WireHeadersLike | null | undefined
  readonly requestBody?: unknown
  readonly requestJson?: unknown
  readonly responseHeaders?: WireHeadersLike | null | undefined
  readonly responseBody?: string | null | undefined
  readonly responseJson?: unknown
  readonly responseBinary?: RawFactExchangeInput['responseBinary'] | undefined
  readonly responseBodyBase64?: string | undefined
  readonly responseBodyTruncated?: boolean | undefined
  readonly requestBodyBase64?: string | undefined
  readonly requestBodyTruncated?: boolean | undefined
  readonly credentialFingerprint?: string | null | undefined
  readonly absentAnonControls?: KisFact['absentAnonControls']
}

/** The recorded request targets of one arm. */
const targetsOf = ({ path, pathAndQuery }: ExchangePlanes): string[] =>
  [path, pathAndQuery].filter(t => typeof t === 'string')

/** The planes {@link sanitizeExchangePlanes} keeps as they are. */
type OwnPlane = 'responseBodyTruncated' | 'requestBodyTruncated'
/** Every plane it rewrites: one added to {@link ExchangePlanes} compiles only once it is listed here or as an own one. */
const SANITIZED_PLANES: ClosedTags<Exclude<keyof ExchangePlanes, OwnPlane>> = {
  path: true,
  pathAndQuery: true,
  query: true,
  queryPairs: true,
  requestHeaders: true,
  requestBody: true,
  requestJson: true,
  responseHeaders: true,
  responseBody: true,
  responseJson: true,
  responseBinary: true,
  responseBodyBase64: true,
  requestBodyBase64: true,
  credentialFingerprint: true,
  absentAnonControls: true,
}

/** An arm without the planes {@link sanitizeExchangePlanes} rewrites: its ids, actors, order stamps and custody. */
const ownFieldsOf = (arm: ExchangePlanes): object =>
  Object.fromEntries(
    Object.entries(arm).filter(([k]) => closedTagOf(SANITIZED_PLANES, k) === 'unrecognized'),
  )

/**
 * Every host record kept as it is beside the sanitized wire planes: claims, personas, canaries, each arm's own fields and
 * the signed database reads of the ledger. A value one of them holds is never sealed on the wire alone.
 */
function verbatimValuesOf(s: KernelInputSnapshotV1): ReadonlySet<string> {
  const { bindingLedger, policyPremise: _p, verdict: _v, runGrantCustody: _c, ...rest } = s
  // A takeover's ids and handle are already kept by the arms and personas they name; its tags are no wire value.
  // A `POST` read's custody holds ids and database digests, no wire value either: it is persisted verbatim.
  // Sealed claims are oracle names.
  const { jarTakeovers: _t, zeroMutationPostReads: _z, sealedClaims: _n, ...kept } = rest
  const core = authzCoreOf(s)
  const arms = kisArmsOf(s).map(({ arm }) => arm)
  const out = new Set<string>()
  // The arms are walked field by field below, never as part of the record that holds them.
  const seen = new Set<object>(arms)
  // The AuthZ core input repeats raw request planes: only its host-signed DB bracket is kept as it is.
  if (core !== undefined) seen.add(core)
  const payload = kisPayloadOf(s)
  // A causal leaf's copies of the wire planes are rewritten with them, so they keep no value as it is.
  if (payload.kind === 'causal')
    for (const copies of wireCopyRecordsOf(payload.capsule.causal)) seen.add(copies)
  const add = (v: unknown): void => {
    if (typeof v === 'string') out.add(v)
    if (v === null || typeof v !== 'object' || v instanceof Uint8Array || seen.has(v)) return
    seen.add(v)
    for (const x of v instanceof Map ? [...v].flat() : v instanceof Set ? v : Object.values(v))
      add(x)
  }
  add(kept)
  if (core?.claim.kind === 'db_row_diff') add(core.claim.effect.bracket)
  for (const arm of arms) add(ownFieldsOf(arm))
  for (const { observation: o } of bindingLedger?.entries ?? [])
    if (o.kind === 'db_create_span') add(o.span)
  for (const { claim } of bindingLedger?.refusals ?? [])
    if (claim.kind === 'db_create_span') add(claim)
  return out
}

/**
 * `sealCredentialFields` bound to one capsule's canaries and slot values: the reviewer's unredacted view, in which only
 * the named credential fields are sealed.
 */
export function credentialFieldSealerOf(
  s: KernelInputSnapshotV1,
): (text: string, headers: WireHeadersLike | null | undefined) => SealedCredentialText {
  const values = new Set<string>()
  const sealText = sealedCredentialText
  const texts = DIRECT_TEXT_WORK
  const collect = (text: unknown, headers: WireHeadersLike | null | undefined): void => {
    if (typeof text === 'string')
      sealCredentialFields(text, headers, { sealSlot: v => (values.add(v), v), sealText, texts })
  }
  for (const { arm } of kisArmsOf(s)) {
    const e: ExchangePlanes = arm
    collect(e.requestBody, e.requestHeaders)
    collect(e.responseBody, e.responseHeaders)
  }
  const sealSlot = credentialSlotSeal(capsuleShieldedCanariesOf(s), values)
  return (text, headers) => sealCredentialFields(text, headers, { sealSlot, sealText, texts })
}

/**
 * The ONE exchange sanitizer, for every arm shape of every capsule family: bodies, paths and queries through
 * canary-shielded `redact()` (parameter names kept), credential fields and the host credential fingerprint -> equality-preserving fingerprints,
 * binary custody byte-exact or withheld, and each declared `Content-Length` re-derived from its sanitized body (the
 * seal's complete / cut reading never moves). `headers` is the arm shape's header spelling (the two kernels compare
 * credentials at different grains). Every other field (ids, order stamps, custody planes) is verbatim.
 */
function sanitizeExchangePlanes<E extends ExchangePlanes>(
  e: E,
  shield: CapsuleValueSeal,
  headers: (h: WireHeadersLike) => WireHeadersLike,
): E {
  const { canaries, scanBytes, isKept } = shield
  const url = (v: string) => redactUrlText(v, shield)
  const { requestHeaders, responseHeaders, responseBinary: binary, absentAnonControls: absent } = e
  const requestBody =
    typeof e.requestBody === 'string'
      ? sanitizeBodyText(e.requestBody, requestHeaders, shield)
      : sanitizeRecordedValue(e.requestBody, shield)
  const responseBody =
    typeof e.responseBody === 'string'
      ? sanitizeBodyText(e.responseBody, responseHeaders, shield)
      : e.responseBody
  const wireBinary =
    isKept && typeof e.responseBodyBase64 === 'string'
      ? sanitizeKisBinaryCustody(e.responseBodyBase64, e.responseBodyTruncated, canaries, scanBytes)
      : null
  const factBinary =
    isKept && binary
      ? sanitizeKisBinaryCustody(binary.bodyBase64, binary.truncated, canaries, scanBytes)
      : null
  const resized = (
    h: WireHeadersLike,
    recorded: RecordedBodyPlanes,
    sealed: RecordedBodyPlanes,
    response: boolean,
  ) => (isKept ? syncDeclaredLength(h, recorded, sealed, response) : h)
  return {
    ...e,
    ...(typeof e.path === 'string' ? { path: url(e.path) } : {}),
    ...(typeof e.pathAndQuery === 'string' ? { pathAndQuery: url(e.pathAndQuery) } : {}),
    ...(e.query ? { query: sanitizeValue(e.query, shield) } : {}),
    ...(e.queryPairs
      ? { queryPairs: e.queryPairs.map(([k, v]) => [k, sanitizeField(k, v, shield)]) }
      : {}),
    ...(requestHeaders
      ? {
          requestHeaders: resized(
            headers(requestHeaders),
            { text: e.requestBody },
            { text: requestBody },
            false,
          ),
        }
      : {}),
    ...(responseHeaders
      ? {
          responseHeaders: resized(
            headers(responseHeaders),
            { text: e.responseBody, base64: e.responseBodyBase64 },
            { text: responseBody, base64: wireBinary?.responseBodyBase64 },
            true,
          ),
        }
      : {}),
    ...(e.requestBody !== undefined ? { requestBody } : {}),
    ...(e.requestJson !== undefined
      ? { requestJson: sanitizeRecordedValue(e.requestJson, shield) }
      : {}),
    ...(e.responseBody !== undefined ? { responseBody } : {}),
    ...(e.responseJson !== undefined
      ? { responseJson: sanitizeRecordedValue(e.responseJson, shield) }
      : {}),
    ...wireBinary,
    ...(isKept ? sanitizeKisRequestCustody(e, scanBytes) : {}),
    ...(factBinary
      ? {
          responseBinary: {
            bodyBase64: factBinary.responseBodyBase64,
            truncated: factBinary.responseBodyTruncated,
          },
        }
      : {}),
    ...(isKept && typeof e.credentialFingerprint === 'string'
      ? { credentialFingerprint: sanitizeCredentialFingerprint(e.credentialFingerprint) }
      : {}),
    // The object ids ride the sent path, so they redact like it.
    ...(absent
      ? {
          absentAnonControls: {
            ...absent,
            targetId: sanitizeText(absent.targetId, shield),
            absentId1: sanitizeText(absent.absentId1, shield),
            absentId2: sanitizeText(absent.absentId2, shield),
          },
        }
      : {}),
  }
}

/** The exact credential header value of a host-forged jwt contract-violation probe (`null`: no host forgery). */
function forgedCredentialLine(c: KisCausalProofInput): string | null {
  if (c.family !== 'jwt_oauth_bypass' || c.forgery.kind !== 'host_forged') return null
  const token = c.forgery.token
  // 2B-Pre-2k2: a custom credential header carries the forged token whole.
  return isRequestSlot(c.carrier) ? null : carrierLine(c.carrier, token)[1]
}

/** C-44: a host-forged token in a query / body slot or (CC0405-D3) beside companion cookies, kept verbatim there (the kernel compares it with `forgery.token`). */
const forgedSlotTokens = (c: KisCausalProofInput): readonly string[] =>
  c.family === 'jwt_oauth_bypass' &&
  c.forgery.kind === 'host_forged' &&
  (isRequestSlot(c.carrier) || c.carrier.kind === 'cookie') &&
  c.forgery.token !== ''
    ? [c.forgery.token]
    : []

/**
 * DB-BINDING: a `db_create_span` is host-signed DB reads (`capture.digest` and the host HMAC cover the exact cells), so
 * it rides verbatim like `causal.dbRowDiff`: redacting a cell only breaks the host digest on replay
 * (`db_row_diff_snapshot_digest_mismatch`). Every other ledger string scrubs as before.
 */
function sanitizeLedgerEntry(e: BindingLedgerEntry, shield: CapsuleValueSeal): BindingLedgerEntry {
  const o = e.observation
  if (o.kind !== 'db_create_span') return sanitizeValue(e, shield) as BindingLedgerEntry
  const { span, ...rest } = o
  return {
    anchor: sanitizeValue(e.anchor, shield) as HostOrderSpan,
    observation: { ...(sanitizeValue(rest, shield) as typeof rest), span },
  }
}

function sanitizeLedgerRefusal(
  r: BindingLedgerRefusal,
  shield: CapsuleValueSeal,
): BindingLedgerRefusal {
  if (r.claim.kind !== 'db_create_span') return sanitizeValue(r, shield) as BindingLedgerRefusal
  return { code: r.code, detail: sanitizeText(r.detail, shield), claim: r.claim }
}

/**
 * A principal custody key (`<handle>\0<credential fingerprint>`) with its fingerprint sealed and its handle kept, unless
 * the sanitizer would rewrite it. Never through `redact()`: one placeholder would make two principals one.
 */
function sanitizePrincipalKey(key: string, str: (v: string) => string): string {
  const at = key.indexOf('\0')
  const handle = at < 0 ? key : key.slice(0, at)
  const kept = str(handle) === handle ? handle : fingerprintOf(handle)
  return at < 0 ? kept : `${kept}\0${fingerprintOf(key.slice(at + 1))}`
}

type AuthzUniverse = KisAuthzCoreCapsule['universe']
type AuthzRbacClaim = Extract<KisAuthzCoreCapsule, { readonly family: 'wire_rbac' }>['claim']

function sanitizeUniverse(u: AuthzUniverse, str: (v: string) => string): AuthzUniverse {
  switch (u.kind) {
    case 'hermetic_s0_fork':
      return u
    case 'canonical_live': {
      const { mutations: m, dispatches } = u.exclusiveWindowQuiesce
      const mutations = m.kind === 'unquiesced' ? { ...m, reason: str(m.reason) } : m
      return { ...u, exclusiveWindowQuiesce: { mutations, dispatches } }
    }
    default:
      return assertNever(u, 'StateUniverse')
  }
}

function sanitizeRbacClaim(claim: AuthzRbacClaim, str: (v: string) => string): AuthzRbacClaim {
  switch (claim.kind) {
    case 'canonical_refusal':
      return claim
    // Recorded only (`retired_claim`): an old capsule is still sanitized before it is stored again.
    case 'role_defining_mutation': {
      const roles = { member: str(claim.roles.member), superior: str(claim.roles.superior) }
      const principal = sanitizePrincipalKey(claim.subject.principal, str)
      return { ...claim, roles, subject: { principal, id: str(claim.subject.id) } }
    }
    default:
      return assertNever(claim, 'KisRbacClaim')
  }
}

/**
 * The AuthZ core input beside the facts. Its ledger rows are request planes like any arm's; exchange ids, tags, host
 * canaries and the signed DB bracket are verbatim. A prober identity redaction would rewrite is withheld whole
 * (`identity_redacted`: the core refuses an unattested identity, so withholding never clears a veto).
 */
function sanitizeAuthzCore(
  core: KisAuthzCoreCapsule,
  shield: CapsuleValueSeal,
  planesOf: <E extends ExchangePlanes & AttestedPlane>(e: E) => E,
): KisAuthzCoreCapsule {
  const str = (v: string): string => sanitizeText(v, shield)
  const principal = (key: string): string => sanitizePrincipalKey(key, str)
  const row = (x: KisAuthzSighting): KisAuthzSighting => {
    const { method, target, headers, attestedAuthHeaders, body } = x.request
    const clean = planesOf({
      pathAndQuery: target,
      requestHeaders: headers.kind === 'folded' ? headers.entries : {},
      attestedAuthHeaders,
      ...(typeof body === 'string' ? { requestBody: body } : {}),
    })
    return {
      exchangeId: x.exchangeId,
      principal: x.principal === null ? null : principal(x.principal),
      request: {
        method,
        target: clean.pathAndQuery,
        headers:
          headers.kind === 'folded' ? { ...headers, entries: clean.requestHeaders } : headers,
        attestedAuthHeaders,
        body: clean.requestBody ?? body,
      },
    }
  }
  const ledger = core.ledger.map(row)
  const universe = sanitizeUniverse(core.universe, str)
  switch (core.family) {
    case 'wire_rbac':
      return { ...core, universe, ledger, claim: sanitizeRbacClaim(core.claim, str) }
    case 'authz_effect': {
      const { identity: i } = core
      const persona = principal(i.persona)
      return {
        ...core,
        universe,
        ledger,
        bornInRoundAddressAtoms: core.bornInRoundAddressAtoms.map(str),
        identity:
          i.kind === 'attested' && i.identities.some(v => str(v) !== v)
            ? { kind: 'unattested', persona, reason: 'identity_redacted' }
            : { ...i, persona },
      }
    }
    default:
      return assertNever(core, 'KisAuthzCoreCapsule')
  }
}

/** The rewrite of one exchange under `shield`, per recorded arm shape. */
function armSealsOf(shield: CapsuleShield) {
  return {
    byPrincipal: <E extends ExchangePlanes & AttestedPlane>(e: E): E =>
      sanitizeExchangePlanes(e, shield, h =>
        sealHeaderValues(h, principalHeaderSealOf(e.attestedAuthHeaders ?? [], shield)),
      ),
    // A host-witnessed wire arm is compared per cookie / scheme credential, never by whole-value principal key.
    wire: <E extends ExchangePlanes>(e: E): E =>
      sanitizeExchangePlanes(e, shield, h => sanitizeWireHeaders(h, shield)),
  }
}

/** Every exchange of `s` rewritten under `shield`. */
function sealExchanges(s: KernelInputSnapshotV1, shield: CapsuleShield) {
  const { byPrincipal, wire } = armSealsOf(shield)
  const core = authzCoreOf(s)
  return {
    arms: mapKisArms(s, {
      fact: byPrincipal,
      raw: byPrincipal,
      enrollment: byPrincipal,
      queryDiff: byPrincipal,
      wire,
    }),
    authzCore: core && sanitizeAuthzCore(core, shield, byPrincipal),
  }
}

/**
 * The seal of one capsule, read off all of its exchanges (the first walk). It belongs to this capsule alone: only
 * `texts`, which knows nothing of a capsule, may be shared with another one.
 */
function capsuleShieldOf(
  kernelMaskedCredential: KisMaskedCredentialPredicate,
  s: KernelInputSnapshotV1,
  texts: KisTextWork,
): CapsuleShield {
  const payload = kisPayloadOf(s)
  const core = authzCoreOf(s)
  const canaries = [
    ...capsuleShieldedCanariesOf(s),
    ...(core === undefined ? [] : authzCoreCanariesOf(core).flatMap(mintWireSpellings)),
    ...(payload.kind === 'causal' ? forgedSlotTokens(payload.capsule.causal) : []),
    ...(payload.kind === 'scenario' ? fieldScopeShieldsOf(payload.capsule.scenario) : []),
  ]
  const forged = payload.kind === 'causal' ? forgedCredentialLine(payload.capsule.causal) : null
  // A host-forged credential line is host evidence the kernel compares verbatim (never an issued credential).
  const masked = (v: string): boolean =>
    kernelMaskedCredential(v) || (forged !== null && v.trim() === forged)
  const collected: CollectedCredentials = { slotValues: new Set(), headerLines: new Set() }
  sealExchanges(s, {
    ...collectingSeal(canaries, collected, kernelMaskedCredential, texts),
    masked,
  })
  const values = capsuleValueSealOf({
    canaries,
    collected,
    verbatim: verbatimValuesOf(s),
    pathSegments: decodedPathSegmentsOf([
      ...kisArmsOf(s).flatMap(({ arm }) => targetsOf(arm)),
      ...(core?.ledger ?? []).map(x => x.request.target),
    ]),
    parameters: declaredParametersOf(s),
    opId: s.opId,
    texts,
  })
  return { ...values, masked }
}

/**
 * The arms of `s` that `isWanted` picks, in kernel input order, each exactly as {@link sanitizeKernelInputSnapshotWith}
 * writes it. The seal is still read off the whole capsule; no other exchange is redacted.
 */
export function sanitizeKisArmsWith(
  kernelMaskedCredential: KisMaskedCredentialPredicate,
  recorded: KernelInputSnapshotV1,
  texts: KisTextWork,
  isWanted: (arm: KisArm) => boolean,
): readonly KisArm[] {
  const s = withDistinctRedactions(recorded, texts)
  const wanted = kisArmsOf(s).filter(isWanted)
  if (wanted.length === 0) return []
  const { byPrincipal, wire } = armSealsOf(capsuleShieldOf(kernelMaskedCredential, s, texts))
  return wanted.map((a): KisArm => {
    switch (a.kind) {
      case 'fact':
        return { ...a, arm: byPrincipal(a.arm) }
      case 'raw':
        return { ...a, arm: byPrincipal(a.arm) }
      case 'enrollment':
        return { ...a, arm: byPrincipal(a.arm) }
      case 'query_diff':
        return { ...a, arm: byPrincipal(a.arm) }
      case 'wire':
        return { ...a, arm: wire(a.arm) }
      default:
        return assertNever(a, 'KisArm')
    }
  })
}

/**
 * Secret-free copy: sensitive headers/fields -> stable fingerprints (equality-preserving), every other string through
 * `redact()` (bearer/JWT/known-credential/key=value shapes), canaries + markers preserved verbatim. Idempotent.
 */
export function sanitizeKernelInputSnapshotWith(
  kernelMaskedCredential: KisMaskedCredentialPredicate,
  recorded: KernelInputSnapshotV1,
  texts: KisTextWork = DIRECT_TEXT_WORK,
): KernelInputSnapshotV1 {
  const s = withDistinctRedactions(recorded, texts)
  const payload = kisPayloadOf(s)
  const shield = capsuleShieldOf(kernelMaskedCredential, s, texts)
  const { arms, authzCore } = sealExchanges(s, shield)
  const str = (v: string) => sanitizeText(v, shield)
  // OB-W1C: the sealed binding ledger's raw wire headers and credentials scrub exactly like its cited facts'.
  const authOf = new Map(s.facts.map(f => [f.exchangeId, f.attestedAuthHeaders ?? []]))
  const ledger = s.bindingLedger
  const bindingLedger: SealedHostBindingLedger | undefined = ledger && {
    entries: ledger.entries.map(e => sanitizeLedgerEntry(e, shield)),
    refusals: ledger.refusals.map(r => sanitizeLedgerRefusal(r, shield)),
    principals: ledger.principals.map(p => ({
      ...p,
      wireHeaders: p.wireHeaders.map(({ name, value }) => {
        const one = principalHeaderSealOf(authOf.get(p.span.exchangeId) ?? [], shield)
        return { name, value: sealHeaderValue(value, x => one(name, x)) }
      }),
      credentialFingerprint:
        p.credentialFingerprint === null
          ? null
          : sanitizeCredentialFingerprint(p.credentialFingerprint),
    })),
  }
  return {
    ...arms,
    ...(authzCore ? { authzCore } : {}),
    policyPremise: s.policyPremise
      ? (sanitizeValue(s.policyPremise, shield) as KisPolicyPremise)
      : null,
    verdict: { ...s.verdict, reason: str(s.verdict.reason) },
    ...(bindingLedger ? { bindingLedger } : {}),
    ...sanitizeJarTakeovers(s, str),
    // PGI E5: vault atoms are run-scoped HMACs; a prober identity redaction would rewrite is withheld whole.
    ...(s.runGrantCustody
      ? {
          runGrantCustody: sanitizeCustodyPlane(
            s.runGrantCustody,
            str,
            claims => sanitizeValue(claims, shield) as object,
          ),
        }
      : {}),
    ...(payload.kind === 'scenario' &&
    payload.capsule.scenario.family === 'cross_account_enrollment' &&
    arms.scenario?.family === 'cross_account_enrollment'
      ? {
          scenario: {
            family: 'cross_account_enrollment' as const,
            input: sanitizeEnrollmentScenario(payload.capsule.scenario.input, arms.scenario.input),
          },
        }
      : {}),
    ...(payload.kind === 'causal' && arms.causal !== undefined
      ? {
          causal: sanitizeCausalLeaves(payload.capsule.causal.ledger, arms.causal, {
            text: str,
            body: v => sanitizeBodyText(v, undefined, shield),
            value: v => sanitizeValue(v, shield),
            slot: shield.sealSlot,
          }),
        }
      : {}),
  } as KernelInputSnapshotV1
}
