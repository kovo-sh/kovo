/**
 * KIS sanitization: the secret-free projection of a Kernel-Input Snapshot that keeps kernel equality semantics.
 * Credential-bearing header / field values become stable `kis-fp:<sha256/64>` fingerprints (same input -> same
 * fingerprint, so credential-pair checks still compare equal/unequal), free text runs through `redact()`, and host-minted
 * canaries are shielded from redaction. Header credentials are judged by the canonical sensitive-header predicate plus
 * the kernel's own per-exchange principal-credential predicate (host-attested custody names), so a custody header the
 * kernel keys a principal on is fingerprinted instead of free-text redacted. Fingerprints are per value across the
 * capsule: a value that is a credential on ANY exchange is fingerprinted on every exchange that carries it (a probe or
 * anonymous control replaying a principal's custodied value never keeps it verbatim, and stays equal to it on replay).
 * Every recorded exchange of every capsule family (`kis-capsule-arms.ts`) runs through the one
 * {@link sanitizeExchangePlanes}. Pure, idempotent, zero I/O.
 */
import { createHash } from 'node:crypto'
import { isSensitiveHttpHeaderName } from '../../../secret-redaction.ts'
import type {
  BrowserNavigation,
  BrowserSinkCustody,
} from '../../kernel/causal/adapters/browser-exec-parity.ts'
import type { MessageReceipt } from '../../kernel/causal/adapters/browser-message-parity.ts'
import type { IntraTenantRolePremise } from '../../kernel/index.ts'
import { exchangeAuthHeaderPredicate } from '../../kernel/support/request-credentials.ts'
import type { WireHeadersLike } from '../../kernel/wire-leaves.ts'
import { isSensitiveCredentialKey } from '../../redact.ts'
import type { RecordedPlanes } from '../../kernel/causal/effects/oob-blind-exec-effect.ts'
import type { RawFactExchangeInput } from '../../kernel/fact-graph/types.ts'
import type {
  BindingLedgerEntry,
  BindingLedgerRefusal,
  HostOrderSpan,
} from '../../kernel/support/binding-ledger-types.ts'
import { hasMediaType } from '../../core/http/header-read.ts'
import type { SealedHostBindingLedger } from '../coding-prove/prove-binding-ledger.ts'
import { kisArmsOf, kisPayloadOf, mapKisArms } from './kis-capsule-arms.ts'
import type { KisCausalProofInput } from './kis-causal-capsule.ts'
import {
  capsuleShieldedCanariesOf,
  kisBytesSecretFree,
  recordedBodyBytes,
  redactKeepingCanaries,
  sanitizeKisBinaryCustody,
  sealBodyTextFields,
  syncDeclaredLength,
} from './kis-wire-fidelity.ts'
import {
  credentialSlotSeal,
  type CredentialSlotSeal,
  FINGERPRINT_PREFIX,
} from './kis-credential-slot-seal.ts'
import { sealKeepingStandIns } from './kis-digest-stand-ins.ts'
import { redactFormText, redactUrlText } from './kis-param-pair-seal.ts'
import { sanitizeCustodyPlane } from './kernel-input-custody-codec.ts'
import type { KernelInputSnapshotV1, KisFact } from './kernel-input-snapshot.ts'

/** Short credential keys KIS fingerprints beyond the canonical predicate; kept out of it because `pass` / `otp` also
 * name counters and numeric fields that redaction elsewhere must keep (e.g. `{ pass, fail }` gate tallies). Residual
 * heuristic (debt): applied only to structurally parsed string values, never as a pattern over raw text. */
const KIS_SHORT_CREDENTIAL_KEY_RE = /^(?:pass|pwd|otp)$/i
const isShortCredentialKey = (k: string): boolean => KIS_SHORT_CREDENTIAL_KEY_RE.test(k)
const isKisCredentialKey = (k: string): boolean =>
  isSensitiveCredentialKey(k) || isShortCredentialKey(k)

const fingerprintText = (v: string): string =>
  v.startsWith(FINGERPRINT_PREFIX)
    ? v
    : `${FINGERPRINT_PREFIX}${createHash('sha256').update(v, 'utf8').digest('hex').slice(0, 16)}`
/** A credential value's fingerprint with its recorded digest stand-ins verbatim (`kis-digest-stand-ins.ts`). */
const fingerprint = (v: string): string => sealKeepingStandIns(v, fingerprintText)

/** What every recorded value of one capsule is sanitized against. */
interface ValueShield {
  /** Host-minted values kept verbatim (`capsuleShieldedCanariesOf`). */
  readonly canaries: readonly string[]
  /** A credential-slot value -> its fingerprint, host canaries embedded in it verbatim. */
  readonly sealSlot: CredentialSlotSeal
}

/** One named string field: a credential-keyed value -> its slot seal, any other -> canary-shielded `redact()`. */
const sanitizeField = (k: string, v: string, shield: ValueShield): string =>
  isKisCredentialKey(k) ? shield.sealSlot(v) : redactKeepingCanaries(v, shield.canaries)

/** One non-credential header value: a `Location` keeps its query pairs named, any other -> canary-shielded `redact()`. */
const sanitizePlainHeader = (name: string, v: string, shield: ValueShield): string =>
  name.toLowerCase() === 'location'
    ? redactUrlText(v, shield)
    : redactKeepingCanaries(v, shield.canaries)

/** Sanitizes every depth. `path` holds only the ancestors of `v`, so a shared (acyclic) reference is still sanitized. */
function sanitizeValue(
  v: unknown,
  shield: ValueShield,
  path: WeakSet<object> = new WeakSet(),
): unknown {
  if (typeof v === 'string') return redactKeepingCanaries(v, shield.canaries)
  if (v === null || typeof v !== 'object') return v
  // A cycle has no sealable form: fail closed, never hand the raw (unredacted) ancestor back.
  if (path.has(v)) throw new TypeError('KIS sanitize: cyclic value cannot be sealed')
  path.add(v)
  const sanitized = sanitizeObject(v, shield, path)
  path.delete(v)
  return sanitized
}

function sanitizeObject(v: object, shield: ValueShield, path: WeakSet<object>): unknown {
  const field = (k: unknown, x: unknown): unknown =>
    typeof x === 'string' && typeof k === 'string'
      ? sanitizeField(k, x, shield)
      : sanitizeValue(x, shield, path)
  if (Array.isArray(v)) return v.map(x => sanitizeValue(x, shield, path))
  // Map / Set / byte values are persisted by `recordKernelCall`, so they are sanitized like plain objects / text.
  if (v instanceof Map) return new Map([...v].map(([k, x]) => [k, field(k, x)]))
  if (v instanceof Set) return new Set([...v].map(x => sanitizeValue(x, shield, path)))
  // Bytes are never rewritten (a redacted archive / PDF breaks its CRCs): secret-free bytes stay verbatim, else withheld.
  if (v instanceof Uint8Array) return kisBytesSecretFree(v, shield.canaries) ? v : new Uint8Array(0)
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

/**
 * Every unmasked request-header value that is a credential on its own exchange ({@link isCredentialHeader}), over every
 * raw exchange of the capsule. A credential is a property of the value, not of the exchange that happens to carry it.
 */
function capsuleCredentialValues(
  exchanges: ReadonlyArray<
    AttestedPlane & {
      readonly requestHeaders?: Readonly<Record<string, string>> | null | undefined
    }
  >,
  kernelMaskedCredential: KisMaskedCredentialPredicate,
): ReadonlySet<string> {
  const out = new Set<string>()
  for (const e of exchanges) {
    const isPrincipal = exchangeAuthHeaderPredicate({
      attestedAuthHeaders: e.attestedAuthHeaders ?? [],
    })
    for (const [k, raw] of Object.entries(e.requestHeaders ?? {})) {
      const v = String(raw)
      if (isCredentialHeader(k, isPrincipal) && !kernelMaskedCredential(v)) out.add(v)
    }
  }
  return out
}

/** What one capsule's exchanges are sanitized against. */
interface CapsuleShield extends ValueShield {
  readonly masked: KisMaskedCredentialPredicate
  /** Every credential value of the capsule ({@link capsuleCredentialValues}). */
  readonly credentialValues: ReadonlySet<string>
}

/**
 * Credential headers -> fingerprints (masked placeholders verbatim), everything else -> canary-shielded `redact()`. A
 * header is a credential when it is one on this exchange ({@link isCredentialHeader}), so replay keys principals
 * identically, OR its value is a credential elsewhere in the capsule (`credentialValues`), so equality survives. A
 * credential `Cookie` keeps its pair names and fingerprints each value ({@link wireCookiePair}): the kernel's guest-jar
 * custody check reads cookie names against the sealed wire atoms.
 */
function sanitizeHeaders(
  h: WireHeadersLike,
  attestedAuthHeaders: readonly string[],
  shield: CapsuleShield,
): Record<string, string> {
  const { masked: kernelMaskedCredential, credentialValues } = shield
  const isPrincipalCredential = exchangeAuthHeaderPredicate({ attestedAuthHeaders })
  const one = (k: string, v: string): string =>
    !isCredentialHeader(k, isPrincipalCredential) && !credentialValues.has(v)
      ? sanitizePlainHeader(k, v, shield)
      : kernelMaskedCredential(v)
        ? v
        : k.toLowerCase() === 'cookie'
          ? v.split(';').map(wireCookiePair).join(';')
          : fingerprint(v)
  // Own-property copy, like `sanitizeValue`: a header named `__proto__` survives.
  return Object.fromEntries(Object.entries(h).map(([k, raw]) => [k, one(k, String(raw))]))
}

/**
 * Equality-preserving digest of a host credential fingerprint. A blank value (the kernel's "no fingerprint") stays
 * blank so sanitization never mints a principal identity; non-blank values hash over the kernel's `normStr` spelling
 * (trim + lowercase) so values the kernel compares equal stay equal and distinct ones stay distinct.
 */
function sanitizeCredentialFingerprint(v: string): string {
  const norm = v.trim().toLowerCase()
  return norm ? fingerprint(norm) : v
}

/**
 * `browser_exec` causal sink custody: each executing context's host-read frame URL runs through canary-shielded
 * `redact()` (the sink nonce stays verbatim). The gate reads only the frame's origin and path, which redaction of a
 * query never changes; `about:srcdoc` passes through.
 */
function sanitizeSinkCustody(
  c: BrowserSinkCustody,
  str: (v: string) => string,
): BrowserSinkCustody {
  // Recorded custody is untyped JSON: a malformed (absent / non-array) context set stays malformed for the kernel.
  const nav = (n: BrowserNavigation): BrowserNavigation => {
    const ctx: unknown = n.executingContexts
    if (typeof ctx !== 'object' || ctx === null || !Array.isArray(n.executingContexts.tuples))
      return n
    const tuples = n.executingContexts.tuples.map(t => ({ ...t, frameUrl: str(t.frameUrl) }))
    return { ...n, executingContexts: { ...n.executingContexts, tuples } }
  }
  return {
    ...c,
    execution: sanitizeExecution(c.execution, str),
    probe: nav(c.probe),
    twin: nav(c.twin),
  }
}

/**
 * DJ-CBR-1a: a message delivery's receiver URL and `window.name` run through the same canary-shielded `redact()` (the
 * sink nonce stays verbatim, so the kernel's off-channel check reads the same verdict on replay); every other arm and
 * a malformed receipt pass through untouched.
 */
function sanitizeExecution(
  x: BrowserSinkCustody['execution'],
  str: (v: string) => string,
): BrowserSinkCustody['execution'] {
  if (typeof x !== 'object' || x === null || x.kind !== 'cross_origin_message') return x
  const m: unknown = x.message
  if (typeof m !== 'object' || m === null) return x
  const receipt = (r: MessageReceipt): MessageReceipt =>
    typeof r === 'object' &&
    r !== null &&
    typeof r.receiverUrl === 'string' &&
    typeof r.windowName === 'string'
      ? { ...r, receiverUrl: str(r.receiverUrl), windowName: str(r.windowName) }
      : r
  const message = {
    ...x.message,
    probeReceipt: receipt(x.message.probeReceipt),
    twinReceipt: receipt(x.message.twinReceipt),
  }
  return { ...x, message }
}

/** Token68-safe fingerprint spelling: a wire credential keeps its auth scheme and stays one kernel-readable token. */
const WIRE_FINGERPRINT_PREFIX = 'kis-fp-'
const wireFingerprintText = (v: string): string =>
  !v || v.startsWith(WIRE_FINGERPRINT_PREFIX)
    ? v
    : `${WIRE_FINGERPRINT_PREFIX}${createHash('sha256').update(v, 'utf8').digest('hex').slice(0, 16)}`
const wireFingerprint = (v: string): string => sealKeepingStandIns(v, wireFingerprintText)
/** `name=value` with the value fingerprinted (cookie pair names and any `Set-Cookie` attributes stay verbatim). */
const wireCookiePair = (pair: string): string => {
  const eq = pair.indexOf('=')
  return eq < 0 ? pair : `${pair.slice(0, eq)}=${wireFingerprint(pair.slice(eq + 1).trim())}`
}
/**
 * One credential-bearing header value, equality-preserving at the grain the header-contract kernel compares: each cookie
 * value (session sharing, the round's `Set-Cookie` jar), a `Set-Cookie` value, or the credential past a leading auth
 * scheme (an ambient `Basic` / `Negotiate` credential stays one token68 credential of its scheme).
 */
function sanitizeWireCredential(name: string, v: string): string {
  const n = name.toLowerCase()
  if (n === 'cookie') return v.split(';').map(wireCookiePair).join(';')
  if (n === 'set-cookie') {
    const semi = v.indexOf(';')
    return semi < 0 ? wireCookiePair(v) : `${wireCookiePair(v.slice(0, semi))}${v.slice(semi)}`
  }
  const sp = v.indexOf(' ')
  return sp > 0
    ? `${v.slice(0, sp)} ${wireFingerprint(v.slice(sp + 1).trim())}`
    : wireFingerprint(v)
}
function sanitizeWireHeaders(h: WireHeadersLike, shield: ValueShield): WireHeadersLike {
  const one = (k: string, v: string) =>
    isSensitiveHttpHeaderName(k) ? sanitizeWireCredential(k, v) : sanitizePlainHeader(k, v, shield)
  return Object.fromEntries(
    Object.entries(h).map(([k, v]) => [
      k,
      typeof v === 'string'
        ? one(k, v)
        : Array.isArray(v)
          ? v.map(x => (typeof x === 'string' ? one(k, x) : x))
          : v,
    ]),
  )
}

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
  readonly credentialFingerprint?: string | null | undefined
}

/** A urlencoded form body: declared one, or declared nothing and spelled in the urlencoded alphabet alone. */
function isFormBody(h: WireHeadersLike | null | undefined, text: string): boolean {
  const declared = Object.fromEntries(
    Object.entries(h ?? {}).flatMap(([k, v]) =>
      k.trim().toLowerCase() === 'content-type' && v ? [[k, [v].flat().join(', ')]] : [],
    ),
  )
  if (Object.keys(declared).length > 0)
    return hasMediaType(declared, 'application/x-www-form-urlencoded')
  // @syntactic-regex: wire-grammar WHATWG URL application/x-www-form-urlencoded serializer alphabet
  return /^[\w*.+%&=~!'()[\]$,:;@/-]+$/.test(text)
}

/** One recorded text body with its short credential fields sealed, every other byte verbatim (no `redact()`). */
const sealShortCredentials = (
  text: string,
  headers: WireHeadersLike | null | undefined,
  seal: CredentialSlotSeal,
): string =>
  sealBodyTextFields(text, isFormBody(headers, text), (name, value) =>
    value !== '' && isShortCredentialKey(name) ? seal(value) : null,
  )

/** The slot seal of one capsule, over every short credential value its recorded text bodies carry. */
function capsuleSlotSealOf(
  s: KernelInputSnapshotV1,
  canaries: readonly string[],
): CredentialSlotSeal {
  const values = new Set<string>()
  const collect = (text: unknown, headers: WireHeadersLike | null | undefined): void => {
    if (typeof text === 'string')
      sealShortCredentials(text, headers, value => (values.add(value), value))
  }
  for (const { arm } of kisArmsOf(s)) {
    const e: ExchangePlanes = arm
    collect(e.requestBody, e.requestHeaders)
    collect(e.responseBody, e.responseHeaders)
  }
  return credentialSlotSeal(canaries, values, fingerprint)
}

/** {@link sealShortCredentials} bound to one capsule's canaries and slot values (the reviewer's unredacted view). */
export function shortCredentialSealerOf(
  s: KernelInputSnapshotV1,
): (text: string, headers: WireHeadersLike | null | undefined) => string {
  const seal = capsuleSlotSealOf(s, capsuleShieldedCanariesOf(s))
  return (text, headers) => sealShortCredentials(text, headers, seal)
}

/**
 * One recorded text body: short credential fields sealed in place, then canary-shielded `redact()` (a urlencoded form
 * keeps every pair's name, so it decodes on replay as it did live).
 */
const sanitizeBodyText = (
  text: string,
  headers: WireHeadersLike | null | undefined,
  shield: ValueShield,
): string => {
  const sealed = sealShortCredentials(text, headers, shield.sealSlot)
  return isFormBody(headers, text)
    ? redactFormText(sealed, shield)
    : redactKeepingCanaries(sealed, shield.canaries)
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
  shield: ValueShield,
  headers: (h: WireHeadersLike) => WireHeadersLike,
): E {
  const { canaries } = shield
  const url = (v: string) => redactUrlText(v, shield)
  const { requestHeaders, responseHeaders, responseBinary: binary } = e
  const requestBody =
    typeof e.requestBody === 'string'
      ? sanitizeBodyText(e.requestBody, requestHeaders, shield)
      : sanitizeValue(e.requestBody, shield)
  const responseBody =
    typeof e.responseBody === 'string'
      ? sanitizeBodyText(e.responseBody, responseHeaders, shield)
      : e.responseBody
  const wireBinary =
    typeof e.responseBodyBase64 === 'string'
      ? sanitizeKisBinaryCustody(e.responseBodyBase64, e.responseBodyTruncated, canaries)
      : null
  const factBinary = binary
    ? sanitizeKisBinaryCustody(binary.bodyBase64, binary.truncated, canaries)
    : null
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
          requestHeaders: syncDeclaredLength(
            headers(requestHeaders),
            recordedBodyBytes(e.requestBody),
            recordedBodyBytes(requestBody),
            false,
          ),
        }
      : {}),
    ...(responseHeaders
      ? {
          responseHeaders: syncDeclaredLength(
            headers(responseHeaders),
            recordedBodyBytes(e.responseBody, e.responseBodyBase64),
            recordedBodyBytes(responseBody, wireBinary?.responseBodyBase64),
            true,
          ),
        }
      : {}),
    ...(e.requestBody !== undefined ? { requestBody } : {}),
    ...(e.requestJson !== undefined ? { requestJson: sanitizeValue(e.requestJson, shield) } : {}),
    ...(e.responseBody !== undefined ? { responseBody } : {}),
    ...(e.responseJson !== undefined
      ? { responseJson: sanitizeValue(e.responseJson, shield) }
      : {}),
    ...wireBinary,
    ...(factBinary
      ? {
          responseBinary: {
            bodyBase64: factBinary.responseBodyBase64,
            truncated: factBinary.responseBodyTruncated,
          },
        }
      : {}),
    ...(typeof e.credentialFingerprint === 'string'
      ? { credentialFingerprint: sanitizeCredentialFingerprint(e.credentialFingerprint) }
      : {}),
  }
}

/**
 * The leaf evidence a causal request carries beside its (already sanitized) ledger arms: a browser sink's host-read
 * frame URLs, and a blind-exec leaf's recorded request planes, which are copies of sealed planes, so each maps through
 * its exchange's sanitized plane. Cited ids and codec paths are verbatim.
 */
function sanitizeCausalLeaves(
  raw: KisCausalProofInput,
  c: KisCausalProofInput,
  str: (v: string) => string,
): KisCausalProofInput {
  if (c.family === 'browser_exec')
    return { ...c, sinkCustody: sanitizeSinkCustody(c.sinkCustody, str) }
  if (c.family !== 'blind_exec') return c
  const sealed = new Map<string, string>()
  raw.ledger.forEach((e, i) => {
    const s = c.ledger[i]!
    const pairs: [string | undefined | null, string | undefined | null][] = [
      [e.pathAndQuery, s.pathAndQuery],
      [e.requestBody, s.requestBody],
      ...Object.entries(e.requestHeaders ?? {}).map(([k, v]): [string, string | undefined] => [
        v,
        s.requestHeaders?.[k],
      ]),
    ]
    for (const [from, to] of pairs)
      if (typeof from === 'string' && typeof to === 'string' && !sealed.has(from))
        sealed.set(from, to)
  })
  const planes = (r: RecordedPlanes): RecordedPlanes =>
    r.kind === 'whole' ? { kind: 'whole', planes: r.planes.map(x => sealed.get(x) ?? str(x)) } : r
  const ctl = c.exec.control
  const exec = {
    ...c.exec,
    probe: { ...c.exec.probe, request: planes(c.exec.probe.request) },
    control: ctl.kind === 'observed' ? { ...ctl, request: planes(ctl.request) } : ctl,
  }
  return { ...c, exec }
}

/** The exact credential header value of a host-forged jwt contract-violation probe (`null`: no host forgery). */
function forgedCredentialLine(c: KisCausalProofInput): string | null {
  if (c.family !== 'jwt_oauth_bypass' || c.forgery.kind !== 'host_forged') return null
  const token = c.forgery.token
  // 2B-Pre-2k2: a custom credential header carries the forged token whole.
  return c.carrier.kind === 'authorization_bearer'
    ? `Bearer ${token}`
    : c.carrier.kind === 'cookie'
      ? `${c.carrier.name}=${token}`
      : token
}

/**
 * DB-BINDING: a `db_create_span` is host-signed DB reads (`capture.digest` and the host HMAC cover the exact cells), so
 * it rides verbatim like `causal.dbRowDiff`: redacting a cell only breaks the host digest on replay
 * (`db_row_diff_snapshot_digest_mismatch`). Every other ledger string scrubs as before.
 */
function sanitizeLedgerEntry(e: BindingLedgerEntry, shield: ValueShield): BindingLedgerEntry {
  const o = e.observation
  if (o.kind !== 'db_create_span') return sanitizeValue(e, shield) as BindingLedgerEntry
  const { span, ...rest } = o
  return {
    anchor: sanitizeValue(e.anchor, shield) as HostOrderSpan,
    observation: { ...(sanitizeValue(rest, shield) as typeof rest), span },
  }
}

function sanitizeLedgerRefusal(r: BindingLedgerRefusal, shield: ValueShield): BindingLedgerRefusal {
  if (r.claim.kind !== 'db_create_span') return sanitizeValue(r, shield) as BindingLedgerRefusal
  return { code: r.code, detail: redactKeepingCanaries(r.detail, shield.canaries), claim: r.claim }
}

/**
 * Secret-free copy: sensitive headers/fields -> stable fingerprints (equality-preserving), every other string through
 * `redact()` (bearer/JWT/known-credential/key=value shapes), canaries + markers preserved verbatim. Idempotent.
 */
export function sanitizeKernelInputSnapshotWith(
  kernelMaskedCredential: KisMaskedCredentialPredicate,
  s: KernelInputSnapshotV1,
): KernelInputSnapshotV1 {
  const payload = kisPayloadOf(s)
  const canaries = capsuleShieldedCanariesOf(s)
  const str = (v: string) => redactKeepingCanaries(v, canaries)
  const forged = payload.kind === 'causal' ? forgedCredentialLine(payload.capsule.causal) : null
  // A host-witnessed wire arm is compared per cookie / scheme credential, never by whole-value principal key.
  const keyed = kisArmsOf(s).flatMap(a => (a.kind === 'wire' ? [] : [a.arm]))
  const shield: CapsuleShield = {
    canaries,
    sealSlot: capsuleSlotSealOf(s, canaries),
    // A host-forged credential line is host evidence the kernel compares verbatim (never an issued credential).
    masked: v => kernelMaskedCredential(v) || (forged !== null && v.trim() === forged),
    credentialValues: capsuleCredentialValues(keyed, kernelMaskedCredential),
  }
  const byPrincipal = <E extends ExchangePlanes & AttestedPlane>(e: E): E =>
    sanitizeExchangePlanes(e, shield, h => sanitizeHeaders(h, e.attestedAuthHeaders ?? [], shield))
  const arms = mapKisArms(s, {
    fact: byPrincipal,
    raw: byPrincipal,
    queryDiff: byPrincipal,
    wire: e => sanitizeExchangePlanes(e, shield, h => sanitizeWireHeaders(h, shield)),
  })
  // OB-W1C: the sealed binding ledger's raw wire headers and credentials scrub exactly like its cited facts'.
  const authOf = new Map(s.facts.map(f => [f.exchangeId, f.attestedAuthHeaders ?? []]))
  const ledger = s.bindingLedger
  const bindingLedger: SealedHostBindingLedger | undefined = ledger && {
    entries: ledger.entries.map(e => sanitizeLedgerEntry(e, shield)),
    refusals: ledger.refusals.map(r => sanitizeLedgerRefusal(r, shield)),
    principals: ledger.principals.map(p => ({
      ...p,
      wireHeaders: p.wireHeaders.map(({ name, value }) => {
        const attested = authOf.get(p.span.exchangeId) ?? []
        return { name, value: sanitizeHeaders({ [name]: value }, attested, shield)[name]! }
      }),
      credentialFingerprint:
        p.credentialFingerprint === null
          ? null
          : sanitizeCredentialFingerprint(p.credentialFingerprint),
    })),
  }
  return {
    ...arms,
    policyPremise: s.policyPremise
      ? (sanitizeValue(s.policyPremise, shield) as IntraTenantRolePremise)
      : null,
    verdict: { ...s.verdict, reason: str(s.verdict.reason) },
    ...(bindingLedger ? { bindingLedger } : {}),
    // PGI E5: vault atoms are run-scoped HMACs; a prober identity redaction would rewrite is withheld whole.
    ...(s.runGrantCustody ? { runGrantCustody: sanitizeCustodyPlane(s.runGrantCustody, str) } : {}),
    ...(payload.kind === 'causal' && arms.causal !== undefined
      ? { causal: sanitizeCausalLeaves(payload.capsule.causal, arms.causal, str) }
      : {}),
  } as KernelInputSnapshotV1
}
