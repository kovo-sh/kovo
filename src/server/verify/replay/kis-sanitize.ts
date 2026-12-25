/**
 * KIS sanitization: the secret-free projection of a Kernel-Input Snapshot that keeps kernel equality semantics.
 * Credential-bearing header / field values become stable `kis-fp:<sha256/64>` fingerprints (same input -> same
 * fingerprint, so credential-pair checks still compare equal/unequal), free text runs through `redact()`, and host-minted
 * canaries are shielded from redaction. Header credentials are judged by the canonical sensitive-header predicate plus
 * the kernel's own per-exchange principal-credential predicate (host-attested custody names), so a custody header the
 * kernel keys a principal on is fingerprinted instead of free-text redacted. Fingerprints are per value across the
 * capsule: a value that is a credential on ANY exchange is fingerprinted on every exchange that carries it (a probe or
 * anonymous control replaying a principal's custodied value never keeps it verbatim, and stays equal to it on replay).
 * Pure, idempotent, zero I/O.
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
import type { KisCausalProofInput } from './kis-causal-capsule.ts'
import { mapQueryDiffExchanges, queryDiffExchangesOf } from './kis-query-differential-capsule.ts'
import type { KisConservationTwin, KisScenarioCapsule } from './kis-extended-capsules.ts'
import type { RawFactExchangeInput } from '../../kernel/fact-graph/types.ts'
import {
  recordedBodyBytes,
  redactKeepingCanaries,
  syncHeaderRecordLength,
  syncWireHeadersLength,
} from './kis-wire-fidelity.ts'
import { kisBytesSecretFree, sanitizeKisBinaryCustody } from './kis-binary-custody.ts'
import { sealKeepingStandIns } from './kis-digest-stand-ins.ts'
import type { SealedHostBindingLedger } from '../coding-prove/prove-binding-ledger.ts'
import type {
  BindingLedgerEntry,
  BindingLedgerRefusal,
  HostOrderSpan,
} from '../../kernel/support/binding-ledger-types.ts'
import { mintWireSpellings } from '../coding-prove/prove-handle-subst.ts'
import { sanitizeCustodyPlane } from './kernel-input-custody-codec.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
  KisHeaderContractInput,
  KisWireExchange,
} from './kernel-input-snapshot.ts'

const FINGERPRINT_PREFIX = 'kis-fp:'
/** Short credential keys KIS fingerprints beyond the canonical predicate; kept out of it because `pass` / `otp` also
 * name counters and numeric fields that redaction elsewhere must keep (e.g. `{ pass, fail }` gate tallies). */
const KIS_SHORT_CREDENTIAL_KEY_RE = /^(?:pass|pwd|otp)$/i
const isKisCredentialKey = (k: string): boolean =>
  isSensitiveCredentialKey(k) || KIS_SHORT_CREDENTIAL_KEY_RE.test(k)

const fingerprintText = (v: string): string =>
  v.startsWith(FINGERPRINT_PREFIX)
    ? v
    : `${FINGERPRINT_PREFIX}${createHash('sha256').update(v, 'utf8').digest('hex').slice(0, 16)}`
/** A credential value's fingerprint with its recorded digest stand-ins verbatim (`kis-digest-stand-ins.ts`). */
const fingerprint = (v: string): string => sealKeepingStandIns(v, fingerprintText)

/** A fact's `responseBinary` custody through the one KIS binary custody sanitizer. */
function sanitizeFactBinary(
  b: { readonly bodyBase64: string; readonly truncated: boolean },
  canaries: readonly string[],
): { readonly bodyBase64: string; readonly truncated: boolean } {
  const c = sanitizeKisBinaryCustody(b.bodyBase64, b.truncated, canaries)
  return { bodyBase64: c.responseBodyBase64, truncated: c.responseBodyTruncated }
}

/** Sanitizes every depth. `path` holds only the ancestors of `v`, so a shared (acyclic) reference is still sanitized. */
function sanitizeValue(
  v: unknown,
  canaries: readonly string[],
  path: WeakSet<object> = new WeakSet(),
): unknown {
  if (typeof v === 'string') return redactKeepingCanaries(v, canaries)
  if (v === null || typeof v !== 'object') return v
  // A cycle has no sealable form: fail closed, never hand the raw (unredacted) ancestor back.
  if (path.has(v)) throw new TypeError('KIS sanitize: cyclic value cannot be sealed')
  path.add(v)
  const sanitized = sanitizeObject(v, canaries, path)
  path.delete(v)
  return sanitized
}

function sanitizeObject(v: object, canaries: readonly string[], path: WeakSet<object>): unknown {
  const field = (k: unknown, x: unknown): unknown =>
    typeof x === 'string' && typeof k === 'string' && isKisCredentialKey(k) && !canaries.includes(x)
      ? fingerprint(x)
      : sanitizeValue(x, canaries, path)
  if (Array.isArray(v)) return v.map(x => sanitizeValue(x, canaries, path))
  // Map / Set / byte values are persisted by `recordKernelCall`, so they are sanitized like plain objects / text.
  if (v instanceof Map) return new Map([...v].map(([k, x]) => [k, field(k, x)]))
  if (v instanceof Set) return new Set([...v].map(x => sanitizeValue(x, canaries, path)))
  // Bytes are never rewritten (a redacted archive / PDF breaks its CRCs): secret-free bytes stay verbatim, else withheld.
  if (v instanceof Uint8Array) return kisBytesSecretFree(v, canaries) ? v : new Uint8Array(0)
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

/**
 * Every unmasked request-header value that is a credential on its own exchange ({@link isCredentialHeader}), over every
 * raw exchange of the capsule. A credential is a property of the value, not of the exchange that happens to carry it.
 */
function capsuleCredentialValues(
  exchanges: ReadonlyArray<{
    readonly requestHeaders?: Readonly<Record<string, string>> | null | undefined
    readonly attestedAuthHeaders?: readonly string[] | null
  }>,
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

/**
 * Credential headers -> fingerprints (masked placeholders verbatim), everything else -> canary-shielded `redact()`. A
 * header is a credential when it is one on this exchange ({@link isCredentialHeader}), so replay keys principals
 * identically, OR its value is a credential elsewhere in the capsule (`credentialValues`), so equality survives. A
 * credential `Cookie` keeps its pair names and fingerprints each value ({@link wireCookiePair}): the kernel's guest-jar
 * custody check reads cookie names against the sealed wire atoms.
 */
function sanitizeHeaders(
  h: Readonly<Record<string, string>> | undefined,
  canaries: readonly string[],
  isPrincipalCredential: (name: string) => boolean,
  kernelMaskedCredential: KisMaskedCredentialPredicate,
  credentialValues: ReadonlySet<string>,
): Record<string, string> | undefined {
  if (!h) return h
  const one = (k: string, v: string): string =>
    !isCredentialHeader(k, isPrincipalCredential) && !credentialValues.has(v)
      ? redactKeepingCanaries(v, canaries)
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
function sanitizeWireHeaders(
  h: WireHeadersLike | null | undefined,
  keep: readonly string[],
): WireHeadersLike | null | undefined {
  if (!h || typeof h !== 'object') return h
  const one = (k: string, v: string) =>
    isSensitiveHttpHeaderName(k) ? sanitizeWireCredential(k, v) : redactKeepingCanaries(v, keep)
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

/**
 * `header_contract` capsule sanitization: credential headers -> scheme / cookie-name preserving fingerprints, the host
 * credential fingerprint -> its equality-preserving digest, every other header / target / text body through `redact()`
 * with the host-minted canary origin shielded; binary custody stays byte-exact or is withheld (`kis-binary-custody.ts`).
 * Idempotent.
 */
function sanitizeHeaderContractInput(h: KisHeaderContractInput): KisHeaderContractInput {
  const wire = (e: KisWireExchange) => sanitizeWireExchange(e, [h.canaryOrigin])
  return h.mode === 'open_redirect'
    ? {
        ...h,
        variantProbe: wire(h.variantProbe),
        benignControl: wire(h.benignControl),
        transcript: h.transcript.map(wire),
      }
    : { ...h, victimRead: wire(h.victimRead), anonControl: wire(h.anonControl) }
}

/** One witnessed wire exchange (header-contract / conservation arms) with `keep` shielded from `redact()`. */
function sanitizeWireExchange(e: KisWireExchange, keep: readonly string[]): KisWireExchange {
  const str = (v: string) => redactKeepingCanaries(v, keep)
  const bodies = {
    ...(typeof e.requestBody === 'string' ? { requestBody: str(e.requestBody) } : {}),
    ...(typeof e.responseBody === 'string' ? { responseBody: str(e.responseBody) } : {}),
    ...(typeof e.responseBodyBase64 === 'string'
      ? sanitizeKisBinaryCustody(e.responseBodyBase64, e.responseBodyTruncated, keep)
      : {}),
  }
  return {
    ...e,
    path: typeof e.path === 'string' ? str(e.path) : e.path,
    requestHeaders: syncWireHeadersLength(
      sanitizeWireHeaders(e.requestHeaders, keep),
      recordedBodyBytes(e.requestBody),
      recordedBodyBytes(bodies.requestBody),
      false,
    ),
    responseHeaders: syncWireHeadersLength(
      sanitizeWireHeaders(e.responseHeaders, keep),
      recordedBodyBytes(e.responseBody, e.responseBodyBase64),
      recordedBodyBytes(bodies.responseBody, bodies.responseBodyBase64),
      true,
    ),
    ...bodies,
    ...(typeof e.credentialFingerprint === 'string'
      ? { credentialFingerprint: sanitizeCredentialFingerprint(e.credentialFingerprint) }
      : {}),
  }
}

/** The recorded wire planes {@link sanitizeRawFact} rewrites (a fact-log row, a `query_differential` arm). */
interface RawWirePlanes extends Partial<
  Pick<RawFactExchangeInput, 'attestedAuthHeaders' | 'requestJson' | 'responseJson'>
> {
  readonly pathAndQuery?: string | null | undefined
  readonly requestBody?: string | null | undefined
  readonly requestHeaders?: Readonly<Record<string, string>> | null | undefined
  readonly responseHeaders?: Readonly<Record<string, string>> | null | undefined
  readonly responseBody?: string | null | undefined
}

/**
 * One raw fact-log exchange (causal ledger / refused-then-done transcript / query-differential arm):
 * credential headers -> fingerprints (the
 * kernel's own per-exchange principal-credential predicate), bodies / paths through canary-shielded `redact()` with the
 * declared `Content-Length` re-derived from the sanitized body.
 */
function sanitizeRawFact<E extends RawWirePlanes>(
  e: E,
  canaries: readonly string[],
  masked: KisMaskedCredentialPredicate,
  credentialValues: ReadonlySet<string>,
): E {
  const str = (v: string) => redactKeepingCanaries(v, canaries)
  const isPrincipalCredential = exchangeAuthHeaderPredicate({
    attestedAuthHeaders: e.attestedAuthHeaders ?? [],
  })
  const requestBody = typeof e.requestBody === 'string' ? str(e.requestBody) : undefined
  const responseBody = typeof e.responseBody === 'string' ? str(e.responseBody) : undefined
  const headers = (
    h: Readonly<Record<string, string>>,
    raw: unknown,
    body: string | undefined,
    response: boolean,
  ) =>
    syncHeaderRecordLength(
      sanitizeHeaders(h, canaries, isPrincipalCredential, masked, credentialValues)!,
      recordedBodyBytes(raw),
      recordedBodyBytes(body),
      response,
    )
  return {
    ...e,
    ...(typeof e.pathAndQuery === 'string' ? { pathAndQuery: str(e.pathAndQuery) } : {}),
    ...(e.requestHeaders
      ? { requestHeaders: headers(e.requestHeaders, e.requestBody, requestBody, false) }
      : {}),
    ...(e.responseHeaders
      ? { responseHeaders: headers(e.responseHeaders, e.responseBody, responseBody, true) }
      : {}),
    ...(requestBody !== undefined ? { requestBody } : {}),
    ...(responseBody !== undefined ? { responseBody } : {}),
    ...(e.requestJson !== undefined ? { requestJson: sanitizeValue(e.requestJson, canaries) } : {}),
    ...(e.responseJson !== undefined
      ? { responseJson: sanitizeValue(e.responseJson, canaries) }
      : {}),
  }
}

type CausalExchange = KisCausalProofInput['ledger'][number]

/**
 * `causal_authz` capsule sanitization: every ledger exchange's (and every run-wide prior exchange's) credential headers
 * -> fingerprints (the kernel's own per-exchange principal-credential predicate, so principal equality survives), bodies
 * / paths through canary-shielded `redact()` (host delta mints shielded, so the typed-state delta still reads). Cited
 * ids and codec paths are verbatim.
 */
function sanitizeCausalInput(
  c: KisCausalProofInput,
  canaries: readonly string[],
  kernelMaskedCredential: KisMaskedCredentialPredicate,
  credentialValues: ReadonlySet<string>,
): KisCausalProofInput {
  const str = (v: string) => redactKeepingCanaries(v, canaries)
  // A host-forged credential line is host evidence the kernel compares verbatim (never an issued credential).
  const forged = forgedCredentialLine(c)
  const masked: KisMaskedCredentialPredicate = v =>
    kernelMaskedCredential(v) || (forged !== null && v.trim() === forged)
  const exchange = (e: CausalExchange) => sanitizeRawFact(e, canaries, masked, credentialValues)
  const ledger = c.ledger.map(exchange)
  if (c.family === 'browser_exec')
    return { ...c, ledger, sinkCustody: sanitizeSinkCustody(c.sinkCustody, str) }
  if (c.family !== 'blind_exec') {
    if (!('runWide' in c) || c.runWide === undefined) return { ...c, ledger }
    // Run-wide prior exchanges are the same raw fact rows (every persona, every sibling worker): one sanitizer for both.
    const priorRunExchanges = c.runWide.priorRunExchanges.map(exchange)
    return { ...c, ledger, runWide: { ...c.runWide, priorRunExchanges } }
  }
  // The leaf's recorded request planes are copies of sealed planes: map each through its exchange's sanitized plane.
  const sealed = new Map<string, string>()
  c.ledger.forEach((e, i) => {
    const s = ledger[i]!
    const pairs: [string | undefined | null, string | undefined | null][] = [
      [e.pathAndQuery, s.pathAndQuery],
      [e.requestBody, s.requestBody],
      ...Object.entries(e.requestHeaders ?? {}).map(([k, v]): [string, string | undefined] => [
        v,
        s.requestHeaders?.[k],
      ]),
    ]
    for (const [raw, out] of pairs)
      if (typeof raw === 'string' && typeof out === 'string' && !sealed.has(raw))
        sealed.set(raw, out)
  })
  const planes = (r: RecordedPlanes): RecordedPlanes =>
    r.kind === 'whole' ? { kind: 'whole', planes: r.planes.map(x => sealed.get(x) ?? str(x)) } : r
  const ctl = c.exec.control
  const exec = {
    ...c.exec,
    probe: { ...c.exec.probe, request: planes(c.exec.probe.request) },
    control: ctl.kind === 'observed' ? { ...ctl, request: planes(ctl.request) } : ctl,
  }
  return { ...c, ledger, exec }
}

/**
 * C103-W0-D scenario capsules: a refused-then-done transcript is raw fact rows (one sanitizer with the causal ledger),
 * conservation twin arms are witnessed wire exchanges (one sanitizer with header-contract arms), query-differential arms
 * are raw wire rows too; envelope canaries (the refused write's host-minted effect canaries, the differential's operand
 * words) stay verbatim. Leaf paths and claim ids are verbatim.
 */
function sanitizeScenario(
  c: KisScenarioCapsule,
  canaries: readonly string[],
  masked: KisMaskedCredentialPredicate,
  credentialValues: ReadonlySet<string>,
): KisScenarioCapsule {
  if (c.family === 'same_tenant_refused_then_done') {
    const transcript = c.input.transcript.map(e =>
      sanitizeRawFact(e, canaries, masked, credentialValues),
    )
    return { ...c, input: { ...c.input, transcript } }
  }
  if (c.family === 'query_differential') {
    const input = mapQueryDiffExchanges(c.input, e =>
      sanitizeRawFact(e, canaries, masked, credentialValues),
    )
    return { ...c, input }
  }
  const twin = <T extends KisConservationTwin>(t: T): T => ({
    ...t,
    before: sanitizeWireExchange(t.before, canaries),
    mutations: t.mutations.map(e => sanitizeWireExchange(e, canaries)),
    after: sanitizeWireExchange(t.after, canaries),
    ...(t.afterConfirm === undefined
      ? {}
      : { afterConfirm: sanitizeWireExchange(t.afterConfirm, canaries) }),
  })
  const { serialTwin, concurrentBurst, transcript } = c.input
  return {
    ...c,
    input: {
      ...c.input,
      serialTwin: twin(serialTwin),
      concurrentBurst: twin(concurrentBurst),
      ...(transcript === undefined
        ? {}
        : { transcript: transcript.map(e => sanitizeWireExchange(e, canaries)) }),
    },
  }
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
function sanitizeLedgerEntry(
  e: BindingLedgerEntry,
  canaries: readonly string[],
): BindingLedgerEntry {
  const o = e.observation
  if (o.kind !== 'db_create_span') return sanitizeValue(e, canaries) as BindingLedgerEntry
  const { span, ...rest } = o
  return {
    anchor: sanitizeValue(e.anchor, canaries) as HostOrderSpan,
    observation: { ...(sanitizeValue(rest, canaries) as typeof rest), span },
  }
}

function sanitizeLedgerRefusal(
  r: BindingLedgerRefusal,
  canaries: readonly string[],
): BindingLedgerRefusal {
  if (r.claim.kind !== 'db_create_span') return sanitizeValue(r, canaries) as BindingLedgerRefusal
  return { code: r.code, detail: redactKeepingCanaries(r.detail, canaries), claim: r.claim }
}

/**
 * Secret-free copy: sensitive headers/fields -> stable fingerprints (equality-preserving), every other string through
 * `redact()` (bearer/JWT/known-credential/key=value shapes), canaries + markers preserved verbatim. Idempotent.
 */
export function sanitizeKernelInputSnapshotWith(
  kernelMaskedCredential: KisMaskedCredentialPredicate,
  s: KernelInputSnapshotV1,
): KernelInputSnapshotV1 {
  // Every wire spelling of a canary is shielded: a form-urlencoded formatted mint (`<hex>%40kovo-mint.invalid`) is the
  // same canary to the kernel (its reflection / leaf readers decode `%XX`), so `redact()` must keep it byte-exact too.
  const canaries = [
    ...new Set(
      [
        ...s.canaries.map(c => c.value),
        s.claims.victimCanary,
        s.claims.mutationCanary,
        s.claims.readbackMarker,
      ]
        .filter((x): x is string => typeof x === 'string' && x.length > 0)
        .flatMap(mintWireSpellings),
    ),
  ]
  const str = (v: string) => redactKeepingCanaries(v, canaries)
  const credentialValues = capsuleCredentialValues(
    [
      ...s.facts,
      ...(s.causal ? s.causal.ledger : []),
      ...(s.causal && s.causal.family !== 'blind_exec' && 'runWide' in s.causal && s.causal.runWide
        ? s.causal.runWide.priorRunExchanges
        : []),
      ...(s.scenario?.family === 'same_tenant_refused_then_done'
        ? s.scenario.input.transcript
        : []),
      ...(s.scenario?.family === 'query_differential'
        ? queryDiffExchangesOf(s.scenario.input)
        : []),
    ],
    kernelMaskedCredential,
  )
  const clean = (f: KisFact): KisFact => {
    const isPrincipalCredential = exchangeAuthHeaderPredicate({
      attestedAuthHeaders: f.attestedAuthHeaders ?? [],
    })
    const requestBody =
      f.requestBody !== undefined ? sanitizeValue(f.requestBody, canaries) : undefined
    const responseBody = f.responseBody !== undefined ? str(f.responseBody) : undefined
    // Declared `Content-Length` re-derived from the sanitized body: the seal's complete / cut reading never moves.
    const headers = (
      h: Readonly<Record<string, string>>,
      raw: unknown,
      body: unknown,
      response: boolean,
    ) =>
      syncHeaderRecordLength(
        sanitizeHeaders(
          h,
          canaries,
          isPrincipalCredential,
          kernelMaskedCredential,
          credentialValues,
        )!,
        recordedBodyBytes(raw),
        recordedBodyBytes(body),
        response,
      )
    return {
      ...f,
      path: str(f.path),
      ...(f.query ? { query: sanitizeValue(f.query, canaries) as Record<string, string> } : {}),
      ...(f.requestHeaders
        ? { requestHeaders: headers(f.requestHeaders, f.requestBody, requestBody, false) }
        : {}),
      ...(f.responseHeaders
        ? { responseHeaders: headers(f.responseHeaders, f.responseBody, responseBody, true) }
        : {}),
      ...(requestBody !== undefined ? { requestBody } : {}),
      ...(responseBody !== undefined ? { responseBody } : {}),
      ...(f.responseJson !== undefined
        ? { responseJson: sanitizeValue(f.responseJson, canaries) }
        : {}),
      // Binary custody like wire custody: verbatim when secret-free (archive members included), else withheld (cut).
      ...(f.responseBinary
        ? { responseBinary: sanitizeFactBinary(f.responseBinary, canaries) }
        : {}),
      ...(typeof f.credentialFingerprint === 'string'
        ? { credentialFingerprint: sanitizeCredentialFingerprint(f.credentialFingerprint) }
        : {}),
    }
  }
  // OB-W1C: the sealed binding ledger's raw wire headers and credentials scrub exactly like its cited facts'.
  const authOf = new Map(s.facts.map(f => [f.exchangeId, f.attestedAuthHeaders ?? []]))
  const ledger = s.bindingLedger
  const bindingLedger: SealedHostBindingLedger | undefined = ledger && {
    entries: ledger.entries.map(e => sanitizeLedgerEntry(e, canaries)),
    refusals: ledger.refusals.map(r => sanitizeLedgerRefusal(r, canaries)),
    principals: ledger.principals.map(p => ({
      ...p,
      wireHeaders: p.wireHeaders.map(({ name, value }) => {
        const isPrincipalCredential = exchangeAuthHeaderPredicate({
          attestedAuthHeaders: authOf.get(p.span.exchangeId) ?? [],
        })
        const h = { [name]: value }
        const clean = sanitizeHeaders(
          h,
          canaries,
          isPrincipalCredential,
          kernelMaskedCredential,
          credentialValues,
        )!
        return { name, value: clean[name]! }
      }),
      credentialFingerprint:
        p.credentialFingerprint === null
          ? null
          : sanitizeCredentialFingerprint(p.credentialFingerprint),
    })),
  }
  const envelope = {
    facts: s.facts.map(clean),
    policyPremise: s.policyPremise
      ? (sanitizeValue(s.policyPremise, canaries) as IntraTenantRolePremise)
      : null,
    verdict: { ...s.verdict, reason: str(s.verdict.reason) },
    ...(bindingLedger ? { bindingLedger } : {}),
    // PGI E5: vault atoms are run-scoped HMACs; a prober identity redaction would rewrite is withheld whole.
    ...(s.runGrantCustody ? { runGrantCustody: sanitizeCustodyPlane(s.runGrantCustody, str) } : {}),
  }
  if (s.headerContract !== undefined)
    return { ...s, ...envelope, headerContract: sanitizeHeaderContractInput(s.headerContract) }
  if (s.causal !== undefined) {
    const causal = sanitizeCausalInput(s.causal, canaries, kernelMaskedCredential, credentialValues)
    return { ...s, ...envelope, causal }
  }
  if (s.scenario !== undefined)
    return {
      ...s,
      ...envelope,
      scenario: sanitizeScenario(s.scenario, canaries, kernelMaskedCredential, credentialValues),
    }
  return { ...s, ...envelope }
}
