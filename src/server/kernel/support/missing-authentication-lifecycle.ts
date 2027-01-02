/**
 * Credential-lifecycle and credential-free rules of the `missing_authentication` (`CWE-306`) auth-state differential
 * (`causal/anon-create-entitlement.ts` rules 2 and 3), extracted so the differential stays a thin rule sequencer.
 *
 * A login, signup, token grant or recovery surface is anonymous by design, and a probe that carries any principal
 * credential value is not anonymous. Both are decided here from the host-recorded request plane, the probe's minted
 * response JSON and every other exchange's credential values, fail closed:
 *   - `outOfBandCredential`: a query, URL userinfo, non-transport header (bar a proven anonymous-session `Cookie` and its
 *     sealed host-mirrored anti-forgery header, ABN R6), an unread body, an unread response or one past the JSON walk
 *     ceiling (c60-62375a63a5), or any principal credential value echoed into the probe (c60-a1: on its observed body text leaves, and on a hashed file part through the host attestation
 *     `binaryUploadMayCarry`, never the stand-in's spelling);
 *   - `credentialLifecycleReason`: a credential-issuance / enrollment / public-share route, credential body material
 *     (proven form synchronizers aside) or session/token material minted in the anonymous response.
 * A `Set-Cookie` on the anonymous response is NOT judged here: every cookie the probe sends or is served joins the
 * post-probe session that `anonymousSessionMisses` (`missing-authentication-anon-carriers.ts` rule 8) must witness still
 * refused as unauthenticated on the sibling guard, so a minted sign-in / pending-signup session fails there.
 * Every confirmation-kernel primitive is injected through the required {@link LifecyclePorts} (as in
 * `missing-authentication-anon-carriers.ts`), so this leaf imports no kernel-SCC module and no receipt module upward.
 * Pure and synchronous: no I/O, clocks, randomness or module-level mutable state.
 */
import type { ImpactStep } from '../ir/oracle-invariants-types.ts'
import {
  formBodyFields,
  type AnonCarrierEntry,
  type AnonymousCarriers,
  type BodyField,
  CREDENTIAL_BODY_KEY_RE,
  TOKEN_BODY_KEY_RE,
  MINTED_CREDENTIAL_KEY_RE,
  isAnonymousByDesignSegment,
  routeOf,
  segmentsOf,
  jsonLeaves,
  credentialParts,
  malformedTrace,
  isCookie,
} from './missing-authentication-anon-carriers.ts'
import { carrierBodyMayCarry, type CarrierBody } from './missing-authentication-binary-upload.ts'
import type { StepJsonReading } from './json-leaves.ts'

/**
 * Share-style routes, whose callers are anonymous by design. Residual Heuristic (Debt): a path wordlist, kept only as a
 * false-positive veto until a structural same-verb sibling denial rejects every pin it covers. It never credits a finding.
 */
export const PUBLIC_ROUTE_RE = /\/(?:public|share|shared|embed|preview|open|link)(?:\/|$)/i

/** Shared kernel primitives the lifecycle rules read, injected by `causal/anon-create-entitlement.ts` (all required). */
export interface LifecyclePorts {
  /** Empty or anonymous actor handle. */
  readonly anonymousHandle: (handle: string | null | undefined) => boolean
  /** The shared credentialless predicate (`isCredentiallessEntry`). */
  readonly credentialless: (e: AnonCarrierEntry) => boolean
  /** A lower-cased transport header name (`TRANSPORT_HEADERS`). */
  readonly transportHeaderName: (name: string) => boolean
  /**
   * The host decoder's response JSON reading of a step (`readStepJson`). c60-62375a63a5: `unread` (a repeated key, a
   * cut, a guarded body) is never `undefined`: an unread response may hold an unseen minted credential (fail closed).
   */
  readonly responseJson: (step: ImpactStep) => StepJsonReading
  /** recall-ae3e5c1feb: every literal scalar spelling of a whole raw response body (`literalWireValues`), else null. */
  readonly literalValues: (step: ImpactStep) => readonly string[] | null
  /** Request body custody: decoded fields (`stepBodyFields`), raw text (`stepBodyText`), no single reading. */
  readonly bodyFields: (step: ImpactStep) => unknown
  readonly bodyText: (step: ImpactStep) => string | null
  readonly bodyUnread: (step: ImpactStep) => boolean
  /** c60-a1: the body as the credential-carrier scan reads it (`carrierBodyOf` over the body custody text). */
  readonly carrierBody: (step: ImpactStep) => CarrierBody
  /** A credential-issuance / session-listing route (`isCredentialIssuanceSegments`). */
  readonly issuanceSegments: (segments: readonly string[]) => boolean
}

// @syntactic-regex: wire-grammar RFC 9110 §5.6.2 field-name token
const HEADER_NAME_RE = /^[!#$%&'*+.^_`|~0-9a-z-]+$/

const UNSEEN_CREDENTIAL =
  'a possible credential value (a transcript response is unread or past the JSON walk ceiling: unseen)'

const isAsciiIdentChar = (c: string, first: boolean): boolean =>
  c === '_' ||
  c === '$' ||
  (c >= 'a' && c <= 'z') ||
  (c >= 'A' && c <= 'Z') ||
  (!first && c >= '0' && c <= '9')

/**
 * recall-8454b2a948: a body lead that rules out every JSON reading of any completion: past lead whitespace, a `:` or
 * an ASCII identifier immediately followed by `:` (an SSE field or comment line). No JSON document, XSSI guard, JSONP
 * callee path, guard keyword or repeated-key scan opens that way (`json-leaves.ts` lead grammar). Any undecided lead
 * (empty, a comment, a cut identifier) is not.
 */
function leadRulesOutJson(body: string): boolean {
  let i = 0
  while (i < body.length && body[i]!.trim() === '') i += 1
  const start = i
  while (i < body.length && isAsciiIdentChar(body[i]!, i === start)) i += 1
  return body[i] === ':'
}

// @syntactic-regex: wire-grammar RFC 3986 percent escape of an ASCII octet, nested escapes (`%252D`) included
const NESTED_PERCENT_ESCAPE = /%(?:25)*([2-7][0-9a-f])/gi
// @syntactic-regex: wire-grammar RFC 3986 unreserved characters: the runs no URL or form encoding rewrites
const UNRESERVED_RUN = /[\w.~-]+/g
// @syntactic-regex: wire-grammar RFC 3986 unreserved ALPHA / DIGIT runs, the rest of the unreserved set delimiting them
const ALNUM_RUN = /[A-Za-z0-9]+/g
/** The shortest value the credential-carrier scan compares: a shorter one coincides with unrelated text. */
const MIN_CREDENTIAL_CHARS = 8

/** `text` with every (nested) percent escape of a printable ASCII octet decoded. */
const percentDecoded = (text: string): string =>
  text.replace(NESTED_PERCENT_ESCAPE, (_, hex: string) =>
    String.fromCharCode(Number.parseInt(hex, 16)),
  )

/**
 * c60-6e3b2aa8fedc: the values a longer response literal embeds (a URL query value or path segment, a scheme-prefixed
 * value), read raw and percent-decoded. Each alphanumeric run of an unreserved run opens one candidate: the shortest
 * text from there that ends with a run and is long enough to compare. Any longer value opening there starts with it,
 * so a sent text holding none of the candidates holds no unreserved value delimited inside the literal. A value with
 * any other spelling (base64 `+` and `/`, spaced groups, no delimiter) is matched from the probe's side instead
 * (`presented` in `outOfBandCredential`).
 */
function embeddedValues(literal: string): string[] {
  const out: string[] = []
  for (const [text] of `${literal}\n${percentDecoded(literal)}`.matchAll(UNRESERVED_RUN)) {
    const runs = [...text.matchAll(ALNUM_RUN)].map(m => [m.index, m.index + m[0].length] as const)
    runs.forEach(([start], i) => {
      for (let j = i; j < runs.length; j += 1) {
        if (runs[j]![1] - start < MIN_CREDENTIAL_CHARS) continue
        out.push(text.slice(start, runs[j]![1]))
        break
      }
    })
  }
  return out
}

/** The rule 2 / rule 3 predicates over the injected `ports`. */
export function missingAuthLifecycle(ports: LifecyclePorts) {
  const {
    anonymousHandle,
    credentialless,
    transportHeaderName,
    responseJson,
    bodyFields: stepBodyFields,
    bodyUnread,
    issuanceSegments,
  } = ports
  const parsedJson = (step: ImpactStep): unknown => {
    const reading = responseJson(step)
    return reading.kind === 'parsed' ? reading.value : undefined
  }
  /**
   * recall-8454b2a948: an unseen (broker-cut) response that holds no credential leaves: with the cut mark set aside its
   * reading is `absent` (no recorded JSON, no JSON-shaped prefix) and its lead rules out JSON for any tail
   * (`leadRulesOutJson`), so its uncut twin reads `absent` too: the cut hides nothing this scan would read.
   */
  const cutNonJson = (step: ImpactStep): boolean =>
    typeof step.body === 'string' &&
    leadRulesOutJson(step.body) &&
    responseJson({ ...step, responseHeaders: null }).kind === 'absent'
  /** An unseen response: no single host reading (`unread`), or a reading past the JSON walk ceiling. */
  const unseenResponse = (step: ImpactStep): boolean =>
    responseJson(step).kind === 'unread' || jsonLeaves(parsedJson(step)) === null
  /**
   * recall-ae3e5c1feb: the credential candidates of another exchange's response JSON: the minted-credential leaves of
   * its reading, else (unseen) every literal scalar spelling of its whole raw text (`literalWireValues`), else `null`:
   * a cut or escaped unseen body may hide a credential (fail closed). A literal unseen body the probe echoes no
   * value of, whole or embedded in a longer literal (`embeddedValues`), no longer vetoes the whole anonymous attempt.
   * recall-8454b2a948: an unseen body whose lead rules out JSON (`cutNonJson`: a cut event stream) holds none, exactly
   * as its uncut `absent` twin.
   */
  const responseSecrets = (step: ImpactStep): readonly string[] | null =>
    unseenResponse(step)
      ? cutNonJson(step)
        ? []
        : ports.literalValues(step)
      : (jsonLeaves(parsedJson(step)) ?? []).flatMap(([, k, v]) =>
          MINTED_CREDENTIAL_KEY_RE.test(k) ? [v] : [],
        )
  /** C60: the request body's custody text (raw wire first; `''` = none or lost: gated by `bodyUnread`). */
  const requestBodyText = (step: ImpactStep): string => ports.bodyText(step) ?? ''

  /** Truly credential-free: the shared predicate (or a proven anonymous session) plus an anonymous actor handle. */
  const isCredentialFree = (entry: AnonCarrierEntry, anon: AnonymousCarriers): boolean =>
    anonymousHandle(entry.step.actor.handle) && (credentialless(entry) || anon.isAnonSession(entry))

  /**
   * Request body fields: JSON leaves, `k=v&...` form fields and multipart parts, both read from the one body custody
   * text (`stepBodyFields` / `requestBodyText`, raw wire first; an unread body is gated by `bodyUnread`).
   */
  const requestBodyFields = (step: ImpactStep): BodyField[] => [
    ...(jsonLeaves(stepBodyFields(step)) ?? []).map(([, key, v]): BodyField => [key, v]),
    ...formBodyFields(requestBodyText(step)),
  ]

  const nonTransport = (h: [string, string]): boolean =>
    !transportHeaderName(h[0].trim().toLowerCase()) || malformedTrace(h)

  /** A header name, lowercased and never its value; one outside the RFC 9110 token grammar is not repeated. */
  const headerLabel = (raw: string): string => {
    const name = raw.trim().toLowerCase()
    return HEADER_NAME_RE.test(name) ? name : 'a header with an invalid name'
  }
  /** Every request header outside the transport set, and every trace header whose value breaks its grammar. */
  const nonTransportLabels = (headers: readonly [string, string][]): string[] =>
    headers
      .filter(nonTransport)
      .map(h => `${headerLabel(h[0])}${malformedTrace(h) ? ' with a malformed value' : ''}`)
  const listed = (labels: readonly string[]): string => [...new Set(labels)].sort().join(', ')

  /**
   * Which in-band carriers keep an entry that fails `isCredentialFree` from being anonymous: attribution for the reject
   * reason, never a verdict. Cookie names are left out, as a malformed `Cookie` can put its token where a name goes.
   */
  function inBandCarriers(entry: AnonCarrierEntry): string {
    const { actor, requestHeaders } = entry.step,
      wire = entry.wireCredentialProvenance,
      atoms = entry.wireAuthCustody?.wireCredentialAtoms ?? []
    const headers = [
      ...nonTransportLabels(Object.entries(requestHeaders ?? {})),
      ...[
        ...(wire?.headerNames ?? []),
        ...(wire?.vaultHeaderNames ?? []),
        ...(wire?.callerAuthHeaderNames ?? []),
        ...atoms.flatMap(a => (a.carrier === 'header' ? [a.name] : [])),
      ].map(headerLabel),
      ...(atoms.some(a => a.carrier === 'cookie') || wire?.cookieNames.length ? ['cookie'] : []),
    ]
    const found = [
      ...(anonymousHandle(actor.handle) ? [] : ['an actor handle']),
      ...(actor.role || actor.tenant ? ['an actor role or tenant'] : []),
      ...(wire?.personaHandle ? ['a persona'] : []),
      ...(wire?.session ? ['a session'] : []),
      ...(headers.length > 0 ? [`headers: ${listed(headers)}`] : []),
      ...((entry.step.pathAndQuery ?? entry.step.route ?? '').includes('?')
        ? ['a query string']
        : []),
      ...(entry.requestPlaneVaultScrubbed ? ['a credential value the host issued'] : []),
    ]
    const cookie = headers.includes('cookie')
      ? '; a cookie is anonymous only when an earlier signed-out GET of the probe path set it and every request ' +
        'that sent it was signed out too, with no other non-transport header'
      : ''
    return `${found.join('; ') || 'another credential the host recorded'}${cookie}`
  }

  /** Out-of-band credential carrier on the anonymous probe (see the module header), or null. */
  function outOfBandCredential(
    probe: AnonCarrierEntry,
    entries: readonly AnonCarrierEntry[],
    anon: AnonymousCarriers,
  ): string | null {
    const step = probe.step,
      raw = step.pathAndQuery ?? step.route ?? ''
    if (raw.includes('?')) return 'a query string'
    if ((probe.origin ?? step.origin ?? '').includes('@')) return 'URL userinfo'
    const headers = Object.entries(step.requestHeaders ?? {})
    // ABN R6: on a proven anonymous session, the host-mirrored anti-forgery header only copies one of its jar cookies.
    const mirror = anon.isAnonSession(probe) ? anon.mirrorHeader(probe) : null
    const mirrored = (h: [string, string]): boolean => h[0].trim().toLowerCase() === mirror
    // D4: a proven anonymous-session `Cookie` (missing-authentication-anon-carriers.ts) is not a credential carrier.
    const extra = headers.filter(
      h => nonTransport(h) && !mirrored(h) && !(isCookie(h) && anon.isAnonSession(probe)),
    )
    if (extra.length > 0)
      return `a non-transport request header (${listed(nonTransportLabels(extra))})`
    const body = ports.carrierBody(step)
    if (bodyUnread(step) || body.kind === 'unobserved')
      return 'an unobservable request body (a lossy record or a repeated JSON key)'
    // QA-4C9322568 n10 / c60-62375a63a5: an unread response, or one past the walk ceiling, may hold an unseen minted
    // credential: fail closed unless its whole literal text is scanned below (recall-ae3e5c1feb).
    const others = entries.filter(e => e !== probe)
    if (others.some(e => responseSecrets(e.step) === null)) return UNSEEN_CREDENTIAL
    // The mirrored header's value is the copied cookie's, which the `Cookie` header still contributes here. c60-a1: the
    // body reads as its observed text leaves (JSON fields decoded from them), a hashed file part through the attestation.
    const sent: CarrierBody = {
      kind: body.kind,
      text: [
        raw,
        JSON.stringify(headers.filter(h => !mirrored(h))),
        body.text,
        JSON.stringify(stepBodyFields({ ...step, requestBody: body.text }) ?? ''),
      ].join('\n'),
    }
    const carried = (v: string): boolean =>
      v.trim().length >= MIN_CREDENTIAL_CHARS &&
      carrierBodyMayCarry(sent, probe.binaryUploadCanariesCarried, v.trim())
    // Whole values the probe presents (body fields, path segments): a literal holding one may be where it was read.
    const presented = [
      ...requestBodyFields(step).map(([, v]) => (v ?? '').trim()),
      ...raw.split('/').map(percentDecoded),
    ].filter(v => v.length >= MIN_CREDENTIAL_CHARS)
    // A literal of an unseen response, or a value embedded in one, that the probe carries: an unseen credential value.
    const unseenCarried = (v: string): boolean =>
      carried(v) ||
      embeddedValues(v).some(carried) ||
      presented.some(p => v.includes(p) || percentDecoded(v).includes(p))
    if (
      others.some(
        e => unseenResponse(e.step) && (responseSecrets(e.step) ?? []).some(unseenCarried),
      )
    )
      return UNSEEN_CREDENTIAL
    const secrets = others.flatMap(e => [
      ...(isCredentialFree(e, anon) ? [] : Object.entries(e.step.requestHeaders ?? {}))
        .filter(
          ([k]) =>
            !transportHeaderName(k.trim().toLowerCase()) || k.trim().toLowerCase() === 'tracestate',
        )
        .flatMap(([, v]) => credentialParts(String(v))),
      ...(unseenResponse(e.step) ? [] : (responseSecrets(e.step) ?? [])),
      ...Object.entries(anon.isIssuer(e) ? {} : (e.step.responseHeaders ?? {}))
        .filter(([k]) => k.trim().toLowerCase() === 'set-cookie')
        .flatMap(([, v]) => credentialParts(String(v).split(';', 1)[0]!)),
    ])
    return secrets.some(carried) ? 'a principal credential value' : null
  }

  /** Rule 3 on the request plane and minted response JSON; `exempt` body keys are proven form synchronizers. */
  function credentialLifecycleReason(
    probe: ImpactStep,
    exempt: ReadonlySet<string>,
  ): string | null {
    if (issuanceSegments(segmentsOf(routeOf(probe)))) {
      return 'the probed route issues or lists credentials/sessions'
    }
    if (PUBLIC_ROUTE_RE.test(routeOf(probe)))
      return 'the probed route is a public/share-link surface'
    if (
      segmentsOf((probe.pathAndQuery ?? probe.route ?? '').split(/[?#]/, 1)[0]!).some(
        isAnonymousByDesignSegment,
      )
    ) {
      return 'the probed route is an account enrollment / sign-in / health surface'
    }
    if (jsonLeaves(stepBodyFields(probe)) === null)
      return 'the anonymous request body exceeds the registered JSON walk ceiling (unseen credential material)'
    if (
      requestBodyFields(probe).some(([key]) =>
        // A nested `user[password]` / `session[token]` key is judged on its innermost segment too.
        [key, /\[([^\][]*)\]$/.exec(key)?.[1] ?? key].some(
          k => CREDENTIAL_BODY_KEY_RE.test(k) || (TOKEN_BODY_KEY_RE.test(k) && !exempt.has(key)),
        ),
      )
    ) {
      return 'the anonymous request submits credential material (login / MFA / token grant)'
    }
    const minted = unseenResponse(probe) ? null : jsonLeaves(parsedJson(probe))
    if (minted === null || minted.some(([, key]) => MINTED_CREDENTIAL_KEY_RE.test(key))) {
      return 'the anonymous response returns session/token material'
    }
    return null
  }

  return {
    isCredentialFree,
    inBandCarriers,
    requestBodyFields,
    nonTransport,
    outOfBandCredential,
    credentialLifecycleReason,
  } as const
}
