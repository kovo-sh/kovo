/**
 * Anonymous-control custody (`layer: verify`; no sends, never a verdict input): what an anonymous replay of a recorded
 * probe may carry. Its write-canary leaf `M` is swapped for a distinct host mint `V` ({@link writeCanaryToSwap},
 * {@link mintWriteCanarySwap}), and another principal's anti-forgery carriers are dropped once the anonymous principal
 * holds its own pair ({@link withoutForeignAntiForgery}). The send is the caller's (`auto-armer/anon-control.ts`,
 * `support/anon-control-custody.ts`, the host dispatch's pre-probe arms).
 */
import {
  attestedCsrfDigestOf,
  csrfTokenDigest,
} from '../../../boundary/transport/broker-csrf-attestation.ts'
import { CSRF_RESPONSE_HEADER_NAMES, extractCsrfFromBody } from '../../../core/http/csrf-extract.ts'
import {
  allDecodedValues,
  parseDecodedFormUrlEncodedPlane,
} from '../../../core/http/decoded-param-plane.ts'
import { asRawCallerHeaders, type RawCallerHeaders } from '../../../core/http/header-planes.ts'
import { hasMediaType, headerCI } from '../../../core/http/header-read.ts'
import { hasDuplicateJsonKey } from '../../../core/ports/recorded-exchange.ts'
import { safeJsonParse } from '../../../core/ports/store-primitives.ts'
import { csrfSurfaceOutcomeOf } from '../auto-armer/csrf-surface.ts'
import type { AnonControlPlan } from '../prove-arm-plan.ts'
import { synthesizeChainDecoy } from '../prove-chain-ablation.ts'
import type { HopDial } from '../prove-fork-universe.ts'
import { mintHandle } from '../prove-host-mints-nonauthz.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from '../prove-rejection-diagnostics.ts'
import type { RoundState } from '../prove-round-state.ts'

/**
 * The write probe's own mutation canary `M` to swap (`none`: no leaf to swap; `body_addressed`: the body may carry an
 * object locator, see the module doc, and keeps `M`).
 */
export function writeCanaryToSwap(
  state: RoundState,
  plan: AnonControlPlan,
  probe: RecordedRoundExchange,
  read: boolean,
):
  | { readonly kind: 'swap'; readonly canary: string }
  | { readonly kind: 'none' | 'body_addressed' } {
  if (read) return { kind: 'none' }
  const kept = new Set(plan.keepSecrets)
  const mint = state.canaries.find(c => c.kind === 'mutationCanary' && kept.has(c.plaintext))
  if (mint === undefined) return { kind: 'none' }
  return bodyCarriesOnly(probe, mint.plaintext)
    ? { kind: 'swap', canary: mint.plaintext }
    : { kind: 'body_addressed' }
}

/**
 * Whether the probe's body carries no value but `m`: absent, or a JSON / form-urlencoded body whose scalar leaves are
 * all `m`. Any other body (multipart, binary, unparseable, or a second leaf) may carry the object id: false.
 */
function bodyCarriesOnly(probe: RecordedRoundExchange, m: string): boolean {
  const text = probe.requestBody
  if (text === undefined || text === '') return true
  if (hasMediaType(probe.requestHeaders, 'application/x-www-form-urlencoded'))
    return [...new URLSearchParams(text).values()].every(v => v === m)
  const stack: unknown[] = [safeJsonParse<unknown>(text, undefined)]
  if (stack[0] === undefined) return false
  while (stack.length > 0) {
    const node = stack.pop()
    if (node !== null && typeof node === 'object') stack.push(...Object.values(node))
    else if (node !== m) return false
  }
  return true
}

/** `V`: a distinct same-shape value of `M`, registered as a round mint (blanked / scrubbed like every host mint). */
export function mintWriteCanarySwap(
  state: RoundState,
  from: string,
): { readonly from: string; readonly to: string } | null {
  const to = synthesizeChainDecoy(from)
  if (to === null || to === from) return null
  const handle = mintHandle(to)
  state.mints.set(handle, { handle, kind: 'mutationCanary', plaintext: to })
  return { from, to }
}

/** The anti-forgery-bearing plane of an unsafe anonymous replay: its request headers and its text body. */
export interface AntiForgeryReplayPlane {
  readonly headers: RawCallerHeaders
  readonly body: string | undefined
}

/**
 * An unsafe replay's anti-forgery carriers are the persona's (foreign) ones. Once the round's control jar holds the
 * anonymous principal's own pair, they are dropped so the broker binds that pair instead: the broker's anti-forgery
 * request headers, and every header value, url-encoded form field or top-level JSON key whose value is broker-attested
 * CSRF custody ({@link foreignCarrierOf}). No token name is ever classified. An unarmed jar keeps the replay plane as is
 * (a session-less token may still validate, and an absent one is never a cleaner control: stripping it there turns a
 * public write's `200` into a token `403` that would pass as a boundary, `tests/link5-flagless-prove-universal-intent.test.ts`).
 * A settling round, flagless included, always warms that jar before an unsafe control. Shared by the post-probe
 * isolated control and every pre-probe anonymous arm the host dispatches on the `control` jar
 * (`prove-host-dispatch.ts`).
 */
export async function withoutForeignAntiForgery(
  state: RoundState,
  origin: string,
  dial: HopDial,
  plane: AntiForgeryReplayPlane,
  count: (name: string) => void,
): Promise<AntiForgeryReplayPlane> {
  const surface = await csrfSurfaceOutcomeOf(state, origin, dial)
  if (surface?.kind !== 'acquired') return plane
  const foreign = foreignCarrierOf(state)
  const kept = Object.entries(plane.headers).filter(
    ([name, value]) =>
      !CSRF_RESPONSE_HEADER_NAMES.includes(name.trim().toLowerCase()) && !foreign(value.trim()),
  )
  if (kept.length < Object.keys(plane.headers).length)
    count('coding_prove.auto_armer.csrf_surface_foreign_carrier_stripped')
  const body =
    plane.body === undefined
      ? undefined
      : withoutForeignBodyCarriers(plane.headers, plane.body, foreign)
  if (body !== plane.body) count('coding_prove.auto_armer.csrf_surface_foreign_body_field_stripped')
  return { headers: asRawCallerHeaders(Object.fromEntries(kept)), body }
}

/** Whether `plane` carries anti-forgery custody of another principal ({@link foreignCarrierOf}), header or body. */
export function presentsForeignAntiForgery(
  state: RoundState,
  plane: AntiForgeryReplayPlane,
): boolean {
  const foreign = foreignCarrierOf(state)
  const inHeaders = Object.entries(plane.headers).some(
    ([name, value]) =>
      CSRF_RESPONSE_HEADER_NAMES.includes(name.trim().toLowerCase()) || foreign(value.trim()),
  )
  const { headers, body } = plane
  return (
    inHeaders || (body !== undefined && withoutForeignBodyCarriers(headers, body, foreign) !== body)
  )
}

const CSRF_PLACEHOLDER_OPEN = '[redacted:csrf:'

/**
 * A value is broker-attested CSRF custody when it IS a custody placeholder (`attestedCsrfDigestOf`: a token the broker
 * custodies, scrubbed), when a placeholder on the round's recorded exchanges attests its digest, or when the broker's own
 * harvest extractors read it off a recorded response of the round (`extractCsrfFromBody`: the meta / hidden-input /
 * JSON token and its form field; the anti-forgery response headers): a script that copied a rendered token into its
 * write presents exactly such a value. Never a token-name match on the replay itself.
 */
function foreignCarrierOf(state: RoundState): (value: string) => boolean {
  const digests = new Set<string>()
  const harvested = new Set<string>()
  for (const e of state.exchanges) {
    const texts = [
      e.responseBody,
      e.requestBody ?? '',
      ...Object.values(e.responseHeaders),
      ...Object.values(e.requestHeaders),
    ]
    for (const text of texts) for (const d of attestedDigestsIn(text)) digests.add(d)
    const token = extractCsrfFromBody(headerCI(e.responseHeaders, 'content-type'), e.responseBody)
    for (const value of [token?.value, token?.formField?.value]) if (value) harvested.add(value)
    for (const name of CSRF_RESPONSE_HEADER_NAMES) {
      const value = headerCI(e.responseHeaders, name).trim()
      if (value !== '') harvested.add(value)
    }
  }
  return value =>
    value !== '' &&
    (harvested.has(value) ||
      attestedCsrfDigestOf(value) !== null ||
      digests.has(csrfTokenDigest(value)))
}

/** The digest of every custody placeholder embedded in `text`, in order. */
function attestedDigestsIn(text: string): string[] {
  const out: string[] = []
  for (let at = text.indexOf(CSRF_PLACEHOLDER_OPEN); at >= 0;) {
    const close = text.indexOf(']', at)
    if (close < 0) break
    const digest = attestedCsrfDigestOf(text.slice(at, close + 1))
    if (digest !== null) out.push(digest)
    at = text.indexOf(CSRF_PLACEHOLDER_OPEN, close + 1)
  }
  return out
}

/** `body` minus every url-encoded field / top-level JSON key whose value is `foreign` (else byte-identical). */
function withoutForeignBodyCarriers(
  headers: RawCallerHeaders,
  body: string,
  foreign: (value: string) => boolean,
): string {
  if (hasMediaType(headers, 'application/x-www-form-urlencoded'))
    return withoutForeignFormFields(body, foreign)
  if (hasMediaType(headers, 'application/json')) return withoutForeignJsonKeys(body, foreign)
  return body
}

/** Raw `name=value` segments are dropped whole (every other byte verbatim); a malformed body is kept as is. */
function withoutForeignFormFields(body: string, foreign: (value: string) => boolean): string {
  if (parseDecodedFormUrlEncodedPlane(body).kind === 'malformed_percent_encoding') return body
  const segments = body.split('&')
  const kept = segments.filter(segment => {
    const plane = parseDecodedFormUrlEncodedPlane(segment)
    return plane.kind === 'malformed_percent_encoding' || !allDecodedValues(plane).some(foreign)
  })
  return kept.length === segments.length ? body : kept.join('&')
}

/** A JSON object body re-serialized without its foreign keys; repeated keys or non-objects are kept verbatim. */
function withoutForeignJsonKeys(body: string, foreign: (value: string) => boolean): string {
  if (hasDuplicateJsonKey(body)) return body
  const parsed = safeJsonParse<unknown>(body, undefined)
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) return body
  const entries = Object.entries(parsed)
  const kept = entries.filter(([, v]) => typeof v !== 'string' || !foreign(v))
  return kept.length === entries.length ? body : JSON.stringify(Object.fromEntries(kept))
}
