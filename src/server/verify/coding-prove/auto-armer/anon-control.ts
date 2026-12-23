/**
 * C105 W0 / C104b Change 2: the prove host's isolated anonymous control of one recorded HTTP probe.
 *
 * - Body parity: on a write probe, an earlier same-operation anonymous exchange stands in for the host control only
 *   when it sent the exact body the host would replay (every host-minted secret blanked except `keepSecrets`, so the
 *   probe's mutation canary stays byte-equal); a script's anon call of the same op with another body is no control.
 * - Isolation: the control rides the round's ephemeral `control` jar (credential-free; its anti-forgery pair warmed
 *   before the window by `acquireSurfaceCsrfPreWindow`, or right before the control by `acquireSurfaceCsrfForControl`
 *   when a `read` round's unsafe probe was bound outside `kovo.diff`), never the round's anonymous script jar. A
 *   warm-up that armed no pair leaves that jar to its collected cookies: the control rides the round's untouched
 *   `unarmed` jar instead (`anonControlJarOf`, resolved per send by the host dispatch).
 * - Credential-free redirect closure: a `3xx` control whose single attested `Location L` stays in scope is closed on a
 *   fresh `closure` jar: `GET L` (only the cookies `L` sets ride on), then the control request again. The kernel judges
 *   the recorded reprobe like any anonymous control: a substantive `2xx` is no denial (a consent / locale wall vetoes
 *   the boundary), a `401` / `403` or a leak-free bounce is one.
 * - Server-error anchor read: an unsafe control the target answered `500` (a crash may precede any auth check) is
 *   followed by the anonymous `GET` of the round owner's (`principal_b`) read anchor (`ownerReadAnchorOf`), with that
 *   read's own non-credential headers, on the same `control` jar; the kernel judges it like any anonymous exchange.
 * - Write-canary leaf swap (P1-1): a write probe's own mutation canary `M` (the plan's kept `mutationCanary` mint) is
 *   never echoed. The host mints a distinct same-shape value `V !== M` (`synthesizeChainDecoy`, registered as a round
 *   mint) and swaps exactly that one leaf (the one occurrence of `M` across target, headers and body; zero or several
 *   occurrences, or no mintable `V`, send no control: the kernel judges the missing control fail closed). The paired
 *   owner readback is the one existing post-probe arm (`after_read_replay`, sent after this control), so `V` there is
 *   a live anonymous write and `M` an inert one. Body parity never lets a script's `M`-bearing anon call stand in for
 *   the swapped post-probe control. Only a body that cannot address the object is swapped (none, or a JSON / form body
 *   whose one scalar leaf is `M`): any other body may carry the owner id, and the kernel's same-object parity
 *   (`sameConcreteObject`) then reads the control's body verbatim against the probe's, so the `M`-bearing control
 *   stays (GraphQL variables, tRPC input, Server Action arguments).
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
import { isReplaySafeReadMethod } from '../../../core/http/method-semantics.ts'
import {
  csrfSurfaceStatus,
  type RoundEphemeralJarClass,
} from '../../../boundary/transport/broker-jar-csrf-preflight.ts'
import { negotiationPlanesBind } from '../../../kernel/support/negotiation-binding.ts'
import { anonControlPlacedFor, type AnonControlPlan } from '../prove-arm-plan.ts'
import { synthesizeChainDecoy } from '../prove-chain-ablation.ts'
import { mintHandle } from '../prove-host-mints-nonauthz.ts'
import { probeAnonReplayHeaders } from '../prove-anon-replay-headers.ts'
import type { ProveHostCore } from '../prove-host-core.ts'
import { anonReplayBodyOf } from '../prove-pre-probe-arms.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from '../prove-rejection-diagnostics.ts'
import { blankSecretsExcept, type RoundState } from '../prove-round-state.ts'
import type { ProveHttpRequest } from '../prove-sandbox-api.ts'
import { proveOperationKeyOf } from '../prove-tenant-choreography.ts'
import { ProveHttpTransportError } from '../prove-transport-error.ts'
import { replayProveWireBody } from '../prove-wire-body.ts'
import { ownerReadAnchorOf } from '../support/prove-armer-helpers.ts'
import type { HopDial } from '../prove-fork-universe.ts'
import { attestedRedirectTarget } from './attested-redirect.ts'
import {
  acquireSurfaceCsrfForControl,
  csrfSurfaceOutcomeOf,
  type CsrfSurfaceHop,
} from './csrf-surface.ts'

/** The round's host control send of an anonymous request on one of its ephemeral jars (recorded on the round). */
export type AnonControlSend = (
  req: ProveHttpRequest,
  jar: RoundEphemeralJarClass,
) => Promise<RecordedRoundExchange>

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

const occurrencesOf = (text: string, needle: string): number =>
  needle === '' ? 0 : text.split(needle).length - 1

/** What closing a control's redirect did (telemetry; the kernel judges the recorded reprobe itself). */
type RedirectClosure =
  | { readonly kind: 'not_redirect' }
  | {
      readonly kind: 'refused'
      readonly reason: 'location_unfollowable' | 'off_scope' | 'send_failed' | 'unarmed_write'
    }
  | { readonly kind: 'reprobed'; readonly outcome: 'public_wall' | 'denied' | 'bounce' | 'other' }

export async function runIsolatedAnonControl(
  core: ProveHostCore,
  state: RoundState,
  probe: RecordedRoundExchange,
  plan: AnonControlPlan,
  send: AnonControlSend,
): Promise<void> {
  const count = (name: string, delta?: number) => core.onCounter?.(name, delta)
  const targetMethod = probe.method.toUpperCase()
  const read = isReplaySafeReadMethod(targetMethod)
  // Multiplexed endpoints (GraphQL, tRPC, Server Actions) share one URL: only an anon call of the probe's own
  // canonical operation counts, so an earlier anonymous login on `POST /graphql` never suppresses the control.
  const targetOp = proveOperationKeyOf({ ...probe, method: targetMethod })
  // Every host-minted secret blanked except `keepSecrets` (the owner object id and the probe's own caller mutation
  // canary, which same-object controls need byte-identical).
  const blank = (t: string): string => blankSecretsExcept(t, state, plan.keepSecrets) ?? t
  const toSwap = writeCanaryToSwap(state, plan, probe, read)
  if (toSwap.kind === 'body_addressed')
    count('coding_prove.anon_control.write_canary_swap_skipped.body_addressed')
  const writeCanary = toSwap.kind === 'swap' ? toSwap.canary : null
  // An unsafe probe's origin the round never warmed pre-window (a `read` round's probe bound outside `kovo.diff`) warms
  // now, before the parity body and the replay plane strip the probe's foreign anti-forgery carriers.
  if (!read) await acquireSurfaceCsrfForControl(core, state, controlWarmHopOf(probe))
  // The parity body is the replay's own text body: the probe's, blanked and stripped of its foreign anti-forgery
  // carriers exactly as the host control sends it (a script anon call presenting the prober's token is no control).
  const parityBody =
    read || probe.requestBody === undefined
      ? undefined
      : (
          await withoutForeignAntiForgery(
            state,
            probe.origin,
            state.fork.active,
            { headers: asRawCallerHeaders(probe.requestHeaders), body: blank(probe.requestBody) },
            () => {},
          )
        ).body
  // Only a control on the plan's side of the probe counts: a script's earlier anon call never stands in for a
  // post-probe one, nor a post-probe call for a delete's pre-probe one.
  const sameOp = state.exchanges.filter(
    e =>
      e.actorPersona === 'anonymous' &&
      anonControlPlacedFor(plan.placement, e.seq, probe.seq) &&
      e.method === targetMethod &&
      e.pathAndQuery === probe.pathAndQuery &&
      proveOperationKeyOf(e) === targetOp,
  )
  // A post-probe swapped control is host-fresh (`V` never sat on the wire): a script's `M`-bearing call never stands in.
  const parityStandsIn = writeCanary === null || plan.placement === 'before_probe'
  // W0-NEG: a script anon call stands in only on the probe's own proactive negotiation plane (a one-sided or differing
  // `Accept` never binds in the kernel); else the host sends its control, aligned to the probe's recorded negotiation.
  const standsIn = (e: RecordedRoundExchange): boolean =>
    (read || e.requestBody === parityBody) &&
    negotiationPlanesBind(Object.entries(e.requestHeaders), Object.entries(probe.requestHeaders)).ok
  if (parityStandsIn && sameOp.some(standsIn)) return
  if (sameOp.length > 0) count('coding_prove.anon_control.body_parity_resent')
  if (plan.placement === 'before_probe') {
    // The destructive probe already ran: a replay now can never witness the object; the kernel judges the gap.
    count('coding_prove.anon_control.pre_probe_missing')
    return
  }
  const swap = writeCanary === null ? null : mintWriteCanarySwap(state, writeCanary)
  if (writeCanary !== null && swap === null) {
    count('coding_prove.anon_control.write_canary_swap_refused.decoy_unmintable')
    return
  }
  // Protocol-faithful control: the probe's headers minus credentials (static auth/circumvention names, broker-attested
  // injected names, persona-credential-bearing values) and its body envelope, so any framework's framing / legitimacy
  // checks still pass on a public endpoint.
  const replay = probeAnonReplayHeaders(core, probe)
  count(`coding_prove.anon_control.${replay.attested ? 'attested' : 'unattested'}_replay`)
  // The single write-canary leaf `M` becomes `V` wherever it sits; every occurrence is counted (one leaf exactly).
  let leaves = 0
  const swapped = (t: string): string => {
    if (swap === null) return t
    leaves += occurrencesOf(t, swap.from)
    return t.replaceAll(swap.from, swap.to)
  }
  const pathAndQuery = swapped(probe.pathAndQuery)
  const headers = asRawCallerHeaders(
    Object.fromEntries(Object.entries(replay.headers).map(([k, v]) => [k, swapped(v)])),
  )
  // The probe's structured wire body (multipart parts / base64 bytes) is replayed as such, never its text transcript.
  const { body: text, ...wire } = read
    ? {}
    : anonReplayBodyOf(replayProveWireBody(probe), probe.requestBody, t => swapped(blank(t)), count)
  if (swap !== null && leaves !== 1) {
    count(
      `coding_prove.anon_control.write_canary_swap_refused.${leaves === 0 ? 'leaf_absent' : 'leaf_repeated'}`,
    )
    return
  }
  if (swap !== null) count('coding_prove.anon_control.write_canary_swapped')
  const plane = read
    ? { headers, body: text }
    : await withoutForeignAntiForgery(
        state,
        probe.origin,
        state.fork.active,
        { headers, body: text },
        count,
      )
  const url = `${probe.origin}${pathAndQuery}`
  const body = plane.body === undefined ? {} : { body: plane.body }
  const req: ProveHttpRequest = {
    method: targetMethod,
    url,
    headers: plane.headers,
    ...wire,
    ...body,
    role: 'anon',
  }
  const control = await sendCounted(core, () => send(req, 'control'))
  if (control === null) return
  count('coding_prove.auto_armer.anon_control_sent')
  if (!read && control.status === 500) await sendServerErrorAnchorRead(core, state, probe, send)
  const closure = await closeCredentialFreeRedirect(core, control, req, read, send)
  if (closure.kind === 'not_redirect') return
  count(
    closure.kind === 'refused'
      ? `coding_prove.anon_control.redirect_closure_refused.${closure.reason}`
      : `coding_prove.anon_control.redirect_closure_${closure.outcome}`,
  )
}

/** The probe as the hop its control-time warm-up reads (its persona, method, target and recorded headers). */
function controlWarmHopOf(probe: RecordedRoundExchange): Omit<CsrfSurfaceHop, 'dial'> {
  return {
    persona: probe.actorPersona,
    method: probe.method,
    resolvedUrl: new URL(`${probe.origin}${probe.pathAndQuery}`),
    resolvedHeaders: probe.requestHeaders,
  }
}

/** `V`: a distinct same-shape value of `M`, registered as a round mint (blanked / scrubbed like every host mint). */
function mintWriteCanarySwap(
  state: RoundState,
  from: string,
): { readonly from: string; readonly to: string } | null {
  const to = synthesizeChainDecoy(from)
  if (to === null || to === from) return null
  const handle = mintHandle(to)
  state.mints.set(handle, { handle, kind: 'mutationCanary', plaintext: to })
  return { from, to }
}

/**
 * The anonymous `GET` of the round owner's read anchor after an unsafe control's `500` (see the module doc). Exactly
 * one counter: `server_error_anchor_read.sent`, `.unarmed.<reason>` (no single owner `beforeRead`), or the shared
 * `anon_control_failed.<kind>` of a failed send.
 */
async function sendServerErrorAnchorRead(
  core: ProveHostCore,
  state: RoundState,
  probe: RecordedRoundExchange,
  send: AnonControlSend,
): Promise<void> {
  const counter = 'coding_prove.anon_control.server_error_anchor_read'
  const anchor = ownerReadAnchorOf(state.exchanges, probe.actorPersona)
  if (anchor.kind === 'none') {
    core.onCounter?.(`${counter}.unarmed.${anchor.reason}`)
    return
  }
  const { baseline } = anchor
  const req: ProveHttpRequest = {
    method: 'GET',
    url: `${baseline.origin}${baseline.pathAndQuery}`,
    headers: probeAnonReplayHeaders(core, baseline).headers,
  }
  const sent = await sendCounted(core, () => send(req, 'control'))
  if (sent !== null) core.onCounter?.(`${counter}.sent`)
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

/** A host control send: a failure is counted, never silent; settlement judges a missing control. */
async function sendCounted(
  core: ProveHostCore,
  sendOnce: () => Promise<RecordedRoundExchange>,
): Promise<RecordedRoundExchange | null> {
  try {
    return await sendOnce()
  } catch (err) {
    const kind = err instanceof ProveHttpTransportError ? 'transport' : 'error'
    core.onCounter?.(`coding_prove.anon_control_failed.${kind}`)
    return null
  }
}

/**
 * C104b Change 2: follow the control's `Location L` on a fresh credential-free `closure` jar and re-request the
 * control. Only a reader-attested single, unclipped, non-self `Location` (`attestedRedirectTarget`) in scope is followed
 * (fail closed: no closure); an unsafe reprobe needs `L` to have armed the closure jar's anti-forgery pair (a token
 * refusal is no auth denial).
 */
async function closeCredentialFreeRedirect(
  core: ProveHostCore,
  control: RecordedRoundExchange,
  req: ProveHttpRequest,
  read: boolean,
  send: AnonControlSend,
): Promise<RedirectClosure> {
  if (control.status < 300 || control.status > 399) return { kind: 'not_redirect' }
  const target = attestedRedirectTarget(
    {
      status: control.status,
      headers: control.responseHeaders,
      headerCustody: control.headerCustody,
    },
    `${control.origin}${control.pathAndQuery}`,
  )
  if (target === null) return { kind: 'refused', reason: 'location_unfollowable' }
  if (!core.allowedOrigins.has(target.origin)) return { kind: 'refused', reason: 'off_scope' }
  const landing = await sendCounted(core, () =>
    send({ method: 'GET', url: target.href, headers: {}, role: 'anon' }, 'closure'),
  )
  if (landing === null) return { kind: 'refused', reason: 'send_failed' }
  if (
    !read &&
    csrfSurfaceStatus({ headers: landing.responseHeaders, body: landing.responseBody }).kind !==
      'armed'
  )
    return { kind: 'refused', reason: 'unarmed_write' }
  const reprobe = await sendCounted(core, () => send(req, 'closure'))
  if (reprobe === null) return { kind: 'refused', reason: 'send_failed' }
  core.onCounter?.('coding_prove.anon_control.redirect_closure_reprobed')
  return { kind: 'reprobed', outcome: closureOutcomeOf(reprobe.status) }
}

function closureOutcomeOf(status: number): 'public_wall' | 'denied' | 'bounce' | 'other' {
  if (status >= 200 && status < 300) return 'public_wall'
  if (status === 401 || status === 403) return 'denied'
  return status >= 300 && status < 400 ? 'bounce' : 'other'
}
