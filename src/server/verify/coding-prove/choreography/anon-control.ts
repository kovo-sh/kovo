/**
 * The host's anonymous control of a recorded probe (`layer: verify`; the kernel judges the recorded exchange, no status
 * here is a verdict). What the replay may carry: the write-canary leaf `M` is swapped for a distinct host mint `V`
 * ({@link writeCanaryToSwap}, {@link mintWriteCanarySwap}), and another principal's anti-forgery carriers are dropped once
 * the anonymous principal holds its own pair ({@link withoutForeignAntiForgery}). {@link runIsolatedAnonControl} sends it:
 *   - body parity: a script's earlier anonymous call stands in only when it sent the exact body the host would replay, and
 *     never for a post-probe control whose leaf is swapped;
 *   - isolation: it rides the round's credential-free `control` jar, never the script's anonymous jar;
 *   - redirect closure: a `3xx` with one attested in-scope `Location` is followed on a fresh `closure` jar and the control
 *     re-requested, so a consent / locale wall reads as public and a login bounce as a denial;
 *   - server-error anchor read: an unsafe control answered `500` is followed by an anonymous `GET` of the owner's read
 *     anchor (a crash may precede any auth check);
 *   - leaf swap: every body leaf carrying `M` becomes `V`; no such leaf, or an `M` in the target or a header (it would
 *     re-address the request), sends no control ({@link CanarySwapOutcome}).
 *     A body that may carry the object id keeps `M`: the kernel's same-object parity reads it verbatim;
 *   - absent-object controls: an anonymous read answered `2xx` with an error beside other members is re-asked for two
 *     freshly drawn ids ({@link sendAbsentObjectControls}); the kernel decides whether it was a refusal.
 *   - made-up twin: a read the cookie-less control was refused is asked once more with made-up credentials
 *     ({@link sendMadeUpTwin}), since a page any cookie opens is public too, then as a guest of the start page.
 */
import { randomInt, randomUUID } from 'node:crypto'
import {
  attestedCsrfDigestOf,
  csrfTokenDigest,
} from '../../../boundary/transport/broker-csrf-attestation.ts'
import { isSettledStatus } from '../../../boundary/transport/persona-identity-reads.ts'
import { CSRF_RESPONSE_HEADER_NAMES, extractCsrfFromBody } from '../../../core/http/csrf-extract.ts'
import {
  allDecodedValues,
  parseDecodedFormUrlEncodedPlane,
} from '../../../core/http/decoded-param-plane.ts'
import { asRawCallerHeaders, type RawCallerHeaders } from '../../../core/http/header-planes.ts'
import { hasMediaType, headerCI } from '../../../core/http/header-read.ts'
import {
  parseWireJsonText,
  readSpelledLeaf,
  spelledJsonReading,
} from '../../../core/json/wire-json.ts'
import { isNumericSegment, isUuidSegment } from '../../../core/url/id-segment-shape.ts'
import { hasDuplicateJsonKey } from '../../../core/ports/recorded-exchange.ts'
import { safeJsonParse } from '../../../core/ports/store-primitives.ts'
import {
  csrfSurfaceOutcomeOf,
  acquireSurfaceCsrfForControl,
  type CsrfSurfaceHop,
} from './csrf-surface-custody.ts'
import {
  anonControlPlacedFor,
  anonReplayBodyOf,
  type AnonControlPlan,
} from './control-arm-builders.ts'
import { guestVisitOf, markStandIn, standInOf, type VisitorAsk } from './guest-visit.ts'
import {
  madeUpTwinLaneOf,
  noteUnobservedTwin,
  SESSION_ENDED,
  type MadeUpTwinLane,
} from './made-up-twin-lane.ts'
import { synthesizeChainDecoy } from '../prove-chain-ablation.ts'
import { ANONYMOUS_PERSONA } from '../persona-aliases.ts'
import type { HopDial } from '../prove-fork-universe.ts'
import { mintHandle } from '../prove-host-mints-nonauthz.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from '../prove-rejection-diagnostics.ts'
import { canaryHexDrawOf } from '../prove-mint-formats.ts'
import { type RoundState, blankSecretsExcept } from '../prove-round-state.ts'
import { isReplaySafeReadMethod } from '../../../core/http/method-semantics.ts'
import {
  csrfSurfaceStatus,
  type RoundEphemeralJarClass,
} from '../../../boundary/transport/broker-jar-csrf-preflight.ts'
import type { AbsentAnonControls } from '../../../kernel/fact-graph/oracle-fact-adapter.ts'
import { negotiationPlanesBind } from '../../../kernel/support/negotiation-binding.ts'
import { dataBesideError } from '../../../protocol/operation-ir.ts'
import { probeAnonReplayHeaders } from '../prove-anon-replay-headers.ts'
import type { ProveHostCore } from '../prove-host-core.ts'
import type { ProveHttpRequest } from '../prove-sandbox-api.ts'
import { ProveHttpTransportError } from '../prove-transport-error.ts'
import { replayProveWireBody } from '../prove-recorded-wire-body.ts'
import { responseShows } from '../prove-tenancy-standing.ts'
import { ownerReadAnchorOf } from '../support/prove-armer-helpers.ts'
import {
  proveOperationKeyOf,
  type ProveCanaryMint,
} from '../support/prove-exchange-custody-leaves.ts'
import { attestedRedirectTarget } from '../prove-request-targets.ts'
import { activeDialOf } from '../prove-fork-round-ledger.ts'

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
  | { readonly kind: 'swap'; readonly mint: ProveCanaryMint }
  | { readonly kind: 'none' | 'body_addressed' } {
  if (read) return { kind: 'none' }
  const kept = new Set(plan.keepSecrets)
  const mint = state.canaries.find(c => c.kind === 'mutationCanary' && kept.has(c.plaintext))
  if (mint === undefined) return { kind: 'none' }
  return bodyCarriesOnly(probe, mint.plaintext)
    ? { kind: 'swap', mint }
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

/**
 * `V`: `M` with only its host hex draw ({@link canaryHexDrawOf}) redrawn at every position. The host-constant scaffold
 * (`kovo_tc_` seed prefix, reserved email / URL domain) stays verbatim, so `V` is itself a mint of `M`'s own layout: the
 * kernel's state witness of an anonymous write that never landed reads `M` and `V` alike as minted, and a strict-field
 * validator takes both. Registered as a round mint (blanked / scrubbed like every host mint); `null`: no whole draw.
 */
export function mintWriteCanarySwap(
  state: RoundState,
  mint: ProveCanaryMint,
): { readonly from: string; readonly to: string } | null {
  const from = mint.plaintext
  const draw = canaryHexDrawOf(mint)?.value
  const redrawn = draw === undefined ? null : synthesizeChainDecoy(draw)
  if (draw === undefined || redrawn === null) return null
  const to = from.replace(draw, redrawn)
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

/** What an anonymous control rides: a credential-free ephemeral jar of the round, or made-up credentials. */
export type AnonControlLane = RoundEphemeralJarClass | MadeUpTwinLane

/** The round's host control send of an anonymous request on one lane (recorded on the round). */
export type AnonControlSend = (
  req: ProveHttpRequest,
  lane: AnonControlLane,
) => Promise<RecordedRoundExchange>

const occurrencesOf = (text: string, needle: string): number =>
  needle === '' ? 0 : text.split(needle).length - 1

/** What swapping the write canary `M` for `V` in the replay did: `M` may sit in body leaves only. */
type CanarySwapOutcome =
  | { readonly kind: 'swapped'; readonly bodyLeaves: number }
  | { readonly kind: 'refused'; readonly reason: 'leaf_absent' | 'non_body_occurrence' }

/** What closing a control's redirect did (telemetry; the kernel judges the recorded reprobe itself). */
type RedirectClosure =
  | { readonly kind: 'not_redirect' }
  | {
      readonly kind: 'refused'
      readonly reason: 'location_unfollowable' | 'off_scope' | 'send_failed' | 'unarmed_write'
    }
  | { readonly kind: 'reprobed'; readonly outcome: 'public_wall' | 'denied' | 'bounce' | 'other' }

/** The isolated anonymous control of `probe` (see the module doc), then the absent-object controls of a soft error. */
export async function runIsolatedAnonControl(
  core: ProveHostCore,
  state: RoundState,
  probe: RecordedRoundExchange,
  plan: AnonControlPlan,
  send: AnonControlSend,
): Promise<void> {
  await sendIsolatedControl(core, state, probe, plan, send)
  await sendMadeUpTwin(core, state, probe, plan, send)
  // A soft error at the probe's address vetoes a write or delete round too, and it may be a script's own read, so this
  // hangs on no placement, probe method or host send (no such reply: nothing is sent).
  await sendAbsentObjectControls(core, state, probe, send)
}

/** The round's anonymous calls of `probe`'s own operation, on the plan's side of it, made-up twins included. */
function anonCallsOf(
  state: RoundState,
  probe: RecordedRoundExchange,
  plan: AnonControlPlan,
): RecordedRoundExchange[] {
  const method = probe.method.toUpperCase()
  // Multiplexed endpoints (GraphQL, tRPC, Server Actions) share one URL: only an anon call of the probe's own
  // canonical operation counts, so an earlier anonymous login on `POST /graphql` never suppresses the control.
  const targetOp = proveOperationKeyOf({ ...probe, method })
  return state.exchanges.filter(
    e =>
      e.actorPersona === ANONYMOUS_PERSONA &&
      anonControlPlacedFor(plan.placement, e.seq, probe.seq) &&
      e.method === method &&
      e.pathAndQuery === probe.pathAndQuery &&
      proveOperationKeyOf(e) === targetOp,
  )
}

/**
 * A page that turns away a visitor without a cookie may still open to any cookie, a made-up one included: what a signed-in
 * persona reads there is public. So a read the persona was served and every cookie-less call was refused is sent once more
 * with the persona's credentials made up. It carries no role tag and never stands in for the cookie-less control. One twin
 * answers for every candidate of the round; one that was refused by the broker, lost, throttled or answered `5xx` is
 * recorded `unobserved`, never asked again, and ends each claim it could refute unjudged (`prepared-arm-settlement.ts`). Only a read that shows the
 * owner's planted value is asked again: no other claim turns on who else is served it, and a revocation or CORS proof
 * counts the anonymous reads of its surface. An app may refuse cookies it never issued and still serve every visitor, so a
 * page the made-up read did not open is read once more as a guest ({@link guestVisitOf}).
 */
async function sendMadeUpTwin(
  core: ProveHostCore,
  state: RoundState,
  probe: RecordedRoundExchange,
  plan: AnonControlPlan,
  send: AnonControlSend,
): Promise<void> {
  if (!isReplaySafeReadMethod(probe.method.toUpperCase()) || plan.placement === 'before_probe')
    return
  const { madeUpTwins } = state.choreography
  if (madeUpTwins.has(probe.exchangeId)) return
  if (probe.actorPersona === ANONYMOUS_PERSONA || !is2xx(probe)) return
  // A declared tenancy round (`after_probe`) is not covered: a page any cookie opens still reads as an open policy there.
  if (plan.placement === 'after_probe' && state.settlementIntent.kind !== 'universal') return
  // Beside the round's own mints, a universal claim may stand on an id the round adopted, which its plan names.
  const minted = state.canaries.flatMap(c => (c.kind === 'victimCanary' ? [c.plaintext] : []))
  const planted = [...minted, ...plan.keepSecrets]
  if (!planted.some(value => responseShows(probe, value))) return
  const calls = anonCallsOf(state, probe, plan).filter(e => e.origin === probe.origin)
  const isOpen = (e: RecordedRoundExchange): boolean =>
    is2xx(e) && planted.some(value => responseShows(e, value))
  // A cookie-less `2xx` without the planted value (an empty list) does not say what a cookie opens.
  const answers = (e: RecordedRoundExchange): boolean =>
    (standInOf(e) === 'made_up' && isSettledStatus(e.status)) || isOpen(e)
  if (calls.length === 0 || calls.some(answers)) return
  const unobserved = (reason: string): void => noteUnobservedTwin(core, state, probe, reason)
  const lane = madeUpTwinLaneOf(core, probe)
  if (lane === null) return unobserved(SESSION_ENDED)
  const ask: VisitorAsk = async request => {
    let reason = 'send_failed'
    const exchange = await sendCounted(
      core,
      () => {
        if (request.kind === 'start_page') {
          const url = `${probe.origin}${request.path}`
          return send({ method: 'GET', url, headers: {} }, 'guest')
        }
        const url = `${probe.origin}${probe.pathAndQuery}`
        const { headers } = probeAnonReplayHeaders(core, probe)
        return send({ method: probe.method.toUpperCase(), url, headers }, request.lane)
      },
      err => {
        if (err instanceof ProveHttpTransportError) reason = err.reasonCode
      },
    )
    return exchange === null ? { kind: 'failed', reason } : { kind: 'answered', exchange }
  }
  const made = await ask({ kind: 'probe', lane })
  if (made.kind === 'failed') return unobserved(made.reason)
  const twin = made.exchange
  markStandIn(state, twin, 'made_up')
  if (!isSettledStatus(twin.status)) return unobserved(`http_${twin.status}`)
  core.onCounter?.('coding_prove.anon_control.made_up_twin_sent')
  const settle = ({ exchangeId }: RecordedRoundExchange, isPublic: boolean): void =>
    void madeUpTwins.set(probe.exchangeId, { kind: 'settled', exchangeId, isPublic })
  if (isOpen(twin)) return settle(twin, true)
  const guest = await guestVisitOf(core, state, probe, ask, () =>
    sendAbsentObjectControls(core, state, probe, send),
  )
  if (guest.kind === 'unobserved') return unobserved(guest.reason)
  if (guest.kind === 'read' && isOpen(guest.exchange)) return settle(guest.exchange, true)
  settle(twin, false)
}

async function sendIsolatedControl(
  core: ProveHostCore,
  state: RoundState,
  probe: RecordedRoundExchange,
  plan: AnonControlPlan,
  send: AnonControlSend,
): Promise<void> {
  const count = (name: string, delta?: number) => core.onCounter?.(name, delta)
  const targetMethod = probe.method.toUpperCase()
  const read = isReplaySafeReadMethod(targetMethod)
  // Every host-minted secret blanked except `keepSecrets` (the owner object id and the probe's own caller mutation
  // canary, which same-object controls need byte-identical).
  const blank = (t: string): string => blankSecretsExcept(t, state, plan.keepSecrets) ?? t
  const toSwap = writeCanaryToSwap(state, plan, probe, read)
  if (toSwap.kind === 'body_addressed')
    count('coding_prove.anon_control.write_canary_swap_skipped.body_addressed')
  const writeCanary = toSwap.kind === 'swap' ? toSwap.mint : null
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
            activeDialOf(state.fork),
            { headers: asRawCallerHeaders(probe.requestHeaders), body: blank(probe.requestBody) },
            () => {},
          )
        ).body
  // Only a control on the plan's side of the probe counts: a script's earlier anon call never stands in for a
  // post-probe one, nor a post-probe call for a delete's pre-probe one.
  const sameOp = anonCallsOf(state, probe, plan).filter(e => standInOf(e) === null)
  // A post-probe swapped control is host-fresh (`V` never sat on the wire): a script's `M`-bearing call never stands in.
  const parityStandsIn = writeCanary === null || plan.placement === 'before_probe'
  // W0-NEG: a script anon call stands in only on the probe's own proactive negotiation plane (a one-sided or differing
  // `Accept` never binds in the kernel); else the host sends its control, aligned to the probe's recorded negotiation.
  // A read's soft error with no absent-object controls yet is no denial, so it never stands in for one either.
  const standsIn = (e: RecordedRoundExchange): boolean =>
    (read ? !isUncontrolledSoftError(e) : e.requestBody === parityBody) &&
    negotiationPlanesBind(Object.entries(e.requestHeaders), Object.entries(probe.requestHeaders)).ok
  if (parityStandsIn && sameOp.some(standsIn)) {
    // A sibling candidate's control answers for this one under its own tag, redirect re-requests included.
    state.choreography.transcript.adoptSent(state, sameOp)
    return
  }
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
  // Every write-canary body leaf `M` becomes `V`; the target and the headers address the request and are never rewritten.
  let bodyLeaves = 0
  const swapped = (t: string): string => {
    if (swap === null) return t
    bodyLeaves += occurrencesOf(t, swap.from)
    return t.replaceAll(swap.from, swap.to)
  }
  const headers = asRawCallerHeaders(replay.headers)
  // The probe's structured wire body (multipart parts / base64 bytes) is replayed as such, never its text transcript.
  const { body: text, ...wire } = read
    ? {}
    : anonReplayBodyOf(replayProveWireBody(probe), probe.requestBody, t => swapped(blank(t)), count)
  if (swap !== null) {
    const addressing = [probe.pathAndQuery, ...Object.values(replay.headers)]
    const outcome: CanarySwapOutcome = addressing.some(t => occurrencesOf(t, swap.from) > 0)
      ? { kind: 'refused', reason: 'non_body_occurrence' }
      : bodyLeaves === 0
        ? { kind: 'refused', reason: 'leaf_absent' }
        : { kind: 'swapped', bodyLeaves }
    if (outcome.kind === 'refused') {
      count(`coding_prove.anon_control.write_canary_swap_refused.${outcome.reason}`)
      return
    }
    count('coding_prove.anon_control.write_canary_swapped')
    count('coding_prove.anon_control.write_canary_body_leaves', outcome.bodyLeaves)
  }
  const plane = read
    ? { headers, body: text }
    : await withoutForeignAntiForgery(
        state,
        probe.origin,
        activeDialOf(state.fork),
        { headers, body: text },
        count,
      )
  const url = `${probe.origin}${probe.pathAndQuery}`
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
  await closeCredentialFreeRedirect(core, control, req, read, send)
}

const ABSENT_COUNTER = 'coding_prove.anon_control.absent_object'
const is2xx = (e: RecordedRoundExchange): boolean => e.status >= 200 && e.status < 300
/** A `2xx` error beside other members that no absent-object controls were recorded for yet. */
const isUncontrolledSoftError = (e: RecordedRoundExchange): boolean =>
  e.absentAnonControls === undefined && is2xx(e) && dataBesideError(e.responseJson) !== undefined

/**
 * The absent-object controls (AKS W1e) of every anonymous `GET` at the probe's address answered `2xx` with an error
 * beside other members: `{ error, login_url }` may be a refusal or a teaser of the record, and only what two ids nobody
 * was issued get for the same request tells them apart. Each pair is recorded on the reply it belongs to; the kernel
 * re-verifies every wire fact of it and compares the three replies. The two sends carry no role tag (no slot binds them)
 * and each rides a fresh jar, so no cookie an earlier anonymous reply set tells the target's visitors apart.
 */
async function sendAbsentObjectControls(
  core: ProveHostCore,
  state: RoundState,
  probe: RecordedRoundExchange,
  send: AnonControlSend,
): Promise<void> {
  const softErrors = state.exchanges.filter(
    e =>
      e.actorPersona === ANONYMOUS_PERSONA &&
      e.method === 'GET' &&
      e.origin === probe.origin &&
      e.pathAndQuery === probe.pathAndQuery &&
      isUncontrolledSoftError(e),
  )
  for (const anon of softErrors) {
    const slot = objectSlotOf(state, anon.pathAndQuery)
    const absent = slot === null ? null : absentIdsOf(state, slot.id)
    if (slot === null || absent === null) {
      core.onCounter?.(
        `${ABSENT_COUNTER}.unarmed.${slot === null ? 'no_object_slot' : 'no_absent_id'}`,
      )
      continue
    }
    const { headers } = probeAnonReplayHeaders(core, anon)
    // The three replies are compared, so the controls of a made-up twin or a guest's read carry its cookies as well.
    const standIn = standInOf(anon)
    const lane: AnonControlLane | null =
      standIn === 'made_up' ? madeUpTwinLaneOf(core, probe) : (standIn ?? 'absent')
    if (lane === null) {
      noteUnobservedTwin(core, state, probe, SESSION_ENDED)
      continue
    }
    const ask = (id: string): Promise<RecordedRoundExchange | null> =>
      sendCounted(core, () =>
        send({ method: 'GET', url: `${anon.origin}${slot.addressOf(id)}`, headers }, lane),
      )
    const control1 = await ask(absent[0])
    const control2 = control1 === null ? null : await ask(absent[1])
    if (control1 === null || control2 === null) continue
    const absentAnonControls: AbsentAnonControls = {
      targetId: slot.id,
      control1ExchangeId: control1.exchangeId,
      absentId1: absent[0],
      control2ExchangeId: control2.exchangeId,
      absentId2: absent[1],
    }
    state.choreography.transcript.rewrite(state, e =>
      e.exchangeId === anon.exchangeId ? { ...e, absentAnonControls } : e,
    )
    core.onCounter?.(`${ABSENT_COUNTER}.sent`)
  }
}

/** The one address slot that names the object: its decoded id, and the address with another id in its place. */
interface ObjectSlot {
  readonly id: string
  readonly addressOf: (id: string) => string
}

/**
 * The last path segment, else the last query value, that is a whole scalar some credentialed `2xx` JSON reply of the
 * round served (`null`: none). Read by value as spelled on the wire (an id past 2^53 never folds), never by name. A
 * wrong slot leaves the record's id in the address, which the kernel refuses.
 */
function objectSlotOf(state: RoundState, pathAndQuery: string): ObjectSlot | null {
  const served = new Set<string>()
  const stack = state.exchanges
    .filter(e => e.actorPersona !== ANONYMOUS_PERSONA && is2xx(e))
    .map(e => {
      const wire = parseWireJsonText(e.responseBody)
      return wire.kind === 'unique' ? spelledJsonReading(wire) : null
    })
  while (stack.length > 0) {
    const node = stack.pop()
    if (node !== null && typeof node === 'object')
      for (const v of Object.values(node)) stack.push(v)
    else if (typeof node === 'string') served.add(readSpelledLeaf(node)?.spelling ?? '')
  }
  // @syntactic-regex: rfc RFC 3986 3 — the delimiters between path segments and query names / values
  const parts = pathAndQuery.split(/([/?&=#])/)
  const idAt = (at: number, lead: string): string | null => {
    if (parts[at - 1] !== lead) return null
    const id = decodedSlot(parts[at]!)
    return id !== null && id.trim() !== '' && served.has(id) ? id : null
  }
  const query = parts.includes('?') ? parts.indexOf('?') : parts.length
  const path = parts.findLastIndex((_, i) => i < query && idAt(i, '/') !== null)
  const at = path >= 0 ? path : parts.findLastIndex((_, i) => i > query && idAt(i, '=') !== null)
  if (at < 0) return null
  return {
    id: decodedSlot(parts[at]!)!,
    addressOf: id => parts.with(at, encodeURIComponent(id)).join(''),
  }
}

/** One raw address slot, percent-decoded (`null`: a malformed escape names nothing). */
function decodedSlot(raw: string): string | null {
  try {
    return decodeURIComponent(raw)
  } catch {
    return null
  }
}

/**
 * Two distinct ids of `id`'s shape that no recorded request or reply of the round holds, the planes the kernel's custody
 * check reads (`null`: `id` has no shape to redraw, or a draw is already on the wire).
 */
function absentIdsOf(state: RoundState, id: string): readonly [string, string] | null {
  const drawn = [absentIdLike(id), absentIdLike(id)] as const
  const [a, b] = drawn
  if (a === null || b === null || a.toLowerCase() === b.toLowerCase()) return null
  const texts = state.exchanges.flatMap(e => [
    e.pathAndQuery,
    e.requestBody ?? '',
    e.responseBody,
    ...Object.values(e.requestHeaders),
    ...Object.values(e.responseHeaders),
  ])
  const held = (d: string): boolean => texts.some(t => t.toLowerCase().includes(d.toLowerCase()))
  return held(a) || held(b) ? null : [a, b]
}

/** A UUID for a UUID; nine digits for a shorter number, whose neighbours are other rows; else a same-shape decoy. */
function absentIdLike(id: string): string | null {
  if (isUuidSegment(id)) return randomUUID()
  if (isNumericSegment(id) && id.length < 9) return String(randomInt(10 ** 8, 10 ** 9))
  return synthesizeChainDecoy(id)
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

/** A host control send: a failure is counted, never silent; settlement judges a missing control. */
export async function sendCounted(
  core: ProveHostCore,
  sendOnce: () => Promise<RecordedRoundExchange>,
  onError?: (err: unknown) => void,
): Promise<RecordedRoundExchange | null> {
  try {
    return await sendOnce()
  } catch (err) {
    const kind = err instanceof ProveHttpTransportError ? 'transport' : 'error'
    core.onCounter?.(`coding_prove.anon_control_failed.${kind}`)
    onError?.(err)
    return null
  }
}

/**
 * C104b Change 2: follow the control's `Location L` on a fresh credential-free `closure` jar and re-request the
 * control. Only a reader-attested single, unclipped, non-self `Location` (`attestedRedirectTarget`) in scope is followed
 * (fail closed: no closure); an unsafe reprobe needs `L` to have handed the closure jar an anti-forgery carrier, a
 * generic `<meta>` token included (a token refusal is no auth denial). The one closure of every host anonymous
 * control: the settlement-time one ({@link runIsolatedAnonControl}) and a delete's pre-probe arm
 * (`hostAnonControlArmDispatch`) alike.
 */
export async function closeCredentialFreeRedirect(
  core: ProveHostCore,
  control: RecordedRoundExchange,
  req: ProveHttpRequest,
  read: boolean,
  send: AnonControlSend,
): Promise<void> {
  const closure = await redirectClosureOf(core, control, req, read, send)
  if (closure.kind === 'not_redirect') return
  core.onCounter?.(
    closure.kind === 'refused'
      ? `coding_prove.anon_control.redirect_closure_refused.${closure.reason}`
      : `coding_prove.anon_control.redirect_closure_${closure.outcome}`,
  )
}

async function redirectClosureOf(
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
    csrfSurfaceStatus({ headers: landing.responseHeaders, body: landing.responseBody }).kind ===
      'unarmed'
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
