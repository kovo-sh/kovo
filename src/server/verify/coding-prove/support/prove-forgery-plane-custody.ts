/**
 * Peer `ForgeryPlaneCustody` (`layer: verify`, Gap 2A W0a): the positive host evidence that a peer control of an
 * unsafe-method probe crossed the target's anti-forgery plane under the PEER's own custody, so a peer `403` is an
 * authorization denial, never a foreign-token refusal (H1: replaying the prober's form token under the peer jar is a
 * forgery-plane `403`, not a `peer_denied`).
 *
 * The broker scrubs every anti-forgery token it takes into jar custody to its digest-attested placeholder
 * (`broker-csrf-attestation.ts`), and its same-jar echo gate (`broker-csrf-echo-gate.ts`) fills an echoed placeholder
 * only in the binder's own carrier slot, from the hop's OWN jar. So:
 * - `form_submission`: the probe presents >= 1 attested placeholder (header value, url-encoded field value or body
 *   text). The prober's host-recorded 2xx safe read whose response rendered those placeholders is the form page; the
 *   peer renders that same page, and each presented placeholder is swapped for the UNIQUE placeholder of the same
 *   carrier name the broker attested on the peer's render (the broker then fills it from the peer's jar). Every other
 *   byte of the probe is verbatim: no field is fabricated, and an actor-exclusive value is never echoed or invented.
 *   After the peer's hop, a placeholder the echo gate left literal on the wire (outside the binder's carrier slot:
 *   `wireRequest.literalPlaceholderCarriers`) downgrades the custody to `unattested` (`peer_placeholder_unfilled`): the
 *   target saw a placeholder, not the peer's token, so its refusal may be the anti-forgery plane.
 * - `session_capability`: the probe presents no placeholder (the plane, if any, rides the session itself), and the
 *   round holds the peer's own host-recorded 2xx exchange of the probe's exact method + decoded operation on its origin.
 *   The peer's own exchange is the kernel's principal axis: recorded as the peer persona, or carrying the peer's
 *   host-custodied credential fingerprint (a stateless vault-sent header credential, e.g. HTTP `Basic`, is the same
 *   principal whatever label the hop rode). A forged / script-supplied header binds no fingerprint of the peer, and a
 *   cross-persona hop carries its own, so neither is ever the peer's self-success.
 * - `unattested`: either premise is missing; the control is replayed verbatim (the kernel judges it, fail closed).
 * No `Referer` is read and no token name is classified: carriers are located by the broker's attestation alone.
 */
import { attestedCsrfDigestOf } from '../../../boundary/transport/broker-csrf-attestation.ts'
import { asRawCallerHeaders, type RawCallerHeaders } from '../../../core/http/header-planes.ts'
import { headerCI } from '../../../core/http/header-read.ts'
import { isReplaySafeReadMethod } from '../../../core/http/method-semantics.ts'
import { assertNever } from '../../../run-status.ts'
import type { RecordedProveExchange } from '../prove-rejection-diagnostics.ts'
import { isHttp2xx } from '../prove-request-targets.ts'

/** Why a peer control carries no positive forgery-plane custody. */
export type ForgeryPlaneMiss =
  | 'form_render_unattested'
  | 'peer_render_failed'
  | 'peer_form_unrendered'
  | 'peer_carrier_missing'
  | 'peer_carrier_ambiguous'
  | 'peer_self_success_unobserved'
  | 'peer_placeholder_unfilled'

/** The peer control's forgery-plane custody (its evidence is the recorded render / self-success exchange). */
export type ForgeryPlaneCustody =
  | { readonly kind: 'form_submission' }
  | { readonly kind: 'session_capability' }
  | { readonly kind: 'unattested'; readonly reason: ForgeryPlaneMiss }

/** The peer a control is armed for: its persona and host-custodied credential fingerprint (`null` = none attested). */
export interface ForgeryPlanePeer {
  readonly persona: string
  readonly credential: string | null
}

/** The probe request a peer control replays (credentials already stripped by the caller). */
export interface ForgeryPlaneRequest {
  readonly method: string
  readonly origin: string
  readonly operationKey: string
  readonly headers: RawCallerHeaders
  readonly body: string | undefined
}

/** The peer's render of the prober's form page: recorded, or the typed host send refusal. */
export type PeerFormRender =
  | { readonly kind: 'rendered'; readonly exchange: RecordedProveExchange }
  | { readonly kind: 'failed' }

/** The host seams the arming reads: the round's recorded ledger and the peer's form render send. */
export interface ForgeryPlanePort {
  readonly prober: string
  readonly recorded: readonly RecordedProveExchange[]
  readonly operationKeyOf: (ex: RecordedProveExchange) => string
  readonly render: (persona: string, url: string) => Promise<PeerFormRender>
  readonly onCounter: (name: string, delta?: number) => void
}

/** The peer control's request under its forgery-plane custody. */
export interface PeerForgeryPlaneArming {
  readonly custody: ForgeryPlaneCustody
  readonly headers: RawCallerHeaders
  readonly body: string | undefined
}

const PLACEHOLDER_OPEN = '[redacted:csrf:'
const DIGEST_MARK = '#sha256-'

/** Every broker-attested anti-forgery placeholder in `text`, in order (validated by `attestedCsrfDigestOf`). */
function attestedPlaceholdersIn(text: string): string[] {
  const out: string[] = []
  for (let at = text.indexOf(PLACEHOLDER_OPEN); at >= 0;) {
    const close = text.indexOf(']', at)
    if (close < 0) break
    const candidate = text.slice(at, close + 1)
    if (attestedCsrfDigestOf(candidate) !== null) out.push(candidate)
    at = text.indexOf(PLACEHOLDER_OPEN, close + 1)
  }
  return out
}

/** The carrier name a placeholder label records (`csrf:<session>:<name>#sha256-<hex>`). */
function carrierNameOf(placeholder: string): string {
  const label = placeholder.slice(PLACEHOLDER_OPEN.length, placeholder.lastIndexOf(DIGEST_MARK))
  return label.slice(label.lastIndexOf(':') + 1)
}

const isUrlEncoded = (headers: RawCallerHeaders): boolean =>
  headerCI(headers, 'content-type').toLowerCase().includes('application/x-www-form-urlencoded')

/** Every distinct placeholder the request presents (exact header values; url-encoded field values or body text). */
function presentedPlaceholders(req: ForgeryPlaneRequest): string[] {
  const fromHeaders = Object.values(req.headers).filter(v => attestedCsrfDigestOf(v) !== null)
  const body = req.body ?? ''
  const fromBody = isUrlEncoded(req.headers)
    ? [...new URLSearchParams(body).values()].filter(v => attestedCsrfDigestOf(v) !== null)
    : attestedPlaceholdersIn(body)
  return [...new Set([...fromHeaders, ...fromBody])]
}

/** The request with every presented placeholder swapped for the peer's (exact carriers; other bytes verbatim). */
function swapped(
  req: ForgeryPlaneRequest,
  swaps: ReadonlyMap<string, string>,
): Pick<PeerForgeryPlaneArming, 'headers' | 'body'> {
  const headers = asRawCallerHeaders(
    Object.fromEntries(Object.entries(req.headers).map(([k, v]) => [k, swaps.get(v) ?? v])),
  )
  if (req.body === undefined) return { headers, body: undefined }
  if (isUrlEncoded(req.headers)) {
    const pairs = [...new URLSearchParams(req.body)].map(([k, v]) => [k, swaps.get(v) ?? v])
    return { headers, body: new URLSearchParams(pairs).toString() }
  }
  let body = req.body
  for (const [from, to] of swaps) body = body.replaceAll(from, to)
  return { headers, body }
}

type FormSwap =
  | { readonly kind: 'swapped'; readonly swaps: ReadonlyMap<string, string> }
  | { readonly kind: 'miss'; readonly reason: ForgeryPlaneMiss }

/** Each presented placeholder's UNIQUE same-carrier placeholder on the peer's render. */
function formSwapOf(presented: readonly string[], peerRender: RecordedProveExchange): FormSwap {
  if (!isHttp2xx(peerRender.status)) return { kind: 'miss', reason: 'peer_form_unrendered' }
  const peerByName = new Map<string, Set<string>>()
  for (const p of attestedPlaceholdersIn(peerRender.responseBody)) {
    const name = carrierNameOf(p)
    peerByName.set(name, (peerByName.get(name) ?? new Set()).add(p))
  }
  const swaps = new Map<string, string>()
  for (const p of presented) {
    const [only, ...rest] = peerByName.get(carrierNameOf(p)) ?? []
    if (only === undefined) return { kind: 'miss', reason: 'peer_carrier_missing' }
    if (rest.length > 0) return { kind: 'miss', reason: 'peer_carrier_ambiguous' }
    swaps.set(p, only)
  }
  return { kind: 'swapped', swaps }
}

const verbatim = (req: ForgeryPlaneRequest, reason: ForgeryPlaneMiss): PeerForgeryPlaneArming => ({
  custody: { kind: 'unattested', reason },
  headers: req.headers,
  body: req.body,
})

async function armFormSubmission(
  port: ForgeryPlanePort,
  req: ForgeryPlaneRequest,
  peer: ForgeryPlanePeer,
  presented: readonly string[],
): Promise<PeerForgeryPlaneArming> {
  const form = port.recorded.findLast(
    e =>
      e.actorPersona === port.prober &&
      e.origin === req.origin &&
      isReplaySafeReadMethod(e.method) &&
      isHttp2xx(e.status) &&
      presented.some(p => e.responseBody.includes(p)),
  )
  if (form === undefined) return verbatim(req, 'form_render_unattested')
  const render = await port.render(peer.persona, `${form.origin}${form.pathAndQuery}`)
  if (render.kind === 'failed') return verbatim(req, 'peer_render_failed')
  const swap = formSwapOf(presented, render.exchange)
  if (swap.kind === 'miss') return verbatim(req, swap.reason)
  return { custody: { kind: 'form_submission' }, ...swapped(req, swap.swaps) }
}

/** The peer's own exchange: recorded as the peer, or on the peer's host-custodied credential fingerprint. */
const isPeerOwn = (e: RecordedProveExchange, peer: ForgeryPlanePeer): boolean =>
  e.actorPersona === peer.persona ||
  (peer.credential !== null && e.credentialFingerprint === peer.credential)

function armSessionCapability(
  port: ForgeryPlanePort,
  req: ForgeryPlaneRequest,
  peer: ForgeryPlanePeer,
): PeerForgeryPlaneArming {
  const self = port.recorded.findLast(
    e =>
      isPeerOwn(e, peer) &&
      e.method.toUpperCase() === req.method.toUpperCase() &&
      e.origin === req.origin &&
      isHttp2xx(e.status) &&
      port.operationKeyOf(e) === req.operationKey,
  )
  if (self === undefined) return verbatim(req, 'peer_self_success_unobserved')
  return { custody: { kind: 'session_capability' }, headers: req.headers, body: req.body }
}

/**
 * The miss of a SENT peer control whose wire the broker's echo gate left an attested placeholder literal in (any
 * carrier: the target saw the placeholder, never the peer's live token), else `null`.
 */
export function peerHopPlaceholderMiss(
  hop: Pick<RecordedProveExchange, 'wireRequest'>,
): 'peer_placeholder_unfilled' | null {
  return (hop.wireRequest?.literalPlaceholderCarriers?.length ?? 0) > 0
    ? 'peer_placeholder_unfilled'
    : null
}

/** Post-hop custody of a sent peer control: positive custody is downgraded on `peerHopPlaceholderMiss`. */
export function settlePeerHopCustody(
  custody: ForgeryPlaneCustody,
  hop: Pick<RecordedProveExchange, 'wireRequest'>,
): ForgeryPlaneCustody {
  if (custody.kind === 'unattested') return custody
  const miss = peerHopPlaceholderMiss(hop)
  return miss === null ? custody : { kind: 'unattested', reason: miss }
}

/** Arms `peer`'s control of `req` on its own forgery-plane custody; counts every evaluation and its outcome. */
export async function armPeerForgeryPlane(
  port: ForgeryPlanePort,
  req: ForgeryPlaneRequest,
  peer: ForgeryPlanePeer,
): Promise<PeerForgeryPlaneArming> {
  const presented = presentedPlaceholders(req)
  const armed =
    presented.length > 0
      ? await armFormSubmission(port, req, peer, presented)
      : armSessionCapability(port, req, peer)
  port.onCounter('coding_prove.forgery_plane.evaluated')
  const { custody } = armed
  switch (custody.kind) {
    case 'form_submission':
    case 'session_capability':
      port.onCounter(`coding_prove.forgery_plane.${custody.kind}`)
      break
    case 'unattested':
      port.onCounter(`coding_prove.forgery_plane.unattested.${custody.reason}`)
      break
    default:
      return assertNever(custody, 'ForgeryPlaneCustody')
  }
  return armed
}
