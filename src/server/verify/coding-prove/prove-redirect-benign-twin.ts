/**
 * The host's benign `'/'` twin of an HTTP `open_redirect` variant (`layer: verify`, NEG-CONTROLS Track A2): the
 * negative-control arm `choreography/neg-controls.ts` plans for a `header_contract` `open_redirect` round whose script
 * sent a canary-carrying `role: 'variant'` but no benign `role: 'control'`.
 *
 * The twin is the variant persona's verbatim replay of the variant (same origin, method, path, headers and anti-forgery
 * binding) with every query parameter and url-encoded form field whose DECODED value carries the minted canary's host
 * set to the same-origin root `'/'` (every other raw byte kept), recorded as `role: 'control'`. An anonymous replay of
 * the variant would still carry the canary (and self-veto), so the benign value is the one rewrite. The host only
 * supplies the wire fact; the untouched kernel judges the pair (a twin that also redirects to the canary, a surface
 * mismatch or a canary-free variant still rejects: 0 FP). Skipped (counted, the settlement then rejects on the missing
 * arm) when the canary origin is unparsable, the variant carries a structured body, no parameter carries the canary, or
 * the rewritten request still carries it anywhere (path, header, any other body).
 */
import {
  parseDecodedFormUrlEncodedPlane,
  parseDecodedQueryPlane,
} from '../../core/http/decoded-param-plane.ts'
import { isErr, isOk } from '../../core/fx/result.ts'
import { asRawCallerHeaders } from '../../core/http/header-planes.ts'
import { hasMediaType } from '../../core/http/header-read.ts'
import { sendCounted } from './choreography/public-page-twins.ts'
import { replayRequestOf } from './prove-control-replay.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { sendExchange } from './prove-host-dispatch.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import type { RoundState } from './prove-round-state.ts'
import { type SendableRequest, sendableOf } from './prove-sendable-request.ts'
import type { ProveHttpRequest } from './prove-sandbox-api.ts'

const COUNTER = 'coding_prove.neg_control.open_redirect.benign_twin'

/** The benign same-origin value every canary-carrying parameter is set to. */
const BENIGN_TARGET = '/'

/** Why no twin was sent (the `skipped` counter suffix). */
export type RedirectTwinSkip =
  | 'canary_origin_invalid'
  | 'structured_body'
  | 'canary_unplaced'
  | 'canary_residual'

export type RedirectTwinPlan =
  | { readonly kind: 'send'; readonly persona: string; readonly request: ProveHttpRequest }
  | { readonly kind: 'skipped'; readonly reason: RedirectTwinSkip }

const skipped = (reason: RedirectTwinSkip): RedirectTwinPlan => ({ kind: 'skipped', reason })

/** A `&`-joined parameter plane rewritten segment by segment (raw bytes kept but on swapped values). */
interface PlaneRewrite {
  readonly text: string
  readonly swapped: number
}

/**
 * `raw` with the value of every segment whose decoded value `carries` the canary set to the benign target; a segment
 * the decoder refuses (malformed percent-encoding) is kept and later caught by the residual check.
 */
function rewritePlane(
  raw: string,
  decode: typeof parseDecodedQueryPlane,
  carries: (value: string) => boolean,
): PlaneRewrite {
  let swapped = 0
  const segments = raw.split('&').map(segment => {
    const plane = decode(segment)
    const entry = plane.kind === 'malformed_percent_encoding' ? undefined : plane.entries[0]
    if (entry === undefined || !carries(entry[1])) return segment
    swapped += 1
    const eq = segment.indexOf('=')
    return `${eq === -1 ? segment : segment.slice(0, eq)}=${encodeURIComponent(BENIGN_TARGET)}`
  })
  return { text: segments.join('&'), swapped }
}

/** Every decoded value of a parameter plane, plus its raw text (a refused decode keeps only the raw text). */
function planeTexts(raw: string, decode: typeof parseDecodedQueryPlane): string[] {
  const plane = decode(raw)
  return plane.kind === 'malformed_percent_encoding'
    ? [raw]
    : [raw, ...plane.entries.flatMap(([k, v]) => [k, v])]
}

/** The benign twin of `source` against `canaryOrigin` (pure; see the module doc). */
export function planRedirectBenignTwin(
  source: SendableRequest,
  canaryOrigin: string,
): RedirectTwinPlan {
  const variant = source.exchange
  if (!URL.canParse(canaryOrigin)) return skipped('canary_origin_invalid')
  const host = new URL(canaryOrigin).host.toLowerCase()
  if (host === '') return skipped('canary_origin_invalid')
  const carries = (value: string): boolean => value.toLowerCase().includes(host)
  const verbatim = replayRequestOf(source)
  if (verbatim.multipartParts !== undefined || verbatim.bodyBase64 !== undefined)
    return skipped('structured_body')
  const at = variant.pathAndQuery.indexOf('?')
  const path = at === -1 ? variant.pathAndQuery : variant.pathAndQuery.slice(0, at)
  const query = rewritePlane(
    at === -1 ? '' : variant.pathAndQuery.slice(at + 1),
    parseDecodedQueryPlane,
    carries,
  )
  const sent = variant.requestBody // the resolved wire text (the raw script body still carries mint handles)
  const form =
    typeof sent === 'string' &&
    sent !== '' &&
    hasMediaType(asRawCallerHeaders(variant.requestHeaders), 'application/x-www-form-urlencoded')
  const body = form
    ? rewritePlane(sent, parseDecodedFormUrlEncodedPlane, carries)
    : { text: sent, swapped: 0 }
  if (query.swapped + body.swapped === 0) return skipped('canary_unplaced')
  const residual = [
    path,
    ...planeTexts(query.text, parseDecodedQueryPlane),
    ...(form ? planeTexts(body.text!, parseDecodedFormUrlEncodedPlane) : [body.text ?? '']),
    ...Object.values(verbatim.headers ?? {}).map(String),
  ]
  if (residual.some(carries)) return skipped('canary_residual')
  const { body: _raw, ...rest } = verbatim
  const url = `${variant.origin}${path}${at === -1 ? '' : `?${query.text}`}`
  return {
    kind: 'send',
    persona: variant.actorPersona,
    request: {
      ...rest,
      url,
      ...(body.text === undefined ? {} : { body: body.text }),
      role: 'control',
    },
  }
}

/**
 * Sends the benign twin of `variant` on `state` before the kernel judges the round. Exactly one terminal counter:
 * `sent`, `skipped.<reason>` or `failed.<transport|error>` (a failed send leaves the arm missing: fail closed).
 */
export async function armRedirectBenignTwin(
  core: ProveHostCore,
  state: RoundState,
  variant: RecordedProveExchange,
  canaryOrigin: string,
): Promise<void> {
  const source = sendableOf(variant)
  if (isErr(source)) {
    await sendCounted(core, () => Promise.resolve(source), `${COUNTER}.failed`)
    return
  }
  const twin = planRedirectBenignTwin(source.value, canaryOrigin)
  if (twin.kind === 'skipped') {
    core.onCounter?.(`${COUNTER}.skipped.${twin.reason}`)
    return
  }
  const send = () => sendExchange(core, state, twin.persona, twin.request)
  const sent = await sendCounted(core, send, `${COUNTER}.failed`)
  if (isOk(sent)) core.onCounter?.(`${COUNTER}.sent`)
}
