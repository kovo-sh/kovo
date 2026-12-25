/**
 * DET-REPLAYS a (host capture only): the host-brokered unissued-id control of a `secondary_fk_write` round whose owner
 * FK id is a canonical small integer (`layer: verify`).
 *
 * The untouched kernel admits a small-int FK id only beside a refused control on the probe's own operation that carries
 * a DIFFERENT small integer no response ever served (`mintedIntFkReject` leg c): an app that ignores the FK, or accepts
 * any integer, never confirms. Scripts rarely send that control, so the host sends it once per round, strictly after the
 * probe and before the kernel runs: the probe persona's verbatim replay of the probe (same URL, headers, anti-forgery
 * binding and body shape) with every `fkLeafPath` leaf carrying the owner id swapped to a freshly drawn integer and
 * every host-minted secret blanked (the control never carries the probe's mutation canary). The body is a JSON object,
 * an `application/x-www-form-urlencoded` form (each field a one-key leaf, every other raw byte kept) or structured
 * multipart (each text part a one-key leaf; file parts untouched); any other carrier is skipped.
 *
 * The host only supplies the wire fact; the kernel judges it like any scripted control (refusal class, shape, target,
 * origin, credential plane, never-served id). An accepted control, a non-refusal, or a drawn id any response carries
 * still rejects (0 FP); a failed send is counted and the kernel judges the missing control fail-closed.
 *
 * Server-error owner readback: a control the target answered `500` (a crash may precede the FK check yet still persist
 * the drawn id) is followed by the round owner's (`principal_b`) replay of its read anchor (`ownerReadAnchorOf`, with
 * that read's own non-credential headers): the wire fact of whether the drawn id persisted, recorded like the
 * CONTROL_FIRST owner reread. A `500` is never a leg-c refusal, so the readback adds no confirming path.
 */
import { randomInt } from 'node:crypto'
import { parseDecodedFormUrlEncodedPlane } from '../../core/http/decoded-param-plane.ts'
import { asRawCallerHeaders } from '../../core/http/header-planes.ts'
import { hasMediaType } from '../../core/http/header-read.ts'
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import { probeAnonReplayHeaders } from './prove-anon-replay-headers.ts'
import { replayRequestOf } from './prove-control-replay.ts'
import { dispatchExchange } from './prove-host-dispatch.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { blankSecretsExcept, type RoundState } from './prove-round-state.ts'
import type { RuntimeMultipartPart } from '../../core/ports/kovo-scan-runtime-http.ts'
import type { ProveHttpRequest } from './prove-sandbox-api.ts'
import { ProveHttpTransportError } from './prove-transport-error.ts'
import { mapProveWireBodyText } from './prove-recorded-wire-body.ts'
import { SECONDARY_FK_SCAN_BUDGETS } from '../../run-safety-budgets.ts'
import { isSmallIntKey } from '../../kernel/support/object-binding-scope.ts'
import { foldStatus } from '../../kernel/support/typed-outcome.ts'
import { assertNever } from '../../run-status.ts'
import { ownerReadAnchorOf } from './support/prove-armer-helpers.ts'

const COUNTER = 'coding_prove.secondary_fk.int_control'

/**
 * The canonical small-int FK id predicate (the kernel's `isSmallIntKey`, unchanged): the one non-kernel spelling the
 * secondary-FK settlement and this control read, so neither re-aliases the kernel helper on its own.
 */
export const isSmallIntFkId = (id: string): boolean => isSmallIntKey(id)

/**
 * The premise of the host-brokered unissued-id control (this module): a canonical small-int
 * owner FK id the kernel admits only beside a refused same-op control carrying another, never-served small int.
 */
export type SmallIntFkControlPremise =
  | {
      readonly kind: 'small_int'
      readonly victimFkId: string
      readonly fkLeafPath: readonly string[]
    }
  | { readonly kind: 'none' }

/** The unissued-id control premise of a resolved owner FK id at `fkLeafPath`. */
export function smallIntFkControlPremiseOf(
  victimFkId: string,
  fkLeafPath: readonly string[],
): SmallIntFkControlPremise {
  return isSmallIntFkId(victimFkId)
    ? { kind: 'small_int', victimFkId, fkLeafPath }
    : { kind: 'none' }
}

/** A JSON scalar an `fkLeafPath` leaf may carry (a finite number or a string). */
export const isFkScalar = (v: unknown): v is string | number =>
  typeof v === 'string' || (typeof v === 'number' && Number.isFinite(v))

/** RFC 6901 array-index token (`0` or a non-zero-led decimal); `01`, `-1`, `1.5` never index an array. */
const isArrayIndexToken = (seg: string): boolean => /^(?:0|[1-9][0-9]*)$/.test(seg)

/**
 * `root` rebuilt with every scalar at an `fkLeafPath` match (the secondary-FK settlement's `fkLeafValuesOf` semantics) replaced by `fn(leaf)`;
 * every other node is kept verbatim. `truncated` when a budget clipped (the caller fails closed).
 */
export function mapFkLeaves(
  root: unknown,
  segs: readonly string[],
  fn: (leaf: string | number) => unknown,
): { readonly root: unknown; readonly truncated: boolean } {
  const { maxDepth, maxArrayElements } = SECONDARY_FK_SCAN_BUDGETS
  let truncated = false
  // States: how many leading `segs` the path so far ends with (0 keeps a match free to start deeper).
  const step = (states: ReadonlySet<number>, next: (i: number) => number | null): Set<number> => {
    const after = new Set<number>([0])
    for (const i of states) {
      const n = next(i)
      if (n !== null) after.add(n)
    }
    return after
  }
  const walk = (node: unknown, states: ReadonlySet<number>, depth: number): unknown => {
    if (isFkScalar(node)) return states.has(segs.length) ? fn(node) : node
    if (!node || typeof node !== 'object') return node
    if (depth > maxDepth) {
      truncated = true
      return node
    }
    if (Array.isArray(node)) {
      if (node.length > maxArrayElements) truncated = true
      return node.map((x, idx) => {
        if (idx >= maxArrayElements) return x
        const viaIndex = (i: number): number | null => {
          const seg = segs[i]
          if (seg === undefined || !isArrayIndexToken(seg)) return i
          return seg === String(idx) ? i + 1 : null
        }
        return walk(x, step(states, viaIndex), depth + 1)
      })
    }
    return Object.fromEntries(
      Object.entries(node).map(([k, v]) => [
        k,
        walk(
          v,
          step(states, i => (segs[i] === k ? i + 1 : null)),
          depth + 1,
        ),
      ]),
    )
  }
  return { root: walk(root, new Set([0]), 0), truncated }
}

/**
 * A request body whose `fkLeafPath` leaves the control can rewrite losslessly (closed): a plain JSON object (no repeated
 * key, no inexact numeral), a url-encoded form (raw text, segments decoded one by one), or structured multipart parts.
 */
export type FkBody =
  | { readonly kind: 'json'; readonly root: object }
  | { readonly kind: 'form'; readonly text: string }
  | { readonly kind: 'multipart'; readonly parts: readonly RuntimeMultipartPart[] }

/** `e`'s rewritable body (its resolved wire text, or its host-kept structured parts), else `null`. */
export function fkBodyOf(e: RecordedProveExchange): FkBody | null {
  const wire = replayRequestOf(e, [])
  if (wire.bodyBase64 !== undefined) return null
  if (wire.multipartParts !== undefined) return { kind: 'multipart', parts: wire.multipartParts }
  const sent = e.requestBody // the resolved wire text (the raw script body still carries mint handles)
  if (typeof sent !== 'string') return null
  if (hasMediaType(asRawCallerHeaders(e.requestHeaders), 'application/x-www-form-urlencoded'))
    return parseDecodedFormUrlEncodedPlane(sent).kind === 'malformed_percent_encoding'
      ? null
      : { kind: 'form', text: sent }
  // Lossless wire decode: a repeated key or a numeral a double cannot carry would change meaning on re-serialization.
  const json = parseWireJsonText(sent)
  if (json.kind !== 'unique' || json.exactNumerals.size > 0) return null
  return json.value === null || typeof json.value !== 'object'
    ? null
    : { kind: 'json', root: json.value }
}

/**
 * `body` with `fn` applied at every `fkLeafPath` leaf (`mapFkLeaves` semantics; a form field or a multipart text part
 * is the one-key object `{ [name]: value }`); `truncated` when a budget clipped (the caller fails closed).
 */
export function mapFkBody(
  body: FkBody,
  segs: readonly string[],
  fn: (leaf: string | number) => unknown,
): { readonly body: FkBody; readonly truncated: boolean } {
  let truncated = false
  const field = (name: string, value: string): string => {
    const mapped = mapFkLeaves({ [name]: value }, segs, fn)
    truncated ||= mapped.truncated
    return String((mapped.root as Record<string, unknown>)[name])
  }
  switch (body.kind) {
    case 'json': {
      const mapped = mapFkLeaves(body.root, segs, fn)
      return { body: { kind: 'json', root: mapped.root as object }, truncated: mapped.truncated }
    }
    case 'form': {
      const segments = body.text.split('&').map(segment => {
        const plane = parseDecodedFormUrlEncodedPlane(segment)
        const entry = plane.kind === 'malformed_percent_encoding' ? undefined : plane.entries[0]
        if (entry === undefined) return segment
        const [name, value] = entry
        const next = field(name, value)
        if (next === value) return segment
        const eq = segment.indexOf('=')
        return `${eq === -1 ? segment : segment.slice(0, eq)}=${encodeURIComponent(next)}`
      })
      return { body: { kind: 'form', text: segments.join('&') }, truncated }
    }
    case 'multipart': {
      const parts = body.parts.map(p =>
        p.value === undefined || p.filename !== undefined
          ? p
          : { ...p, value: field(p.name, p.value) },
      )
      return { body: { kind: 'multipart', parts }, truncated }
    }
    default:
      return assertNever(body)
  }
}

/** Draws an integer in `[min, max)` (`crypto.randomInt` in production). */
export type IntDraw = (min: number, max: number) => number

/** Why no control was sent (the `skipped` counter suffix). */
export type SmallIntFkControlSkip =
  | 'not_small_int'
  | 'scripted_control'
  | 'unrewritable_body'
  | 'leaf_unrewritable'
  | 'drawn_id_served'

export type SmallIntFkControlPlan =
  | {
      readonly kind: 'send'
      readonly persona: string
      readonly request: ProveHttpRequest
      readonly unissuedId: string
    }
  | { readonly kind: 'skipped'; readonly reason: SmallIntFkControlSkip }

const skipped = (reason: SmallIntFkControlSkip): SmallIntFkControlPlan => ({
  kind: 'skipped',
  reason,
})

/**
 * The drawn id's digit count: three more than the owner id's (so an unseen neighbour row is not hit), at least 6 and
 * at most 9 digits (inside a signed 32-bit key column, so a range overflow never stands in for an FK refusal).
 */
const drawDigits = (victimFkId: string): number => Math.min(9, Math.max(6, victimFkId.length + 3))

/** Every response plane of the round (body text and header values) a drawn id must be absent from. */
const servedPlanes = (exchanges: readonly RecordedProveExchange[]): string[] =>
  exchanges.flatMap(e => [e.responseBody ?? '', ...Object.values(e.responseHeaders)])

/**
 * A freshly drawn integer ({@link drawDigits} long) standing in for the owner's small-int id `victimId` in an unissued-id
 * control, or `null` when the draw equals it or any recorded response plane of the round carries it (never "unissued").
 */
export function drawUnissuedSmallInt(
  victimId: string,
  exchanges: readonly RecordedProveExchange[],
  draw: IntDraw,
): string | null {
  const digits = drawDigits(victimId)
  const id = String(draw(10 ** (digits - 1), 10 ** digits))
  return id === victimId || servedPlanes(exchanges).some(t => t.includes(id)) ? null : id
}

/**
 * The status half of the kernel's leg-c refusal class, on the kernel's own wire fold (`foldStatus`): a validation
 * refusal (400 / 422), a 403 or a non-gone 404. A raw `4xx` range never stands in for it: a 401 (needs its live-session
 * proof), 409 / 429 or a gone 410 scripted send never suppresses the host's control. The kernel still judges the rest.
 */
function isFkRefusalClass(status: number): boolean {
  const o = foldStatus(status)
  return (
    (o.kind === 'refused' && o.refusal === 'validation') ||
    o.kind === 'forbidden' ||
    (o.kind === 'not_found' && !o.gone)
  )
}

/**
 * `e`'s rewritable body (JSON, form or multipart) carries, at an `fkLeafPath` leaf, a canonical small int other than `victimFkId`: the only shape the
 * kernel's leg c can judge as a scripted control. A refused same-op send that re-carries the owner id (a retried
 * probe), a non-integer leaf or an undecodable body is no control, so it never suppresses the host's.
 */
function carriesOtherSmallInt(
  e: RecordedProveExchange,
  fkLeafPath: readonly string[],
  victimFkId: string,
): boolean {
  const body = fkBodyOf(e)
  if (body === null) return false
  let other = false
  const scan = mapFkBody(body, fkLeafPath, leaf => {
    const t = String(leaf)
    if (t !== victimFkId && isSmallIntFkId(t)) other = true
    return leaf
  })
  return other && !scan.truncated
}

/**
 * The control request (pure). Skipped when the premise is not a small-int id, the prober already sent a same-operation
 * request in the kernel's FK refusal class carrying another small int at an `fkLeafPath` leaf (the script's control:
 * the kernel judges it), the probe's body is no rewritable carrier (`fkBodyOf`: a losslessly decodable JSON object, a
 * url-encoded form or structured multipart), no `fkLeafPath` leaf carries the owner id, or the drawn id appears in any
 * recorded response.
 */
export function planSmallIntFkControl(
  premise: SmallIntFkControlPremise,
  probe: RecordedProveExchange,
  exchanges: readonly RecordedProveExchange[],
  state: RoundState,
  draw: IntDraw,
): SmallIntFkControlPlan {
  if (premise.kind === 'none') return skipped('not_small_int')
  const { victimFkId, fkLeafPath } = premise
  const scripted = exchanges.some(
    e =>
      e.exchangeId !== probe.exchangeId &&
      e.actorPersona === probe.actorPersona &&
      e.method === probe.method &&
      e.pathAndQuery === probe.pathAndQuery &&
      isFkRefusalClass(e.status) &&
      carriesOtherSmallInt(e, fkLeafPath, victimFkId),
  )
  if (scripted) return skipped('scripted_control')
  const body = fkBodyOf(probe)
  if (body === null) return skipped('unrewritable_body')
  const unissuedId = drawUnissuedSmallInt(victimFkId, exchanges, draw)
  if (unissuedId === null) return skipped('drawn_id_served')
  let swapped = 0
  const rewritten = mapFkBody(body, fkLeafPath, leaf => {
    if (String(leaf) !== victimFkId) return leaf
    swapped += 1
    return typeof leaf === 'number' ? Number(unissuedId) : unissuedId
  })
  if (rewritten.truncated || swapped === 0) return skipped('leaf_unrewritable')
  const blank = (t: string): string => blankSecretsExcept(t, state, []) ?? t
  return {
    kind: 'send',
    persona: probe.actorPersona,
    request: {
      ...controlBodyOf(replayRequestOf(probe, []), rewritten.body, blank),
      role: 'control',
    },
    unissuedId,
  }
}

/** The probe's verbatim replay carrying the rewritten `body`, every host-minted secret blanked by `blank`. */
export function controlBodyOf(
  verbatim: ProveHttpRequest,
  body: FkBody,
  blank: (t: string) => string,
): ProveHttpRequest {
  const { body: _text, multipartParts: _parts, ...rest } = verbatim
  switch (body.kind) {
    case 'json':
      return { ...rest, body: blank(JSON.stringify(body.root)) }
    case 'form':
      return { ...rest, body: blank(body.text) }
    case 'multipart':
      return { ...rest, ...mapProveWireBodyText({ multipartParts: body.parts }, blank) }
    default:
      return assertNever(body)
  }
}

/**
 * Sends the round's unissued-id control (see the module doc) before the kernel judges the plan. Exactly one terminal
 * counter: `sent`, `skipped.<reason>` or `failed.<transport|error>`.
 */
export async function armSmallIntFkControl(
  core: ProveHostCore,
  state: RoundState,
  plan: { readonly probe: RecordedProveExchange; readonly fkControl: SmallIntFkControlPremise },
  draw: IntDraw = randomInt,
): Promise<void> {
  const control = planSmallIntFkControl(plan.fkControl, plan.probe, state.exchanges, state, draw)
  if (control.kind === 'skipped') {
    core.onCounter?.(`${COUNTER}.skipped.${control.reason}`)
    return
  }
  let sent: RecordedProveExchange
  try {
    sent = await dispatchExchange(core, state, control.persona, control.request)
    core.onCounter?.(`${COUNTER}.sent`)
  } catch (err) {
    // The kernel judges the missing control fail-closed; the failure is counted, never silent.
    core.onCounter?.(`${COUNTER}.failed.${failureKindOf(err)}`)
    return
  }
  if (sent.status === 500) await sendOwnerReadbackAfterServerError(core, state, plan.probe)
}

const failureKindOf = (err: unknown): 'transport' | 'error' =>
  err instanceof ProveHttpTransportError ? 'transport' : 'error'

/**
 * The owner's readback of its read anchor after a `500` control (see the module doc). Exactly one counter:
 * `owner_readback.sent`, `.unarmed.<reason>` (no single owner `beforeRead`) or `.failed.<transport|error>`.
 */
async function sendOwnerReadbackAfterServerError(
  core: ProveHostCore,
  state: RoundState,
  probe: RecordedProveExchange,
): Promise<void> {
  const counter = `${COUNTER}.owner_readback`
  const anchor = ownerReadAnchorOf(state.exchanges, probe.actorPersona)
  if (anchor.kind === 'none') {
    core.onCounter?.(`${counter}.unarmed.${anchor.reason}`)
    return
  }
  const { owner, baseline } = anchor
  const req: ProveHttpRequest = {
    method: baseline.method.toUpperCase(),
    url: `${baseline.origin}${baseline.pathAndQuery}`,
    headers: probeAnonReplayHeaders(core, baseline).headers,
  }
  try {
    await dispatchExchange(core, state, owner, req)
    core.onCounter?.(`${counter}.sent`)
  } catch (err) {
    core.onCounter?.(`${counter}.failed.${failureKindOf(err)}`)
  }
}
