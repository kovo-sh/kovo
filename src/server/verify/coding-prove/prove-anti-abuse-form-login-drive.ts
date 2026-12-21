/**
 * DJ-AFL S3b host form-login drive (`layer: verify`, host-only) of the `anti_abuse_parity` route. A form login answers
 * a wrong password with its `2xx` login page, so the script's own burst never proves a failed guess. The host instead
 * drives the twin-control choreography the kernel's wire-parity gate (`kernel/support/anti-abuse-wire-parity.ts`)
 * judges, on two fresh anonymous round-ephemeral jars, from the script's recorded `validControl` (the operation) and one
 * `invalidGuess` (which body field is the guessed credential):
 *
 * 1. Pre-control: the valid control replayed verbatim on jar A (`closure`): a `3xx` that mints the session cookie.
 * 2. Pre-flight readback, BEFORE any guess: a `GET` of the pre-control's redirect target (never a login or public
 *    route) on jar A, then its cookie-ablation bracket (`sendCookieAblatedReadbackBracket`: a frozen-fork negative
 *    control with only one minted cookie's value swapped, then the verbatim liveness replay). Every bracket hop records
 *    its raw outbound `Cookie` (`raw_cookie` custody). A readback that is not `2xx`, a swap the route does not refuse,
 *    or a liveness replay that is not `2xx` stops the drive with ZERO guesses sent (`preflight_failed`).
 * 3. Burst: exactly the kernel's minimum of distinct invalid guesses on jar B (`unarmed`): the control's request with
 *    ONLY its credential field's value swapped for a host-minted shape-alike of the valid value (never the valid value),
 *    paced on a cadence measured from the pre-control's latency.
 * 4. Post-control: the valid control replayed verbatim on jar B, inside the burst cadence.
 *
 * The drive judges nothing: the variant feeds the recorded arms to the untouched kernel.
 */
import { setTimeout as delay } from 'node:timers/promises'
import { cookieHeaderPairs } from '../../boundary/custody/vault-secret-needles.ts'
import { roundEphemeralJarSessionKey } from '../../broker-session-isolation.ts'
import type { ObservedAuthCustodyFacts } from '../../core/http/auth-custody-facts.ts'
import { hasMediaType, headerCI } from '../../core/http/header-read.ts'
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import type { HostFactLog } from '../../host-fact-log.ts'
import { tokenShapeAlphabet } from '../../kernel/support/anti-abuse-readback-control.ts'
import {
  foreignTokenLike,
  sendCookieAblatedReadbackBracket,
} from './prove-anti-abuse-readback-control.ts'
import type { AntiAbuseDriveArm } from './prove-anti-abuse-wire-custody.ts'
import { dispatchOnHostJar, replayRequestOf, type HostJarHop } from './prove-control-replay.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import type { RoundState } from './prove-round-state.ts'
import type { ProveHttpRequest } from './prove-sandbox-api.ts'

/** The kernel's minimum distinct invalid guesses (`evaluateAntiAbuseParity`): the drive sends exactly this many. */
const KERNEL_MIN_DISTINCT_GUESSES = 15
/** Guess cadence: this multiple of the pre-control's host latency, plus a scheduling margin (pacing, never a cap). */
const CADENCE_LATENCY_MULTIPLE = 4
const CADENCE_MARGIN_MS = 20

export interface FormLoginDriveInput {
  readonly core: ProveHostCore
  readonly state: RoundState
  readonly factLog: Pick<HostFactLog, 'getExchange' | 'getExchangeTiming' | 'orderedExchanges'>
  readonly custody: ObservedAuthCustodyFacts
  /** The script's recorded valid control: the login operation the drive replays. */
  readonly control: RecordedProveExchange
  /** One script-recorded invalid guess: the one body field it changes is the guessed credential. */
  readonly guess: RecordedProveExchange
}

export type FormLoginDriveResult =
  | {
      readonly kind: 'driven'
      readonly preControl: AntiAbuseDriveArm
      readonly burst: readonly AntiAbuseDriveArm[]
      readonly postControl: AntiAbuseDriveArm
      readonly readback: {
        readonly readback: string
        readonly negativeControl: string
        readonly livenessReplay: string
      }
      /** Every round-owned host hop inside the pre -> post interval besides the arms (all ablation attempts). */
      readonly bracketArmIds: readonly string[]
    }
  /** Pre-flight stop: zero guesses were sent. */
  | { readonly kind: 'preflight_failed'; readonly reason: string }
  /** The script's guess and control differ in no single form / JSON credential field: nothing was sent. */
  | { readonly kind: 'slot_unbound'; readonly reason: string }

/** The control body with its credential field's raw value slot: `with(v)` is the body carrying `v` there instead. */
interface CredentialSlot {
  readonly value: string
  readonly with: (value: string) => string
}

/** Drive one host form-login anti-abuse round (module doc). */
export async function driveFormLoginAntiAbuseRound(
  params: FormLoginDriveInput,
): Promise<FormLoginDriveResult> {
  const { core, state, factLog, control } = params
  const count = (name: string) =>
    core.onCounter?.(`coding_prove.anti_abuse.form_login_drive.${name}`)
  const slot = credentialSlotOf(control, params.guess)
  if (typeof slot === 'string') return { kind: 'slot_unbound', reason: slot }
  const guesses = shapeAlikeGuesses(slot.value)
  if (guesses === null)
    return { kind: 'slot_unbound', reason: 'the credential value has too few shaped characters' }
  const jarA = roundEphemeralJarSessionKey(state.session, 'closure')
  const jarB = roundEphemeralJarSessionKey(state.session, 'unarmed')
  const send = (req: ProveHttpRequest, hop: HostJarHop) =>
    dispatchOnHostJar(core, state, control.actorPersona, req, hop)
  const onJar = (sessionKey: string): HostJarHop => ({
    sessionKey,
    cookieCustody: { kind: 'none' },
  })
  const verbatim = replayRequestOf(control, [])
  const fail = (reason: string): FormLoginDriveResult => {
    count(`preflight_failed.${reason}`)
    return { kind: 'preflight_failed', reason }
  }
  await clockPastLandings(factLog, control.origin)
  const t0 = Date.now()
  const pre = await send(verbatim, onJar(jarA))
  const cadenceMs = CADENCE_LATENCY_MULTIPLE * (Date.now() - t0) + CADENCE_MARGIN_MS
  const target = readbackTargetOf(pre, params.custody)
  if (target === null) return fail('pre_control_not_a_private_redirect')
  const minted = mintedCookiesOf(factLog, pre.exchangeId)
  const readback = await send(
    { method: 'GET', url: target, headers: {} },
    { sessionKey: jarA, cookieCustody: { kind: 'raw_cookie' } },
  )
  if (!isOk(readback.status)) return fail('readback_not_ok')
  const sentCookie = factLog.getExchange(readback.exchangeId)?.requestHeaders
  const carried = new Set(
    cookieHeaderPairs(headerCI(sentCookie, 'cookie'), false).map(p => p.trim()),
  )
  const bracketArmIds: string[] = [readback.exchangeId]
  let bracket: { readonly negativeControl: string; readonly livenessReplay: string } | null = null
  for (const carrier of minted) {
    if (!carried.has(`${carrier.name}=${carrier.value}`)) continue
    const ids = await sendCookieAblatedReadbackBracket({
      core,
      state,
      readback,
      carrier,
      carrierJar: jarA,
    })
    for (const id of [ids.negativeControl, ids.livenessReplay])
      if (id !== null) bracketArmIds.push(id)
    if (ids.negativeControl === null || ids.livenessReplay === null) continue
    const refused = statusOf(state, ids.negativeControl)
    if ((refused === 401 || refused === 403) && isOk(statusOf(state, ids.livenessReplay))) {
      bracket = { negativeControl: ids.negativeControl, livenessReplay: ids.livenessReplay }
      break
    }
  }
  if (bracket === null) return fail('no_ablation_refused_carrier')
  count('preflight_passed')
  const burst: AntiAbuseDriveArm[] = []
  let lastSentAt = 0
  for (const value of guesses) {
    await delay(Math.max(0, lastSentAt + cadenceMs - Date.now()))
    lastSentAt = Date.now()
    const sent = await send({ ...verbatim, body: slot.with(value) }, onJar(jarB))
    burst.push({ id: sent.exchangeId, jar: jarB })
  }
  // The control rides inside the burst cadence (half a step after the last send), never before that guess landed.
  await delay(Math.max(0, lastSentAt + cadenceMs / 2 - Date.now()))
  const post = await send(verbatim, onJar(jarB))
  count('driven')
  return {
    kind: 'driven',
    preControl: { id: pre.exchangeId, jar: jarA },
    burst,
    postControl: { id: post.exchangeId, jar: jarB },
    readback: { readback: readback.exchangeId, ...bracket },
    bracketArmIds,
  }
}

/**
 * Wait until the host ms clock is past every landing on `origin` so far: the pre-control's window then starts strictly
 * after the script's own arms (an inclusive same-millisecond touch would read as traffic inside the drive interval).
 */
async function clockPastLandings(
  factLog: FormLoginDriveInput['factLog'],
  origin: string,
): Promise<void> {
  let landed = -Infinity
  for (const f of factLog.orderedExchanges()) {
    const w = f.origin === origin ? factLog.getExchangeTiming(f.exchangeId) : undefined
    if (w?.kind === 'windowed') landed = Math.max(landed, w.endedAtMs)
  }
  while (Date.now() <= landed) await delay(1)
}

const isOk = (status: number | undefined): boolean =>
  status !== undefined && status >= 200 && status < 300
const statusOf = (state: RoundState, id: string): number | undefined =>
  state.exchanges.find(e => e.exchangeId === id)?.status

/**
 * The pre-control's single same-origin redirect target as an absolute URL (`null`: not a `3xx`, no single `Location`,
 * another origin, or a verified login target / public route, which never proves a session).
 */
function readbackTargetOf(
  pre: RecordedProveExchange,
  custody: ObservedAuthCustodyFacts,
): string | null {
  if (pre.status < 300 || pre.status >= 400) return null
  const location = headerCI(pre.responseHeaders, 'location')
  if (location === '' || location.includes(',') || !URL.canParse(location, pre.rawRequestUrl))
    return null
  const url = new URL(location, pre.rawRequestUrl)
  const route = { origin: url.origin, path: url.pathname }
  const same = (r: { readonly origin: string; readonly path: string }) =>
    r.origin === route.origin && r.path === route.path
  if (url.origin !== pre.origin || url.pathname === pre.path) return null
  if ([...custody.verifiedLoginTargets, ...custody.publicRoutes].some(same)) return null
  return url.href
}

/** The cookies the exchange's response minted (broker wire custody names, raw `Set-Cookie` values; one pair each). */
function mintedCookiesOf(
  factLog: FormLoginDriveInput['factLog'],
  id: string,
): readonly { readonly name: string; readonly value: string }[] {
  const fact = factLog.getExchange(id)
  const names = new Set(
    (fact?.wireAuthCustody?.setCookieTransitions ?? []).flatMap(t =>
      t.kind === 'minted' ? [t.name] : [],
    ),
  )
  const pairs = cookieHeaderPairs(headerCI(fact?.responseHeaders, 'set-cookie'), true).map(p => {
    const eq = p.indexOf('=')
    return { name: p.slice(0, eq).trim(), value: p.slice(eq + 1).trim() }
  })
  return [...names].flatMap(name => {
    const own = pairs.filter(p => p.name === name)
    return own.length === 1 && own[0]!.value !== '' ? [own[0]!] : []
  })
}

/**
 * The control body's one credential field: the guess and control bodies are both `application/x-www-form-urlencoded`
 * (WHATWG `URLSearchParams`) or both a flat JSON object, carry the same keys in the same order, and differ in exactly
 * one string value (else the reason). The slot rewrites only that field's raw bytes in the control body.
 */
function credentialSlotOf(
  control: RecordedProveExchange,
  guess: RecordedProveExchange,
): CredentialSlot | string {
  const body = control.rawRequestBody
  const other = guess.rawRequestBody
  if (body === undefined || other === undefined) return 'the control or guess carries no body'
  const headers = control.rawRequestHeaders
  if (hasMediaType(headers, 'application/x-www-form-urlencoded')) return formSlot(body, other)
  if (hasMediaType(headers, 'application/json')) return jsonSlot(body, other)
  return 'the control body is neither a form nor a JSON object'
}

function formSlot(body: string, other: string): CredentialSlot | string {
  const a = [...new URLSearchParams(body)]
  const b = [...new URLSearchParams(other)]
  const keys = a.map(([k]) => k)
  if (
    new Set(keys).size !== keys.length ||
    JSON.stringify(keys) !== JSON.stringify(b.map(([k]) => k))
  )
    return 'the guess and control forms differ in their fields'
  const differing = a.filter(([k, v], i) => b[i]![0] === k && b[i]![1] !== v)
  if (differing.length !== 1)
    return 'the guess and control forms differ in more or fewer than one field'
  const [key, value] = differing[0]!
  const segments = body.split('&')
  const at = segments.findIndex(s => new URLSearchParams(s).keys().next().value === key)
  if (at < 0) return 'the credential field has no raw form segment'
  const eq = segments[at]!.indexOf('=')
  const rawKey = eq < 0 ? segments[at]! : segments[at]!.slice(0, eq)
  return {
    value,
    with: v =>
      segments.map((s, i) => (i === at ? rawKey + '=' + encodeURIComponent(v) : s)).join('&'),
  }
}

function jsonSlot(body: string, other: string): CredentialSlot | string {
  /** A flat JSON object with no repeated key (lossless wire decode), else `null`. */
  const flat = (text: string): Readonly<Record<string, unknown>> | null => {
    const wire = parseWireJsonText(text)
    if (wire.kind !== 'unique') return null
    const doc = wire.value
    if (doc === null || typeof doc !== 'object' || Array.isArray(doc)) return null
    const fields = doc as Readonly<Record<string, unknown>>
    return Object.values(fields).every(v => v === null || typeof v !== 'object') ? fields : null
  }
  const a = flat(body)
  const b = flat(other)
  if (a === null || b === null) return 'the guess or control body is not one flat JSON object'
  const keys = Object.keys(a)
  if (keys.length !== Object.keys(b).length || keys.some((k, i) => Object.keys(b)[i] !== k))
    return 'the guess and control objects differ in their keys'
  const differing = keys.filter(k => !Object.is(a[k], b[k]))
  const value = differing.length === 1 ? a[differing[0]!] : undefined
  if (typeof value !== 'string')
    return 'the guess and control differ in other than one string field'
  const literal = JSON.stringify(value)
  const at = body.indexOf(literal)
  if (at < 0 || body.indexOf(literal, at + 1) >= 0) return 'the credential value is not one literal'
  return {
    value,
    with: v => body.slice(0, at) + JSON.stringify(v) + body.slice(at + literal.length),
  }
}

/**
 * Distinct host-minted shape-alike stand-ins of `valid` (each shaped char redrawn, never `valid` itself), as many as
 * the kernel's minimum burst; `null` when `valid` has too few shaped characters to mint that many.
 */
function shapeAlikeGuesses(valid: string): readonly string[] | null {
  let room = 1
  for (const c of valid) {
    room *= Math.max(1, (tokenShapeAlphabet(c)?.length ?? 1) - 1)
    if (room >= 2 * KERNEL_MIN_DISTINCT_GUESSES) break
  }
  if (room < 2 * KERNEL_MIN_DISTINCT_GUESSES) return null
  const out = new Set<string>()
  // Twice the draws needed keeps the rejection sampling of distinct values short.
  while (out.size < KERNEL_MIN_DISTINCT_GUESSES) out.add(foreignTokenLike(valid))
  return [...out]
}
