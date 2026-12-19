/**
 * C105 W0 / C104b Change 2: the prove host's isolated anonymous control of one recorded HTTP probe.
 *
 * - Body parity: on a write probe, an earlier same-operation anonymous exchange stands in for the host control only
 *   when it sent the exact body the host would replay (every host-minted secret blanked except `keepSecrets`, so the
 *   probe's mutation canary stays byte-equal); a script's anon call of the same op with another body is no control.
 * - Isolation: the control rides the round's ephemeral `control` jar (credential-free; its anti-forgery pair warmed
 *   before the window by `acquireSurfaceCsrfPreWindow`), never the round's anonymous script jar.
 * - Credential-free redirect closure: a `3xx` control whose single attested `Location L` stays in scope is closed on a
 *   fresh `closure` jar: `GET L` (only the cookies `L` sets ride on), then the control request again. The kernel judges
 *   the recorded reprobe like any anonymous control: a substantive `2xx` is no denial (a consent / locale wall vetoes
 *   the boundary), a `401` / `403` or a leak-free bounce is one.
 */
import { CSRF_RESPONSE_HEADER_NAMES } from '../../../core/http/csrf-extract.ts'
import { asRawCallerHeaders, type RawCallerHeaders } from '../../../core/http/header-planes.ts'
import { isReplaySafeReadMethod } from '../../../core/http/method-semantics.ts'
import {
  csrfSurfaceStatus,
  type RoundEphemeralJarClass,
} from '../../../boundary/transport/broker-jar-csrf-preflight.ts'
import { anonControlPlacedFor, type AnonControlPlan } from '../prove-arm-plan.ts'
import { probeAnonReplayHeaders } from '../prove-anon-replay-headers.ts'
import type { ProveHostCore } from '../prove-host-core.ts'
import { anonReplayBodyOf } from '../prove-pre-probe-arms.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from '../prove-rejection-diagnostics.ts'
import { blankSecretsExcept, type RoundState } from '../prove-round-state.ts'
import type { ProveHttpRequest } from '../prove-sandbox-api.ts'
import { proveOperationKeyOf } from '../prove-tenant-choreography.ts'
import { ProveHttpTransportError } from '../prove-transport-error.ts'
import { replayProveWireBody } from '../prove-wire-body.ts'
import { headerOf } from '../prove-wire-diff.ts'
import { csrfSurfaceOutcomeOf } from './csrf-surface.ts'

/** The round's host control send of an anonymous request on one of its ephemeral jars (recorded on the round). */
export type AnonControlSend = (
  req: ProveHttpRequest,
  jar: RoundEphemeralJarClass,
) => Promise<RecordedRoundExchange>

/** What closing a control's redirect did (telemetry; the kernel judges the recorded reprobe itself). */
type RedirectClosure =
  | { readonly kind: 'not_redirect' }
  | {
      readonly kind: 'refused'
      readonly reason:
        | 'location_unattested'
        | 'off_scope'
        | 'self_loop'
        | 'send_failed'
        | 'unarmed_write'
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
  // Every host-minted secret blanked except `keepSecrets` (the victim object id and the probe's own attacker mutation
  // canary, which same-object controls need byte-identical).
  const blank = (t: string): string => blankSecretsExcept(t, state, plan.keepSecrets) ?? t
  const parityBody = read || probe.requestBody === undefined ? undefined : blank(probe.requestBody)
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
  if (sameOp.some(e => read || e.requestBody === parityBody)) return
  if (sameOp.length > 0) count('coding_prove.anon_control.body_parity_resent')
  if (plan.placement === 'before_probe') {
    // The destructive probe already ran: a replay now can never witness the object; the kernel judges the gap.
    count('coding_prove.anon_control.pre_probe_missing')
    return
  }
  // Protocol-faithful control: the probe's headers minus credentials (static auth/bypass names, broker-attested
  // injected names, persona-credential-bearing values) and its body envelope, so any framework's framing / legitimacy
  // checks still pass on a public endpoint.
  const replay = probeAnonReplayHeaders(core, probe)
  count(`coding_prove.anon_control.${replay.attested ? 'attested' : 'unattested'}_replay`)
  const headers = read
    ? replay.headers
    : await withoutForeignAntiForgery(state, probe.origin, replay.headers, count)
  // The probe's structured wire body (multipart parts / base64 bytes) is replayed as such, never its text transcript.
  const body = read
    ? {}
    : anonReplayBodyOf(replayProveWireBody(probe), probe.requestBody, blank, count)
  const url = `${probe.origin}${probe.pathAndQuery}`
  const req: ProveHttpRequest = { method: targetMethod, url, headers, ...body, role: 'anon' }
  const control = await sendCounted(core, () => send(req, 'control'))
  if (control === null) return
  count('coding_prove.auto_armer.anon_control_sent')
  const closure = await closeCredentialFreeRedirect(core, control, req, read, send)
  if (closure.kind === 'not_redirect') return
  count(
    closure.kind === 'refused'
      ? `coding_prove.anon_control.redirect_closure_refused.${closure.reason}`
      : `coding_prove.anon_control.redirect_closure_${closure.outcome}`,
  )
}

/**
 * An unsafe replay's anti-forgery request headers are the persona's (foreign) carriers. Once the round's control jar
 * holds the anonymous principal's own pair, they are dropped so the broker binds that pair instead; an unarmed jar keeps
 * the replay plane as is (a session-less token may still validate, and an absent one is never a cleaner control).
 * Shared by the CONTROL_FIRST pre-probe anonymous control (`prove-control-first-arms.ts`).
 */
export async function withoutForeignAntiForgery(
  state: RoundState,
  origin: string,
  headers: RawCallerHeaders,
  count: (name: string) => void,
): Promise<RawCallerHeaders> {
  const surface = await csrfSurfaceOutcomeOf(state, origin)
  if (surface?.kind !== 'acquired') return headers
  const kept = Object.entries(headers).filter(
    ([name]) => !CSRF_RESPONSE_HEADER_NAMES.includes(name.trim().toLowerCase()),
  )
  if (kept.length < Object.keys(headers).length)
    count('coding_prove.auto_armer.csrf_surface_foreign_carrier_stripped')
  return asRawCallerHeaders(Object.fromEntries(kept))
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
 * control. Only a reader-attested single, unclipped `Location` in scope is followed (fail closed: no closure); an unsafe
 * reprobe needs `L` to have armed the closure jar's anti-forgery pair (a token refusal is no auth denial).
 */
async function closeCredentialFreeRedirect(
  core: ProveHostCore,
  control: RecordedRoundExchange,
  req: ProveHttpRequest,
  read: boolean,
  send: AnonControlSend,
): Promise<RedirectClosure> {
  if (control.status < 300 || control.status > 399) return { kind: 'not_redirect' }
  const custody = control.headerCustody
  const location = headerOf(control.responseHeaders, 'location')
  const source = `${control.origin}${control.pathAndQuery}`
  if (custody?.locationCount !== 1 || custody.headerTruncated || !location)
    return { kind: 'refused', reason: 'location_unattested' }
  if (!URL.canParse(location, source)) return { kind: 'refused', reason: 'location_unattested' }
  const target = new URL(location, source)
  target.hash = ''
  if (!core.allowedOrigins.has(target.origin)) return { kind: 'refused', reason: 'off_scope' }
  if (target.href === new URL(source).href) return { kind: 'refused', reason: 'self_loop' }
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
