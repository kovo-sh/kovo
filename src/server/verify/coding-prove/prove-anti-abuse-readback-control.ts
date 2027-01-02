/**
 * Host liveness bracket of the `anti_abuse_parity` role:'tokenReadback' arm (`layer: verify`, R3-05): two replays of
 * the readback through the round's recording dispatch (same persona, jar, target, headers and body), in host order.
 * 1. Negative control: the exact same request with ONLY its credential token slot swapped for a host-minted
 *    shape-alike token no wire ever carried (the token must sit once in its one credential header and nowhere else on
 *    the request, so the literal swap touches that slot alone).
 * 2. Liveness replay: the readback resent verbatim with the real token, sent only after the control landed.
 * The kernel (`kernel/support/anti-abuse-readback-control.ts`) re-verifies both byte-for-byte and requires a typed
 * credential denial of the control and the same principal-naming `ok` on the replay. A readback whose credential
 * cannot be swapped, or a failed send, is its own {@link ReadbackArm} kind and never an exchange the kernel could credit
 * (body-token liveness never credits).
 */
import { randomInt } from 'node:crypto'
import { isErr, type Result } from '../../core/fx/result.ts'
import type { ObservedAuthCustodyFacts } from '../../core/http/auth-custody-facts.ts'
import { tokenShapeAlphabet } from '../../kernel/support/anti-abuse-readback-control.ts'
import {
  type CookieSwapFailure,
  replayExchangeWithHostCookieSwap,
  type ReplayFailure,
  replayRequestOf,
  sendOnHostJar,
} from './prove-control-replay.ts'
import { assertNever } from '../../run-status.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import type { RoundState } from './prove-round-state.ts'
import { sendableOf } from './prove-sendable-request.ts'

/** The round's recording replay of one exchange with literal `[from, to]` swaps (`sendReplay`). */
export type ReadbackReplay = (
  src: RecordedProveExchange,
  swaps: readonly (readonly [string, string])[],
) => Promise<Result<RecordedProveExchange, ReplayFailure>>

/** A fresh token of `token`'s shape: every shaped char redrawn from its alphabet (never itself), others verbatim. */
export function foreignTokenLike(token: string): string {
  let out = ''
  for (const c of token) {
    const alphabet = tokenShapeAlphabet(c)
    const pool = alphabet === null ? [] : [...alphabet].filter(x => x !== c)
    out += pool.length === 0 ? c : pool[randomInt(pool.length)]!
  }
  return out
}

/** The readback's credential token slot, or why no single token can be swapped. */
type CredentialTokenRead =
  | { readonly kind: 'token'; readonly token: string }
  | { readonly kind: 'unswappable'; readonly reason: ReadbackUnswappable }

const unswappable = (reason: ReadbackUnswappable): CredentialTokenRead => ({
  kind: 'unswappable',
  reason,
})

/** The readback's one credential token: a bearer `authorization` or one custody header carrier. */
function credentialTokenOf(
  headers: Readonly<Record<string, string>>,
  custody: ObservedAuthCustodyFacts,
): CredentialTokenRead {
  const carriers = new Set(
    custody.authLifecycleNamespaces.flatMap(n =>
      n.startsWith('header:') ? [n.slice('header:'.length).toLowerCase()] : [],
    ),
  )
  const tokens: string[] = []
  for (const [rawName, rawValue] of Object.entries(headers)) {
    const name = rawName.toLowerCase()
    const value = rawValue.trim()
    if (name === 'authorization') {
      const sp = value.indexOf(' ')
      if (sp > 0 && value.slice(0, sp).toLowerCase() === 'bearer')
        tokens.push(value.slice(sp + 1).trim())
      else return unswappable('authorization_not_bearer')
    } else if (carriers.has(name)) tokens.push(value)
  }
  const [token, ...others] = tokens
  if (!token) return unswappable('no_credential_token')
  return others.length > 0 ? unswappable('several_credential_tokens') : { kind: 'token', token }
}

/** `token` sits exactly once in exactly one raw request header and nowhere else (target, body) on the request. */
function tokenOnlyInSlot(readback: RecordedProveExchange, token: string): boolean {
  const occurrences = (v: string): number => v.split(token).length - 1
  const inHeaders = Object.values(readback.rawRequestHeaders).map(occurrences)
  if (inHeaders.filter(n => n > 0).length !== 1 || !inHeaders.includes(1)) return false
  return (
    occurrences(readback.rawRequestUrl) === 0 &&
    occurrences(readback.pathAndQuery) === 0 &&
    occurrences(readback.rawRequestBody ?? '') === 0
  )
}

/** Why a readback's credential has no swappable slot (nothing is sent). */
export type ReadbackUnswappable =
  | 'authorization_not_bearer'
  | 'no_credential_token'
  | 'several_credential_tokens'
  | 'no_shape_alike_token'
  | 'token_outside_its_slot'

/** One bracket arm as the host sent it: only `sent` names a recorded exchange. */
export type ReadbackArm =
  | { readonly kind: 'sent'; readonly exchangeId: string }
  | { readonly kind: 'send_failed'; readonly cause: 'transport' | 'error' }
  | { readonly kind: 'unsent'; readonly reason: ReadbackUnswappable | 'negative_control_failed' }

/** The readback's two bracket arms, in host order. */
export interface ReadbackBracket {
  readonly negativeControl: ReadbackArm
  readonly livenessReplay: ReadbackArm
}

/** The recorded exchange ids an arm contributes (none unless it was sent). */
export function readbackArmIds(arm: ReadbackArm): readonly string[] {
  switch (arm.kind) {
    case 'sent':
      return [arm.exchangeId]
    case 'send_failed':
    case 'unsent':
      return []
    default:
      return assertNever(arm, 'ReadbackArm')
  }
}

const unsentBracket = (reason: ReadbackUnswappable): ReadbackBracket => ({
  negativeControl: { kind: 'unsent', reason },
  livenessReplay: { kind: 'unsent', reason },
})

/** Sends the liveness replay only after the negative control landed. */
async function bracketAfter(
  negativeControl: ReadbackArm,
  sendLiveness: () => Promise<ReadbackArm>,
): Promise<ReadbackBracket> {
  const livenessReplay: ReadbackArm =
    negativeControl.kind === 'sent'
      ? await sendLiveness()
      : { kind: 'unsent', reason: 'negative_control_failed' }
  return { negativeControl, livenessReplay }
}

/** What a failed arm is counted as: the wire gave no answer, or the host could not build the send. */
function armFailureCauseOf(failure: CookieSwapFailure | ReplayFailure): 'transport' | 'error' {
  switch (failure.kind) {
    case 'no_answer':
      return 'transport'
    case 'source_unrecorded':
    case 'body_not_built':
      return 'error'
    default:
      return assertNever(failure, 'CookieSwapFailure')
  }
}

/** Sends one bracket arm: its recorded exchange, or the counted send failure. */
async function sendArm(
  arm: 'negative_control' | 'liveness_replay',
  send: () => Promise<Result<RecordedProveExchange, CookieSwapFailure | ReplayFailure>>,
  onCounter: ((name: string) => void) | undefined,
): Promise<ReadbackArm> {
  // Counted, never silent: the kernel sees no such arm and the readback never credits (fail closed).
  const failed = (cause: 'transport' | 'error'): ReadbackArm => {
    onCounter?.(`coding_prove.anti_abuse.readback_${arm}.send_failed.${cause}`)
    return { kind: 'send_failed', cause }
  }
  let sent: Awaited<ReturnType<typeof send>>
  try {
    sent = await send()
  } catch {
    return failed('error')
  }
  if (isErr(sent)) return failed(armFailureCauseOf(sent.error))
  onCounter?.(`coding_prove.anti_abuse.readback_${arm}.sent`)
  return { kind: 'sent', exchangeId: sent.value.exchangeId }
}

/** Sends the readback's negative control, then (once it landed) its verbatim liveness replay. */
export async function sendReadbackBracket(
  readback: RecordedProveExchange,
  custody: ObservedAuthCustodyFacts,
  replay: ReadbackReplay,
  onCounter: ((name: string) => void) | undefined,
): Promise<ReadbackBracket> {
  const refuse = (reason: ReadbackUnswappable): ReadbackBracket => {
    onCounter?.('coding_prove.anti_abuse.readback_negative_control.unswappable')
    return unsentBracket(reason)
  }
  const slot = credentialTokenOf(readback.requestHeaders, custody)
  if (slot.kind === 'unswappable') return refuse(slot.reason)
  const { token } = slot
  const foreign = foreignTokenLike(token)
  if (foreign === token) return refuse('no_shape_alike_token')
  if (!tokenOnlyInSlot(readback, token)) return refuse('token_outside_its_slot')
  const negative = await sendArm(
    'negative_control',
    () => replay(readback, [[token, foreign]]),
    onCounter,
  )
  return bracketAfter(negative, () =>
    sendArm('liveness_replay', () => replay(readback, []), onCounter),
  )
}

/** The session-cookie readback of a host form-login drive: the readback and the jar its carrier cookie rides. */
export interface CookieAblationReadback {
  readonly core: ProveHostCore
  readonly state: RoundState
  /** The host-recorded readback (`rawCookieCustody`) that carried `carrier` from `carrierJar`. */
  readonly readback: RecordedProveExchange
  /** The candidate session carrier: one cookie the drive's pre-control minted, with its minted value. */
  readonly carrier: { readonly name: string; readonly value: string }
  /** The round jar session key the readback rode (the frozen fork's source). */
  readonly carrierJar: string
}

/**
 * DJ-AFL S3b cookie-ablation bracket of a form-login session readback (`kernel/support/anti-abuse-wire-parity.ts`
 * `carrierAblated`), in host order: 1. negative control: the readback replayed verbatim on a `frozen_jar` fork of
 * `carrierJar` with ONLY the carrier cookie's value swapped (in its own `Cookie` slot) for a host-minted shape-alike
 * stand-in; 2. liveness replay: the readback resent verbatim on `carrierJar`. Both record the raw outbound `Cookie`
 * on their fact (`raw_cookie` custody). A carrier with no shape-alike stand-in, a broker-refused swap or a failed send
 * is its own {@link ReadbackArm} kind (the carrier never credits).
 */
export async function sendCookieAblatedReadbackBracket(
  params: CookieAblationReadback,
): Promise<ReadbackBracket> {
  const { core, state, readback, carrier, carrierJar } = params
  const onCounter = core.onCounter
  const foreign = foreignTokenLike(carrier.value)
  if (foreign === carrier.value) {
    onCounter?.('coding_prove.anti_abuse.cookie_ablation.unswappable')
    return unsentBracket('no_shape_alike_token')
  }
  const negative = await sendArm(
    'negative_control',
    () => {
      const swap = { name: carrier.name, value: foreign }
      return replayExchangeWithHostCookieSwap(core, state, readback.exchangeId, swap, carrierJar)
    },
    onCounter,
  )
  return bracketAfter(negative, () =>
    sendArm(
      'liveness_replay',
      async () => {
        const source = sendableOf(readback)
        if (isErr(source)) return source
        return sendOnHostJar(core, state, readback.actorPersona, replayRequestOf(source.value), {
          sessionKey: carrierJar,
          cookieCustody: { kind: 'raw_cookie' },
        })
      },
      onCounter,
    ),
  )
}
