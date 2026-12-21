/**
 * Host liveness bracket of the `anti_abuse_parity` role:'tokenReadback' arm (`layer: verify`, R3-05): two replays of
 * the readback through the round's recording dispatch (same persona, jar, target, headers and body), in host order.
 * 1. Negative control: the exact same request with ONLY its credential token slot swapped for a host-minted
 *    shape-alike token no wire ever carried (the token must sit once in its one credential header and nowhere else on
 *    the request, so the literal swap touches that slot alone).
 * 2. Liveness replay: the readback resent verbatim with the real token, sent only after the control landed.
 * The kernel (`kernel/support/anti-abuse-readback-control.ts`) re-verifies both byte-for-byte and requires a typed
 * credential denial of the control and the same principal-naming `ok` on the replay. A readback whose credential
 * cannot be swapped, or a failed send, hands the kernel a `null` arm (body-token liveness never credits).
 */
import { randomInt } from 'node:crypto'
import type { ObservedAuthCustodyFacts } from '../../core/http/auth-custody-facts.ts'
import { tokenShapeAlphabet } from '../../kernel/support/anti-abuse-readback-control.ts'
import {
  dispatchOnHostJar,
  replayExchangeWithHostCookieSwap,
  replayRequestOf,
} from './prove-control-replay.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import type { RoundState } from './prove-round-state.ts'
import { ProveHttpTransportError } from './prove-transport-error.ts'

/** The round's recording replay of one exchange with literal `[from, to]` swaps (`replayExchange`). */
export type ReadbackReplay = (
  src: RecordedProveExchange,
  swaps: readonly (readonly [string, string])[],
) => Promise<RecordedProveExchange>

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

/** The readback's one credential token: a bearer `authorization` or one custody header carrier (else `null`). */
function credentialTokenOf(
  headers: Readonly<Record<string, string>>,
  custody: ObservedAuthCustodyFacts,
): string | null {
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
      else return null
    } else if (carriers.has(name)) tokens.push(value)
  }
  return tokens.length === 1 && tokens[0] ? tokens[0] : null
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

/** The recorded bracket arm ids (`null`: that arm was never sent or failed; the kernel then never credits). */
export interface ReadbackBracketIds {
  readonly negativeControl: string | null
  readonly livenessReplay: string | null
}
const UNSENT: ReadbackBracketIds = Object.freeze({ negativeControl: null, livenessReplay: null })

/** Sends one bracket arm; its recorded exchange id, or `null` on a counted failed send. */
async function sendArm(
  arm: 'negative_control' | 'liveness_replay',
  send: () => Promise<RecordedProveExchange>,
  onCounter: ((name: string) => void) | undefined,
): Promise<string | null> {
  try {
    const sent = await send()
    onCounter?.(`coding_prove.anti_abuse.readback_${arm}.sent`)
    return sent.exchangeId
  } catch (err: unknown) {
    // Counted, never silent: the kernel sees no such arm and the readback never credits (fail closed).
    const kind = err instanceof ProveHttpTransportError ? 'transport' : 'error'
    onCounter?.(`coding_prove.anti_abuse.readback_${arm}.send_failed.${kind}`)
    return null
  }
}

/** Sends the readback's negative control, then (once it landed) its verbatim liveness replay. */
export async function sendReadbackBracket(
  readback: RecordedProveExchange,
  custody: ObservedAuthCustodyFacts,
  replay: ReadbackReplay,
  onCounter: ((name: string) => void) | undefined,
): Promise<ReadbackBracketIds> {
  const token = credentialTokenOf(readback.requestHeaders, custody)
  const foreign = token === null ? token : foreignTokenLike(token)
  if (
    token === null ||
    foreign === null ||
    foreign === token ||
    !tokenOnlyInSlot(readback, token)
  ) {
    onCounter?.('coding_prove.anti_abuse.readback_negative_control.unswappable')
    return UNSENT
  }
  const negative = await sendArm(
    'negative_control',
    () => replay(readback, [[token, foreign]]),
    onCounter,
  )
  if (negative === null) return UNSENT
  const liveness = await sendArm('liveness_replay', () => replay(readback, []), onCounter)
  return { negativeControl: negative, livenessReplay: liveness }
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
 * hands the kernel a `null` arm (the carrier never credits).
 */
export async function sendCookieAblatedReadbackBracket(
  params: CookieAblationReadback,
): Promise<ReadbackBracketIds> {
  const { core, state, readback, carrier, carrierJar } = params
  const onCounter = core.onCounter
  const foreign = foreignTokenLike(carrier.value)
  if (foreign === carrier.value) {
    onCounter?.('coding_prove.anti_abuse.cookie_ablation.unswappable')
    return UNSENT
  }
  const negative = await sendArm(
    'negative_control',
    async () => {
      const swap = { name: carrier.name, value: foreign }
      const sent = await replayExchangeWithHostCookieSwap(
        core,
        state,
        readback.exchangeId,
        swap,
        carrierJar,
      )
      if (sent.kind === 'refused') throw new Error(`cookie swap refused: ${sent.refusal}`)
      return sent.exchange
    },
    onCounter,
  )
  if (negative === null) return UNSENT
  const liveness = await sendArm(
    'liveness_replay',
    () =>
      dispatchOnHostJar(core, state, readback.actorPersona, replayRequestOf(readback, []), {
        sessionKey: carrierJar,
        cookieCustody: { kind: 'raw_cookie' },
      }),
    onCounter,
  )
  return { negativeControl: negative, livenessReplay: liveness }
}
