/**
 * Whether the `429` that stopped a retest's password guesses belongs to the guessed account (`layer: verify`, never a kernel
 * input). A gateway that counts all sign-ins together, or a counter in the session cookie, answers the same `429`, and the
 * account stays open. So the retest sends four more guesses, each from a new session: for the same account, twice for
 * another account, and for the same account again. Only refused, taken, taken, refused shows a limit of the account. The
 * second one for the other account rules out a shared limit that freed one place, and the last one a shared limit whose
 * time ran out after the first.
 */
import { randomUUID } from 'node:crypto'
import { roundEphemeralJarSessionKey } from '../../broker-session-isolation.ts'
import { DEFAULT_PROVE_ROUND_TIMEOUT_MS } from '../../run-safety-budgets.ts'
import { ANONYMOUS_PERSONA } from './persona-aliases.ts'
import { accountSlotOf, type CredentialSlot } from './prove-anti-abuse-form-login-drive.ts'
import type { CodingProveHostOptions, CodingProvePersonaInfo } from './prove-host-core.ts'
import { proveSendFailureOf } from './prove-transport-error.ts'
import { RATE_LIMITED_STATUS } from './retest-limit-refusal.ts'

/** One request of the retest as the host sent it, and the app's answer. */
export interface SentRequest {
  readonly exchangeId: string
  readonly operation: string
  readonly persona: string
  readonly req: Parameters<CodingProveHostOptions['send']>[1]
  readonly status: number
}

/** Why the `429` is no proof of a limit of the guessed account. */
export type SignInLimitDoubt =
  | 'used_up_before'
  | 'no_second_account'
  | 'guessed_name_unknown'
  | 'ends_with_session'
  | 'shared'
  | 'unclear'

export interface SignInLimitInput extends Pick<
  CodingProveHostOptions,
  'send' | 'endSession' | 'personas' | 'onCounter'
> {
  /** Every sign-in request of the round, in order. */
  readonly signIns: readonly SentRequest[]
  /** `undefined`: the time of one proof round. */
  readonly timeoutMs: number | undefined
}

/** The guess's account field and the name of another account of the same login, or what the project lacks for that. */
function accountsOf(
  { headers = {}, body = '' }: SentRequest['req'],
  personas: readonly CodingProvePersonaInfo[],
):
  | { readonly kind: 'pair'; readonly slot: CredentialSlot; readonly other: string }
  | { readonly kind: 'lacking'; readonly doubt: 'no_second_account' | 'guessed_name_unknown' } {
  const known = personas.flatMap(p => p.passwordSignIn ?? [])
  let doubt: 'no_second_account' | 'guessed_name_unknown' = 'guessed_name_unknown'
  for (const { name, loginUrl } of known) {
    const slot = accountSlotOf(headers, body, name)
    if (slot === null) continue
    const other = known.find(
      k => k.loginUrl === loginUrl && k.name.toLowerCase() !== name.toLowerCase(),
    )
    if (other !== undefined) return { kind: 'pair', slot, other: other.name }
    doubt = 'no_second_account'
  }
  return { kind: 'lacking', doubt }
}

/** `null`: the limit belongs to the guessed account. */
export async function signInLimitDoubtOf(
  input: SignInLimitInput,
): Promise<SignInLimitDoubt | null> {
  const { signIns, send, endSession, personas, onCounter, timeoutMs } = input
  const firstRefused = signIns.findIndex(s => s.status === RATE_LIMITED_STATUS)
  const taken = signIns[firstRefused - 1]
  // The valid sign-in is the last one of the round, so the one before it is a guess.
  const guess = signIns.at(-2)
  if (taken === undefined || guess === undefined) return 'used_up_before'
  const accounts = accountsOf(guess.req, personas)
  if (accounts.kind === 'lacking') return accounts.doubt
  const { method, url, headers = {}, hopCustody } = guess.req
  const signal = AbortSignal.timeout(timeoutMs ?? DEFAULT_PROVE_ROUND_TIMEOUT_MS)
  /** The answer to `body` from a new session, which opens the sign-in page first, as a browser does. */
  const guessFromNewSession = async (body: string): Promise<number> => {
    const session = `limit:${randomUUID()}`
    const hop = {
      ...{ url, hopCustody, rawRateLimitProbe: true as const },
      session: roundEphemeralJarSessionKey(session, 'unarmed'),
      round: { kind: 'round' as const, session },
    }
    try {
      await send(ANONYMOUS_PERSONA, { ...hop, method: 'GET' }, signal)
      const sent = { ...hop, method, headers, body }
      return (await send(ANONYMOUS_PERSONA, sent, signal)).status
    } finally {
      endSession(session)
    }
  }
  const { slot, other } = accounts
  try {
    const same = await guessFromNewSession(slot.body)
    if (same !== RATE_LIMITED_STATUS) return same === taken.status ? 'ends_with_session' : 'unclear'
    for (const body of [slot.with(other), slot.with(other)]) {
      const another = await guessFromNewSession(body)
      if (another === RATE_LIMITED_STATUS) return 'shared'
      // Any other answer than a guess got before the limit (an outage, a block page) does not say that the app took it.
      if (another !== taken.status) return 'unclear'
    }
    return (await guessFromNewSession(slot.body)) === RATE_LIMITED_STATUS ? null : 'unclear'
  } catch (cause) {
    const { reasonCode } = proveSendFailureOf(cause, 'http')
    onCounter?.(`retest.prove_script.sign_in_limit_unanswered.${reasonCode}`)
    return 'unclear'
  }
}
