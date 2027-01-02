/**
 * Where a brokered request learns which of its persona's credentials it carries (`../auth/credential-place.ts`): the one
 * choice every HTTP hop and WebSocket upgrade makes, whether a sign-in check or a scan sends it.
 */
import { createHash } from 'node:crypto'
import { headerCI, type HeaderBag } from '../../core/http/header-read.ts'
import {
  type AskerGone,
  type CredentialAnswer,
  type CredentialPlaces,
  type KnownPlace,
  type LearnedPlace,
  learnPlace,
} from '../auth/credential-place.ts'
import { reauthErrorClass } from '../auth/session-liveness.ts'
import { isErr, type Result } from '../../core/fx/result.ts'
import { KillSwitchTrippedError } from '../../kill-switch.ts'
import { type HeldBack, heldBackError } from './broker-errors.ts'
import { isJarBudgetExhausted } from './broker-jar-policy.ts'
import { readCompleteBrokerBody } from './broker-response-custody.ts'
import type { BrokerExchangeResult, BrokerHttpRequest } from './broker-types.ts'
import { firstHopRead, type HostReadIo, type LivenessTemplate } from './persona-custody-host.ts'
import type { ResolvedPersona } from '../custody/vault.ts'
import type { NoOriginTurn } from './origin-quiesce-barrier.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { vaultCookiesAt, type VaultCookieCredential } from './broker-hop-cookie-merge.ts'

/** The persona's own shared session, as {@link hopPlace} reads its cookies. */
export const SHARED_LOGIN: VaultCookieCredential['login'] = {
  isolatedKey: null,
  isolatedCookieScopes: [],
  isolatedMintedAt: 0,
}

/** An account's page, and the run whose answers about it count: a sign-in check outside any scan names that key itself. */
export interface PageAt {
  readonly runKey: string
  readonly persona: ResolvedPersona
  readonly url: URL
}

/** The place of a `method` request to `url` with `headers`; null when only one of the two reaches it: there is no choice. */
export function hopPlace(
  places: CredentialPlaces,
  at: {
    readonly runKey: string
    readonly persona: ResolvedPersona | undefined
    readonly method: string
    readonly url: URL
  },
  headers: HeaderBag,
  login: VaultCookieCredential['login'],
): KnownPlace | null {
  const { runKey, persona, method, url } = at
  if (persona === undefined || headerCI(headers, 'authorization') === '') return null
  const credential = { personaCookieRaw: headerCI(headers, 'cookie') || undefined, persona, login }
  if (vaultCookiesAt(credential, url.pathname).cookies.size === 0) return null
  return places.at(runKey, persona, method, url)
}

/** Whether a read that got no turn lost its asker, its hold or its run. One that waited too long still has all three. */
function lostItsAsker({ code }: NoOriginTurn): boolean {
  switch (code) {
    case 'wait_timeout':
      return false
    case 'aborted':
    case 'lease_revoked':
    case 'lease_released':
    case 'unknown_lease':
    case 'barrier_disposed':
      return true
    default:
      return assertNever(code, 'NoOriginTurn')
  }
}

/** The question which credentials the app takes at `page`, for the request `io` that was `refused` there. */
export interface PlaceQuestion {
  readonly refused: Parameters<typeof learnPlace>[0]
  readonly page: LivenessTemplate
  readonly io: Omit<HostReadIo, 'send'>
  /** The end of that request. */
  readonly signal: AbortSignal
  readonly send: (
    as: CredentialAnswer['sent'],
    probe: BrokerHttpRequest,
  ) => Promise<Result<BrokerExchangeResult, HeldBack>>
  /** Told of each read without an answer. */
  readonly report: (message: string, detail: Record<string, unknown>) => void
}

/**
 * Ask it by harmless reads. A cancelled request, or one whose hold ended, says nothing of the app: the next one that waits
 * asks. A read without an answer, or one that waited for its turn in vain, leaves the question open for a later request.
 */
export async function askPlace({
  refused,
  page,
  io,
  signal,
  send,
  report,
}: PlaceQuestion): Promise<LearnedPlace | AskerGone> {
  const gone: AskerGone = { kind: 'asker_gone' }
  let isGone = false
  const read = async (as: CredentialAnswer['sent']) => {
    const failed = (message: string, errorClass: string): null => {
      report(message, { persona: io.personaHandle, sent: as, errorClass })
      return null
    }
    const { probe, hopOf } = firstHopRead(io, page, as === 'nothing' ? 'signed_out' : 'persona')
    try {
      const sent = await send(as, probe.request)
      if (isErr(sent)) {
        const { refusal } = sent.error
        if (refusal.kind !== 'no_turn') throw heldBackError(sent.error)
        isGone = lostItsAsker(refusal)
        const why = 'A read that asks which credentials the app takes was not sent: it got no turn.'
        return isGone ? null : failed(why, refusal.code)
      }
      const { status, respHeaders } = sent.value
      const hop = hopOf({ status, respHeaders, captured: readCompleteBrokerBody(sent.value) })
      return { status: hop.status, expired: hop.expiry !== null }
    } catch (err) {
      const byKovo = err instanceof KillSwitchTrippedError || isJarBudgetExhausted(err)
      if (byKovo || signal.aborted) throw err
      const why = 'The app gave no answer to a read that asks which credentials it takes.'
      return failed(why, reauthErrorClass(err))
    }
  }
  try {
    const learned = await learnPlace(refused, read)
    return isGone ? gone : learned
  } catch (err) {
    if (signal.aborted && !(signal.reason instanceof KillSwitchTrippedError)) return gone
    throw err
  }
}

/** One set of credential headers, so the app is asked again only when they changed. */
export const credentialDigest = (headers: HeaderBag): string =>
  createHash('sha256')
    .update(JSON.stringify(Object.entries(headers ?? {}).sort(([a], [b]) => (a < b ? -1 : 1))))
    .digest('hex')
