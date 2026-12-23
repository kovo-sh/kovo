/**
 * Behavioral proof that a sign-in-issued request header is a session credential, never a tenant or project selector the
 * sign-in happened to return. `issued-session-headers.ts` only nominates candidates by value flow; each origin then
 * answers for itself, on safe `GET`s replayed with no cookie and no other header of the page. A witness URL decides when:
 *   1. solo gate: the candidates alone are answered `2xx`, else something else (a cookie, a bearer) signs the persona in;
 *   2. necessity: leaving a candidate out turns that answer into an authentication refusal (`401` or a login redirect).
 *      Still `2xx`, a `400` for a missing selector or a `403` admits nothing;
 *   3. solo-sufficiency: the necessary ones without the other candidates are not refused as signed out;
 *   4. tenant context: a value two accounts were both issued identifies neither (`issued-header-peers.ts`), so its header
 *      is never admitted, even when the app answers `401` without it;
 *   5. identity switch: each header left, even a lone one, is admitted only when another account's value in its place
 *      signs that account in ({@link switchesIdentity}). A project selector is refused under another account's value just
 *      as a token is, so without another account, or with every swap refused, nothing is admitted.
 * A witness that fails, or decides nothing, hands over to the next one. Without a deciding witness nothing is admitted.
 */
import { headerCI, type HeaderBag } from '../../core/http/header-read.ts'
import {
  authSinkPathKind,
  isAuthRedirectTarget,
  isHttp2xxStatus,
} from '../../core/http/next-flight.ts'
import { KillSwitchTrippedError } from '../../kill-switch.ts'
import { accountOf, sharedHeaderNames, type PeerIssuedHeaders } from './issued-header-peers.ts'
import { jsonScalars, type SessionHeaderCandidates } from './issued-session-headers.ts'
import type { CredentialTargetScope, PersonaAuthStrategyDeps } from './persona-auth-types.ts'

type UnprovenReason =
  | 'no_witness'
  | 'replay_failed'
  | 'not_sufficient_alone'
  | 'not_necessary'
  | 'tenant_context'
  | 'identity_unread'

export type SessionHeaderProof = {
  /** Candidate names shown to be tenant context: no persona's credential on this origin. */
  readonly context: ReadonlySet<string>
} & (
  | { readonly kind: 'proven'; readonly headers: ReadonlyMap<string, string> }
  | { readonly kind: 'unproven'; readonly reason: UnprovenReason }
)

/** `401`, or a redirect to a login challenge (never a step-up, denial or picker page). */
export function isAuthRefusal(status: number, headers: HeaderBag, url: string): boolean {
  if (status === 401) return true
  if (status < 300 || status >= 400) return false
  const location = headerCI(headers, 'location')
  return (
    isAuthRedirectTarget(location, new URL(url).origin) &&
    URL.canParse(location, url) &&
    authSinkPathKind(new URL(location, url).pathname) !== 'non_challenge'
  )
}

type Entry = readonly [name: string, value: string]

interface Answer {
  readonly status: number
  readonly refused: boolean
  /** Normalized string leaves of a JSON answer: where the app names the signed-in account. */
  readonly names: ReadonlySet<string>
}

/** Who a replay was signed in as; `unread` when its answer names neither account, or both. */
function signedInAs(answer: Answer, own: string, peer: string): 'own' | 'peer' | 'unread' {
  if (!isHttp2xxStatus(answer.status)) return 'unread'
  const [isOwn, isPeer] = [answer.names.has(own), answer.names.has(peer)]
  if (isOwn === isPeer) return 'unread'
  return isOwn ? 'own' : 'peer'
}

/**
 * What another account's value of `name` does to this account's request. `credential`: it signs the other account in.
 * `context`: this account stays signed in. `unread`: no swap showed either, because no other account was issued the
 * header, every swap was refused, or no answer says who is signed in.
 */
async function switchesIdentity(input: {
  readonly name: string
  readonly entries: readonly Entry[]
  readonly account: string
  readonly peers: readonly PeerIssuedHeaders[]
  readonly own: Answer
  readonly replay: (sent: readonly Entry[]) => Promise<Answer>
}): Promise<'credential' | 'context' | 'unread'> {
  const { name, entries, account, peers, own, replay } = input
  for (const peer of peers) {
    const value = peer.headers.get(name)
    if (peer.account === account || value === undefined) continue
    const swapped = await replay(entries.map(entry => (entry[0] === name ? [name, value] : entry)))
    if (swapped.refused) continue
    const now =
      signedInAs(own, account, peer.account) === 'own'
        ? signedInAs(swapped, account, peer.account)
        : 'unread'
    if (now === 'own') return 'context'
    if (now === 'peer') return 'credential'
  }
  return 'unread'
}

/** Prove one origin's candidates (see the module doc). The first witness that admits a header decides. */
export async function proveSessionHeaders(input: {
  readonly deps: Pick<PersonaAuthStrategyDeps, 'assertCredentialTarget' | 'credentialFetch'>
  readonly candidates: SessionHeaderCandidates
  /** The identifier the persona signed in with. */
  readonly identifier: string
  /** What this origin issued to the project's other accounts. */
  readonly peers: readonly PeerIssuedHeaders[]
  /** The operator's verify URL when it is on this origin: a witness after the ones the page itself sent. */
  readonly verifyUrl: string | null
  readonly scope: CredentialTargetScope
  readonly signal: AbortSignal | undefined
  readonly tenantId: string | null
}): Promise<SessionHeaderProof> {
  const { deps, candidates, peers, verifyUrl, signal, tenantId } = input
  const account = accountOf(input.identifier)
  const context = sharedHeaderNames({ account, headers: candidates.headers }, peers)
  const witnesses = new Set([...candidates.witnesses, ...(verifyUrl === null ? [] : [verifyUrl])])
  const entries: readonly Entry[] = [...candidates.headers]
  const replayOn =
    (url: string) =>
    async (sent: readonly Entry[]): Promise<Answer> => {
      const target = await deps.assertCredentialTarget(
        url,
        input.scope,
        'Session header replay URL',
      )
      const response = await deps.credentialFetch(
        url,
        { method: 'GET', headers: Object.fromEntries(sent), redirect: 'manual' },
        target,
        signal,
        undefined,
        tenantId,
      )
      const { status } = response
      return {
        status,
        refused: isAuthRefusal(status, Object.fromEntries(response.headers), url),
        names: new Set(jsonScalars(await response.text()).map(accountOf)),
      }
    }
  const decide = async (url: string): Promise<ReadonlyMap<string, string> | UnprovenReason> => {
    const replay = replayOn(url)
    const own = await replay(entries)
    if (!isHttp2xxStatus(own.status)) return 'not_sufficient_alone'
    const necessary: Entry[] = []
    for (const entry of entries)
      if ((await replay(entries.filter(other => other !== entry))).refused) necessary.push(entry)
    if (necessary.length === 0) return 'not_necessary'
    if (necessary.length < entries.length && (await replay(necessary)).refused)
      return 'not_sufficient_alone'
    const left = necessary.filter(([name]) => !context.has(name))
    if (left.length === 0) return 'tenant_context'
    const admitted: Entry[] = []
    for (const entry of left) {
      const [name] = entry
      const verdict = await switchesIdentity({ name, entries, account, peers, own, replay })
      if (verdict === 'credential') admitted.push(entry)
      else if (verdict === 'context') context.add(name)
    }
    return admitted.length > 0 ? new Map(admitted) : 'identity_unread'
  }
  let reason: UnprovenReason = 'no_witness'
  for (const url of witnesses) {
    try {
      const decided = await decide(url)
      if (typeof decided !== 'string') return { kind: 'proven', headers: decided, context }
      reason = decided
    } catch (error) {
      // A stopped sign-in stays stopped; any other failed replay proves nothing (the caller logs the reason).
      if (error instanceof KillSwitchTrippedError || signal?.aborted) throw error
      reason = 'replay_failed'
    }
  }
  return { kind: 'unproven', reason, context }
}
