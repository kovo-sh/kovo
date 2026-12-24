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
 *      signs that account in (`signed-in-identity.ts`) and the answer does not repeat that value, as the record of a
 *      selected tenant does. A project selector is refused under another account's value just as a token is, so with
 *      every swap refused nothing is admitted, except
 *   6. a bundle: headers the app refuses in every mix of the two accounts, one of which is the account's own sign-in
 *      identifier, are admitted together when the other account's whole bundle signs that account in.
 * Without another account that was issued one of the headers nothing can be admitted, so nothing is replayed. A witness
 * that fails, does not name the account, or decides nothing hands over to the next one. Without a deciding witness
 * nothing is admitted.
 */
import { headerCI, type HeaderBag } from '../../core/http/header-read.ts'
import {
  authSinkPathKind,
  isAuthRedirectTarget,
  isHttp2xxStatus,
} from '../../core/http/next-flight.ts'
import { KillSwitchTrippedError } from '../../kill-switch.ts'
import { accountOf, sharedHeaderNames, type PeerIssuedHeaders } from './issued-header-peers.ts'
import { secretForms, type SessionHeaderCandidates } from './issued-session-headers.ts'
import type { CredentialTargetScope, PersonaAuthStrategyDeps } from './persona-auth-types.ts'
import {
  namesCaller,
  readAnswerBody,
  reflects,
  signedInAs,
  type AnswerBody,
} from './signed-in-identity.ts'

export type UnprovenReason =
  /** No other account was issued any of these headers yet. */
  | 'no_peer'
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
  readonly body: AnswerBody
}

/** One account's request on one witness, and how to replay it with other headers. */
interface Witness {
  readonly entries: readonly Entry[]
  readonly account: string
  readonly peers: readonly PeerIssuedHeaders[]
  readonly own: Answer
  readonly replay: (sent: readonly Entry[]) => Promise<Answer>
}

/** Replay the request with `peer`'s values of `names`; null when the peer was not issued all of them. */
async function swap(
  { entries, replay }: Witness,
  peer: PeerIssuedHeaders,
  names: ReadonlySet<string>,
): Promise<Answer | null> {
  if ([...names].some(name => !peer.headers.has(name))) return null
  return await replay(
    entries.map(([name, value]) => [name, names.has(name) ? peer.headers.get(name)! : value]),
  )
}

/**
 * Who a swapped request was signed in as; `peer` only when the answer repeats none of the `sent` peer values, nor what
 * one of them wraps: a selector behind a scheme is still a selector.
 */
function callerOf(
  { account, own }: Witness,
  swapped: Answer,
  peer: PeerIssuedHeaders,
  sent: readonly string[],
): 'own' | 'peer' | 'unread' {
  if (!isHttp2xxStatus(swapped.status)) return 'unread'
  const caller = signedInAs(own.body, swapped.body, account, peer.account)
  return caller === 'peer' && sent.flatMap(secretForms).some(form => reflects(swapped.body, form))
    ? 'unread'
    : caller
}

/**
 * What another account's value of `name` does to this account's request. `credential`: it signs the other account in.
 * `context`: this account stays signed in. `refused`: the app takes no other account's value here. `unread`: no answer
 * says who is signed in, or no other account was issued the header.
 */
async function switchesIdentity(
  witness: Witness,
  name: string,
): Promise<'credential' | 'context' | 'refused' | 'unread'> {
  let verdict: 'refused' | 'unread' | null = null
  for (const peer of witness.peers) {
    const swapped = await swap(witness, peer, new Set([name]))
    if (swapped === null) continue
    if (swapped.refused) {
      verdict ??= 'refused'
      continue
    }
    const caller = callerOf(witness, swapped, peer, [peer.headers.get(name)!])
    if (caller === 'own') return 'context'
    if (caller === 'peer') return 'credential'
    verdict = 'unread'
  }
  return verdict ?? 'unread'
}

/**
 * Whether `bundle`, headers whose single swaps are all refused, is one credential (rule 6 of the module doc). A session
 * token bound to a project id is refused in every mix too, so without the account's own identifier in it a bundle stays
 * unproven. Every part must matter: with any one of them left behind, the other account's bundle is refused.
 */
async function isBoundCredential(witness: Witness, bundle: readonly Entry[]): Promise<boolean> {
  const names = new Set(bundle.map(([name]) => name))
  const identifiers = bundle.filter(([, value]) => accountOf(value) === witness.account)
  if (names.size < 2 || identifiers.length === 0) return false
  for (const peer of witness.peers) {
    if (identifiers.some(([name]) => accountOf(peer.headers.get(name) ?? '') !== peer.account))
      continue
    const swapped = await swap(witness, peer, names)
    if (swapped === null) continue
    // The account's own record names its identifier: only the other parts may not be repeated.
    const sent = [...names].map(name => peer.headers.get(name)!)
    const opaque = sent.filter(value => accountOf(value) !== peer.account)
    if (callerOf(witness, swapped, peer, opaque) !== 'peer') continue
    let bound = true
    for (const name of names) {
      const rest = await swap(witness, peer, new Set([...names].filter(other => other !== name)))
      bound &&= rest?.refused === true
    }
    if (bound) return true
  }
  return false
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
  const { deps, candidates, verifyUrl, signal, tenantId } = input
  const account = accountOf(input.identifier)
  const peers = input.peers.filter(peer => peer.account !== account)
  const context = sharedHeaderNames({ account, headers: candidates.headers }, peers)
  const witnesses = new Set([...candidates.witnesses, ...(verifyUrl === null ? [] : [verifyUrl])])
  const entries: readonly Entry[] = [...candidates.headers]
  if (!peers.some(({ headers }) => entries.some(([name]) => headers.has(name))))
    return { kind: 'unproven', reason: 'no_peer', context }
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
        body: readAnswerBody(await response.text()),
      }
    }
  const decide = async (url: string): Promise<ReadonlyMap<string, string> | UnprovenReason> => {
    const replay = replayOn(url)
    const own = await replay(entries)
    if (!isHttp2xxStatus(own.status)) return 'not_sufficient_alone'
    if (!namesCaller(own.body, account)) return 'identity_unread'
    const necessary: Entry[] = []
    for (const entry of entries)
      if ((await replay(entries.filter(other => other !== entry))).refused) necessary.push(entry)
    if (necessary.length === 0) return 'not_necessary'
    if (necessary.length < entries.length && (await replay(necessary)).refused)
      return 'not_sufficient_alone'
    const left = necessary.filter(([name]) => !context.has(name))
    if (left.length === 0) return 'tenant_context'
    const witness: Witness = { entries, account, peers, own, replay }
    const verdicts = { credential: [], context: [], refused: [], unread: [] } as Record<
      Awaited<ReturnType<typeof switchesIdentity>>,
      Entry[]
    >
    for (const entry of left) verdicts[await switchesIdentity(witness, entry[0])].push(entry)
    const { credential, refused } = verdicts
    const admitted =
      credential.length === 0 && (await isBoundCredential(witness, refused)) ? refused : credential
    // A token leaves the answer unchanged too where the page describes the selected tenant: a header is context only
    // on a page that follows who is signed in.
    if (admitted.length > 0) for (const [name] of verdicts.context) context.add(name)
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
