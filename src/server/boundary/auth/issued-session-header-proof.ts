/**
 * Behavioral proof that a sign-in-issued request header is a session credential, never a tenant or project selector the
 * sign-in happened to return. `issued-session-headers.ts` only nominates candidates by value flow; each origin then
 * answers for itself, on a safe `GET` replayed with no cookie and no other header of the page:
 *   1. solo gate: the candidates alone must be answered `2xx`, else something else (a cookie, a bearer) signs the
 *      persona in and none of them is admitted;
 *   2. necessity: a candidate is admitted only when leaving it out turns that answer into an authentication refusal
 *      (`401` or a login redirect). Still `2xx`, a `400` for a missing selector or a `403` admits nothing.
 * Without a witness or an answer nothing is admitted.
 */
import { headerCI, type HeaderBag } from '../../core/http/header-read.ts'
import {
  authSinkPathKind,
  isAuthRedirectTarget,
  isHttp2xxStatus,
} from '../../core/http/next-flight.ts'
import { KillSwitchTrippedError } from '../../kill-switch.ts'
import type { SessionHeaderCandidates } from './issued-session-headers.ts'
import type { CredentialTargetScope, PersonaAuthStrategyDeps } from './persona-auth-types.ts'

export type SessionHeaderProof =
  | { readonly kind: 'proven'; readonly headers: ReadonlyMap<string, string> }
  | {
      readonly kind: 'unproven'
      readonly reason: 'no_witness' | 'replay_failed' | 'not_sufficient_alone' | 'not_necessary'
    }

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

/** Prove one origin's candidates (see the module doc). The first witness that needs any credential decides. */
export async function proveSessionHeaders(input: {
  readonly deps: Pick<PersonaAuthStrategyDeps, 'assertCredentialTarget' | 'credentialFetch'>
  readonly candidates: SessionHeaderCandidates
  /** The operator's verify URL when it is on this origin: a witness after the ones the page itself sent. */
  readonly verifyUrl: string | null
  readonly scope: CredentialTargetScope
  readonly signal: AbortSignal | undefined
  readonly tenantId: string | null
}): Promise<SessionHeaderProof> {
  const { deps, candidates, verifyUrl, signal, tenantId } = input
  const witnesses = new Set([...candidates.witnesses, ...(verifyUrl === null ? [] : [verifyUrl])])
  if (witnesses.size === 0) return { kind: 'unproven', reason: 'no_witness' }
  const entries = [...candidates.headers]
  const replay = async (url: string, sent: Array<[string, string]>): Promise<Response> => {
    const target = await deps.assertCredentialTarget(url, input.scope, 'Session header replay URL')
    const response = await deps.credentialFetch(
      url,
      { method: 'GET', headers: Object.fromEntries(sent), redirect: 'manual' },
      target,
      signal,
      undefined,
      tenantId,
    )
    await response.body?.cancel()
    return response
  }
  try {
    for (const url of witnesses) {
      if (!isHttp2xxStatus((await replay(url, entries)).status))
        return { kind: 'unproven', reason: 'not_sufficient_alone' }
      const proven: Array<[string, string]> = []
      for (const entry of entries) {
        const without = await replay(
          url,
          entries.filter(other => other !== entry),
        )
        if (isAuthRefusal(without.status, Object.fromEntries(without.headers), url))
          proven.push(entry)
      }
      if (proven.length > 0) return { kind: 'proven', headers: new Map(proven) }
    }
    return { kind: 'unproven', reason: 'not_necessary' }
  } catch (error) {
    // A stopped sign-in stays stopped; any other failed replay proves nothing (the caller logs the reason).
    if (error instanceof KillSwitchTrippedError || signal?.aborted) throw error
    return { kind: 'unproven', reason: 'replay_failed' }
  }
}
