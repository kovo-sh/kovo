/**
 * Run-scoped self-principal ledger of every shared persona session: the server-minted principal ids each persona's own
 * responses attest, so the broker can tell a shared persona mutating ITS OWN principal (a password / key / MFA / email
 * rotation, deactivation or role change bricks or skews the session for every worker for the rest of the run) from one
 * mutating another principal (IDOR / BFLA evidence, admitted). No route vocabulary decides what a credential is: the
 * attested own principal id in the path is the whole signal, so any naming scheme or language is covered.
 *
 * Attestation is differential and framework-agnostic: an id becomes persona P's own principal id only when P and at
 * least one other persona `GET` the exact same path + query, each gets a `2xx` JSON object, and their top-level `id`
 * values differ (the endpoint answers relative to the CALLER, e.g. a current-identity read). An id the request itself
 * names (path segment or query value) is the requested resource, never the caller, so it is never learned. A value two
 * personas share is not caller-relative and is never learned either.
 */
import { PERSONA_SESSION_KEEPER_LIMITS } from '../../core/budgets/run-safety-budgets-auth.ts'
import { decodeURIComponentSafe } from '../../core/dedup/dedupe.ts'
import type { CustodyHost } from './persona-custody-host.ts'

/** One shared-persona exchange as the ledger sees it (a subset of the custody's `CustodyExchange`). */
export interface SelfPrincipalExchange {
  readonly runKey: string
  readonly handle: string
  readonly origin: string
  readonly pathAndQuery: string
  readonly method: string
  readonly status: number
}

/** RFC 9110 safe methods never rotate a credential. */
const SAFE_METHODS: ReadonlySet<string> = new Set(['GET', 'HEAD', 'OPTIONS', 'TRACE'])

/** Every path segment (raw + decoded) and query value the request names. */
function namedValues(pathAndQuery: string): Set<string> {
  const qi = pathAndQuery.indexOf('?')
  const path = qi >= 0 ? pathAndQuery.slice(0, qi) : pathAndQuery
  const out = new Set<string>()
  for (const seg of path.split('/')) if (seg) out.add(seg).add(decodeURIComponentSafe(seg))
  if (qi >= 0) for (const [, v] of new URLSearchParams(pathAndQuery.slice(qi + 1))) out.add(v)
  return out
}

/** The top-level scalar `id` of a JSON object body (`null` = no attested identifier). */
function topLevelId(body: string, mediaType: string): string | null {
  if (!/json/i.test(mediaType) || !body.trimStart().startsWith('{')) return null
  let parsed: unknown
  try {
    parsed = JSON.parse(body)
  } catch {
    // A truncated / non-JSON body attests no identifier; nothing is learned from it.
    return null
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return null
  const id = (parsed as Record<string, unknown>).id
  const value =
    typeof id === 'string' ? id : typeof id === 'number' && Number.isFinite(id) ? String(id) : ''
  return value.length > 0 ? value : null
}

export class PersonaSelfPrincipalLedger {
  /** `runKey\0origin\0pathAndQuery` -> persona handle -> the top-level id that persona's `2xx` GET returned. */
  private readonly byPath = new Map<string, Map<string, string>>()
  /** `runKey\0handle` -> differentially attested own principal ids. */
  private readonly selfIds = new Map<string, Set<string>>()
  private omitted = 0

  /** Record a shared persona's `2xx` GET; learn caller-relative ids once a peer persona read the same path. */
  observe(
    x: SelfPrincipalExchange,
    response: { readonly body: string; readonly mediaType: string },
    host: Pick<CustodyHost, 'event'>,
  ): void {
    if (x.method.toUpperCase() !== 'GET' || x.status < 200 || x.status >= 300) return
    const id = topLevelId(response.body, response.mediaType)
    if (id === null || namedValues(x.pathAndQuery).has(id)) return
    const key = `${x.runKey}\0${x.origin}\0${x.pathAndQuery}`
    let readers = this.byPath.get(key)
    if (!readers) {
      if (this.byPath.size >= PERSONA_SESSION_KEEPER_LIMITS.maxTemplates) {
        this.omitted += 1
        host.event(
          'broker.persona_self_principal_truncated',
          'Self-principal path budget reached.',
          { maxTemplates: PERSONA_SESSION_KEEPER_LIMITS.maxTemplates, omitted: this.omitted },
        )
        return
      }
      readers = new Map()
      this.byPath.set(key, readers)
    }
    readers.set(x.handle, id)
    if (readers.size < 2) return
    const holders = new Map<string, number>()
    for (const v of readers.values()) holders.set(v, (holders.get(v) ?? 0) + 1)
    for (const [handle, v] of readers) {
      if (holders.get(v) !== 1) continue
      const selfKey = `${x.runKey}\0${handle}`
      const ids = this.selfIds.get(selfKey) ?? new Set<string>()
      ids.add(v)
      this.selfIds.set(selfKey, ids)
    }
  }

  /**
   * Denial reason when a shared persona session's state-changing request names the persona's OWN attested principal id
   * as a path segment (`null` = admitted: another principal, a safe method, or no attestation).
   */
  ownPrincipalMutationDenial(
    runKey: string,
    handle: string,
    method: string,
    pathname: string,
  ): string | null {
    if (SAFE_METHODS.has(method.toUpperCase())) return null
    const ids = this.selfIds.get(`${runKey}\0${handle}`)
    if (!ids) return null
    const own = [...namedValues(pathname)].find(v => ids.has(v))
    if (own === undefined) return null
    return (
      `Refused: ${method.toUpperCase()} ${pathname} mutates persona "${handle}"'s OWN principal (principal id ` +
      `${own}, attested by its own responses) on the shared persona session; a credential, email, role or status ` +
      'change there would brick or skew it for every worker for the rest of the run. Target another principal id ' +
      'for IDOR / BFLA evidence, or run it (also when the id names a different resource) from a run-isolated persona ' +
      'session (a `kovo-run --prove` round session or an explicit isolated `session` label).'
    )
  }

  disposeRun(runKey: string): void {
    const prefix = `${runKey}\0`
    for (const store of [this.byPath, this.selfIds])
      for (const key of [...store.keys()]) if (key.startsWith(prefix)) store.delete(key)
  }
}
