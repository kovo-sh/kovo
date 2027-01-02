/**
 * How a declared persona of an in-process cell signs in again: as a hosted run's does, through its entry in the session
 * pool and the broker-wide re-auth (`compose-app.ts` `poolReauthOf`), never through a run-bound recovery of its own.
 */
import type { PersonaSessionPool } from '../boundary/auth/persona-auth-pool.ts'
import type { MintedPersonaSession } from '../boundary/custody/vault-bundle.ts'
import type { ResolvedPersona } from '../boundary/custody/vault-types.ts'
import type { PersonaReauth } from '../boundary/transport/persona-auth-custody.ts'
import { ok } from '../core/fx/result.ts'
import { cloneWorkerPersona } from '../session-isolation.ts'

type Remint = Extract<PersonaReauth, { readonly kind: 'remint' }>

/** The recovery of every persona that cannot sign in again; the others go through the pool. */
export const unrecoverableOf = (
  reauth: ReadonlyMap<string, PersonaReauth>,
): ReadonlyMap<string, PersonaReauth> => new Map([...reauth].filter(([, r]) => r.kind !== 'remint'))

/** The declared credential of `persona` as the session a sign-in would have returned. */
function declaredSessionOf(persona: ResolvedPersona): MintedPersonaSession {
  const { authKind, headerName, secret } = persona
  if (authKind !== 'cookie' && authKind !== 'bearer' && authKind !== 'header')
    throw new Error(`in-process cell persona '${persona.handle}': ${authKind} cannot sign in again`)
  return {
    ...{ headerType: authKind, value: secret, adapterUsed: 'in_process_cell' },
    ...(headerName === null ? {} : { headerName }),
  }
}

/**
 * Give every persona of `reauth` that mints a pool entry of run `runId`, and let its persona in `personas`
 * carry the entry's live credential. Returns the release.
 */
export function bindPoolRelogins(
  pool: PersonaSessionPool,
  runId: string,
  assignmentId: string,
  personas: ReadonlyMap<string, ResolvedPersona>,
  reauth: ReadonlyMap<string, PersonaReauth>,
): () => void {
  const releases: (() => void)[] = []
  const bind = (handle: string, { mint }: Remint): void => {
    const persona = personas.get(handle)
    if (persona === undefined) throw new Error(`in-process cell persona '${handle}' was not opened`)
    const session = declaredSessionOf(persona)
    const stop = new AbortController()
    const refresh = async () => ok({ ...session, value: (await mint(stop.signal)).secret })
    pool.register(handle, { session, allowlist: persona.originAllowlist, refresh }, runId)
    releases.push(() => {
      stop.abort()
      pool.unregister(handle, runId)
    })
    const cloned = cloneWorkerPersona(
      { ...persona, authKind: 'login', session },
      assignmentId,
      (h, worker) => pool.clone(h, worker, runId),
      h => pool.session(h, runId),
      runId,
    )
    if (cloned === null) throw new Error(`in-process cell persona '${handle}' has no pool session`)
    // Everything opened so far holds this very persona.
    Object.assign(persona, { authKind: 'login', session: cloned.persona.session })
  }
  for (const [handle, r] of reauth) if (r.kind === 'remint') bind(handle, r)
  return () => {
    for (const release of releases) release()
  }
}
