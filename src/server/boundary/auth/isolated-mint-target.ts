// @closed-union
/**
 * Which persona an isolated login signs in, and the typed answer of the mint. A persona with no login to replay is
 * `unisolatable`, so the shared session stays authoritative: a static credential, or the ONE session the operator gave,
 * pasted (`imported`) or captured in the browser (its login opens that same session again). A store or config fault is a
 * `fault`: the requested isolated session has no credential, and the shared one is never sent in its place.
 */
import { canonicalPersonaLoginAdapter, type LabGateway } from '../../../domain.ts'
import type { IsolatedPersonaSession } from '../../broker-session-isolation.ts'
import type { BoundaryStore } from '../../core/ports/boundary-storage.ts'
import { isBrowserSessionConfig, resolveRunPersonas } from '../custody/vault.ts'

/** Why a persona has no login to replay. A `*_session` is the only one the persona has: ending it ends the shared one. */
export type UnisolatableReason = 'static_credential' | 'imported_session' | 'captured_session'

export type IsolatedMintResult =
  | { readonly kind: 'minted'; readonly session: IsolatedPersonaSession }
  | { readonly kind: 'unisolatable'; readonly why: UnisolatableReason }
  | {
      readonly kind: 'fault'
      readonly why:
        | 'persona_not_found'
        | 'store_error'
        | 'login_config_missing'
        | 'no_credential_for_origin'
      readonly detail: string
    }

export interface IsolatedPersonaTarget {
  storage: BoundaryStore
  projectId: string
  personaId: string
}

/** The login an isolated mint runs, or why there is none. */
type IsolatedLoginResolution =
  | {
      readonly kind: 'login'
      readonly target: IsolatedPersonaTarget
      readonly originAllowlist: readonly string[]
      readonly headerName: string | null
      /** What the lab's gateway takes of an account. */
      readonly gateway: LabGateway
    }
  | Exclude<IsolatedMintResult, { readonly kind: 'minted' }>

interface IsolatedLoginLookup {
  readonly storage?: BoundaryStore
  readonly projectId?: string
  readonly personaId?: string
}

/** Resolve the login of `handle` from its run registration, the caller's explicit ids, or the stored run. */
export function resolveIsolatedLogin(
  handle: string,
  runId: string | undefined,
  registered: IsolatedPersonaTarget | undefined,
  lookup: IsolatedLoginLookup,
): IsolatedLoginResolution {
  const notFound = (where: string): IsolatedLoginResolution => ({
    ...{ kind: 'fault', why: 'persona_not_found' },
    detail: `persona "${handle}" ${where}`,
  })
  const storage = registered?.storage ?? lookup.storage
  if (storage === undefined) return notFound('has no store to resolve it from')
  try {
    let projectId = registered?.projectId ?? lookup.projectId
    const personaId = registered?.personaId ?? lookup.personaId
    let approved: string[] = personaId === undefined ? [] : [personaId]
    if (projectId === undefined || personaId === undefined) {
      if (runId === undefined) return notFound('has no run to resolve it from')
      const run = storage.run(runId)
      projectId = run.projectId
      approved = [...run.approvedPersonaIds]
    }
    const personas = resolveRunPersonas(storage, projectId, approved)
    const persona =
      personaId === undefined
        ? personas.get(handle)
        : [...personas.values()].find(p => p.id === personaId)
    if (persona === undefined) return notFound('is not an approved persona of the run')
    if (persona.authKind !== 'login') return { kind: 'unisolatable', why: 'static_credential' }
    if (canonicalPersonaLoginAdapter(persona.loginConfig?.adapter) === 'imported')
      return { kind: 'unisolatable', why: 'imported_session' }
    if (!persona.secretPath || !persona.loginConfig)
      return {
        ...{ kind: 'fault', why: 'login_config_missing' },
        detail: `login persona "${handle}" has no stored credential or login config`,
      }
    if (isBrowserSessionConfig(persona.loginConfig))
      return { kind: 'unisolatable', why: 'captured_session' }
    return {
      kind: 'login',
      target: { storage, projectId, personaId: persona.id },
      originAllowlist: persona.originAllowlist,
      headerName: persona.headerName,
      gateway: persona.labGateway ?? { kind: 'none' },
    }
  } catch (error) {
    const detail = error instanceof Error ? `${error.name}: ${error.message}` : String(error)
    return { kind: 'fault', why: 'store_error', detail }
  }
}
