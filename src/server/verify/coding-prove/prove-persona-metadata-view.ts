/**
 * One `kovo.personas` entry (`layer: verify`): frozen, secret-free persona metadata. An entry is metadata only: its
 * non-enumerable `fetch` (absent from keys and JSON) fails fast with the exact fix instead of the opaque
 * `kovo.personas[i].fetch is not a function` (blind target-model runs reach for it as a Playwright-style handle).
 */
import type { PersonaCustodyPolicy } from '../../../domain/persona.ts'
import { ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'

export interface PersonaMetadata {
  readonly id: string
  readonly tenant: string | null
  readonly role: string | null
  readonly authenticated: boolean
  readonly rank: number | null
  readonly label: string | null
  /** The grant's custody policy; `anonymous` is `shared_any`. */
  readonly custody: PersonaCustodyPolicy
  /** An explore round may send as it; `false` = reserved for prove rounds. */
  readonly exploreSendable: boolean
  /** Host-sealed planted rows it owns (a count only, never a marker / table / pk); `0` = mint fresh. */
  readonly plantedRowCount: number
}

export function personaMetadataView(p: PersonaMetadata): PersonaMetadata {
  const {
    id,
    tenant,
    role,
    authenticated,
    rank,
    label,
    custody,
    exploreSendable,
    plantedRowCount,
  } = p
  const view = {
    id,
    tenant,
    role,
    authenticated,
    rank,
    label,
    custody,
    exploreSendable,
    plantedRowCount,
  }
  const fetch = (): never => {
    throw new ProveSandboxApiMisuseError(
      `kovo.personas entries are metadata only (no fetch): send as ${JSON.stringify(id)} through kovo.user(id)`,
      `await kovo.user(${JSON.stringify(id)}).fetch(url, init) | const { owner } = kovo.users; await owner.fetch(url, init)`,
    )
  }
  return Object.freeze(Object.defineProperty(view, 'fetch', { value: fetch }))
}
