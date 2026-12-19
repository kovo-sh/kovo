/**
 * Vault custody of a persona's `lifecycle` (`PersonaLifecycle`): an owner-only `<credential>.lifecycle` sidecar beside the
 * credential file (like `.routing` / `.planted-rows`). `shared` (the default) writes no sidecar; a
 * `round_owned_disposable` pool persona writes `{ v: 1, lifecycle }`. The credential itself never moves: a pool
 * persona's wire auth stays the vault's (broker-injected, never in script source or logs). A sidecar with unsafe
 * permissions or an unknown lifecycle fails closed at resolve time (never silently read as `shared`).
 */
import { chmodSync, readFileSync, renameSync, statSync, unlinkSync, writeFileSync } from 'node:fs'
import { personaLifecycles, type PersonaLifecycle } from '../../../domain.ts'

export const PERSONA_LIFECYCLE_SUFFIX = '.lifecycle'

/** Persist `lifecycle` for the credential at `credentialPath` (owner-only); `shared` = no sidecar. */
export function writePersonaLifecycleFile(
  credentialPath: string,
  lifecycle: PersonaLifecycle,
): void {
  if (lifecycle === 'shared') return
  const path = credentialPath + PERSONA_LIFECYCLE_SUFFIX
  writeFileSync(path, JSON.stringify({ v: 1, lifecycle }), { mode: 0o600, flag: 'wx' })
  chmodSync(path, 0o600)
}

/** The credential's stored lifecycle: `shared` when no sidecar exists; unsafe permissions or an unknown value throw. */
export function readPersonaLifecycleFile(credentialPath: string): PersonaLifecycle {
  const path = credentialPath + PERSONA_LIFECYCLE_SUFFIX
  let stat: ReturnType<typeof statSync>
  try {
    stat = statSync(path)
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return 'shared'
    throw err
  }
  if (!stat.isFile() || (stat.mode & 0o077) !== 0) {
    throw new Error('Persona lifecycle file must be a regular file with owner-only permissions.')
  }
  const raw = (JSON.parse(readFileSync(path, 'utf8')) as { lifecycle?: unknown }).lifecycle
  const lifecycle = personaLifecycles.find(l => l === raw)
  if (lifecycle === undefined)
    throw new Error('Persona lifecycle file declares an unknown lifecycle.')
  return lifecycle
}

/**
 * A persona edit: the lifecycle sidecar follows the credential from `fromPath` to `toPath` (a rotation; the same path
 * when unrotated), set to `next`, or kept as stored when `next` is omitted.
 */
export function carryPersonaLifecycleFile(
  fromPath: string,
  toPath: string,
  next: PersonaLifecycle | undefined,
): void {
  const lifecycle = next ?? readPersonaLifecycleFile(fromPath)
  // Staged first, so a failed write never drops the stored lifecycle (a pool persona silently turning `shared`).
  const staging = `${toPath}.next`
  removeIfPresent(staging + PERSONA_LIFECYCLE_SUFFIX)
  writePersonaLifecycleFile(staging, lifecycle)
  removeIfPresent(fromPath + PERSONA_LIFECYCLE_SUFFIX)
  removeIfPresent(toPath + PERSONA_LIFECYCLE_SUFFIX)
  if (lifecycle !== 'shared')
    renameSync(staging + PERSONA_LIFECYCLE_SUFFIX, toPath + PERSONA_LIFECYCLE_SUFFIX)
}

function removeIfPresent(path: string): void {
  try {
    unlinkSync(path)
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== 'ENOENT') throw err
  }
}
