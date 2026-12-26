/**
 * Vault custody of a persona's `lifecycle` (`PersonaLifecycle`) and custody policy (`PersonaCustodyPolicy`): an
 * owner-only `<credential>.lifecycle` sidecar beside the credential file (like `.routing` / `.planted-rows`). The
 * default record (`shared` / `shared_any`) writes no sidecar; any other record writes `{ v: 2, lifecycle, custody }`.
 * A v1 sidecar (`{ v: 1, lifecycle }`, written before custody policies existed) stays readable as `shared_any`. The
 * credential itself never moves: a pool persona's wire auth stays the vault's (broker-injected, never in script source
 * or logs). A sidecar with unsafe permissions, an unknown version, lifecycle or custody fails closed at resolve time
 * (never silently read as `shared`).
 */
import { chmodSync, readFileSync, renameSync, statSync, unlinkSync, writeFileSync } from 'node:fs'
import {
  custodyPolicyOfLifecycle,
  personaCustodyPolicies,
  personaLifecycles,
  type PersonaCustodyPolicy,
  type PersonaLifecycle,
} from '../../../domain.ts'
import { PERSONA_SIDECARS } from '../../core/ports/persona-sidecars.ts'

export const PERSONA_LIFECYCLE_SUFFIX = PERSONA_SIDECARS.lifecycle.suffix

/** One persona's stored custody record (the sidecar's v2 payload minus its version tag). */
export interface PersonaCustodyRecord {
  readonly lifecycle: PersonaLifecycle
  readonly custody: PersonaCustodyPolicy
}

const DEFAULT_RECORD: PersonaCustodyRecord = { lifecycle: 'shared', custody: 'shared_any' }

/** The record of `lifecycle` with the operator's explicit custody policy, else the one the lifecycle implies. */
export const personaCustodyRecordOf = (
  lifecycle: PersonaLifecycle,
  custody: PersonaCustodyPolicy = custodyPolicyOfLifecycle(lifecycle),
): PersonaCustodyRecord => ({ lifecycle, custody })

/** Persist `record` for the credential at `credentialPath` (owner-only); the default record = no sidecar. */
export function writePersonaLifecycleFile(
  credentialPath: string,
  record: PersonaCustodyRecord,
): void {
  if (record.lifecycle === 'shared' && record.custody === 'shared_any') return
  const path = credentialPath + PERSONA_LIFECYCLE_SUFFIX
  const payload = { v: 2, lifecycle: record.lifecycle, custody: record.custody }
  writeFileSync(path, JSON.stringify(payload), { mode: 0o600, flag: 'wx' })
  chmodSync(path, 0o600)
}

/**
 * The credential's stored record: the default when no sidecar exists, `shared_any` custody for a v1 sidecar; unsafe
 * permissions, an unknown version, lifecycle or custody throw.
 */
export function readPersonaLifecycleFile(credentialPath: string): PersonaCustodyRecord {
  const path = credentialPath + PERSONA_LIFECYCLE_SUFFIX
  let stat: ReturnType<typeof statSync>
  try {
    stat = statSync(path)
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return DEFAULT_RECORD
    throw err
  }
  if (!stat.isFile() || (stat.mode & 0o077) !== 0) {
    throw new Error('Persona lifecycle file must be a regular file with owner-only permissions.')
  }
  const raw = JSON.parse(readFileSync(path, 'utf8')) as {
    v?: unknown
    lifecycle?: unknown
    custody?: unknown
  }
  const lifecycle = personaLifecycles.find(l => l === raw.lifecycle)
  if (lifecycle === undefined)
    throw new Error('Persona lifecycle file declares an unknown lifecycle.')
  if (raw.v === 1) return { lifecycle, custody: 'shared_any' }
  if (raw.v !== 2) throw new Error('Persona lifecycle file declares an unknown version.')
  const custody = personaCustodyPolicies.find(c => c === raw.custody)
  if (custody === undefined)
    throw new Error('Persona lifecycle file declares an unknown custody policy.')
  return { lifecycle, custody }
}

/** A persona edit's custody patch: an omitted field keeps the stored value (see {@link carryPersonaLifecycleFile}). */
export interface PersonaCustodyPatch {
  readonly lifecycle: PersonaLifecycle | undefined
  readonly custody: PersonaCustodyPolicy | undefined
}

/**
 * A persona edit: the sidecar follows the credential from `fromPath` to `toPath` (a rotation; the same path when
 * unrotated). A new lifecycle takes the explicit custody, else the one it implies; an omitted lifecycle keeps the stored
 * one, with the explicit custody, else the stored custody.
 */
export function carryPersonaLifecycleFile(
  fromPath: string,
  toPath: string,
  next: PersonaCustodyPatch,
): void {
  const stored = next.lifecycle === undefined ? readPersonaLifecycleFile(fromPath) : null
  const record = stored
    ? { lifecycle: stored.lifecycle, custody: next.custody ?? stored.custody }
    : personaCustodyRecordOf(next.lifecycle ?? 'shared', next.custody)
  // Staged first, so a failed write never drops the stored record (a pool persona silently turning `shared`).
  const staging = `${toPath}.next`
  removeIfPresent(staging + PERSONA_LIFECYCLE_SUFFIX)
  writePersonaLifecycleFile(staging, record)
  removeIfPresent(fromPath + PERSONA_LIFECYCLE_SUFFIX)
  removeIfPresent(toPath + PERSONA_LIFECYCLE_SUFFIX)
  if (record.lifecycle !== 'shared' || record.custody !== 'shared_any')
    renameSync(staging + PERSONA_LIFECYCLE_SUFFIX, toPath + PERSONA_LIFECYCLE_SUFFIX)
}

function removeIfPresent(path: string): void {
  try {
    unlinkSync(path)
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== 'ENOENT') throw err
  }
}
