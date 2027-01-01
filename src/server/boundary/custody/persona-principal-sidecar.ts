/**
 * Vault custody of a static (cookie, bearer or header) persona's operator-declared principal identifier
 * (`createPersona.principalIdentifier`): an owner-only `<credential>.principal` sidecar beside the credential file (like
 * `.lifecycle` / `.routing`). It names the principal behind an opaque cookie jar, token or API key that carries no JWT
 * claims, so the persona's prober identity is attested from vault custody instead of staying unattested. The identifier is bound to ONE credential file: a
 * credential rotation drops it (a new credential may belong to another principal), never carries it over. A sidecar with
 * unsafe permissions, an unknown version or an empty identifier fails closed at resolve time.
 */
import { readFileSync, statSync } from 'node:fs'
import { writeFileDurable } from '../../core/fs/durable-file.ts'
import { PERSONA_SIDECARS } from '../../core/ports/persona-sidecars.ts'

const PERSONA_PRINCIPAL_SUFFIX = PERSONA_SIDECARS.principal.suffix

/** Persist the declared identifier for the credential at `credentialPath` (owner-only); undeclared = no sidecar. */
export function writePersonaPrincipalFile(
  credentialPath: string,
  principalIdentifier: string | undefined,
): void {
  const id = principalIdentifier?.trim()
  if (!id) return
  writeFileDurable(
    credentialPath + PERSONA_PRINCIPAL_SUFFIX,
    JSON.stringify({ v: 1, principalIdentifier: id }),
  )
}

/** The credential's declared identifier as a `ResolvedPersona` spread: `{}` when undeclared; a corrupt sidecar throws. */
export function readPersonaPrincipalFile(credentialPath: string): {
  principalIdentifier?: string
} {
  const path = credentialPath + PERSONA_PRINCIPAL_SUFFIX
  let stat: ReturnType<typeof statSync>
  try {
    stat = statSync(path)
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return {}
    throw err
  }
  if (!stat.isFile() || (stat.mode & 0o077) !== 0)
    throw new Error('Persona principal file must be a regular file with owner-only permissions.')
  let raw: { v?: unknown; principalIdentifier?: unknown } | null
  try {
    raw = JSON.parse(readFileSync(path, 'utf8')) as typeof raw
  } catch {
    throw new Error('Persona principal file is corrupted.')
  }
  if (raw?.v !== 1) throw new Error('Persona principal file declares an unknown version.')
  const id = typeof raw.principalIdentifier === 'string' ? raw.principalIdentifier.trim() : ''
  if (!id) throw new Error('Persona principal file declares no principal identifier.')
  return { principalIdentifier: id }
}
