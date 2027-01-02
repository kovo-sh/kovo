/**
 * Retired persona secret needles: an edit unlinks the minted `.session` file and, on rotation, the old
 * credential file. Runs that approved the persona before the edit rebuild their read-time redaction keyring
 * from the persona's current files, so the retired values live on in a 0600 `<credentialId>.retired` sidecar
 * while any such run exists. The sidecar is removed once no run approves the persona, and with the persona.
 */
import { statSync, unlinkSync } from 'node:fs'
import { writeFileDurable } from '../../core/fs/durable-file.ts'
import { PERSONA_SIDECARS } from '../../core/ports/persona-sidecars.ts'
import { readVerifiedSecretFile } from './vault-credential-files.ts'

const RETIRED_NEEDLES_SUFFIX = PERSONA_SIDECARS.retired.suffix

const isMissing = (error: unknown): boolean => (error as NodeJS.ErrnoException).code === 'ENOENT'

/** Retired needle values for one credential base path; `[]` when none were retired. Corrupt files throw. */
export function readRetiredPersonaNeedles(credentialPath: string): string[] {
  const path = credentialPath + RETIRED_NEEDLES_SUFFIX
  try {
    statSync(path)
  } catch (error) {
    if (isMissing(error)) return []
    throw error
  }
  const { secret } = readVerifiedSecretFile(path)
  let parsed: unknown
  try {
    parsed = JSON.parse(secret)
  } catch {
    throw new Error('Persona retired-needle file is corrupted.')
  }
  const values = (parsed as { v?: unknown; values?: unknown } | null)?.values
  if (!Array.isArray(values) || !values.every(value => typeof value === 'string')) {
    throw new Error('Persona retired-needle file is corrupted.')
  }
  return values
}

/** Atomically replaces the sidecar with `values` (owner-only). */
export function writeRetiredPersonaNeedles(
  credentialPath: string,
  values: readonly string[],
): void {
  const body = JSON.stringify({ v: 1, values: [...new Set(values)] })
  writeFileDurable(credentialPath + RETIRED_NEEDLES_SUFFIX, body)
}

export function removeRetiredPersonaNeedles(credentialPath: string): void {
  try {
    unlinkSync(credentialPath + RETIRED_NEEDLES_SUFFIX)
  } catch (error) {
    if (!isMissing(error)) throw error
  }
}
