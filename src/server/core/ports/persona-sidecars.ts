/**
 * The one table of files that live beside a persona credential (`<credentialId><suffix>`, owner-only), and the only
 * code that removes or moves them as a set. Every deletion covers all that is named after the credential, so neither a new
 * sidecar nor the half of one that a killed Kovo was writing outlives its persona. `ENOENT` alone means "never written"; any
 * other failure reaches the caller or the log.
 */
import { readFileSync, readdirSync, unlinkSync } from 'node:fs'
import { basename, dirname } from 'node:path'
import { writeFileDurable } from '../fs/durable-file.ts'

export type PersonaSidecar =
  | 'headers'
  | 'routing'
  | 'planted_rows'
  | 'lifecycle'
  | 'principal'
  | 'retired'
  | 'session_legacy'
  | 'session_v3'

interface PersonaSidecarSpec {
  readonly suffix: string
  /**
   * What a credential rotation does with the file: `move` it to the new credential, `carry` it through its owner's
   * rewrite (an edit may patch it), or `drop` it with the old credential it is bound to.
   */
  readonly onRotate: 'move' | 'carry' | 'drop'
}

export const PERSONA_SIDECARS = {
  headers: { suffix: '.headers', onRotate: 'move' },
  routing: { suffix: '.routing', onRotate: 'move' },
  planted_rows: { suffix: '.planted-rows', onRotate: 'move' },
  lifecycle: { suffix: '.lifecycle', onRotate: 'carry' },
  // A rotated credential may belong to another principal.
  principal: { suffix: '.principal', onRotate: 'drop' },
  // The edit writes the new credential's retired needles itself.
  retired: { suffix: '.retired', onRotate: 'drop' },
  session_legacy: { suffix: '.session', onRotate: 'drop' },
  session_v3: { suffix: '.v3.session', onRotate: 'drop' },
} as const satisfies Readonly<Record<PersonaSidecar, PersonaSidecarSpec>>

const SPECS: readonly PersonaSidecarSpec[] = Object.values(PERSONA_SIDECARS)

const isMissing = (err: unknown): boolean => (err as NodeJS.ErrnoException).code === 'ENOENT'

/** The credential itself, and every file beside it that has its name and a dot before the rest. */
function filesOf(credentialPath: string): string[] {
  const id = basename(credentialPath)
  return readdirSync(dirname(credentialPath))
    .filter(name => name === id || name.startsWith(`${id}.`))
    .map(name => credentialPath + name.slice(id.length))
}

/** Unlink the credential and all its files; one failure never stops the rest. */
function unlinkAll(credentialPath: string): { leftOnDisk: string[]; failures: Error[] } {
  const leftOnDisk: string[] = []
  const failures: Error[] = []
  const attempt = (path: string, work: () => void) => {
    try {
      work()
    } catch (err) {
      if (isMissing(err)) return
      leftOnDisk.push(path)
      failures.push(err as Error)
    }
  }
  attempt(credentialPath, () => {
    for (const path of filesOf(credentialPath)) attempt(path, () => unlinkSync(path))
  })
  return { leftOnDisk, failures }
}

/** Remove a credential with all its sidecars; throws, after trying every file, when one could not be removed. */
export function unlinkCredentialFiles(credentialPath: string): void {
  const { failures } = unlinkAll(credentialPath)
  if (failures.length > 0)
    throw new AggregateError(
      failures,
      `Persona credential files could not be removed: ${failures.map(f => f.message).join('; ')}`,
    )
}

/**
 * {@link unlinkCredentialFiles} for a caller that can no longer fail (its rows are committed, or it is already
 * reporting another error): a file left on disk is logged. Returns the files left.
 */
export function discardCredentialFiles(credentialPath: string): string[] {
  const { leftOnDisk, failures } = unlinkAll(credentialPath)
  if (failures.length > 0)
    console.warn(
      JSON.stringify({
        type: 'custody.credential_files.left_on_disk',
        errors: failures.map(f => f.message),
      }),
    )
  return leftOnDisk
}

/**
 * Rotate `fromPath` to `toPath`: give the new credential every `move` sidecar. The originals stay until the caller
 * discards the old credential as its last step, so a rotation that fails midway leaves the old persona whole.
 */
export function moveSidecarsOnRotate(fromPath: string, toPath: string): void {
  for (const { suffix, onRotate } of SPECS) {
    if (onRotate !== 'move') continue
    try {
      writeFileDurable(toPath + suffix, readFileSync(fromPath + suffix))
    } catch (err) {
      if (!isMissing(err)) throw err
    }
  }
}
