/**
 * Lab boot intake (c58): the closed `.kovo/lab-boot.json` spec and the boot source of a persisted `LabConfig` row.
 *
 * - `readLabBootSpec` enforces `LAB_BOOT_SPEC_MAX_BYTES` on the raw bytes BEFORE any JSON / Zod parse.
 * - `resolveLabConfigBootSource` refuses legacy persisted rows that would need a guessed start command
 *   (`LAB_START_COMMAND_REQUIRED`).
 */
import { createHash } from 'node:crypto'
import { labBootSpecSchema } from '../../../shared/agent-contract/lab-boot.ts'
import type { LabBootSpec } from '../../../shared/agent-contract/lab-boot.ts'
import { LAB_BOOT_SPEC_MAX_BYTES } from '../../run-safety-budgets.ts'
import { LabBootError } from './lab-proxy-spec.ts'
import type { LabConfig } from './lab-proxy-spec.ts'

// ---------------------------------------------------------------------------
// Spec intake
// ---------------------------------------------------------------------------

export interface ReadLabBootSpec {
  spec: LabBootSpec
  /** sha256 of the exact bytes read; pinned by the `LabBootLock` so a spec edit is detected on replay. */
  specSha256: string
}

/** Byte-bounded spec intake: oversize input is rejected unparsed; malformed JSON / schema fails with a typed code. */
export function readLabBootSpec(raw: string | Uint8Array): ReadLabBootSpec {
  const bytes = typeof raw === 'string' ? Buffer.from(raw, 'utf8') : Buffer.from(raw)
  if (bytes.byteLength > LAB_BOOT_SPEC_MAX_BYTES) {
    throw new LabBootError(
      'LAB_BOOT_SPEC_TOO_LARGE',
      `lab boot spec is ${bytes.byteLength} bytes; LAB_BOOT_SPEC_MAX_BYTES is ${LAB_BOOT_SPEC_MAX_BYTES} (rejected unparsed).`,
    )
  }
  let json: unknown
  try {
    json = JSON.parse(bytes.toString('utf8'))
  } catch (err) {
    throw new LabBootError(
      'LAB_BOOT_SPEC_INVALID',
      `lab boot spec is not JSON: ${(err as Error).message}`,
    )
  }
  const parsed = labBootSpecSchema.safeParse(json)
  if (!parsed.success) {
    throw new LabBootError(
      'LAB_BOOT_SPEC_INVALID',
      `lab boot spec failed validation: ${parsed.error.message}`,
    )
  }
  return { spec: parsed.data, specSha256: createHash('sha256').update(bytes).digest('hex') }
}

// ---------------------------------------------------------------------------
// Legacy persisted lab config rows
// ---------------------------------------------------------------------------

export type LabConfigBootSource =
  | { kind: 'compose'; composeFile: string }
  | { kind: 'services'; count: number }
  | { kind: 'dockerfile'; dockerfile: string }
  | { kind: 'start_command'; command: string }

/**
 * What a persisted `LabConfig` row boots from. Rows written before the plan could omit every boot source and rely
 * on file-name start-command guessing; the plan never guesses, so such rows fail with `LAB_START_COMMAND_REQUIRED`.
 */
export function resolveLabConfigBootSource(labConfig: LabConfig): LabConfigBootSource {
  if (labConfig.dockerComposeFile?.trim())
    return { kind: 'compose', composeFile: labConfig.dockerComposeFile.trim() }
  if (labConfig.services !== undefined && labConfig.services.length > 0) {
    return { kind: 'services', count: labConfig.services.length }
  }
  if (labConfig.dockerfile?.trim())
    return { kind: 'dockerfile', dockerfile: labConfig.dockerfile.trim() }
  if (labConfig.startCommand?.trim())
    return { kind: 'start_command', command: labConfig.startCommand.trim() }
  throw new LabBootError(
    'LAB_START_COMMAND_REQUIRED',
    'legacy lab config has no startCommand, compose file, services, or Dockerfile; set labConfig.startCommand ' +
      '(the boot plan never infers one from repo file names).',
  )
}
