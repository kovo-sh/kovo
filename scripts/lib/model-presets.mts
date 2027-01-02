/**
 * Named model presets: `<dataDir>/model-presets.json` gives a name to an ordered list of stored model profiles, so that a run
 * picks its models with `--model-preset <name>` and nobody has to change the `enabled` or `priority` of the shared store.
 *
 *   { "schema": "kovo.model-presets/v1",
 *     "presets": { "<name>": { "description"?: string, "profiles": ["<profile id or name>", ...] } } }
 *
 * This is the one resolver of every `--model-preset`. It reads; its callers write the resolved rows into a store of their
 * own, never into the operator's. Anything that is not exactly one usable profile per entry throws.
 */
import { lstatSync } from 'node:fs'
import { join } from 'node:path'
import { z } from 'zod'
import { readCredentialKey } from '../../src/server/core/fs/credential-file.ts'
import { MODEL_PRESETS_FILENAME, readModelPresetsFile } from './model-presets-file.mts'

const PRESETS_SCHEMA = 'kovo.model-presets/v1'
const PRESET_NAME_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/
/** Priority of a preset's first profile; each later one is a step lower, and the last possible one is still above 0. */
const TOP_PRIORITY = 500
const PRIORITY_STEP = 10

const presetsFileSchema = z.strictObject({
  schema: z.literal(PRESETS_SCHEMA),
  presets: z.record(
    z
      .string()
      .regex(PRESET_NAME_RE, 'a preset name is lower-case letters, digits, ".", "_" or "-"'),
    z.strictObject({
      description: z.string().optional(),
      profiles: z
        .array(z.string().refine(entry => entry.trim() !== '', 'a profile entry is blank'))
        .min(1)
        .max(TOP_PRIORITY / PRIORITY_STEP),
    }),
  ),
})

export class ModelPresetError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'ModelPresetError'
  }
}

export interface ModelPreset {
  readonly name: string
  readonly description: string | null
  /** Ids or names of stored profiles, the first one tried first. */
  readonly profiles: readonly string[]
}

/** Every preset of `<dataDir>/model-presets.json`. */
export function readModelPresets(dataDir: string): readonly ModelPreset[] {
  const path = join(dataDir, MODEL_PRESETS_FILENAME)
  let bytes: Buffer | null
  try {
    bytes = readModelPresetsFile(dataDir)
  } catch (err) {
    throw new ModelPresetError(err instanceof Error ? err.message : String(err))
  }
  if (bytes === null) throw new ModelPresetError(`no model presets: ${path} does not exist`)
  let raw: unknown
  try {
    raw = JSON.parse(bytes.toString('utf8'))
  } catch (err) {
    throw new ModelPresetError(`${path} is not JSON: ${err instanceof Error ? err.message : err}`)
  }
  const parsed = presetsFileSchema.safeParse(raw)
  if (!parsed.success)
    throw new ModelPresetError(`${path} is invalid:\n${z.prettifyError(parsed.error)}`)
  return Object.entries(parsed.data.presets).map(([name, { description, profiles }]) => ({
    ...{ name, description: description ?? null, profiles },
  }))
}

export function readModelPreset(dataDir: string, name: string): ModelPreset {
  const presets = readModelPresets(dataDir)
  const preset = presets.find(p => p.name === name)
  if (preset !== undefined) return preset
  const available = presets.map(p => p.name).join(', ') || 'none'
  throw new ModelPresetError(`unknown model preset "${name}" (available: ${available})`)
}

interface StoredProfile {
  readonly id: string
  readonly name: string
}

function profileOf<T extends StoredProfile>(
  { name: preset }: ModelPreset,
  entry: string,
  rows: readonly T[],
): T {
  const byId = rows.find(row => row.id === entry)
  if (byId !== undefined) return byId
  const wanted = entry.trim().toLowerCase()
  const exact = rows.filter(row => row.name === entry)
  const matches =
    exact.length > 0 ? exact : rows.filter(row => row.name.trim().toLowerCase() === wanted)
  const [match] = matches
  if (match === undefined)
    throw new ModelPresetError(`model preset "${preset}": no stored profile "${entry}"`)
  if (matches.length > 1) {
    const ids = matches.map(row => row.id).join(', ')
    throw new ModelPresetError(
      `model preset "${preset}": profile "${entry}" is ambiguous; use one of the ids ${ids}`,
    )
  }
  return match
}

/**
 * The preset's profiles in order, with the priorities 500, 490, 480, ... Pass every stored row: `enabled` is a default of
 * runs without a preset and is not looked at. An entry is a profile's id, else its exact name, else its name in any case.
 */
export function resolvePresetRows<T extends StoredProfile>(
  preset: ModelPreset,
  rows: readonly T[],
): (T & { readonly priority: number })[] {
  const seen = new Set<string>()
  return preset.profiles.map((entry, idx) => {
    const row = profileOf(preset, entry, rows)
    if (seen.has(row.id))
      throw new ModelPresetError(`model preset "${preset.name}" names profile "${row.name}" twice`)
    seen.add(row.id)
    return { ...row, priority: TOP_PRIORITY - idx * PRIORITY_STEP }
  })
}

/** Throws unless every profile has its key in `credentialsDir`: a regular mode 0600 file, never a symlink. */
export function assertPresetKeys(
  preset: ModelPreset,
  members: readonly { readonly name: string; readonly credentialId: string }[],
  credentialsDir: string,
): void {
  for (const { name, credentialId } of members) {
    const refuse = (why: string) =>
      new ModelPresetError(
        `model preset "${preset.name}": the key of "${name}" is unusable: ${why}`,
      )
    try {
      readCredentialKey(credentialsDir, credentialId) // checks the id, the file kind and that a key is there
    } catch (err) {
      throw refuse(err instanceof Error ? err.message : String(err))
    }
    const mode = lstatSync(join(credentialsDir, credentialId)).mode & 0o777
    if (mode !== 0o600) throw refuse(`its file has mode ${mode.toString(8)}, not 600`)
  }
}
