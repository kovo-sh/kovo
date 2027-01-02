/** `--list-presets` of `scripts/configure-model-pool.ts`: every model preset, and whether a run could use it now. */
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { presetProfiles } from './eval-model-custody.mts'
import { type ModelPreset, readModelPresets } from './model-presets.mts'

async function describePreset(
  dataDir: string,
  scratch: string,
  { name, description, profiles }: ModelPreset,
): Promise<string[]> {
  const head = (state: string) =>
    `${name}: ${state}${description === null ? '' : ` (${description})`}`
  try {
    // The same path a run takes, over a copy of the store: nothing of the operator's is written.
    const resolved = await presetProfiles(dataDir, scratch, name)
    return [
      head('ok'),
      ...resolved.map(p => `  ${p.priority}  ${p.name}  ${p.model}  ${p.endpoint}`),
    ]
  } catch (err) {
    const why = err instanceof Error ? err.message : String(err)
    return [head('UNUSABLE'), ...profiles.map(entry => `  -  ${entry}`), `  [unusable] ${why}`]
  }
}

export async function describeModelPresets(dataDir: string): Promise<string> {
  const presets = readModelPresets(dataDir)
  const scratch = mkdtempSync(join(tmpdir(), 'model-presets-'))
  try {
    const lines: string[] = []
    for (const preset of presets) lines.push(...(await describePreset(dataDir, scratch, preset)))
    return lines.join('\n') || 'no presets'
  } finally {
    rmSync(scratch, { recursive: true, force: true })
  }
}
