/**
 * `kovo scan`'s `KOVO_LAB_SENSORS_FILE` hand-off (`scripts/cli.ts`): only an attached external stack
 * (`--local-lab --origin <url>`, no `--seed-manifest`, no booted lab) may hand its SMTP / webhook sinks to the scan;
 * any other scan with the descriptor set fails closed before a listener binds.
 */
import {
  LAB_SENSORS_FILE_ENV,
  openLabSensorsHandoff,
  type LabSensorsHandoff,
} from '../../src/server/runtime/lab/lab-sensors-handoff.ts'

export async function openCliLabSensorsHandoff(
  input: Parameters<typeof openLabSensorsHandoff>[0] & { readonly attachOrigin: boolean },
): Promise<LabSensorsHandoff> {
  if (!input.attachOrigin && input.env[LAB_SENSORS_FILE_ENV]?.trim())
    throw new Error(
      `${LAB_SENSORS_FILE_ENV} needs --local-lab --origin <url> without --seed-manifest or a booted lab.`,
    )
  const { origins, env, workBaseDir, signal } = input // `env`: the same object, so the entry is consumed
  return openLabSensorsHandoff({ origins, env, workBaseDir, signal })
}
