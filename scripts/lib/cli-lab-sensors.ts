/**
 * `kovo scan`'s `KOVO_LAB_SENSORS_FILE` hand-off (`scripts/cli.ts`): only an attached external stack
 * (`--local-lab --origin <url>`, no `--seed-manifest`, no booted lab) may hand its SMTP / webhook sinks to the scan;
 * any other scan with the descriptor set fails closed before a listener binds. The same attached origin may instead be
 * declared a plain host process (`KOVO_LAB_HOST_PROCESS_ORIGIN`), checked here against the container engine.
 */
import type { DbPlantExecutor } from '../../src/server/runtime/lab/db-plant.ts'
import {
  assertNoContainerPublishes,
  HostProcessOriginContradicted,
} from '../../src/server/runtime/lab/lab-host-process-target.ts'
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

/** Refuse a host-process declaration a running container contradicts; without a readable engine nothing contradicts it. */
export async function admitCliHostProcessOrigin(
  exec: DbPlantExecutor,
  env: NodeJS.ProcessEnv,
  origin: string,
  signal: AbortSignal,
): Promise<void> {
  try {
    await assertNoContainerPublishes(exec, env, origin, signal)
  } catch (err) {
    if (err instanceof HostProcessOriginContradicted) throw err
    const why = err instanceof Error ? err.message : String(err)
    console.error(`[kovo] ${origin} is taken as a host process unchecked: ${why}`)
  }
}
