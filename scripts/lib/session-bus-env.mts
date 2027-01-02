/**
 * Browsers stay in their job: Chromium asks systemd over the session bus for a scope of its own
 * (`app-org.chromium.Chromium-<pid>.scope`) and so leaves the job's memory limit and CPU weight. A pool job runs with
 * `DBUS_SESSION_BUS_ADDRESS=disabled:`; the real address stays in `KOVO_SESSION_BUS_ADDRESS` for the calls below the
 * job that need the bus: `systemd-run --user`, `systemctl --user` and podman (systemd cgroups).
 * session-bus-env.sh does the same for shells.
 */
import { readFileSync } from 'node:fs'
import { JOB_PROFILES } from './pool-profiles.mjs'

type Env = Readonly<Record<string, string | undefined>>

const BUS = 'DBUS_SESSION_BUS_ADDRESS'
const REAL_BUS = 'KOVO_SESSION_BUS_ADDRESS'
const NO_BUS = 'disabled:'

/** `systemd-run --scope` option: the command in the scope has no bus, systemd-run itself (`withSessionBus`) does. */
export const SCOPE_WITHOUT_BUS_ARG = `--setenv=${BUS}=${NO_BUS}`

/** What a job's child environment sets over `env` (nothing off Linux: macOS has no session bus). */
export function withoutBusOverrides(
  env: Env,
  platform: NodeJS.Platform = process.platform,
): Record<string, string> {
  if (platform !== 'linux') return {}
  const real = env[BUS] === NO_BUS ? env[REAL_BUS] : env[BUS]
  return { [BUS]: NO_BUS, [REAL_BUS]: real ?? '' }
}

/** `env` for a child that needs the bus: the real address again, or none where there was none. */
export function withSessionBus(env: Env): Record<string, string | undefined> {
  if (env[BUS] !== NO_BUS) return { ...env }
  const { [BUS]: _off, ...rest } = env
  return env[REAL_BUS] ? { ...rest, [BUS]: env[REAL_BUS] } : rest
}

/**
 * `session_bus_off` / `session_bus_on` for a script that runs where this checkout is not. Read on call: a program that
 * only imports this module (through kovo-paths.mts) runs from its imports alone.
 */
export const sessionBusSh = (): string =>
  readFileSync(new URL('./session-bus-env.sh', import.meta.url), 'utf8').trimEnd()

/**
 * Whether a pool job of `kind` starts without the bus. Kinds that start containers or VMs of their own keep it, and so
 * does an operator's `generic` command: Podman needs it, and their scans launch Chromium without it (launch.ts).
 */
export function jobRunsWithoutBus(kind: string | null): boolean {
  if (kind === null || kind === 'generic' || !Object.hasOwn(JOB_PROFILES, kind)) return false
  const { sandbox, requiresKvm } = JOB_PROFILES[kind]!
  return sandbox === 'none' && !requiresKvm
}
