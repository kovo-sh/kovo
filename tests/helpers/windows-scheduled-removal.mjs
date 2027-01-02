import { rmSync } from 'node:fs'

/**
 * What the PowerShell that `kovo uninstall` leaves behind on Windows does once Kovo has ended: delete the folder it was given.
 * Call it from a stubbed `powershell`; any other PowerShell call passes through untouched.
 * @param {{ env?: Record<string, string | undefined> } | undefined} options the options of the stubbed call
 * @returns {string | null} the folder it deleted
 */
export function runScheduledRemoval(options) {
  const path = options?.env?.KOVO_UNINSTALL_PATH
  if (path === undefined) return null
  rmSync(path, { recursive: true, force: true })
  return path
}
