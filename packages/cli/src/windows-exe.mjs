// Windows' own programs by full path. A bare name is looked up on PATH, where Git Bash puts its GNU tools first
// (GNU tar reads `C:` in a path as a remote host), so the CLI's process ports name the System32 program instead.
import { win32 } from 'node:path'

const SYSTEM32 = Object.freeze({
  powershell: 'WindowsPowerShell\\v1.0\\powershell.exe',
  reg: 'reg.exe',
  route: 'route.exe',
  schtasks: 'schtasks.exe',
  shutdown: 'shutdown.exe',
  tar: 'tar.exe',
  wsl: 'wsl.exe',
})

/**
 * The full path of a Windows system program given by bare name (`tar` or `tar.exe`). Any other command, any other
 * platform, and a Windows without `SystemRoot` get the command unchanged.
 * @param {string} command @param {{ platform: string, env: Record<string, string | undefined> }} [host]
 * @returns {string}
 */
export function windowsExe(command, { platform, env } = process) {
  const name = command.toLowerCase().replace(/\.exe$/, '')
  if (platform !== 'win32' || !Object.hasOwn(SYSTEM32, name)) return command
  // Git Bash exports the variable as SYSTEMROOT, and a copied environment is case-sensitive.
  const key = Object.keys(env).find(k => k.toUpperCase() === 'SYSTEMROOT')
  const root = key === undefined ? undefined : env[key]
  return root ? win32.join(root, 'System32', SYSTEM32[/** @type {keyof typeof SYSTEM32} */ (name)]) : command
}
