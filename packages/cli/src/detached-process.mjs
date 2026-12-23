// The one way the CLI starts a detached background Node process (setup jobs, the OpenRouter sign-in listener, the
// image prefetch). The child outlives the `kovo` call that started it.
//
// Windows: an agent that runs `kovo.cmd` inside `powershell.exe` hands its stdout/stderr pipe to `cmd.exe`/`node.exe`
// as an extra inheritable handle. Node's `spawn` (libuv, bInheritHandles=TRUE) passes every inheritable handle to the
// child even with `stdio: 'ignore'`, so the agent's pipe stays open until the background process ends and the agent
// hangs waiting for EOF. On win32 the child is therefore created by the WMI service (`Win32_Process.Create`), which
// shares no handles with this process. The PowerShell script is a constant (`-EncodedCommand`); the command line,
// working directory and environment travel base64-encoded on its stdin, never on argv.
import { spawn, spawnSync } from 'node:child_process'
import { redactText } from './fix-prompt.mjs'
import { CliError } from './util.mjs'
import { windowsExe } from './windows-exe.mjs'

/** Win32_ProcessStartup.CreateFlags: Detached_Process (8) | Create_New_Process_Group (512), like Node's `detached`. */
const WIN32_CREATE_FLAGS = 8 + 512
/** A WMI call that never answers must not hang `kovo setup` forever. */
export const WIN32_LAUNCH_TIMEOUT_MS = 60_000

const WIN32_LAUNCH_SCRIPT = [
  "$ErrorActionPreference = 'Stop'",
  '$request = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String([Console]::In.ReadToEnd().Trim())) | ConvertFrom-Json',
  '$startup = New-CimInstance -CimClass (Get-CimClass -ClassName Win32_ProcessStartup) -ClientOnly -Property @{',
  `  ShowWindow = [uint16]0; CreateFlags = [uint32]${WIN32_CREATE_FLAGS}; EnvironmentVariables = [string[]]$request.env`,
  '}',
  '$created = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{',
  '  CommandLine = [string]$request.commandLine; CurrentDirectory = [string]$request.cwd; ProcessStartupInformation = $startup',
  '}',
  'if ($created.ReturnValue -ne 0) { [Console]::Error.WriteLine("Win32_Process.Create returned $($created.ReturnValue)"); exit 1 }',
  '[Console]::Out.Write([string]$created.ProcessId)',
].join('\n')

/**
 * @typedef {{ entry: string, payload: object, env: Record<string, string | undefined> }} DetachedLaunch
 *   `entry`: absolute path of the child's entry module; `payload`: non-secret JSON handed to it as `argv[2]`.
 * @typedef {{ platform: NodeJS.Platform, execPath: string, cwd: () => string, spawn: typeof spawn,
 *   spawnSync: typeof spawnSync }} DetachedPorts
 */

/** @type {DetachedPorts} */
const HOST_PORTS = { platform: process.platform, execPath: process.execPath, cwd: () => process.cwd(), spawn, spawnSync }

/**
 * Start `entry` as a detached, hidden Node process and return its pid (0 when a POSIX spawn produced no process; the
 * pidfile callers then see a dead job). The child never receives the OpenRouter key: only the server stores it.
 * @param {DetachedLaunch} launch @param {DetachedPorts} [ports]
 * @returns {number}
 */
export function startDetachedNode({ entry, payload, env }, ports = HOST_PORTS) {
  const childEnv = { ...env }
  delete childEnv.OPENROUTER_API_KEY
  const args = [entry, JSON.stringify(payload)]
  if (ports.platform === 'win32') return startWithoutInheritedHandles(ports, args, childEnv)
  const child = ports.spawn(ports.execPath, args, { detached: true, stdio: 'ignore', windowsHide: true, env: childEnv })
  child.unref()
  return child.pid ?? 0
}

/** @param {DetachedPorts} ports @param {string[]} args @param {Record<string, string | undefined>} env */
function startWithoutInheritedHandles(ports, args, env) {
  const request = {
    commandLine: [ports.execPath, ...args].map(quoteWindowsArg).join(' '),
    cwd: ports.cwd(),
    // Names starting with `=` are cmd.exe's per-drive directories, not settable variables.
    env: Object.entries(env)
      .filter(([name, value]) => value !== undefined && name !== '' && !name.startsWith('='))
      .map(([name, value]) => `${name}=${value}`),
  }
  const result = ports.spawnSync(
    windowsExe('powershell.exe'),
    ['-NoProfile', '-NonInteractive', '-EncodedCommand', Buffer.from(WIN32_LAUNCH_SCRIPT, 'utf16le').toString('base64')],
    {
      input: Buffer.from(JSON.stringify(request), 'utf8').toString('base64'),
      encoding: 'utf8',
      windowsHide: true,
      timeout: WIN32_LAUNCH_TIMEOUT_MS,
    },
  )
  const stdout = String(result.stdout ?? '').trim()
  if (!result.error && result.status === 0 && /^[1-9][0-9]*$/.test(stdout)) return Number(stdout)
  const detail = result.error?.message ?? (String(result.stderr ?? '').trim().split('\n').at(-1) || `exit ${result.status}`)
  throw new CliError(`Kovo could not start a background process: ${redactText(detail, { max: 300 })}`)
}

/**
 * One argument quoted for the Microsoft C runtime / CommandLineToArgvW rules that `node.exe` parses its argv with:
 * always quoted; a run of backslashes is doubled before a quote (escaped or closing), and quotes are escaped.
 * @param {string} arg
 */
function quoteWindowsArg(arg) {
  let quoted = '"'
  let backslashes = 0
  for (const char of arg) {
    if (char === '\\') {
      backslashes += 1
      continue
    }
    quoted += char === '"' ? `${'\\'.repeat(backslashes * 2 + 1)}"` : `${'\\'.repeat(backslashes)}${char}`
    backslashes = 0
  }
  return `${quoted}${'\\'.repeat(backslashes * 2)}"`
}
