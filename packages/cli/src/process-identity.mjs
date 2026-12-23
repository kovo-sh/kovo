// Which process instance a pid names. The OS hands a pid out again once its process is gone, so a recorded pid that
// still answers proves nothing by itself: the instance is told by when it started, as the OS itself reports it.
//
//   Linux    `/proc/<pid>/stat` field 22 (clock ticks since boot) with the boot id
//   Windows  `Win32_Process.CreationDate` from WMI, which also answers for processes of other users
//   macOS    `ps -o lstart=` in UTC (any other POSIX system too)
//
// A process that runs for an hour keeps its identity, and a recycled pid never matches: age is never a signal.
import { spawnSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { WIN32_LAUNCH_TIMEOUT_MS } from './detached-process.mjs'
import { windowsExe } from './windows-exe.mjs'

/**
 * @typedef {{ kind: 'running', identity: string } | { kind: 'gone' } | { kind: 'unknown' }} IdentityReading
 *   `unknown`: the OS did not answer (WMI down, no `ps`), which says nothing about the process
 * @typedef {{ platform: NodeJS.Platform, spawnSync: typeof spawnSync }} IdentityPort
 */

/** @type {IdentityPort} */
const HOST = { platform: process.platform, spawnSync }

/** `path`'s text, or null when the OS does not expose it (non-Linux `/proc`, or the process already exited). */
function readProcText(path) {
  try {
    return readFileSync(path, 'utf8')
  } catch (error) {
    if (error?.code === 'ENOENT' || error?.code === 'ESRCH') return null
    throw error
  }
}

/** The Linux boot id, or null without `/proc`. */
const readBootId = () => readProcText('/proc/sys/kernel/random/boot_id')?.trim() || null

/**
 * The Linux boot id plus the process start time (`/proc/<pid>/stat` field 22, clock ticks since boot): together they
 * name one process instance, so a pid recycled after a reboot or a restart never matches. Null without `/proc`.
 * @param {number} pid @returns {{ bootId: string, startTime: string } | null}
 */
export function procIdentity(pid) {
  const bootId = readBootId()
  const stat = readProcText(`/proc/${pid}/stat`)
  if (bootId === null || stat === null) return null
  // `comm` (field 2) may hold spaces and parentheses: fields 3.. start after its last `)`.
  const startTime = stat.slice(stat.lastIndexOf(')') + 2).split(' ')[19]
  return startTime ? { bootId, startTime } : null
}

/** @param {number} pid @returns {IdentityReading} */
function readLinux(pid) {
  if (readBootId() === null) return { kind: 'unknown' }
  const found = procIdentity(pid)
  return found === null ? { kind: 'gone' } : { kind: 'running', identity: `${found.bootId}:${found.startTime}` }
}

/** @param {number} pid @param {IdentityPort} port @returns {IdentityReading} */
function readWindows(pid, port) {
  const script = [
    "$ErrorActionPreference = 'Stop'",
    `$found = Get-CimInstance -ClassName Win32_Process -Filter 'ProcessId = ${pid}'`,
    "if ($null -eq $found) { [Console]::Out.Write('gone') }",
    'else { [Console]::Out.Write([string]$found.CreationDate.ToUniversalTime().Ticks) }',
  ].join('\n')
  const result = port.spawnSync(
    windowsExe('powershell.exe'),
    ['-NoProfile', '-NonInteractive', '-EncodedCommand', Buffer.from(script, 'utf16le').toString('base64')],
    { encoding: 'utf8', windowsHide: true, timeout: WIN32_LAUNCH_TIMEOUT_MS },
  )
  const answer = String(result.stdout ?? '').trim()
  if (result.error || result.status !== 0) return { kind: 'unknown' }
  if (answer === 'gone') return { kind: 'gone' }
  return /^[0-9]+$/.test(answer) ? { kind: 'running', identity: answer } : { kind: 'unknown' }
}

/** @param {number} pid @param {IdentityPort} port @returns {IdentityReading} */
function readPs(pid, port) {
  // A fixed zone and locale: the same start time always prints the same text.
  const env = { ...process.env, TZ: 'UTC', LC_ALL: 'C' }
  const result = port.spawnSync('ps', ['-o', 'lstart=', '-p', String(pid)], { encoding: 'utf8', env })
  const started = String(result.stdout ?? '').trim()
  if (!result.error && result.status === 0 && started !== '') return { kind: 'running', identity: started }
  // `ps` prints nothing, not even an error, and exits 1 when no process has the pid.
  const silent = started === '' && String(result.stderr ?? '').trim() === ''
  return !result.error && result.status === 1 && silent ? { kind: 'gone' } : { kind: 'unknown' }
}

/**
 * The instance `pid` names right now. @param {number} pid @param {IdentityPort} [port] @returns {IdentityReading}
 */
export function readProcessIdentity(pid, port = HOST) {
  if (!Number.isSafeInteger(pid) || pid <= 0) return { kind: 'gone' }
  if (port.platform === 'linux') return readLinux(pid)
  return port.platform === 'win32' ? readWindows(pid, port) : readPs(pid, port)
}

/** The identity to record for `pid`, or null when the OS did not tell. @param {number} pid @returns {string | null} */
export function identityOf(pid) {
  const reading = readProcessIdentity(pid)
  return reading.kind === 'running' ? reading.identity : null
}

/**
 * Instances already matched by a spawned lookup (PowerShell takes most of a second and a job is polled twice a
 * second), so one `kovo` call asks once; its caller still checks before each use that the pid answers.
 */
const matched = new Set()

/**
 * Whether `pid` still names the instance recorded as `identity`. An OS that does not answer never declares a process
 * dead: a pid that answers then counts as the recorded one.
 * @param {number} pid a pid that answers @param {string} identity @param {IdentityPort} [port]
 */
export function isSameProcess(pid, identity, port = HOST) {
  const key = `${pid} ${identity}`
  if (matched.has(key)) return true
  const reading = readProcessIdentity(pid, port)
  if (reading.kind === 'unknown') return true
  const same = reading.kind === 'running' && reading.identity === identity
  if (same && port.platform !== 'linux') matched.add(key)
  return same
}
