// Which process instance a pid names. The OS hands a pid out again once its process is gone, so a recorded pid that
// still answers proves nothing by itself: the instance is told by when it started, as the OS itself reports it.
//
//   Linux    `/proc/<pid>/stat` field 22 (clock ticks since boot) with the boot id
//   Windows  `Win32_Process.CreationDate` from WMI, which also answers for processes of other users
//   macOS    `ps -o lstart=` in UTC (any other POSIX system too)
//
// A process that runs for an hour keeps its identity, and a recycled pid never matches: age is never a signal.
//
// `isSameProcess` is the one answer to "is this still the process that wrote it" for the setup lock, turns, job claims, jobs, waits
// and the sign-in listener; `isSurelySameProcess` is the same question before that process is ended. A record without an identity is judged by order: whoever wrote it had the pid then, so a process that started later is
// another one. The uptime of the computer says nothing: Windows' fast startup does not set it back at a shutdown.
import { spawnSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { WIN32_LAUNCH_TIMEOUT_MS } from './detached-process.mjs'
import { windowsExe } from './windows-exe.mjs'

/**
 * @typedef {{ kind: 'running', identity: string } | { kind: 'gone' } | { kind: 'unknown' }} IdentityReading
 *   `unknown`: the OS did not answer (WMI down, no `ps`), which says nothing about the process
 * @typedef {{ platform: NodeJS.Platform, spawnSync: typeof spawnSync, answers: (pid: number) => boolean }} IdentityPort
 *   `answers`: whether a process has the pid now that can be the recorded one
 * @typedef {{ bootId: string, startTime: string }} ProcIdentity
 * @typedef {{ identity?: string | ProcIdentity | null, processStart?: number }} ProcessMark which process instance wrote a record.
 *   `identity`: as the OS reports it; null when asking costs a program start, or the OS did not tell. `processStart`: then when the
 *   process began by its own clock, in ms. An older CLI wrote neither
 * @typedef {ProcessMark & { pid: number, startedAt: string | number }} RecordedProcess `startedAt`: when what it records began
 */

/**
 * The processes of a system. @param {NodeJS.Platform} platform @param {typeof spawnSync} spawn @returns {IdentityPort}
 */
export const processesOf = (platform, spawn) => ({
  platform,
  spawnSync: spawn,
  answers: pid => {
    if (!Number.isSafeInteger(pid) || pid <= 0) return false
    try {
      process.kill(pid, 0)
      return true
    } catch (error) {
      // ESRCH: gone. POSIX EPERM: another user's process, never this user's (the records are 0600 files in their home). Windows
      // EPERM can be this user's own elevated process, so there the OS is asked which one it is.
      if (error?.code === 'ESRCH') return false
      if (error?.code === 'EPERM') return platform === 'win32'
      throw error
    }
  },
})

/** This computer's processes. */
export const HOST_PROCESSES = processesOf(process.platform, spawnSync)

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
 * @param {number} pid @returns {ProcIdentity | null}
 */
function procIdentity(pid) {
  const bootId = readBootId()
  const stat = readProcText(`/proc/${pid}/stat`)
  if (bootId === null || stat === null) return null
  // `comm` (field 2) may hold spaces and parentheses: fields 3.. start after its last `)`.
  const startTime = stat.slice(stat.lastIndexOf(')') + 2).split(' ')[19]
  return startTime ? { bootId, startTime } : null
}

/**
 * Linux only: was the process of this `identity` of an earlier boot of this computer? False too where the identity does not say.
 * @param {string | null} identity
 */
export function isOfEarlierBoot(identity) {
  const bootId = readBootId()
  return bootId !== null && identity !== null && !identity.startsWith(`${bootId}:`)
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
export function readProcessIdentity(pid, port = HOST_PROCESSES) {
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
 * The mark for a record that `pid` writes, without a program start.
 * @param {number} pid @param {IdentityPort} [port] @returns {ProcessMark}
 */
export function processMark(pid, port = HOST_PROCESSES) {
  const identity = port.platform === 'linux' ? procIdentity(pid) : null
  // `identity` stays null beside `processStart`: an older CLI then goes by the pid and does not take a live lock over.
  return identity === null && pid === process.pid ? { identity, processStart: performance.timeOrigin } : { identity }
}

/** .NET ticks (100 ns since the year 1) at the Unix epoch, in ms. */
const TICKS_EPOCH_MS = 62_135_596_800_000

/**
 * When the instance `identity` started, in ms since the epoch, never later than it really did; NaN when that cannot be told.
 * @param {string} identity @param {NodeJS.Platform} platform
 */
function startOf(identity, platform) {
  if (platform === 'win32') return Number(identity) / 10_000 - TICKS_EPOCH_MS
  if (platform !== 'linux') return Date.parse(`${identity} UTC`)
  // The kernel counts the start in hundredths of a second (USER_HZ) since its boot.
  const boot = /^btime (\d+)$/m.exec(readProcText('/proc/stat') ?? '')
  return boot === null ? NaN : Number(boot[1]) * 1_000 + Number(identity.split(':')[1]) * 10
}

/** The identity in a record as the OS reports it, or null. @param {ProcessMark} recorded */
const exactOf = ({ identity }) =>
  (identity && typeof identity === 'object' ? `${identity.bootId}:${identity.startTime}` : (identity ?? null))

/**
 * Asks the OS whether `recorded.pid` names the recorded process.
 * @param {RecordedProcess} recorded @param {() => number} writtenAt @param {IdentityPort} port
 * @returns {'same' | 'other' | 'unknown'} `unknown`: the OS, or the record, does not tell
 */
function askWhich(recorded, writtenAt, port) {
  const reading = readProcessIdentity(recorded.pid, port)
  if (reading.kind !== 'running') return reading.kind === 'gone' ? 'other' : 'unknown'
  const exact = exactOf(recorded)
  if (exact !== null) return reading.identity === exact ? 'same' : 'other'
  const lead = (recorded.processStart ?? writtenAt()) - startOf(reading.identity, port.platform)
  if (Number.isNaN(lead)) return 'unknown'
  return lead >= 0 ? 'same' : 'other'
}

/**
 * Records already judged with a spawned lookup (PowerShell takes most of a second and a job is polled twice a second), so one
 * `kovo` call asks once per record. A record whose process is gone stays so; one that was matched counts while its pid answers.
 * @type {Map<string, boolean>}
 */
const judged = new Map()

/**
 * Whether the process that wrote a record is still there. An OS that does not answer never declares a process dead: a pid that
 * answers then counts as the recorded one. The OS is asked only when the pid answers.
 * @param {RecordedProcess} recorded
 * @param {() => number} writtenAt when it wrote the record, in ms (NaN: unknown); read only for a record without a mark
 * @param {IdentityPort} [port]
 */
export function isSameProcess(recorded, writtenAt, port = HOST_PROCESSES) {
  const { pid, processStart } = recorded
  if (!port.answers(pid)) return false
  const exact = exactOf(recorded)
  // What this process knows of itself needs no question.
  if (exact === null && pid === process.pid) return !(performance.timeOrigin > (processStart ?? writtenAt()))
  const key = `${pid} ${exact ?? processStart ?? recorded.startedAt}`
  const known = judged.get(key)
  if (known !== undefined) return known
  const which = askWhich(recorded, writtenAt, port)
  if (which === 'unknown') return true
  if (port.platform !== 'linux') judged.set(key, which === 'same')
  return which === 'same'
}

/**
 * Whether the recorded process may be ended: the OS says now, not earlier in this call, that the pid is still its own. Here an OS that
 * does not answer counts against it: another program must never be ended in its place.
 * @param {RecordedProcess} recorded @param {() => number} writtenAt as for {@link isSameProcess} @param {IdentityPort} [port]
 */
export const isSurelySameProcess = (recorded, writtenAt, port = HOST_PROCESSES) =>
  port.answers(recorded.pid) && askWhich(recorded, writtenAt, port) === 'same'
