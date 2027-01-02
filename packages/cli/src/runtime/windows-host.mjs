// Windows runtime bedrock: the names and paths of Kovo's WSL distro, and the injected-`ctx` process / file helpers shared by
// the runtime (`windows.mjs`) and its parts: `windows-engine.mjs`, `windows-distro.mjs`, `windows-features.mjs` and
// `windows-desktop.mjs`.
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

/**
 * @typedef {{ code: number, stdout: string, stderr: string }} ExecResult
 * @typedef {(cmd: string, args: string[], opts?: { input?: string | Buffer, env?: Record<string, string>, timeoutMs?: number,
 *   onLine?: (line: string) => void, feed?: import('../feed-input.mjs').Feed, onFed?: (piece: Buffer) => void }) => Promise<ExecResult>} Exec
 * @typedef {{
 *   mkdir(path: string, opts: { recursive: true }): Promise<unknown>,
 *   writeFile(path: string, data: Uint8Array | string): Promise<void>,
 *   readFile(path: string, encoding: 'utf8'): Promise<string>,
 *   rm(path: string, opts: { recursive: true, force: true }): Promise<void>,
 *   access(path: string): Promise<void>,
 *   lstat(path: string): Promise<{ isSymbolicLink(): boolean }>,
 * }} RuntimeFs
 * @typedef {{
 *   exec: Exec, fetch: typeof fetch, fs: RuntimeFs, homedir: () => string, log: (line: string) => void,
 *   interactive: boolean, arch: 'x64' | 'arm64', notice: (event: RuntimeNotice) => void,
 *   sleep: (ms: number) => Promise<void>,
 * }} RuntimeCtx
 * @typedef {import('../terminal-progress.mjs').Amount} Amount
 * @typedef {{ kind: 'uac_waiting', message: string } | { kind: 'uac_settled' } | { kind: 'windows_busy' }
 *   | { kind: 'progress', label: string, step: number, total: number, amount: Amount | null }} RuntimeNotice
 * @typedef {{ title: string, command: string }} Remediation
 * @typedef {{ kind: 'ready', engine: 'docker-desktop' | 'wsl-kovo',
 *   composeArgv: (args: string[]) => string[], dockerArgv: (args: string[]) => string[] }} Ready
 * @typedef {{ kind: 'blocked', reason: string, remediation: Remediation[] }} Blocked
 * @typedef {Ready | { kind: 'missing', plan: string } | Blocked} DetectResult
 * @typedef {Ready
 *   | { kind: 'needs_human', reason: string, action: string, resumeCommand: string }
 *   | { kind: 'restart_required', resumeCommand: string }
 *   | Blocked} InstallResult
 */
export const DISTRO = 'kovo'
export const RESUME_COMMAND = 'kovo setup --resume'
export const ASSETS = join(dirname(fileURLToPath(import.meta.url)), '..', '..', 'assets', 'windows')
export const PS = ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass']

export const kovoDir = ctx => join(ctx.homedir(), '.kovo')
export const distroDir = ctx => join(kovoDir(ctx), 'wsl')
/** The disk `wsl --import` makes in {@link distroDir}. */
export const distroDisk = ctx => join(distroDir(ctx), 'ext4.vhdx')
export const blocked = (reason, remediation = [{ title: 'Retry Kovo setup', command: RESUME_COMMAND }]) => ({ kind: 'blocked', reason, remediation })

/** wsl.exe prints UTF-16LE; decoded as UTF-8 that leaves NULs between characters. */
export const wslText = s => String(s).replaceAll('\0', '').replace(/^\uFEFF/, '')
/**
 * The variables `WSLENV` names, without those WSL would translate to a path of a drive (`/p`, `/l`): the distro has no drives, and WSL
 * would put a warning before the output of every command. @param {string} names
 */
export const wslenvWithoutPaths = names => names.split(':').filter(name => name !== '' && !/\/.*[pl]/.test(name)).join(':')
/** WSL's own bug tracker and log collection, by their links or the English words around them. */
const WSL_BUG_REPORT = /github\.com\/microsoft\/wsl\b|aka\.ms\/wsllogs|\bfile an issue\b/i
/**
 * `text` of wsl.exe without its advice to report a problem to the WSL project: what failed here is Kovo's to explain.
 * @param {string} text @returns {string}
 */
export const withoutBugReport = text =>
  text.split(/\r?\n/).map(line => line.split(/(?<=[.!?])\s+/).filter(part => !WSL_BUG_REPORT.test(part)).join(' ')).join('\n').trim()
/** Why a `wsl` call failed: its stderr, else its stdout, else its exit code (never an empty reason). */
export const wslFailure = r =>
  withoutBugReport(wslText(r.stderr)) || withoutBugReport(wslText(r.stdout)) || `wsl exited with code ${r.code}`

/** The parts of an install: what it needs from Windows, then the sandbox itself. */
const INSTALL_PARTS = 2

/**
 * Tell what the install does now, and how much of it is done where that is known.
 * @param {RuntimeCtx} ctx @param {1 | 2} step @param {string} label @param {Amount | null} [amount]
 */
export const tellPart = (ctx, step, label, amount = null) =>
  ctx.notice({ kind: 'progress', label, step, total: INSTALL_PARTS, amount })

export async function run(ctx, cmd, args, opts) {
  try {
    return await ctx.exec(cmd, args, opts)
  } catch (err) {
    return { code: -1, stdout: '', stderr: err instanceof Error ? err.message : String(err) }
  }
}

/** `wsl --list --quiet` output names the kovo distro. */
export const listsKovo = r => wslText(r.stdout).split(/\r?\n/).some(line => line.trim() === DISTRO)

export const exists = (ctx, path) => ctx.fs.readFile(path, 'utf8').then(() => true, () => false)
