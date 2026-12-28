// Shared helpers: structured CLI errors, injectable process I/O, and the default command runner.
import { spawn } from 'node:child_process'
import { accessSync, constants, readFileSync, statSync } from 'node:fs'
import { homedir } from 'node:os'
import { delimiter, join } from 'node:path'
import { createInterface } from 'node:readline'
import { readPrivateFile } from './private-file.mjs'
import { windowsExe } from './windows-exe.mjs'

const WIN = process.platform === 'win32'

/** An expected, user-facing failure with an explicit exit code and an optional 1-line fix hint. */
export class CliError extends Error {
  /**
   * @param {string} message
   * @param {{ exitCode?: number, hint?: string, remediation?: { code: string, message: string, command: string }[] }} [options]
   *   `remediation`: the exact commands that resolve it
   */
  constructor(message, { exitCode = 1, hint, remediation = [] } = {}) {
    super(message)
    this.name = 'CliError'
    this.exitCode = exitCode
    this.hint = hint
    this.remediation = remediation
  }
}

/**
 * Strip Kovo's own secret shapes (64-hex session/pairing secrets, `kovo_local=` / `bootstrap=` values).
 * This is only the Kovo-specific base pass of the CLI redactor: any server- or target-derived text must go
 * through `redactText` (`fix-prompt.mjs`), which also covers headers, auth schemes, JWTs and token shapes.
 */
export function redactSecrets(text) {
  return String(text)
    .replace(/\b[0-9a-f]{64}\b/gi, '[redacted]')
    .replace(/(kovo_local=)[^;\s]+/gi, '$1[redacted]')
    .replace(/(bootstrap=)[^&\s]+/gi, '$1[redacted]')
}

/** Non-secret CLI stack state file in the Kovo home (tag, port, bind, managed file hashes). */
export const STATE_FILE = 'kovo-cli.json'

/** `<home>/kovo-cli.json` as an object (`{}` when absent or unreadable). */
export function readState(home) {
  try {
    const parsed = JSON.parse(readPrivateFile(join(home, STATE_FILE)))
    return parsed && typeof parsed === 'object' ? parsed : {}
  } catch {
    return {}
  }
}

/**
 * The URL the CLI connects to for a stack bound on `bind:port`, plus the loopback Origin/Host Kovo answers on.
 * Wildcard/`localhost` binds connect over 127.0.0.1; IPv6 literals are bracketed (`http://[::1]:8000`).
 */
export function stackConnection({ bind = '127.0.0.1', port }) {
  const host = String(bind)
  const connectHost = host === '0.0.0.0' || host === '::' || host === 'localhost' ? '127.0.0.1' : host.includes(':') ? `[${host}]` : host
  return { url: `http://${connectHost}:${port}`, origin: `http://127.0.0.1:${port}` }
}

/** True for loopback URL hostnames (`127.0.0.0/8`, `[::1]`, `localhost`): the only cleartext-safe cookie targets. */
export function isLoopbackHostname(hostname) {
  return hostname === 'localhost' || hostname === '[::1]' || /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(hostname)
}

/**
 * Mirror of the canonical non-terminal run statuses in `src/shared/run-status.ts` (actively executing `running`
 * + resumable `queued|waiting|paused|budget_paused`). The CLI ships zero-dependency, so the set is literal;
 * `tests/kovo-cli.test.ts` pins it to `isNonTerminalRunStatus`.
 */
export const NON_TERMINAL_RUN_STATUSES = Object.freeze(['running', 'queued', 'waiting', 'paused', 'budget_paused'])

/** `isNonTerminalRunStatus` mirror: the run has not finished (it may still resume and spend budget). */
export function isNonTerminalRunStatus(status) {
  return typeof status === 'string' && NON_TERMINAL_RUN_STATUSES.includes(status.trim().toLowerCase())
}

/**
 * Default command runner (injectable for tests). `stdio: 'inherit'` streams to the terminal;
 * otherwise stdout/stderr are captured (bounded) and returned, and `onLine` gets each output line as it is printed.
 * A Windows system program runs by full path. `handOffMs`: see {@link handOff}.
 */
export function defaultRunner(command, args, options = {}) {
  if (options.handOffMs !== undefined) return handOff(command, args, options)
  return new Promise(resolve => {
    const child = spawn(windowsExe(command), args, {
      cwd: options.cwd,
      env: options.env ?? process.env,
      stdio: options.stdio === 'inherit' ? 'inherit' : ['pipe', 'pipe', 'pipe'],
      windowsHide: true,
    })
    // Decode as a stream: a multi-byte character (a file name) may be split across two chunks.
    child.stdout?.setEncoding('utf8')
    child.stderr?.setEncoding('utf8')
    let stdout = ''
    let stderr = ''
    const cap = 16 * 1024 * 1024
    let timer
    if (options.timeoutMs) {
      timer = setTimeout(() => child.kill('SIGTERM'), options.timeoutMs)
    }
    if (child.stdout) child.stdout.on('data', d => { if (stdout.length < cap) stdout += d })
    if (child.stderr) child.stderr.on('data', d => { if (stderr.length < cap) stderr += d })
    if (options.onLine) {
      for (const stream of [child.stdout, child.stderr])
        if (stream) createInterface({ input: stream }).on('line', options.onLine)
    }
    if (child.stdin) {
      // A child may exit or close stdin before reading all its input (EPIPE): its exit code and stderr say why.
      child.stdin.on('error', () => {})
      if (options.input !== undefined) child.stdin.end(options.input)
      else child.stdin.end()
    }
    child.on('error', err => {
      clearTimeout(timer)
      resolve({ code: 127, stdout, stderr: stderr || String(err.message) })
    })
    child.on('close', code => {
      clearTimeout(timer)
      resolve({ code: code ?? 1, stdout, stderr })
    })
  })
}

/**
 * POSIX `command -v <name>` over `env.PATH` (Windows: `Path` + PATHEXT), without spawning anything.
 * @param {string} name @param {Record<string, string | undefined>} env @returns {boolean}
 */
export function commandOnPath(name, env) {
  const key = WIN ? Object.keys(env).find(k => k.toUpperCase() === 'PATH') : 'PATH'
  const dirs = ((key && env[key]) || '').split(delimiter).filter(Boolean)
  const exts = WIN ? (env.PATHEXT || '.COM;.EXE;.BAT;.CMD').split(';').filter(Boolean) : ['']
  for (const dir of dirs) {
    for (const ext of exts) {
      const candidate = join(dir, `${name}${ext.toLowerCase()}`)
      try {
        if (!statSync(candidate).isFile()) continue
        if (!WIN) accessSync(candidate, constants.X_OK)
        return true
      } catch (error) {
        if (!['ENOENT', 'ENOTDIR', 'EACCES', 'EPERM'].includes(/** @type {any} */ (error)?.code)) throw error
      }
    }
  }
  return false
}

/**
 * Run a program that may leave another one running (a browser opener). It gets no pipe: what it starts would inherit the pipe
 * and hold it open for as long as it runs. Resolves with the program's own exit code, or with 0 when it still runs after
 * `handOffMs` (`xdg-open` can become the browser itself); nothing it started is stopped or waited for.
 * @param {string} command @param {string[]} args
 * @param {{ cwd?: string, env?: Record<string, string | undefined>, handOffMs: number }} options
 * @returns {Promise<{ code: number, stdout: string, stderr: string }>}
 */
function handOff(command, args, { cwd, env, handOffMs }) {
  return new Promise(resolve => {
    const child = spawn(windowsExe(command), args, {
      cwd,
      env: env ?? process.env,
      stdio: 'ignore',
      windowsHide: true,
      // A session of its own, so ending the terminal's or the agent's process group does not end the browser. Windows has no
      // such groups, and there `detached` takes the console away from PowerShell.
      detached: process.platform !== 'win32',
    })
    const settle = (code, stderr = '') => {
      clearTimeout(timer)
      child.unref()
      resolve({ code, stdout: '', stderr })
    }
    const timer = setTimeout(() => settle(0), handOffMs)
    child.on('error', error => settle(127, String(error.message)))
    child.on('exit', code => settle(code ?? 1))
  })
}

/** Build the runtime context (all process-level effects are injectable for hermetic tests). */
export function createContext(overrides = {}) {
  const out = overrides.stdout ?? (s => process.stdout.write(s))
  const err = overrides.stderr ?? (s => process.stderr.write(s))
  return {
    env: overrides.env ?? process.env,
    homedir: overrides.homedir ?? homedir(),
    cwd: overrides.cwd ?? process.cwd(),
    runner: overrides.runner ?? defaultRunner,
    request: overrides.request,
    sleep: overrides.sleep ?? (ms => new Promise(r => setTimeout(r, ms))),
    now: overrides.now ?? (() => Date.now()),
    pollMs: overrides.pollMs,
    nodeVersion: overrides.nodeVersion ?? process.versions.node,
    nodeExecPath: overrides.nodeExecPath ?? process.execPath,
    platform: overrides.platform ?? process.platform,
    readTextFile: overrides.readTextFile ?? (path => readFileSync(path, 'utf8')),
    out: line => out(`${line}\n`),
    err: line => err(`${line}\n`),
    write: s => out(s),
  }
}

/**
 * The default case of a switch over a closed set of kinds: a kind without its own case is a type error here.
 * @param {never} value @param {string} what names the set in the error of an unknown kind that arrives anyway @returns {never}
 */
export function assertNever(value, what) {
  throw new CliError(`Unexpected ${what}: ${String(/** @type {any} */ (value)?.kind ?? value)}.`)
}

/** Render rows as an aligned plain-text table. */
export function table(rows, headers) {
  const all = [headers, ...rows].map(r => r.map(c => String(c ?? '')))
  const widths = headers.map((_, i) => Math.max(...all.map(r => r[i].length)))
  return all.map(r => r.map((c, i) => (i === r.length - 1 ? c : c.padEnd(widths[i]))).join('  ').trimEnd()).join('\n')
}

/** Parse a positive integer option, failing with a clear message. */
export function parseIntOption(name, raw, { min = 1, max = Number.MAX_SAFE_INTEGER } = {}) {
  if (raw === undefined) return undefined
  if (!/^\d+$/.test(String(raw))) throw new CliError(`--${name} must be an integer (got "${raw}").`)
  const value = Number(raw)
  if (value < min || value > max) throw new CliError(`--${name} must be between ${min} and ${max}.`)
  return value
}

/** Parse a positive number option. */
export function parseNumberOption(name, raw, { min = 0, max = Number.MAX_VALUE } = {}) {
  if (raw === undefined) return undefined
  const value = Number(raw)
  if (!Number.isFinite(value) || String(raw).trim() === '') throw new CliError(`--${name} must be a number (got "${raw}").`)
  if (value < min || value > max) throw new CliError(`--${name} must be between ${min} and ${max}.`)
  return value
}
