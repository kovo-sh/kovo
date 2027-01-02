// Shared helpers: structured CLI errors, injectable process I/O, and the default command runner.
import { spawn } from 'node:child_process'
import { accessSync, constants, readFileSync, statSync } from 'node:fs'
import { homedir } from 'node:os'
import { delimiter, join } from 'node:path'
import { createInterface } from 'node:readline'
import { feedInput } from './feed-input.mjs'
import { newestLines } from './newest-lines.mjs'
import { textWriter } from './plain-characters.mjs'
import { readPrivateFile } from './private-file.mjs'
import { kovoCommand } from './user-command.mjs'
import { windowsExe } from './windows-exe.mjs'

const WIN = process.platform === 'win32'

export const capital = (/** @type {string} */ text) => `${text.slice(0, 1).toUpperCase()}${text.slice(1)}`

/** An expected, user-facing failure with an explicit exit code and an optional 1-line fix hint. */
export class CliError extends Error {
  /**
   * @param {string} message
   * @param {{ exitCode?: number, status?: 'needs_human' | 'ok' | null, hint?: string,
   *   remediation?: { code: string, message: string, command: string }[] }} [options]
   *   `status`: the command did not fail, and `agentExitCode` says what it ends with: it asks the user something first, or is
   *   {@link StillRunning}.
   *   `remediation`: the exact commands that resolve it
   */
  constructor(message, { exitCode = 1, status = null, hint, remediation = [] } = {}) {
    super(message)
    this.name = 'CliError'
    this.exitCode = exitCode
    this.status = status
    this.hint = hint
    this.remediation = remediation
  }
}

/** The command did not fail, and ends before what it waits for does: that goes on. `next`: as in the answer about a background job. */
export class StillRunning extends CliError {
  /** @param {string} message @param {string} command goes on waiting for it */
  constructor(message, command) {
    super(message, { status: 'ok', remediation: [{ code: 'next_step', message: 'Go on waiting', command }] })
    this.name = 'StillRunning'
    this.next = { kind: /** @type {const} */ ('running'), command }
  }
}

/**
 * Does this error ask the user something? Then the command answers with the question, and nobody on the way takes it for a failure.
 * @param {unknown} error @returns {error is CliError}
 */
export const isQuestion = error => error instanceof CliError && error.status === 'needs_human'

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

/**
 * `<home>/kovo-cli.json`. A file that is not there is one thing, a file Kovo cannot read another: it held the settings of a stack.
 * @param {string} home
 * @returns {{ kind: 'none' } | { kind: 'read', state: Record<string, any> } | { kind: 'damaged', file: string, why: string }}
 */
export function lookAtState(home) {
  const file = join(home, STATE_FILE)
  const damaged = (/** @type {string} */ why) => ({ kind: /** @type {const} */ ('damaged'), file, why })
  let text
  try {
    text = readPrivateFile(file)
  } catch (error) {
    const { code } = /** @type {NodeJS.ErrnoException} */ (error)
    return code === 'ENOENT' || code === 'ENOTDIR' ? { kind: 'none' } : damaged(`it cannot be read: ${code}`)
  }
  if (text.trim() === '') return damaged('it is empty')
  try {
    const state = JSON.parse(text)
    return state !== null && typeof state === 'object' && !Array.isArray(state) ? { kind: 'read', state } : damaged('it holds no settings')
  } catch {
    return damaged('it is not valid JSON')
  }
}

/** The `kovo up` of this home, to print. @param {string} home @param {string[]} [args] */
export function upCommand(home, args = []) {
  const isUsual = home === (process.env.KOVO_HOME ?? join(homedir(), '.kovo'))
  return kovoCommand(['up', ...(isUsual ? [] : ['--dir', home]), ...args])
}

/** The settings in `<home>/kovo-cli.json`: `{}` when it is not there. Throws when it is damaged, so nothing writes over it. */
export function readState(home) {
  const look = lookAtState(home)
  if (look.kind === 'none') return {}
  if (look.kind === 'read') return look.state
  const command = upCommand(home)
  throw new CliError(`${look.file} is damaged (${look.why}). \`${command}\` repairs it.`, {
    hint: command,
    remediation: [{ code: 'state_file_damaged', message: 'Repair the file and start Kovo', command }],
  })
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

/** What is kept of an output, or of one line of it. */
const CAPTURE_CHARS = 16 * 1024 * 1024

/** The start of a stream. @returns {import('./newest-lines.mjs').Capture} */
function streamStart() {
  let text = ''
  return { add: chunk => void (text.length < CAPTURE_CHARS && (text += chunk)), text: () => text }
}

/** @type {Record<string, import('node:child_process').StdioOptions>} */
const STDIO = { inherit: 'inherit', 'inherit-stdout': ['inherit', 'inherit', 'pipe'], pipe: ['pipe', 'pipe', 'pipe'] }

/**
 * Default command runner (injectable for tests). `stdio: 'inherit'` streams to the terminal, `'inherit-stdout'` all but
 * stderr. What does not stream is captured and returned, and `onLine` gets each line of it as it is printed.
 * The capture keeps the start of a very long output; with `newestLines` it keeps that many lines from the end of each stream,
 * for a log. If even those are too long for one text, the command counts as failed.
 * With `reply` stdin stays open until the command ends, or until Kovo does: it gets each line of stdout, and what it returns goes to
 * stdin as a line (null: nothing).
 * With `feed` its stdin is a file, the output of another program or pieces Kovo makes (`feed-input.mjs`), and `onFed` gets every piece of it. When that
 * did not give everything, or that program failed, the command has failed too, and its stderr starts with the reason.
 * A Windows system program runs by full path.
 */
export function defaultRunner(command, args, options = {}) {
  return new Promise(resolve => {
    const child = spawn(windowsExe(command), args, {
      cwd: options.cwd,
      env: options.env ?? process.env,
      stdio: STDIO[options.stdio] ?? STDIO.pipe,
      windowsHide: true,
    })
    // Decode as a stream: a multi-byte character (a file name) may be split across two chunks.
    child.stdout?.setEncoding('utf8')
    child.stderr?.setEncoding('utf8')
    const capture = () => (options.newestLines === undefined ? streamStart() : newestLines(options.newestLines, CAPTURE_CHARS))
    const stdout = capture()
    const stderr = capture()
    let timer
    if (options.timeoutMs) {
      timer = setTimeout(() => child.kill('SIGTERM'), options.timeoutMs)
    }
    child.stdout?.on('data', d => stdout.add(d))
    child.stderr?.on('data', d => stderr.add(d))
    if (options.onLine) {
      for (const stream of [child.stdout, child.stderr])
        if (stream) createInterface({ input: stream }).on('line', options.onLine)
    }
    /** @type {Promise<string | null>} */
    let fed = Promise.resolve(null)
    if (child.stdin) {
      // A child may exit or close stdin before reading all its input (EPIPE): its exit code and stderr say why.
      child.stdin.on('error', () => {})
      if (options.feed !== undefined) {
        const ended = new Promise(done => child.on('exit', done).on('error', () => done(null)))
        fed = feedInput(options.feed, { stdin: child.stdin, ended }, options.env ?? process.env, options.onFed ?? (() => {}))
      } else if (options.input !== undefined) child.stdin.end(options.input)
      else if (options.reply === undefined) child.stdin.end()
      else {
        createInterface({ input: child.stdout }).on('line', line => {
          const said = options.reply(line)
          if (said !== null) child.stdin.write(`${said}\n`)
        })
      }
    }
    child.on('error', err => {
      clearTimeout(timer)
      resolve({ code: 127, stdout: stdout.text(), stderr: stderr.text() || String(err.message) })
    })
    child.on('close', async code => {
      clearTimeout(timer)
      const unfed = await fed
      try {
        if (unfed === null) resolve({ code: code ?? 1, stdout: stdout.text(), stderr: stderr.text() })
        else resolve({ code: code || 1, stdout: stdout.text(), stderr: `${unfed}\n${stderr.text()}` })
      } catch (error) {
        if (!(error instanceof RangeError)) throw error
        resolve({ code: 1, stdout: '', stderr: `The newest ${options.newestLines} lines are too long for one answer: ask for fewer.` })
      }
    })
  })
}

/** The PATH of an environment; Windows writes its name in any case. @param {Record<string, string | undefined>} env @param {boolean} windows */
export function pathOf(env, windows) {
  const key = windows ? Object.keys(env).find(k => k.toUpperCase() === 'PATH') : 'PATH'
  return (key && env[key]) || ''
}

/**
 * POSIX `command -v <name>` over `env.PATH` (Windows: `Path` + PATHEXT), without spawning anything.
 * @param {string} name @param {Record<string, string | undefined>} env @returns {boolean}
 */
export function commandOnPath(name, env) {
  const exts = WIN ? (env.PATHEXT || '.COM;.EXE;.BAT;.CMD').split(';').filter(Boolean) : ['']
  return firstProgram(name, pathOf(env, WIN).split(delimiter), exts) !== null
}

/**
 * The first program called `name` in `dirs`, in the order a shell looks.
 * @param {string} name @param {string[]} dirs @param {string[]} exts the endings a program can have @returns {string | null}
 */
export function firstProgram(name, dirs, exts) {
  for (const dir of dirs.filter(Boolean)) {
    for (const ext of exts) {
      const candidate = join(dir, `${name}${ext.toLowerCase()}`)
      try {
        if (!statSync(candidate).isFile()) continue
        if (!WIN) accessSync(candidate, constants.X_OK)
        return candidate
      } catch (error) {
        if (!['ENOENT', 'ENOTDIR', 'EACCES', 'EPERM'].includes(/** @type {any} */ (error)?.code)) throw error
      }
    }
  }
  return null
}

/** Build the runtime context (all process-level effects are injectable for hermetic tests). */
export function createContext(overrides = {}) {
  const platform = overrides.platform ?? process.platform
  const out = overrides.stdout ?? textWriter(process.stdout, platform)
  const err = overrides.stderr ?? textWriter(process.stderr, platform)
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
    platform,
    readTextFile: overrides.readTextFile ?? (path => readFileSync(path, 'utf8')),
    out: line => out(`${line}\n`),
    err: line => err(`${line}\n`),
    write: s => out(s),
    /** What this command has to tell about labs, whatever its answer is (`lab-news.mjs`). A copy of this context shares it. */
    labNews: /** @type {import('./lab-news.mjs').LabNews[]} */ ([]),
    /** The ends that the answer of this command tells (`told.mjs`). A copy of this context shares it. */
    namedEnds: /** @type {import('./told.mjs').Names['namedEnds']} */ ([]),
    /** The background jobs that this command has seen at work (`background-job.mjs`). A copy of this context shares it. */
    seenJobs: /** @type {Set<string>} */ (new Set()),
    /** Whether what was written has reached whoever reads it: a closed pipe says so only here. @type {() => Promise<boolean>} */
    printed: overrides.stdout ? async () => true : () => new Promise(done => process.stdout.write('', error => done(!error))),
    /** The app folder of the lab that this command stops or removes (`lab-without-record.mjs`). */
    takesDown: /** @type {string | null} */ (null),
  }
}

/** The address `text` is, or null when it is none: `URL.parse`, which came with Node.js 22.1. @param {string} text @returns {URL | null} */
export const urlOrNull = text => (URL.canParse(text) ? new URL(text) : null)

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
