/**
 * How far the coordinator trusts a pool node: the one place that reads `testsOnly` (pool-registry) for a remote run.
 *
 * A tests-only machine may also run the CI jobs of a public repository, so code nobody here controls runs on it. Its
 * word counts for three things:
 *   - test files, in the pre-queue check and in a merge gate: a file whose every case it says ran and passed,
 *     but for those the same file content skips on Linux too (tests-only-failures.mts `openFiles`), is not run again;
 *   - the checks step of a pre-queue check (type check and static checks, pre-enqueue-mac-checks.mts): its pass counts,
 *     and its red counts once a second machine finds the same. With that pass its plan stands too, as far as
 *     `planRefusal` can check it: no worker selects again. The merge gate trusts neither its pass nor its plan: it runs
 *     its own type check, static checks and selection on pool nodes;
 *   - Docker suites in its Linux VM, in the pre-queue check and for a landing of any branch (mac-docker-group.mts): a pass
 *     counts, and a failure once a Linux worker finds the same.
 * It counts for nothing else. Two rules:
 *   - it gives back an exit code and text, nothing else. `NodeTrust` picks the whole exchange of a run: a `pool` node gets
 *     warm caches and returns them, a `tests-only` one has no such exchange, and `closedExec` refuses every scp that
 *     would read a file from it. A new copy-back step is therefore off for these nodes until someone decides otherwise;
 *   - it gets the commit under test and the test list, nothing else. `sshSession` starts ssh with an environment that
 *     holds no secret (ssh can only send what its own environment has, whatever `SendEnv` a config file names) and with
 *     agent, X11 and port forwarding off.
 *
 * Its text is untrusted (`untrustedText`): control characters are removed before a log sees it, and it must hold exactly
 * one well-formed result line. No other line is read for state: the memo, unit cache, tsc and setup-fault markers of an
 * ordinary node are plain text here. The batch markers stay, bound to the shard's own token: they only decide which of
 * the check's own files the machine is asked to run, and the receipt must then name exactly those.
 *
 * Its CI comes first: `CI_BUSY_SH` asks before every placement and once more right before a shard starts, and the shard
 * runs at the lowest CPU priority (`lowestPriority`).
 */
import { StringDecoder } from 'node:string_decoder'
import { stripVTControlCharacters } from 'node:util'
import type { PoolNodeConfig } from './pool-registry.mts'
import type { ExecCmd, ExecResult } from './pool-remote-run.mts'
import { shellQuote } from './shell-quote.mts'

/** First word of the one line that carries a pre-queue shard's receipt. */
export const RESULT_MARKER = 'PRE_ENQUEUE_RESULT '

export type NodeTrust =
  | { readonly kind: 'pool' }
  /** `asksCi`: the machine has the `ci-busy` command (macOS). */
  | { readonly kind: 'tests-only'; readonly asksCi: boolean }

type Entry = Pick<PoolNodeConfig, 'testsOnly' | 'os'>

export const nodeTrust = (node: Entry | null | undefined): NodeTrust =>
  node?.testsOnly === true ? { kind: 'tests-only', asksCi: node.os === 'darwin' } : { kind: 'pool' }

// --- what reaches the machine ---------------------------------------------------------------------------------

/** Extra options and the environment of every ssh / scp process of a run. */
export interface SshSession {
  readonly opts: readonly string[]
  readonly env: NodeJS.ProcessEnv
}

/** What the ssh client itself needs. `SSH_AUTH_SOCK` is for the login; `ForwardAgent=no` keeps the agent here. */
const SSH_CLIENT_ENV = ['PATH', 'HOME', 'USER', 'LOGNAME', 'SSH_AUTH_SOCK'] as const
const CLOSED_SSH_OPTS = ['ForwardAgent=no', 'ForwardX11=no', 'ClearAllForwardings=yes'].flatMap(
  o => ['-o', o],
)

export function sshSession(trust: NodeTrust, env: NodeJS.ProcessEnv): SshSession {
  if (trust.kind === 'pool') return { opts: [], env }
  const kept = SSH_CLIENT_ENV.flatMap(k => (env[k] === undefined ? [] : [[k, env[k]] as const]))
  return { opts: CLOSED_SSH_OPTS, env: Object.fromEntries(kept) }
}

const COPY_BACK_REFUSED = 'TESTS_ONLY_COPY_BACK_REFUSED'
/** An scp operand on another host: a colon before any slash. */
const isRemoteFile = (operand: string) => /^[^/]*:/.test(operand)

/** `exec` for a tests-only node: ssh and scp run in the closed session, and an scp that reads from a node never runs. */
export function closedExec(
  exec: ExecCmd,
  session: SshSession,
  bins: { readonly sshBin: string; readonly scpBin: string },
): ExecCmd {
  return (cmd, args, o) => {
    if (cmd !== bins.sshBin && cmd !== bins.scpBin) return exec(cmd, args, o)
    const sources = args.slice(args.indexOf('--') + 1, -1)
    if (cmd === bins.scpBin && (!args.includes('--') || sources.some(isRemoteFile))) {
      const refused: ExecResult = {
        code: null,
        stdout: '',
        stderr: `${COPY_BACK_REFUSED}: scp ${args.join(' ')}`,
        error: COPY_BACK_REFUSED,
      }
      return Promise.resolve(refused)
    }
    return exec(cmd, [...session.opts, ...args], { ...o, env: session.env })
  }
}

/** `cmd` at the lowest CPU priority: everything it starts inherits it, and a lane can only ask for more, in vain. */
export const lowestPriority = (cmd: string): string => `nice -n 19 ${cmd}`
/** The same for a whole script, whatever the machine's login shell is. */
export const lowestPriorityScript = (script: string): string =>
  lowestPriority(`sh -c ${shellQuote(script)}`)

// --- the machine's own CI -------------------------------------------------------------------------------------

/** Sets `ci`: 0 while a CI job runs, 1 when none does, anything else (127: no such command) when it cannot tell. */
export const CI_BUSY_SH =
  'PATH="$PATH:/usr/local/bin"; ci=0; ci-busy </dev/null >/dev/null 2>&1 || ci=$?'
const CI_ANSWER = 'KOVO_CI_BUSY='
/** Script head: print the answer, and go on only when no CI job runs. */
export const CI_BUSY_GUARD_SH = `(${CI_BUSY_SH}; echo "${CI_ANSWER}$ci"; [ "$ci" = 1 ]) || exit 0`

export type CiRefusal = 'ci_busy' | 'ci_busy_unknown'
/** What `CI_BUSY_GUARD_SH` printed; null: the machine is free. No answer at all is no "free". */
export function ciRefusal(stdout: string): CiRefusal | null {
  const answer = stdout.split('\n').find(l => l.startsWith(CI_ANSWER))
  const exit = answer?.slice(CI_ANSWER.length).trim()
  return exit === '1' ? null : exit === '0' ? 'ci_busy' : 'ci_busy_unknown'
}

// --- what comes back -----------------------------------------------------------------------------------------

/** Every control character but tab and newline, and the marks that reorder text on a screen. */
const CONTROL_RE = /[^\P{Cc}\t\n]|[‪-‮⁦-⁩]/gu
export const visibleText = (text: string): string =>
  stripVTControlCharacters(text).replace(CONTROL_RE, '')

/**
 * The machine's words inside a line of ours: one line, and no `UPPER_SNAKE` marker that a reader of our logs acts on.
 */
export const quoteUntrusted = (text: string): string =>
  visibleText(text)
    .split('\n')
    .map(l => l.trim())
    .filter(Boolean)
    .join(' | ')
    .replaceAll('_', '-')

/** The same for text that keeps its lines, such as compiler errors: only the markers are changed, never a path. */
export const quoteUntrustedLines = (text: string): string =>
  visibleText(text).replace(/\b[A-Z0-9]+(?:_+[A-Z0-9]+)+/g, marker => marker.replaceAll('_', '-'))

type Write = (text: string) => void
export interface UntrustedText {
  readonly stdout: { write(chunk: string | Uint8Array): void }
  readonly stderr: { write(chunk: string | Uint8Array): void }
  /** After the run: flush the last lines; why the text is no verdict, or null for exactly one well-formed result line. */
  settle(): string | null
}

function isJsonObject(text: string): boolean {
  try {
    const v: unknown = JSON.parse(text)
    return v !== null && typeof v === 'object' && !Array.isArray(v)
  } catch {
    return false // the caller names the malformed line
  }
}

/** Sinks for a tests-only node's output. A line over `lineLimit` characters is dropped, and the run is no verdict. */
export function untrustedText(out: Write, err: Write, lineLimit: number): UntrustedText {
  let fault: string | null = null
  let results = 0
  const take = (raw: string, write: Write) => {
    const text = visibleText(raw)
    if (text.startsWith(RESULT_MARKER)) {
      results += 1
      // The real writer is JSON.stringify: it escapes control characters.
      if (text !== raw || !isJsonObject(text.slice(RESULT_MARKER.length)))
        fault ??= 'malformed_result_line'
      if (results > 1) fault ??= 'second_result_line'
    }
    write(`${text}\n`)
  }
  const sink = (write: Write) => {
    const decoder = new StringDecoder('utf8')
    let partial = ''
    let dropping = false
    const add = (piece: string) => {
      if (dropping) return
      if (partial.length + piece.length <= lineLimit) return void (partial += piece)
      dropping = true
      partial = ''
      fault ??= 'line_too_long'
      write(`[pool-scheduler] dropped a line over ${lineLimit} characters\n`)
    }
    const end = () => {
      if (!dropping) take(partial, write)
      partial = ''
      dropping = false
    }
    return {
      write(chunk: string | Uint8Array) {
        const pieces = (
          typeof chunk === 'string' ? chunk : decoder.write(Buffer.from(chunk))
        ).split('\n')
        const last = pieces.pop() ?? ''
        for (const piece of pieces) {
          add(piece)
          end()
        }
        add(last)
      },
      flush() {
        add(decoder.end())
        if (partial) end()
      },
    }
  }
  const [stdout, stderr] = [sink(out), sink(err)]
  return {
    stdout,
    stderr,
    settle() {
      stdout.flush()
      stderr.flush()
      return fault ?? (results === 0 ? 'no_result_line' : null)
    },
  }
}
