/**
 * pool-exec's command line: usage text, argv parsing, and how a command argv becomes one shell string.
 */
import { resolve } from 'node:path'
import { MIRROR_ENV, parseMirrorSpec } from './oss-mirror-cache.mjs'
import type { MirrorSpec } from './oss-mirror-cache.mjs'
import { parsePullArtifact } from './pool-artifact-pull.mjs'
import type { PullArtifact } from './pool-artifact-pull.mjs'
import { DEFAULT_SSH_TIMEOUT_MS } from './pool-node-probe.mts'
import { resolveProfile } from './pool-node-select.mts'
import { DEFAULT_JOB_KIND } from './pool-profiles.mjs'
import { NODE_NAME_RE, PoolConfigError, validateRemoteRepoDir } from './pool-registry.mts'
import { shellQuote } from './shell-quote.mts'
import { DEFAULT_LEASE_TTL_SEC } from '../pool-daemon.mjs'

const SHELL_META_RE = /[\s|&;<>()$`\\"'\n*?[\]#~=%]/

export interface PoolExecCliOpts {
  job: string
  repoDir: string
  remoteRepoDir: string | undefined
  node: string
  caller: string
  ttlSec: number
  waitSec: number
  shipDirty: boolean
  useDaemon: boolean
  sshTimeoutMs: number
  help: boolean
  pullArtifacts: PullArtifact[]
  ossMirror: MirrorSpec | null
  command: string[]
}

export const USAGE = `Usage:
  node scripts/pool-exec.mjs --job <kind> [--repo <dir>] [--node auto|local|<host>]
      [--remote-repo <dir>] [--caller <name>] [--ttl-sec <n>] [--wait-sec <n>]
      [--no-dirty] [--no-daemon] [--ssh-timeout-ms <ms>] [--pull-artifact <remoteRel>:<localPath>]...
      [--oss-mirror <https-url>@<sha>] -- <command...>

Runs <command...> transparently on the highest-headroom compute pool node via a pool-leases.json lease
(pool-daemon, or direct ledger placement), shipping HEAD + optional dirty diff patch over git bundle + scp.
--pull-artifact (repeatable): worktree-relative file copied back after the command (SQLite WAL checkpointed,
  SHA-256 verified, then the remote temp dir is removed); a failed pull turns a green command into exit 1.
--oss-mirror: hydrate $HOME/.cache/kovo/oss-mirrors/<slug>/<sha> on the placed node (read-only, shared) and
  export it to the command as ${MIRROR_ENV}.
`

/** Re-throw artifact / mirror spec errors as usage errors (exit 2). */
function specOrUsage<T>(parse: () => T): T {
  try {
    return parse()
  } catch (err) {
    if (err instanceof PoolConfigError) throw err
    throw new PoolConfigError((err as Error)?.message ?? String(err))
  }
}

export function parseCliArgs(argv: readonly string[]): PoolExecCliOpts {
  const opts: PoolExecCliOpts = {
    job: DEFAULT_JOB_KIND,
    repoDir: process.cwd(),
    remoteRepoDir: undefined,
    node: 'auto',
    caller: process.env.KOVO_POOL_CALLER || 'pool-exec',
    ttlSec: DEFAULT_LEASE_TTL_SEC,
    waitSec: 0,
    shipDirty: true,
    useDaemon: true,
    sshTimeoutMs: DEFAULT_SSH_TIMEOUT_MS,
    help: false,
    pullArtifacts: [],
    ossMirror: null,
    command: [],
  }
  let dashDash = -1
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--') {
      dashDash = i
      break
    }
  }
  const flagArgs = dashDash === -1 ? argv : argv.slice(0, dashDash)
  const cmdArgs = dashDash === -1 ? [] : argv.slice(dashDash + 1)

  for (let i = 0; i < flagArgs.length; i++) {
    const a = flagArgs[i]
    const eq = a.startsWith('--') ? a.indexOf('=') : -1
    const [flag, inline] = eq > 0 ? [a.slice(0, eq), a.slice(eq + 1)] : [a, undefined]
    const take = () => {
      if (inline !== undefined) return inline
      if (i + 1 >= flagArgs.length) throw new PoolConfigError(`${flag} requires a value`)
      return flagArgs[++i]
    }
    if (flag === '-h' || flag === '--help') opts.help = true
    else if (flag === '--job') opts.job = take()
    else if (flag === '--repo') opts.repoDir = resolve(take())
    else if (flag === '--remote-repo') opts.remoteRepoDir = validateRemoteRepoDir(take())
    else if (flag === '--node') opts.node = take()
    else if (flag === '--caller') opts.caller = take()
    else if (flag === '--no-dirty') opts.shipDirty = false
    else if (flag === '--no-daemon') opts.useDaemon = false
    else if (flag === '--pull-artifact')
      opts.pullArtifacts.push(specOrUsage(() => parsePullArtifact(take())))
    else if (flag === '--oss-mirror') opts.ossMirror = specOrUsage(() => parseMirrorSpec(take()))
    else if (flag === '--ttl-sec') {
      const n = Number(take())
      if (!Number.isFinite(n) || n < 1 || n > 3600)
        throw new PoolConfigError('--ttl-sec must be 1..3600')
      opts.ttlSec = Math.round(n)
    } else if (flag === '--wait-sec') {
      const n = Number(take())
      if (!Number.isFinite(n) || n < 0 || n > 3600)
        throw new PoolConfigError('--wait-sec must be 0..3600')
      opts.waitSec = n
    } else if (flag === '--ssh-timeout-ms') {
      const n = Number(take())
      if (!Number.isInteger(n) || n < 100 || n > 999999)
        throw new PoolConfigError('--ssh-timeout-ms must be 100..999999')
      opts.sshTimeoutMs = n
    } else {
      throw new PoolConfigError(`unknown option ${flag}`)
    }
  }

  if (opts.help) return opts
  resolveProfile(opts.job)
  if (opts.node !== 'auto' && opts.node !== 'local' && !NODE_NAME_RE.test(opts.node)) {
    throw new PoolConfigError(`invalid --node ${JSON.stringify(opts.node)}`)
  }
  opts.command = cmdArgs
  if (opts.command.length === 0) {
    throw new PoolConfigError('missing command after "--"')
  }
  return opts
}

/** One argv word that is a whole shell command line (it carries shell syntax), so it runs under `bash -c`. */
export function isShellCommandLine(commandArgs: readonly string[]): boolean {
  return commandArgs.length === 1 && SHELL_META_RE.test(commandArgs[0])
}

/** Build the shell command string from command argv (single shell string or argv array). */
export function formatCommandForShell(commandArgs: readonly string[]): string {
  if (!Array.isArray(commandArgs) || commandArgs.length === 0) {
    throw new PoolConfigError('command must be non-empty')
  }
  if (isShellCommandLine(commandArgs)) {
    return commandArgs[0]
  }
  return commandArgs.map(shellQuote).join(' ')
}
