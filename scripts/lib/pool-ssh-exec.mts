/**
 * One short ssh command on a pool node. Apart from `pool-node-probe.mts` (which re-exports it) so that a program that
 * only needs ssh, like `scripts/run-babysitter.mjs`, loads neither the lease ledger nor any package.
 */
import { spawn } from 'node:child_process'
import type { ChildProcessByStdio } from 'node:child_process'
import type { Readable } from 'node:stream'
import { sharedSshMux, sshMuxOpts } from './gate-ssh-mux.mts'
import { NODE_NAME_RE } from './pool-registry.mts'
import { SSH_KILL_GRACE_MS } from './pool-remote-run.mts'
import type { SshSession } from './tests-only-trust.mts'

export const DEFAULT_SSH_TIMEOUT_MS = 3000

interface SshExecOpts {
  readonly sshTimeoutMs?: number
  readonly sshBin?: string
  readonly sshOpts?: readonly string[]
  /** A tests-only node's closed session (tests-only-trust.mts); absent: this process's environment. */
  readonly session?: SshSession
}
export interface SshExecResult {
  readonly code: number | null
  readonly stdout: string
  readonly error?: string
}
/** The short-lived ssh port (`sshExec`; tests inject a fake). */
export type SshExec = (host: string, script: string, opts?: SshExecOpts) => Promise<SshExecResult>

const errCode = (err: unknown): string | undefined => (err as NodeJS.ErrnoException | null)?.code

/** Run ssh with a hard timeout over the shared per-host mux (gate-ssh-mux.mts). Resolves { code, stdout, error }. */
export function sshExec(
  host: string,
  script: string,
  opts: SshExecOpts = {},
): Promise<SshExecResult> {
  const { sshTimeoutMs = DEFAULT_SSH_TIMEOUT_MS, sshBin = process.env.KOVO_SSH_BIN || 'ssh' } = opts
  const sshOpts = opts.sshOpts ?? sshMuxOpts(sharedSshMux())
  return new Promise(r => {
    if (!NODE_NAME_RE.test(host)) {
      r({ code: null, stdout: '', error: 'invalid_host' })
      return
    }
    const connectSec = String(Math.max(1, Math.ceil(sshTimeoutMs / 1000)))
    let child: ChildProcessByStdio<null, Readable, null>
    try {
      const argv = [
        ...sshOpts,
        ...(opts.session?.opts ?? []),
        '-o',
        `ConnectTimeout=${connectSec}`,
        '-o',
        'BatchMode=yes',
        '--',
        host,
        script,
      ]
      child = spawn(sshBin, argv, {
        stdio: ['ignore', 'pipe', 'ignore'],
        ...(opts.session ? { env: opts.session.env } : {}),
      })
    } catch (err) {
      r({ code: null, stdout: '', error: errCode(err) ?? 'spawn_failed' })
      return
    }
    let stdout = ''
    let settled = false
    const done = (res: SshExecResult) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      r(res)
    }
    const timer = setTimeout(() => {
      child.kill('SIGKILL')
      done({ code: null, stdout, error: 'timeout' })
    }, sshTimeoutMs + SSH_KILL_GRACE_MS)
    timer.unref?.()
    child.stdout.on('data', c => {
      if (stdout.length < 4096) stdout += c
    })
    child.on('error', err => done({ code: null, stdout, error: errCode(err) ?? 'spawn_failed' }))
    child.on('close', code =>
      done({ code, stdout, error: code === 0 ? undefined : `exit_${code}` }),
    )
  })
}
