/**
 * gate-ssh-mux: one OpenSSH ControlMaster per remote gate run (pool-scheduler.mjs `runRemoteGate`), the
 * kovo-pool-sync.mjs `controlMasterRun` pattern. A remote gate makes ~6 ssh / scp connections to one node (preflight,
 * bundle, tsc seeds, shard list, the gate itself, buildinfo pull-back, temp-dir removal); with `ControlMaster=auto`
 * the first one (the preflight probe) authenticates once and every later ssh / scp rides its socket.
 *
 * The socket lives in a fresh 0700 directory under the OS temp dir (`$TMPDIR/kovo-ssh-XXXXXX/cm`): short enough for
 * the 108-byte `sun_path` limit, private to the run, and removed by `close()` after `ssh -O exit` stops the master.
 * A run never shares a master with another run, so a dead node only ever fails its own connections.
 */
import { existsSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

/** Idle seconds the master outlives its last client; `close()` stops it explicitly as soon as the run ends. */
const CONTROL_PERSIST_SEC = 60

type Run<O, R> = (cmd: string, args: string[], o: O) => R

export interface GateSshMux {
  /** `-o` options every ssh / scp invocation of the run carries (first argv words). */
  readonly opts: readonly string[]
  /** `run` with `opts` prepended to every `sshBin` / `scpBin` invocation; other commands pass through. */
  wrap<O, R>(run: Run<O, R>): Run<O, R>
  /**
   * Stop the master (`ssh -O exit`, only when its socket exists) and remove the socket directory. Resolves the
   * telemetry word: `closed` (a master ran), `unused` (no master was ever established). Idempotent.
   */
  close(
    host: string,
    run: Run<{ env: NodeJS.ProcessEnv }, Promise<unknown>>,
    env: NodeJS.ProcessEnv,
  ): Promise<string>
}

export function openGateSshMux(bins: { sshBin: string; scpBin: string }): GateSshMux {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-ssh-'))
  const socket = join(dir, 'cm')
  const opts = Object.freeze(
    [
      'ControlMaster=auto',
      `ControlPath=${socket}`,
      `ControlPersist=${CONTROL_PERSIST_SEC}s`,
    ].flatMap(o => ['-o', o]),
  )
  let closed = false
  return {
    opts,
    wrap: run => (cmd, args, o) =>
      run(cmd, cmd === bins.sshBin || cmd === bins.scpBin ? [...opts, ...args] : args, o),
    async close(host, run, env) {
      if (closed) return 'unused'
      closed = true
      try {
        if (!existsSync(socket)) return 'unused'
        await run(bins.sshBin, ['-o', `ControlPath=${socket}`, '-O', 'exit', '--', host], { env })
        return 'closed'
      } finally {
        rmSync(dir, { recursive: true, force: true })
      }
    },
  }
}
