/**
 * gate-ssh-mux: ONE shared, persistent OpenSSH ControlMaster per remote host for every short pool ssh / scp — the
 * node probes (`sshExec` / `probePool`), remote gate and remote job control traffic (preflight, bundle / seed /
 * shard-list scp, pull-back, cleanup, rescue) and the sharded gate's batch deliveries (`deliverGateBatch`). The first
 * connection to a host authenticates once; every later one (from any process of this user) rides its socket until it
 * idles out `ControlPersist` seconds after its last client.
 *
 * The sockets live in `$HOME/.cache/kovo/ssh-mux/%r@%h:%p`: a 0700 directory owned by this user (created 0700, a
 * looser mode is tightened, a symlink or a foreign owner disables the mux — plain ssh, never a weaker socket).
 *
 * Long-lived streaming sessions (a remote gate / job's own run) deliberately stay OFF the shared master: sshd's
 * per-connection `MaxSessions` (default 10) would refuse the 11th concurrent session on one master, and a refused
 * mux session fails the ssh instead of opening a fresh connection. Short control traffic stays far below that bound.
 */
import { chmodSync, lstatSync, mkdirSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'

/** Idle seconds a shared master outlives its last client (then exits by itself; no run ever stops it). */
const CONTROL_PERSIST_SEC = 120

export type SshMux =
  | { readonly kind: 'shared'; readonly dir: string; readonly opts: readonly string[] }
  | { readonly kind: 'unavailable'; readonly dir: string; readonly reason: string }

type Run<O, R> = (cmd: string, args: string[], o: O) => R

/** The 0700 socket directory, or why it cannot be used safely. */
function ensurePrivateDir(dir: string): { ok: true } | { ok: false; reason: string } {
  try {
    mkdirSync(dir, { recursive: true, mode: 0o700 })
    const st = lstatSync(dir)
    if (!st.isDirectory()) return { ok: false, reason: 'not_a_directory' }
    const uid = process.getuid?.()
    if (uid !== undefined && st.uid !== uid)
      return { ok: false, reason: `foreign_owner_uid_${st.uid}` }
    if ((st.mode & 0o777) !== 0o700) chmodSync(dir, 0o700)
    return { ok: true }
  } catch (err) {
    return { ok: false, reason: String((err as Error)?.message ?? err).split('\n')[0]! }
  }
}

/** The shared per-host mux for this user (`env.HOME`); `unavailable` names why plain ssh is used instead. */
export function sharedSshMux(env: NodeJS.ProcessEnv = process.env): SshMux {
  const dir = join(env.HOME || homedir(), '.cache', 'kovo', 'ssh-mux')
  const ready = ensurePrivateDir(dir)
  if (!ready.ok) return { kind: 'unavailable', dir, reason: ready.reason }
  const opts = Object.freeze(
    [
      'ControlMaster=auto',
      `ControlPath=${join(dir, '%r@%h:%p')}`,
      `ControlPersist=${CONTROL_PERSIST_SEC}s`,
      // Read by whichever connection becomes the master: a dead peer drops it (and its socket) within ~45s, so no
      // later client queues behind a half-open TCP connection.
      'ServerAliveInterval=15',
      'ServerAliveCountMax=3',
    ].flatMap(o => ['-o', o]),
  )
  return { kind: 'shared', dir, opts }
}

/** The `-o` argv words every muxed ssh / scp carries first (none when the mux is unavailable). */
export function sshMuxOpts(mux: SshMux): readonly string[] {
  switch (mux.kind) {
    case 'shared':
      return mux.opts
    case 'unavailable':
      return []
  }
}

/** One stderr telemetry line naming the mux a run rides. */
export function sshMuxLine(mux: SshMux): string {
  switch (mux.kind) {
    case 'shared':
      return `ssh mux: shared dir=${mux.dir}`
    case 'unavailable':
      return `ssh mux: unavailable dir=${mux.dir} reason=${mux.reason} (plain ssh)`
  }
}

/** `run` with the mux opts prepended to every `sshBin` / `scpBin` invocation; other commands pass through. */
export function wrapSshMux<O, R>(
  mux: SshMux,
  bins: { readonly sshBin: string; readonly scpBin: string },
  run: Run<O, R>,
): Run<O, R> {
  const opts = sshMuxOpts(mux)
  if (opts.length === 0) return run
  return (cmd, args, o) =>
    run(cmd, cmd === bins.sshBin || cmd === bins.scpBin ? [...opts, ...args] : args, o)
}
