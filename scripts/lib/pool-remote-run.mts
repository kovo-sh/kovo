/**
 * Shared remote-run primitives for the pool's ssh transports: `pool-scheduler.mjs` (remote-gate / remote-exec)
 * and `pool-exec.mjs`. ONE copy of:
 *   - the child-process helpers (`execFilePromise`, `spawnStreamingPromise` with signal-accurate exit codes);
 *   - the remote 0700 temp-dir removal the local caller owns until its remote script (and trap) launches;
 *   - the remote-script fragments every job / gate / exec script repeats (worktree teardown, node_modules links,
 *     and the process-group runner that records CMD_PID for the SIGTERM rescue);
 *   - the ssh wiring of the SIGTERM rescue (`kovo-dispatch-timeout-rescue.mjs` createRemoteRescue): the first
 *     SIGTERM / SIGINT forwards SIGTERM to the remote process group over a second ssh, so cancelling a caller
 *     kills the remote `bash -c` (and its trap removes the worktree + temp dir) instead of orphaning it.
 * The rescue module is legacy `.mjs`; its members arrive as an injected `RemoteRescueKit` (pool-scheduler's
 * `REMOTE_RESCUE_KIT`), so this module stays free of untyped imports.
 */
import { execFile, spawn } from 'node:child_process'
import type { ChildProcess } from 'node:child_process'
import { constants as osConstants } from 'node:os'

/** Extra wall time past the ssh connect timeout before a cleanup / signal ssh is killed. */
export const SSH_KILL_GRACE_MS = 2000
/** Output ceiling of a captured helper command (git / scp / ssh probes); the dirty patch passes its own. */
const EXEC_MAX_BUFFER_BYTES = 32 * 1024 * 1024

export function shellQuote(value: unknown): string {
  return `'${String(value).replace(/'/g, "'\\''")}'`
}

/** `-o ConnectTimeout=<s> -o BatchMode=yes` for every non-interactive pool ssh / scp. */
export function sshConnectArgs(sshTimeoutMs: number): string[] {
  const connectSec = String(Math.max(1, Math.ceil(sshTimeoutMs / 1000)))
  return ['-o', `ConnectTimeout=${connectSec}`, '-o', 'BatchMode=yes']
}

export interface ExecResult {
  readonly code: number | null
  readonly stdout: string
  readonly stderr: string
  readonly error?: string
}
export interface ExecOpts {
  readonly cwd?: string
  readonly env?: NodeJS.ProcessEnv
  readonly timeoutMs?: number
  readonly maxBuffer?: number
}
export type ExecCmd = (cmd: string, args: readonly string[], opts?: ExecOpts) => Promise<ExecResult>

export function execFilePromise(
  cmd: string,
  args: readonly string[],
  { cwd, env, timeoutMs, maxBuffer = EXEC_MAX_BUFFER_BYTES }: ExecOpts = {},
): Promise<ExecResult> {
  return new Promise(res => {
    const o = { cwd, env, encoding: 'utf8' as const, timeout: timeoutMs, maxBuffer }
    execFile(cmd, args, o, (err, stdout, stderr) => {
      if (!err) return res({ code: 0, stdout: stdout ?? '', stderr: stderr ?? '' })
      const code = typeof err.code === 'number' ? err.code : null
      const error = err.killed ? 'timeout' : String(err.code ?? err.message)
      res({ code, stdout: stdout ?? '', stderr: stderr ?? '', error })
    })
  })
}

interface Sink {
  write?(chunk: string | Uint8Array): unknown
}
export interface StreamOpts {
  readonly cwd?: string
  readonly env?: NodeJS.ProcessEnv
  readonly stdout?: Sink | null
  readonly stderr?: Sink | null
  /** Called per stderr line; `true` swallows it (markers), `false` passes it through. */
  readonly onStderrLine?: (line: string) => boolean
  readonly detached?: boolean
  readonly onSpawn?: (child: ChildProcess) => void
}
export interface StreamResult {
  readonly code: number | null
  readonly error?: string
}

/** Shell-convention exit for a signalled child: 128 + the signal's number (SIGSEGV 139, SIGTERM 143, ...). */
export function signalExitCode(sig: NodeJS.Signals | null): number {
  return 128 + ((sig && osConstants.signals[sig]) || osConstants.signals.SIGTERM)
}

export function spawnStreamingPromise(
  cmd: string,
  args: readonly string[],
  { cwd, env, stdout, stderr, onStderrLine, detached = false, onSpawn }: StreamOpts = {},
): Promise<StreamResult> {
  return new Promise(res => {
    let child: ChildProcess
    try {
      child = spawn(cmd, args, { cwd, env, detached, stdio: ['ignore', 'pipe', 'pipe'] })
      onSpawn?.(child)
    } catch (err) {
      res({ code: null, error: (err as NodeJS.ErrnoException)?.code ?? 'spawn_failed' })
      return
    }
    let errBuf = ''
    child.stdout?.on('data', (chunk: Buffer) => stdout?.write?.(chunk))
    child.stderr?.on('data', (chunk: Buffer) => {
      if (!onStderrLine) return void stderr?.write?.(chunk)
      errBuf += chunk.toString('utf8')
      let nl
      while ((nl = errBuf.indexOf('\n')) !== -1) {
        const line = errBuf.slice(0, nl)
        errBuf = errBuf.slice(nl + 1)
        if (!onStderrLine(line)) stderr?.write?.(`${line}\n`)
      }
    })
    child.on('error', err =>
      res({ code: null, error: (err as NodeJS.ErrnoException)?.code ?? 'spawn_failed' }),
    )
    child.on('close', (code, sig) => {
      if (onStderrLine && errBuf && !onStderrLine(errBuf)) stderr?.write?.(errBuf)
      const exitCode = typeof code === 'number' ? code : signalExitCode(sig)
      res({ code: exitCode, ...(exitCode === 0 ? {} : { error: `exit_${exitCode}` }) })
    })
  })
}

export interface RemoteSshIo {
  readonly host: string
  readonly sshTimeoutMs: number
  readonly sshBin: string
  readonly execCmd: ExecCmd
  readonly env: NodeJS.ProcessEnv
}

/**
 * Best-effort removal of a run's remote 0700 temp dir. The local caller owns the dir from preflight until the remote
 * script launches (its trap owns it from then on), so bundle / patch / seed / pre-stream failures never leak it.
 */
export function removeRemoteTmp({
  remoteTmp,
  ...io
}: RemoteSshIo & { readonly remoteTmp: string }) {
  const args = [
    ...sshConnectArgs(io.sshTimeoutMs),
    '--',
    io.host,
    `rm -rf ${shellQuote(remoteTmp)}`,
  ]
  return io.execCmd(io.sshBin, args, {
    env: io.env,
    timeoutMs: io.sshTimeoutMs + SSH_KILL_GRACE_MS,
  })
}

// ---------------------------------------------------------------------------------------------
// Remote script fragments ($REMOTE_REPO, $REMOTE_TMP and $WT are set by the calling script)
// ---------------------------------------------------------------------------------------------

/** First two lines of every cleanup trap: drop the isolated worktree (rm fallback) and prune its admin entry. */
export const REMOTE_WORKTREE_TEARDOWN_LINES: readonly string[] = Object.freeze([
  '  git -C "$REMOTE_REPO" worktree remove --force "$WT" >/dev/null 2>&1 || rm -rf "$WT" >/dev/null 2>&1 || true',
  '  git -C "$REMOTE_REPO" worktree prune >/dev/null 2>&1 || true',
])

/**
 * Link the shared checkout's node_modules into $WT. Self-heal first: a nested `<dep>/node_modules` symlink is always
 * poison (a past `ln -s` into an existing link dir created it; it loops/dangles and ELOOPs recursive walkers), and
 * `-sfnT` never descends into an existing destination.
 */
export const REMOTE_WORKTREE_DEPS_LINES: readonly string[] = Object.freeze([
  'for d in "$REMOTE_REPO/node_modules" "$REMOTE_REPO/worker/node_modules"; do' +
    ' if [ -L "$d/node_modules" ]; then rm -f "$d/node_modules"; fi; done',
  'if [ -e "$REMOTE_REPO/node_modules" ] && [ ! -e "$WT/node_modules" ] && [ ! -L "$WT/node_modules" ]; then' +
    ' ln -sfnT "$REMOTE_REPO/node_modules" "$WT/node_modules"; fi',
  'if [ -e "$REMOTE_REPO/worker/node_modules" ] && [ -d "$WT/worker" ] && [ ! -e "$WT/worker/node_modules" ]' +
    ' && [ ! -L "$WT/worker/node_modules" ]; then ln -sfnT "$REMOTE_REPO/worker/node_modules" "$WT/worker/node_modules"; fi',
])

/**
 * Run `cmd` in $WT as its own session / process group (BH7-08), record the group leader with `cmdPidLine` (the
 * rescue kit's CMD_PID file line) for the SIGTERM rescue, and turn INT / TERM / HUP into a whole-group kill
 * (TERM, 3s, KILL) that exits 128+signal through the EXIT trap. Leaves `cmd_rc` set and `set +e` active.
 */
export function remoteProcessGroupRunLines(cmd: string, cmdPidLine: string): string[] {
  return [
    'CMD_PID=""',
    'on_signal() {',
    '  sig_rc=$1',
    '  trap - INT TERM HUP',
    '  if [ -n "$CMD_PID" ]; then',
    // POSIX `kill -s SIG --`: dash (Debian/Ubuntu /bin/sh) rejects `--` after a `-SIG` operand (Illegal number).
    '    kill -s TERM -- "-$CMD_PID" 2>/dev/null || kill -s TERM -- "$CMD_PID" 2>/dev/null || true',
    '    i=0; while [ "$i" -lt 30 ] && kill -s 0 -- "-$CMD_PID" 2>/dev/null; do sleep 0.1; i=$((i + 1)); done',
    '    kill -s KILL -- "-$CMD_PID" 2>/dev/null || true',
    '  fi',
    '  exit "$sig_rc"',
    '}',
    "trap 'on_signal 130' INT",
    "trap 'on_signal 143' TERM",
    "trap 'on_signal 129' HUP",
    'set +e',
    'if command -v setsid >/dev/null 2>&1; then',
    `  (cd "$WT" && exec setsid bash -c ${shellQuote(cmd)}) &`,
    'else',
    `  (cd "$WT" && exec bash -c ${shellQuote(cmd)}) &`,
    'fi',
    'CMD_PID=$!',
    cmdPidLine,
    'wait "$CMD_PID"',
    'cmd_rc=$?',
    'CMD_PID=""',
  ]
}

// ---------------------------------------------------------------------------------------------
// SIGTERM rescue over ssh
// ---------------------------------------------------------------------------------------------

export interface RemoteRescue {
  readonly signal: string | null
  attach(child: ChildProcess, remoteTmp: string): void
  settle(): void
  listen(target: unknown): () => void
}
/** `kovo-dispatch-timeout-rescue.mjs`, injected by its `.mjs` importers (pool-scheduler `REMOTE_RESCUE_KIT`). */
export interface RemoteRescueKit {
  create(o: {
    signalRemote: (remoteTmp: string) => Promise<ExecResult>
    say: (line: string) => void
    graceMs?: number
  }): RemoteRescue
  signalScript(remoteTmp: string): string
  readonly signalPidWaitMs: number
  readonly cmdPidLine: string
  exitCode(code: number | null, signal: string | null, unreachableCode: number): number
}

/** The rescue for one remote stream: the first signal SIGTERMs the remote CMD_PID group over a second ssh. */
export function sshRemoteRescue(
  kit: RemoteRescueKit,
  io: RemoteSshIo & { readonly say: (line: string) => void; readonly graceMs?: number },
): RemoteRescue {
  const timeoutMs = io.sshTimeoutMs + SSH_KILL_GRACE_MS + kit.signalPidWaitMs
  const signalRemote = (tmp: string) => {
    const args = [...sshConnectArgs(io.sshTimeoutMs), '--', io.host, kit.signalScript(tmp)]
    return io.execCmd(io.sshBin, args, { env: io.env, timeoutMs })
  }
  return kit.create({ signalRemote, say: io.say, ...(io.graceMs ? { graceMs: io.graceMs } : {}) })
}
