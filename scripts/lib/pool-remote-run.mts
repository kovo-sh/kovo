/**
 * Shared remote-run primitives for the pool's ssh transports: `pool-scheduler.mjs` (remote-gate / remote-exec),
 * `pool-exec.mjs`, and the remote Opus reviewer (worktree lifecycle only). ONE copy of:
 *   - the child-process helpers (`execFilePromise`, `spawnStreamingPromise` with signal-accurate exit codes);
 *   - the remote 0700 temp-dir removal the local caller owns until its remote script (and trap) launches;
 *   - the remote-script fragments every job / gate / exec script repeats (the flock-serialised worktree lifecycle,
 *     node_modules links, and the process-group runner that records CMD_PID for the SIGTERM rescue);
 *   - the ssh wiring of the SIGTERM rescue (`kovo-dispatch-timeout-rescue.mjs` createRemoteRescue): the first
 *     SIGTERM / SIGINT forwards SIGTERM to the remote process group over a second ssh, so cancelling a caller
 *     kills the remote `bash -c` (and its trap removes the worktree + temp dir) instead of orphaning it.
 * The rescue module is legacy `.mjs`; its members arrive as an injected `RemoteRescueKit` (pool-scheduler's
 * `REMOTE_RESCUE_KIT`), so this module stays free of untyped imports.
 */
import { execFile, spawn } from 'node:child_process'
import type { ChildProcess } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { constants as osConstants } from 'node:os'
import { StringDecoder } from 'node:string_decoder'
import { MAC_PROCS_JS } from './host-counters.mts'
import {
  CHECKOUT_COMPILE_CACHE_DIR,
  checkoutCompileCacheShellLines,
} from './node-compile-cache.mts'
import { GATE_JOB_KINDS } from './pool-headroom-limits.mts'
import { shellQuote } from './shell-quote.mts'

export { shellQuote } from './shell-quote.mts'

/** Extra wall time past the ssh connect timeout before a cleanup / signal ssh is killed. */
export const SSH_KILL_GRACE_MS = 2000
/** Output ceiling of a captured helper command (git / scp / ssh probes); the dirty patch passes its own. */
export const EXEC_MAX_BUFFER_BYTES = 32 * 1024 * 1024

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

/**
 * `execFilePromise` that settles when the child EXITS, not when its pipes close. A muxed ssh / scp that starts a fresh
 * ControlPersist master hands that long-lived master its stdio: `execFile` would wait until the master idles out.
 * After `exit`, whatever the child wrote is already in the pipes: reading continues while each loop turn still
 * delivers bytes, then the pipes (and any descendant still holding them) are dropped. Same result shape as
 * `execFilePromise`, so the muxed command's own exit code and stderr text are kept.
 */
export function execFileExitSettled(
  cmd: string,
  args: readonly string[],
  { cwd, env, timeoutMs, maxBuffer = EXEC_MAX_BUFFER_BYTES }: ExecOpts = {},
): Promise<ExecResult> {
  return new Promise(res => {
    let child: ChildProcess
    try {
      child = spawn(cmd, args, { cwd, env, stdio: ['ignore', 'pipe', 'pipe'] })
    } catch (err) {
      res({
        code: null,
        stdout: '',
        stderr: '',
        error: String((err as NodeJS.ErrnoException)?.code ?? err),
      })
      return
    }
    let stdout = ''
    let stderr = ''
    let fault: string | null = null
    let exit: { code: number | null; sig: NodeJS.Signals | null } | null = null
    let settled = false
    let reads = 0
    const timer = timeoutMs
      ? setTimeout(() => {
          fault ??= 'timeout'
          child.kill('SIGTERM')
        }, timeoutMs)
      : null
    const settle = (spawnError?: string) => {
      if (settled) return
      settled = true
      if (timer) clearTimeout(timer)
      child.stdout?.destroy()
      child.stderr?.destroy()
      if (spawnError) return res({ code: null, stdout, stderr, error: spawnError })
      const code = exit?.code ?? null
      if (!fault && code === 0) return res({ code: 0, stdout, stderr })
      res({ code, stdout, stderr, error: fault ?? String(code ?? exit?.sig ?? 'exit') })
    }
    const take = (which: 'out' | 'err') => (chunk: Buffer) => {
      reads++
      if (which === 'out') stdout += chunk.toString('utf8')
      else stderr += chunk.toString('utf8')
      if (stdout.length + stderr.length > maxBuffer && !fault) {
        fault = 'ERR_CHILD_PROCESS_STDIO_MAXBUFFER'
        child.kill('SIGTERM')
      }
    }
    child.stdout?.on('data', take('out'))
    child.stderr?.on('data', take('err'))
    child.on('error', err => settle(String((err as NodeJS.ErrnoException)?.code ?? err.message)))
    const drain = (seen: number) => setImmediate(() => (reads === seen ? settle() : drain(reads)))
    child.on('exit', (code, sig) => {
      exit = { code, sig }
      drain(-1)
    })
    child.on('close', () => settle())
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
  /** Written to the child's stdin, then closed (no exec argument limit); absent = stdin is /dev/null. */
  readonly input?: string
}
export interface StreamResult {
  readonly code: number | null
  readonly error?: string
  /** The `input` write failed (e.g. EPIPE: the child exited before reading it all). */
  readonly stdinError?: string
}

/** Shell-convention exit for a signalled child: 128 + the signal's number (SIGSEGV 139, SIGTERM 143, ...). */
export function signalExitCode(sig: NodeJS.Signals | null): number {
  return 128 + ((sig && osConstants.signals[sig]) || osConstants.signals.SIGTERM)
}

export function spawnStreamingPromise(
  cmd: string,
  args: readonly string[],
  { cwd, env, stdout, stderr, onStderrLine, detached = false, onSpawn, input }: StreamOpts = {},
): Promise<StreamResult> {
  return new Promise(res => {
    let child: ChildProcess
    try {
      const stdin = input === undefined ? 'ignore' : 'pipe'
      child = spawn(cmd, args, { cwd, env, detached, stdio: [stdin, 'pipe', 'pipe'] })
      onSpawn?.(child)
    } catch (err) {
      res({ code: null, error: (err as NodeJS.ErrnoException)?.code ?? 'spawn_failed' })
      return
    }
    let stdinError: string | undefined
    if (input !== undefined) {
      child.stdin?.on(
        'error',
        (err: NodeJS.ErrnoException) => (stdinError = err.code ?? err.message),
      )
      child.stdin?.end(input)
    }
    let errBuf = ''
    // One sink for both streams (`remote-exec --json` puts the job's stdout on stderr): the stderr lines below are
    // written whole, so stdout must be too, or a stderr line lands inside a stdout line spanning pipe chunks.
    const shared = Boolean(onStderrLine) && stdout != null && stdout === stderr
    const outText = new StringDecoder('utf8') // a multi-byte char split across chunks stays whole
    let outBuf = ''
    child.stdout?.on('data', (chunk: Buffer) => {
      if (!shared) return void stdout?.write?.(chunk)
      const text = outText.write(chunk)
      const nl = text.lastIndexOf('\n')
      if (nl < 0) return void (outBuf += text)
      stdout?.write?.(outBuf + text.slice(0, nl + 1))
      outBuf = text.slice(nl + 1)
    })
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
      outBuf += outText.end()
      if (outBuf) stdout?.write?.(outBuf)
      if (onStderrLine && errBuf && !onStderrLine(errBuf)) stderr?.write?.(errBuf)
      const exitCode = typeof code === 'number' ? code : signalExitCode(sig)
      res({
        code: exitCode,
        ...(exitCode === 0 ? {} : { error: `exit_${exitCode}` }),
        ...(stdinError ? { stdinError } : {}),
      })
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
  // The bundle first: what a half-done removal leaves is no result (remote-job-result.mts).
  const rm = `rm -f ${shellQuote(`${remoteTmp}/out.bundle`)}; rm -rf ${shellQuote(remoteTmp)}`
  const args = [...sshConnectArgs(io.sshTimeoutMs), '--', io.host, rm]
  return io.execCmd(io.sshBin, args, {
    env: io.env,
    timeoutMs: io.sshTimeoutMs + SSH_KILL_GRACE_MS,
  })
}

// ---------------------------------------------------------------------------------------------
// Remote script fragments ($REMOTE_REPO, $REMOTE_TMP and $WT are set by the calling script)
// ---------------------------------------------------------------------------------------------

/** Name of the per-repo lock file in the git common dir that every pool worktree add / remove / prune holds. */
const REMOTE_WORKTREE_LOCK_FILE = 'kovo-worktree.lock'

/** Unlocked worktree teardown; only ever runs inside `remote_worktree remove` (see `remoteWorktreeLifecycle`). */
const WORKTREE_TEARDOWN_UNDER_LOCK = [
  'git -C "$REMOTE_REPO" worktree remove --force --force "$WT" >/dev/null 2>&1 || true',
  'git -C "$REMOTE_REPO" worktree prune >/dev/null 2>&1 || true',
]

// Linux exposes the physical cwd even after a process has been reparented or its worktree has been unlinked.
// Open each matching proc directory before rechecking the cwd. Its descriptor still names the original
// process if the numeric pid is reused, so we can check that identity again before sending a signal.
const REAP_CWDS_LINUX = String.raw`
function read(fn) {
  try { return fn(); } catch (err) {
    if (!['ENOENT', 'ESRCH', 'EACCES', 'EPERM'].includes(err.code)) throw err;
  }
}
function inside(proc) {
  const cwd = read(() => fs.readlinkSync(proc + '/cwd'));
  if (!cwd) return false;
  if (cwd === root || cwd.startsWith(root + '/')) return true;
  // A real sibling named "wt (deleted)" is outside the worktree.
  return cwd === root + ' (deleted)' && read(() => fs.statSync(proc + '/cwd').nlink) === 0;
}
function send(pid, proc, signal) {
  if (!read(() => fs.statSync(proc + '/stat'))) return false;
  try { return process.kill(pid, signal); } catch (err) {
    if (err.code !== 'ESRCH') throw err;
    return false;
  }
}
function running(fd) {
  const stat = read(() => fs.readFileSync('/proc/self/fd/' + fd + '/stat', 'utf8'));
  // D is a kernel sleep. A pending stop/kill will take effect before userspace resumes.
  return stat && !'TtZXD'.includes(stat[stat.lastIndexOf(') ') + 2]);
}
try {
  let found;
  do {
    found = false;
    for (const entry of fs.readdirSync('/proc')) {
      if (!/^\d+$/.test(entry)) continue;
      const pid = Number(entry);
      const proc = '/proc/' + entry;
      if (pid === process.pid || stopped.has(pid) || !inside(proc)) continue;
      const fd = read(() => fs.openSync(proc, 'r'));
      if (fd === undefined) continue;
      const pinned = '/proc/self/fd/' + fd;
      try {
        if (fs.fstatSync(fd).uid !== process.getuid() || !inside(pinned) || !send(pid, pinned, 'SIGSTOP')) continue;
        stopped.set(pid, fd);
        found = true;
      } finally {
        if (!stopped.has(pid)) fs.closeSync(fd);
      }
    }
    if (!found && [...stopped.values()].some(running)) {
      Atomics.wait(wait, 0, 0, 5);
      found = true;
    }
  } while (found);
} finally {
  let killed = 0;
  for (const [pid, fd] of stopped) {
    try {
      if (send(pid, '/proc/self/fd/' + fd, 'SIGKILL')) killed++;
    } catch (err) {
      console.error('worktree cleanup: cannot kill pid ' + pid + ': ' + err.message);
      process.exitCode = 1;
    } finally {
      fs.closeSync(fd);
    }
  }
  if (killed) console.error('worktree cleanup: SIGKILLed ' + killed + ' process(es) in ' + wt);
}
`

// macOS has neither /proc nor a descriptor that pins a process, so a process is its pid plus its start time, and a pass
// that reads both again comes right before the kill. A group whose every member works in the worktree is stopped as
// one, so a fork in it cannot get away; anything else (a member in a sibling worktree, this script's own group) is taken
// process by process, only where the folder is inside. If a pass cannot be read, all go on running and the clean-up fails.
const REAP_CWDS_DARWIN = String.raw`
${MAC_PROCS_JS}
const groups = new Set();
const inside = (cwd) => cwd !== undefined && (cwd === root || cwd.startsWith(root + '/'));
function send(target, signal) {
  try { return process.kill(target, signal); } catch (err) {
    if (err.code !== 'ESRCH') throw err;
    return false;
  }
}
try {
  for (;;) {
    const cwds = macCwds();
    const procs = macProcs();
    for (const [pid, start] of stopped) {
      if (procs.get(pid)?.start === start && inside(cwds.get(pid))) continue;
      stopped.delete(pid);
      send(pid, 'SIGCONT');
    }
    // A group stop also reaches a member that left the worktree since the pass before: it runs on.
    for (const [pid, p] of procs) if (groups.has(p.pgid) && !inside(cwds.get(pid))) send(pid, 'SIGCONT');
    const fresh = [...cwds].filter(([pid, cwd]) => pid !== process.pid && inside(cwd) && procs.has(pid) && !stopped.has(pid));
    const own = procs.get(process.pid).pgid;
    const whole = (pgid) => pgid > 1 && pgid !== own &&
      [...procs].every(([pid, p]) => p.pgid !== pgid || p.stat.startsWith('Z') || inside(cwds.get(pid)));
    const targets = new Set();
    for (const [pid] of fresh) {
      const { pgid, start } = procs.get(pid);
      if (whole(pgid)) groups.add(pgid);
      targets.add(groups.has(pgid) ? -pgid : pid);
      stopped.set(pid, start);
    }
    for (const target of targets) send(target, 'SIGSTOP');
    // U is a kernel sleep: a pending stop takes effect before the process runs again.
    if (!fresh.length && [...stopped.keys()].every((pid) => /^[TU]/.test(procs.get(pid).stat))) break;
    if (!fresh.length) Atomics.wait(wait, 0, 0, 5);
  }
} catch (err) {
  for (const target of [...stopped.keys(), ...[...groups].map((pgid) => -pgid)]) send(target, 'SIGCONT');
  throw err;
}
let killed = 0;
for (const pid of stopped.keys()) if (send(pid, 'SIGKILL')) killed++;
if (killed) console.error('worktree cleanup: SIGKILLed ' + killed + ' process(es) in ' + wt);
`

/** Kill every process of this user that works in the worktree `argv[1]`, and nothing else. */
const REAP_WORKTREE_CWDS = String.raw`
const fs = require('node:fs');
const path = require('node:path');
const wt = process.argv[1];
const root = path.join(fs.realpathSync(path.dirname(wt)), path.basename(wt));
const stopped = new Map();
const wait = new Int32Array(new SharedArrayBuffer(4));
if (process.platform === 'linux') {${REAP_CWDS_LINUX}
} else if (process.platform === 'darwin') {${REAP_CWDS_DARWIN}
} else throw new Error('worktree cleanup: unsupported_system_' + process.platform);
`

/**
 * THE remote worktree lifecycle: defines `remote_worktree add <git worktree add args...>` and
 * `remote_worktree remove <dir>`, both serialised by flock on `<git common dir>/kovo-worktree.lock` (the common dir,
 * so a linked checkout of the same repo shares the lock). `add` first deletes admin dirs whose `commondir` is missing
 * or empty: git writes `locked` + `gitdir` before `commondir`, so such a dir is either an add that is still
 * initializing or one a SIGKILL interrupted, and `git worktree prune` keeps it forever because of the `locked`
 * marker. Under the lock it can only be the interrupted kind, which is why EVERY process that adds, removes, or
 * prunes worktrees of a pool node repo (pool-scheduler remote-gate / remote-exec, pool-exec, the remote Opus
 * reviewer) must go through this function and never call `git worktree` on that repo directly.
 * The files are written (`add`, into the caller's `$WT`) and deleted (`remove`) outside the lock: on 2027-01-02 a checkout
 * took 15 to 22 s under it and a removal 10 s, so a few jobs that started together waited past 60s and never ran.
 * A lock wait over 60s returns `timeoutExit`; other failures return the git exit code.
 */
export function remoteWorktreeLifecycle(timeoutExit: number): string {
  const body = `
    REMOTE_REPO=$1
    common_dir=$2
    shift 2
    case "$1" in
      add)
        for admin in "$common_dir"/worktrees/*; do
          if [ -d "$admin" ] && [ ! -s "$admin/commondir" ]; then rm -rf -- "$admin"; fi
        done
        git -C "$REMOTE_REPO" worktree prune
        shift
        git -C "$REMOTE_REPO" worktree add --no-checkout "$@"
        ;;
      remove)
        WT=$2
${WORKTREE_TEARDOWN_UNDER_LOCK.map(line => `        ${line}`).join('\n')}
        [ ! -e "$WT" ] && [ ! -L "$WT" ]
        ;;
      *) echo "remote_worktree: unknown verb $1" >&2; exit 2 ;;
    esac
  `
  return `remote_worktree() {
  common_dir=$(git -C "$REMOTE_REPO" rev-parse --path-format=absolute --git-common-dir) || return ${timeoutExit}
  if [ "$1" = remove ]; then rm -rf -- "$2" || true; fi
  flock -w 60 -E ${timeoutExit} -o "$common_dir/${REMOTE_WORKTREE_LOCK_FILE}" sh -eu -c ${shellQuote(body)} \
    pool-worktree "$REMOTE_REPO" "$common_dir" "$@" || {
    lock_rc=$?
    if [ "$lock_rc" -eq ${timeoutExit} ]; then echo "worktree lock timed out: $common_dir/${REMOTE_WORKTREE_LOCK_FILE}" >&2; fi
    return "$lock_rc"
  }
  if [ "$1" = add ]; then git -C "$WT" reset --hard --quiet; fi
}
remote_worktree_dispose() {
  if [ ! -d "\${1%/*}" ]; then return 0; fi
  NODE_OPTIONS= NODE_DISABLE_COMPILE_CACHE=1 node -e ${shellQuote(REAP_WORKTREE_CWDS)} -- "$1" || return
  if [ "$2" != 1 ] && { [ "$3" = 1 ] || [ -e "$1" ] || [ -L "$1" ]; }; then remote_worktree remove "$1"; fi
}`
}

export const REMOTE_WORKTREE_CLEANUP_FAILED = 'worktree cleanup failed: '

/**
 * Cleanup-trap fragment (after `rc=$?`): remove $WT through the locked lifecycle; a failed removal is reported, sets
 * KEEP_TMP=1 (pool-scheduler keeps the temp dir for inspection), and turns a green run into `faultExit`.
 */
export function remoteWorktreeCleanupLines(faultExit: number): string[] {
  return [
    '  if ! cd / || ! remote_worktree_dispose "$WT" "$KEEP_OUT" 0; then',
    `    printf '\\n%s%s (staging: %s)\\n' ${shellQuote(REMOTE_WORKTREE_CLEANUP_FAILED)} "$WT" "$REMOTE_TMP" >&2`,
    '    KEEP_TMP=1',
    `    if [ "$rc" -eq 0 ]; then rc=${faultExit}; fi`,
    '  else wt_reaped=1; fi',
  ]
}

/**
 * What a slot's compile cache may keep between two gates: twice what one checkout fills. Measured 2027-01-01 in 15 slots: up
 * to 26,000 entries of the checkout's own modules, 195 MB and a part block each. The trim takes what was written first (the
 * disks record no reads), which is what the next gate reads, so at 200 MB nearly every gate started cold.
 */
const GATE_SLOT_CACHE_MB = 400

/**
 * Run in the EXIT trap after disposing of the worktree, with the slot lease still held on fd 9. A slot that keeps its
 * checkout keeps its compile cache, trimmed here once no process is left in the checkout; a disposed slot takes it along.
 */
export function remoteGateSlotReleaseLines(): string[] {
  // Read here, not on import: a tool that copies only the imported modules (run-babysitter.mjs alone) has no .sh file.
  const prune = readFileSync(new URL('./node-compile-cache-prune.sh', import.meta.url), 'utf8')
  return [
    '  if [ -n "$SLOT_DIR" ]; then',
    `    slot_cache="$SLOT_DIR/${CHECKOUT_COMPILE_CACHE_DIR}"`,
    '    if [ ! -e "$SLOT_DIR/wt" ] && [ ! -L "$SLOT_DIR/wt" ]; then',
    '      rm -rf -- "$slot_cache" || true',
    '      rmdir -- "$SLOT_DIR" 2>/dev/null || true',
    '    elif [ "$wt_reaped" = 1 ] && [ -d "$slot_cache" ]; then',
    `      bash -c ${shellQuote(`${prune}kovo_prune_compile_cache "$1" "$2"`)} kovo-cache-trim ` +
      `"$slot_cache" ${GATE_SLOT_CACHE_MB * 1024} >&2 || echo "node-compile-cache: could not trim $slot_cache" >&2`,
    '    fi',
    '  fi',
  ]
}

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
 * Who limits the memory of a remote command. `worker-scope`: this script starts it in a scope with the limit of a
 * coding job (worker-memcap.mjs `hand-scope-argv`). `own-slice`: a gate, which places itself in `kovo-gates.slice`.
 */
export type CommandMemory = 'worker-scope' | 'own-slice'

/**
 * A gate is told by its job kind, never by the text of its command. `bash scripts/worker-gate.sh` under another kind
 * needs no exception: its own `systemd-run --scope` moves the gate out of this scope into `kovo-gates.slice`.
 */
export function commandMemory(jobKind: string | null | undefined): CommandMemory {
  return jobKind && GATE_JOB_KINDS.includes(jobKind) ? 'own-slice' : 'worker-scope'
}

const MEM_CLI = 'scripts/lib/worker-memcap.mjs'

/**
 * Sets `mem_argv` (one word per line) to what goes in front of the command, or leaves it empty and says why on stderr.
 * The job's checkout can be older than the CLI mode or another repo; the node's own guardian checkout is asked next.
 */
const MEMORY_SCOPE_LINES: readonly string[] = [
  `mem_argv=; mem_unit=; mem_why='no ${MEM_CLI} with hand-scope-argv on this node'`,
  'for mem_dir in "$WT" "${KOVO_POOL_GUARDIAN_ROOT:-$REMOTE_REPO}"; do',
  `  grep -qs hand-scope-argv "$mem_dir/${MEM_CLI}" || continue`,
  `  if mem_out=$(cd "$mem_dir" && node ${MEM_CLI} hand-scope-argv </dev/null) && [ -n "$mem_out" ]; then`,
  '    mem_argv=$mem_out',
  `    mem_unit=$(printf '%s\\n' "$mem_argv" | sed -n 's/^--unit=//p')`,
  '  else mem_why=${mem_out:-worker-memcap failed}; fi',
  '  break',
  'done',
  'if [ -z "$mem_argv" ]; then echo "remote command: running without a memory limit ($mem_why)" >&2; fi',
]

/** After the command: one stderr line when the limit ended it. `cmd_rc` stays the command's own. */
const MEMORY_SCOPE_EXIT_LINES: readonly string[] = [
  'if [ -n "$mem_unit" ] && [ "$cmd_rc" -ne 0 ]; then',
  `  (cd "$mem_dir" && node ${MEM_CLI} hand-scope-exit "$mem_unit" "$cmd_rc" </dev/null >&2)`,
  'fi',
]

/**
 * Run `cmd` in $WT as its own session / process group (BH7-08), record the group leader with `cmdPidLine` (the
 * rescue kit's CMD_PID file line) for the SIGTERM rescue, and turn INT / TERM / HUP into a whole-group kill
 * (TERM, 3s, KILL) that exits 128+signal through the EXIT trap. Leaves `cmd_rc` set and `set +e` active.
 * Every remote command gets the compile cache folder of its checkout (see node-compile-cache.mts).
 * `setsid`, `env` and `systemd-run --scope` each exec the next one, so CMD_PID stays the pid and group of the command.
 */
export function remoteProcessGroupRunLines(
  cmd: string,
  cmdPidLine: string,
  memory: CommandMemory,
): string[] {
  const scoped = memory === 'worker-scope'
  // Unquoted on purpose: one word per line of $mem_argv, and no word at all when it is empty.
  const enter = scoped ? `cd "$WT" && set -f && IFS='\n' && exec` : 'cd "$WT" && exec'
  const prefix = scoped ? '$mem_argv ' : ''
  return [
    ...checkoutCompileCacheShellLines(),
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
    ...(scoped ? MEMORY_SCOPE_LINES : []),
    'if command -v setsid >/dev/null 2>&1; then',
    // The parent owns any checkout lease. A surviving detached descendant must never retain its fd.
    `  (${enter} setsid ${prefix}bash -c ${shellQuote(cmd)} 9>&-) &`,
    'else',
    `  (${enter} ${prefix}bash -c ${shellQuote(cmd)} 9>&-) &`,
    'fi',
    'CMD_PID=$!',
    cmdPidLine,
    'wait "$CMD_PID"',
    'cmd_rc=$?',
    'CMD_PID=""',
    ...(scoped ? MEMORY_SCOPE_EXIT_LINES : []),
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
