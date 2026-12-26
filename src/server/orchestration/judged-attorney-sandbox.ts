/**
 * The post-loop reviewers' containers (`judged-attorney-shell.ts`): one command, one lease on the pass's warm
 * `shared_plane` pool. A pooled container serves many leads, so a lease is given back only once it holds nothing of the
 * command that ran in it: every writable mount is empty and no process outlived the command. A container that cannot be
 * proven clean is released broken, and the pool replaces it.
 *
 * Files cross the container boundary gzipped, in base64 chunks of the registered inline reply size, on either way.
 */
import {
  DEFAULT_SHELL_TIMEOUT_MS,
  MAX_SHELL_INLINE_BYTES,
  MIN_SHELL_INLINE_BYTES,
} from '../core/budgets/run-safety-budgets-shell.ts'
import type { RuntimeSandboxExecOutcome } from '../core/ports/kovo-scan-runtime.ts'
import type { WorkerShellPool, WorkerShellSession } from '../engine/worker-shell-pool.ts'
import { sessionExecFaultOf } from '../runtime/sandbox/worker-backend-exec.ts'
import { workerSandboxStartupFailureOf } from '../runtime/sandbox/worker-sandbox-startup-error.ts'

/** One leased container, for the length of one command. */
export interface LeasedSandbox {
  readonly exec: (command: string, timeoutMs: number) => Promise<RuntimeSandboxExecOutcome>
  /** Write the gzipped `gz` out as `path` (a host-chosen path of plain characters). */
  readonly put: (path: string, gz: Buffer) => Promise<void>
  /** The bytes of `path`, gzipped. */
  readonly get: (path: string) => Promise<Buffer>
}

export interface AttorneySandbox {
  /** `use` over one lease; it runs once more in a fresh container when the first one died under it. */
  readonly run: <T>(
    sharedDir: string,
    signal: AbortSignal,
    use: (box: LeasedSandbox) => Promise<T>,
  ) => Promise<T>
  /** Abort and join every command still running, then close the pool. */
  readonly close: () => Promise<void>
}

/** Why a container could not be proven clean after a command. */
export type WipeFailure =
  /** The wipe ran and refused; `stderr` is bounded by the worker's smallest inline reply (head and tail past it). */
  | { readonly kind: 'refused'; readonly exitCode: number; readonly stderr: string }
  /** The wipe itself could not be run (the session is gone, or the review was aborted). */
  | { readonly kind: 'not_run'; readonly errorName: string; readonly message: string }

/**
 * Exit 0 only when the container holds nothing of an earlier command. A process other than the init, the worker bridge
 * and this shell escaped its command's process group; a zombie runs nothing. Then every writable mount is emptied of
 * the worker uid's files. The mounts are read from the kernel, because engines add their own: rootless Podman mounts
 * `/run` and `/var/tmp` beside `/tmp`, and copies the image's root-owned files into each. A command holds no capability,
 * so whatever it wrote has its own uid; another uid's file is image content, unless a command could write into it.
 */
const WIPE_COMMAND = [
  'for d in /proc/[0-9]*; do',
  '  pid="${d##*/}"',
  '  [ "$pid" = 1 ] || [ "$pid" = "$$" ] || [ "$pid" = "$PPID" ] || [ ! -r "$d/status" ] && continue',
  '  state=',
  '  while read -r key value _; do [ "$key" = State: ] && state="$value"; done 2>/dev/null < "$d/status"',
  '  case "$state" in ""|Z|X) ;; *) echo "process $pid is still running (state $state)" >&2; exit 1 ;; esac',
  'done',
  'while read -r _ dir _ mode _; do',
  '  case "$mode" in rw|rw,*) ;; *) continue ;; esac',
  '  case "$dir" in /proc|/proc/*|/sys|/sys/*) continue ;; esac',
  '  [ -d "$dir" ] || continue',
  '  find "$dir" -xdev -mindepth 1 -user "$UID" -delete || exit 1',
  // `test -f` reads past the stub file a device is mounted on, which the directory listing calls a regular file.
  '  shared="$(find "$dir" -xdev -mindepth 1 ! -user "$UID" -type f -writable -exec test -f {} ";" -print)" || exit 1',
  '  [ -z "$shared" ] || { echo "another uid\'s file is writable: $shared" >&2; exit 1; }',
  'done < /proc/mounts || exit 1',
].join('\n')

const quoted = (path: string): string => `'${path.replaceAll("'", "'\\''")}'`

/** Raw bytes whose base64 is exactly one inline reply. */
const CHUNK_RAW_BYTES = Math.floor(MAX_SHELL_INLINE_BYTES / 4) * 3

function leasedSandboxOf(session: WorkerShellSession, signal: AbortSignal): LeasedSandbox {
  const exec: LeasedSandbox['exec'] = (command, timeoutMs) =>
    session.shellExec({ command, timeoutMs }, signal)
  const hostStep = async (command: string): Promise<string> => {
    const maxInlineBytes = MAX_SHELL_INLINE_BYTES
    const request = { command, timeoutMs: DEFAULT_SHELL_TIMEOUT_MS, maxInlineBytes }
    const r = await session.shellExec(request, signal)
    if (r.truncated || r.exitCode !== 0)
      throw new Error(`sandbox file transfer failed (exit ${r.exitCode}): ${r.stderr.trim()}`)
    return r.stdout
  }
  return {
    exec,
    async put(path, gz) {
      const [file, packed] = [quoted(path), quoted(`${path}.gz`)]
      await hostStep(`mkdir -p "$(dirname ${file})" && : > ${packed}`)
      for (let at = 0; at < gz.length; at += CHUNK_RAW_BYTES) {
        const chunk = gz.subarray(at, at + CHUNK_RAW_BYTES).toString('base64')
        await hostStep(`printf %s ${chunk} | base64 -d >> ${packed}`)
      }
      await hostStep(`gzip -dc ${packed} > ${file} && rm ${packed}`)
    },
    async get(path) {
      const packed = quoted(`${path}.gz`)
      await hostStep(`gzip -c ${quoted(path)} > ${packed}`)
      const chunks: Buffer[] = []
      for (let at = 1; ; at += CHUNK_RAW_BYTES) {
        const read = `tail -c +${at} ${packed} | head -c ${CHUNK_RAW_BYTES} | base64 -w0`
        const chunk = Buffer.from(await hostStep(read), 'base64')
        chunks.push(chunk)
        if (chunk.length < CHUNK_RAW_BYTES) return Buffer.concat(chunks)
      }
    },
  }
}

/** Whether a fresh container can serve what `err` interrupted (every command here is offline and leaves no effect). */
const replaceable = (err: unknown, signal: AbortSignal): boolean =>
  !signal.aborted && workerSandboxStartupFailureOf(err) === null && sessionExecFaultOf(err) === null

export function createAttorneySandbox(
  pool: WorkerShellPool,
  bump: (name: string) => void,
  onWipeFailed: (failure: WipeFailure) => void,
): AttorneySandbox {
  const closing = new AbortController()
  const running = new Set<Promise<unknown>>()

  /** `null`: the container is proven clean. */
  const wipeFailureOf = async (
    session: WorkerShellSession,
    signal: AbortSignal,
  ): Promise<WipeFailure | null> => {
    try {
      const request = {
        command: WIPE_COMMAND,
        timeoutMs: DEFAULT_SHELL_TIMEOUT_MS,
        maxInlineBytes: MIN_SHELL_INLINE_BYTES,
      }
      const r = await session.shellExec(request, signal)
      if (r.exitCode === 0 && !r.truncated) return null
      const stderr = r.truncated ? `${r.head}\n[...]\n${r.tail}` : r.stderr
      return { kind: 'refused', exitCode: r.exitCode, stderr }
    } catch (err) {
      const { name, message } = err instanceof Error ? err : new Error(String(err))
      return { kind: 'not_run', errorName: name, message }
    }
  }
  const runLeased = async <T>(
    sharedDir: string,
    signal: AbortSignal,
    use: (box: LeasedSandbox) => Promise<T>,
  ): Promise<T> => {
    for (let replaced = false; ; replaced = true) {
      const lease = await pool.acquire(signal, { kind: 'shared_plane', sharedDir })
      let value: T
      try {
        value = await use(leasedSandboxOf(lease.session, signal))
      } catch (err) {
        await lease.release(true)
        if (replaced || !replaceable(err, signal)) throw err
        bump('attorney_shell.replaced')
        continue
      }
      const failure = await wipeFailureOf(lease.session, signal)
      if (failure !== null) {
        bump('attorney_shell.wipe_failed')
        onWipeFailed(failure)
      }
      await lease.release(failure !== null)
      return value
    }
  }
  return {
    run(sharedDir, signal, use) {
      const command = runLeased(sharedDir, AbortSignal.any([signal, closing.signal]), use)
      running.add(command)
      const settled = (): void => void running.delete(command)
      command.then(settled, settled)
      return command
    },
    async close() {
      closing.abort(new Error('the review is closing'))
      await Promise.allSettled([...running])
      await pool.close()
    },
  }
}
