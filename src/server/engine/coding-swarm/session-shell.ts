/**
 * The ONE sandbox shell + spill-before-append primitive of every coding-swarm bash conversation (the worker loop's
 * sessions and the Turn-0 `runToolConversation`): one implementation of the `bash` sandbox capability.
 *
 *   - `exec`: an empty `stdin: ""` is no stdin (identical to omitted); real stdin is refused (only host builtins read
 *     it). The command runs with `KOVO_SCRATCH` (the model-visible scratch root) and its timeout class's deadline.
 *     Every settled call feeds the run ledger's shell tally (`shell-health.ts`): a sandbox that cannot start
 *     (`WorkerSandboxStartupError`) or a shell dead mid-run (`SandboxDeadShellError`) throws; one transient fault is a
 *     structured tool error (exit 1). A fault of the run's own stop is no infra fault (never tallied).
 *     The sandbox answers inline up to `toolOutputMaxBytes` (at most `MAX_SHELL_INLINE_BYTES`), else spills itself.
 *   - `shape`: a result past `toolOutputMaxBytes` is spilled to `<scratch>/outputs/call-<seq>.txt` first; the inline
 *     result is a head + tail preview naming that path (`spill-output.ts`). A result the sandbox already spilled is
 *     such a preview, so it is never spilled a second time.
 */
import { mkdir } from 'node:fs/promises'
import { join } from 'node:path'
import { MAX_SHELL_INLINE_BYTES } from '../../core/budgets/run-safety-budgets-shell.ts'
import { workerSandboxStartupFailureOf } from '../../runtime/sandbox/worker-sandbox-startup-error.ts'
import type { RuntimeSandboxPort } from '../../core/ports/kovo-scan-runtime.ts'
import { errorSummary, type WorkerScratch } from './run-artifacts.ts'
import type { WorkerShellHealth } from './shell-health.ts'
import { spillOversizedOutput } from './spill-output.ts'
import {
  renderSandboxResult,
  shellHostWaitMsOf,
  shellTimeoutMsOf,
  usageError,
  type CodingSwarmToolOutput,
  type ShellTimeoutClass,
} from './tool-surface.ts'

export interface SessionShellOptions {
  readonly scratch: WorkerScratch
  /** Host dir of the host-side spills (`call-<seq>`: disjoint from the container's own `turn-<seq>` spills). */
  readonly outputsDir: string
  /** Registered window-scaled in-context bound for one tool result (`resolveToolOutputMaxBytes`). */
  readonly toolOutputMaxBytes: number
  readonly health: WorkerShellHealth
  readonly signal: AbortSignal
  /** The run's deadline right now (epoch ms; `undefined`: unbounded): bounds a `relayed_kovo_run` shell timeout. */
  readonly deadlineMs: () => number | undefined
  readonly now: () => number
  readonly counter: (name: string) => void
}

/**
 * `answered`: the shell ran the command (any exit status); `refused`: real stdin (never ran); `sandbox_fault`: a
 * transient sandbox fault (the caller decides whether the session goes on: the worker loop continues, a Turn-0
 * conversation ends).
 */
export type SessionShellResult = {
  readonly kind: 'answered' | 'refused' | 'sandbox_fault'
  readonly output: CodingSwarmToolOutput
}

export class SessionShell {
  private outputSeq = 0
  /** Host-side spills written (a failed spill still previews inline; counted `spill_failed`). */
  spills = 0
  private readonly o: SessionShellOptions
  /** Outputs whose head + tail the sandbox already bounded: a second spill would cut the marker naming the full output. */
  private readonly sandboxSpilled = new WeakSet<CodingSwarmToolOutput>()

  constructor(o: SessionShellOptions) {
    this.o = o
  }

  /** Run one shell command in `sandbox` (the caller resolved which sandbox serves it). */
  async exec(
    sandbox: RuntimeSandboxPort,
    command: string,
    stdin: string | undefined,
    timeout: ShellTimeoutClass,
  ): Promise<SessionShellResult> {
    if (stdin !== undefined && stdin.length > 0) {
      const output = usageError('bash: stdin is only accepted by kovo-* builtins; use a heredoc')
      return { kind: 'refused', output }
    }
    this.o.counter('tool.sandbox_exec')
    const begun = this.o.health.begin()
    let r: Awaited<ReturnType<typeof sandbox.execBash>>
    try {
      const now = this.o.now()
      const deadlineMs = this.o.deadlineMs()
      const timeoutMs = shellTimeoutMsOf(timeout, deadlineMs, now)
      const hostWaitMs = shellHostWaitMsOf(timeout, timeoutMs, deadlineMs, now)
      const env = { KOVO_SCRATCH: this.o.scratch.shownRoot }
      r = await sandbox.execBash({
        command,
        env,
        timeoutMs,
        maxInlineBytes: Math.min(this.o.toolOutputMaxBytes, MAX_SHELL_INLINE_BYTES),
        ...(hostWaitMs > 0 ? { hostWaitMs } : {}),
      })
    } catch (err) {
      return { kind: 'sandbox_fault', output: this.sandboxError(err, begun) }
    }
    this.o.health.succeeded() // the shell answered: any command exit status (`rg` no-match = 1) is healthy
    const output = { exitCode: r.exitCode, text: renderSandboxResult(r) }
    if (r.truncated) this.sandboxSpilled.add(output)
    return { kind: 'answered', output }
  }

  private sandboxError(err: unknown, begun: number): CodingSwarmToolOutput {
    const dead = this.o.signal.aborted ? null : this.o.health.failed(begun, err)
    if (workerSandboxStartupFailureOf(err) !== null) {
      this.o.counter('tool.sandbox_unavailable')
      throw err
    }
    if (dead !== null) {
      this.o.counter('tool.sandbox_dead_shell')
      throw dead
    }
    this.o.counter('tool.sandbox_error')
    return { exitCode: 1, text: `bash: sandbox error: ${errorSummary(err)}` }
  }

  /** The transcript content of one tool result (spill-before-append past `toolOutputMaxBytes`). */
  async shape(out: CodingSwarmToolOutput): Promise<string> {
    this.outputSeq += 1
    const header = `exit=${out.exitCode}`
    const buf = Buffer.from(out.text, 'utf8')
    const inlineMax = this.o.toolOutputMaxBytes
    if (buf.byteLength <= inlineMax || this.sandboxSpilled.has(out)) return `${header}\n${out.text}`
    await mkdir(this.o.outputsDir, { recursive: true })
    const spill = await spillOversizedOutput({
      buf,
      inlineMax,
      path: join(this.o.outputsDir, `call-${this.outputSeq}.txt`),
      shareDirs: [this.o.outputsDir],
      scratch: this.o.scratch,
    })
    if (spill.kind === 'written') this.spills += 1
    this.o.counter(spill.kind === 'written' ? 'spill' : 'spill_failed')
    return `${header} (${spill.lead})\n${spill.preview}`
  }
}
