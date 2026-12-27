/**
 * The local command of a `--dag` `cmd` node (kovo-dispatch-dag.mjs `runDagDispatch`): its process group, its timeout and
 * its place in the run's abort set. `killCmdGroup` is the one group kill of a DAG abort and of a repair's main probe.
 */
import { type ChildProcess, spawn as nodeSpawn } from 'node:child_process'
import { TIMEOUT_EXIT_CODE } from '../run-batch.mjs'
import { type JobLabels, labelLogFields } from './dispatch-title-why.mjs'
import { ABORT_EXIT_CODE } from './kovo-dispatch-results.mjs'

const CMD_KILL_GRACE_MS = 3000

type KillableChild = Pick<ChildProcess, 'pid' | 'kill'>
interface DagCmdNode extends JobLabels {
  readonly id: string
  readonly cmd: string
}
interface DagCmdDeps {
  readonly repoRoot: string
  readonly env: NodeJS.ProcessEnv
  readonly stderr: { write(chunk: string | Uint8Array): unknown }
  readonly spawnImpl?: typeof nodeSpawn
  readonly timeoutSec?: number
  readonly killGraceMs?: number
  readonly abort?: { readonly aborted: boolean; readonly children: Set<ChildProcess> }
}
interface DagCmdResult {
  readonly exit: number
  readonly detail: string | null
}

/** Signal a detached child's whole process group (fallback: the child alone). An already-gone child is a no-op. */
export function killCmdGroup(child: KillableChild, signal: NodeJS.Signals): void {
  try {
    if (child.pid) process.kill(-child.pid, signal)
    else child.kill?.(signal)
  } catch {
    try {
      child.kill?.(signal)
    } catch {
      // already gone
    }
  }
}

/**
 * One `cmd` DAG node: `bash -c <cmd>` at the repo root (own process group); output forwarded to stderr.
 * `timeoutSec` kills the group (SIGTERM, SIGKILL after a grace) -> exit 124 `cmd-timeout`; `abort`
 * ({ aborted, children }) refuses to start after an abort and lets the DAG kill a running cmd.
 */
export function runDagCmd(node: DagCmdNode, deps: DagCmdDeps): Promise<DagCmdResult> {
  const { repoRoot, env, stderr, spawnImpl = nodeSpawn, timeoutSec, abort } = deps
  const killGraceMs = deps.killGraceMs ?? CMD_KILL_GRACE_MS
  if (abort?.aborted) return Promise.resolve({ exit: ABORT_EXIT_CODE, detail: 'aborted' })
  return new Promise(resolveExit => {
    const stdio: ['ignore', 'pipe', 'pipe'] = ['ignore', 'pipe', 'pipe']
    const labels = labelLogFields(node)
    if (labels) stderr.write(`[kovo-dispatch] DAG_CMD_START id=${node.id}${labels}\n`)
    const child = spawnImpl('bash', ['-c', node.cmd], { cwd: repoRoot, env, stdio, detached: true })
    abort?.children.add(child)
    let timedOut = false
    let timer: NodeJS.Timeout | undefined
    let killTimer: NodeJS.Timeout | undefined
    if (timeoutSec) {
      timer = setTimeout(() => {
        timedOut = true
        stderr.write(`[kovo-dispatch] DAG_CMD_TIMEOUT id=${node.id} after=${timeoutSec}s\n`)
        killCmdGroup(child, 'SIGTERM')
        killTimer = setTimeout(() => killCmdGroup(child, 'SIGKILL'), killGraceMs)
        killTimer.unref?.()
      }, timeoutSec * 1000)
      timer.unref?.()
    }
    const settle = (r: DagCmdResult) => {
      clearTimeout(timer)
      clearTimeout(killTimer)
      abort?.children.delete(child)
      resolveExit(r)
    }
    child.stdout?.on('data', (c: Buffer) => stderr.write(c))
    child.stderr?.on('data', (c: Buffer) => stderr.write(c))
    child.on('error', () => settle({ exit: 1, detail: 'cmd-spawn-failed' }))
    child.on('close', code => {
      if (timedOut) settle({ exit: TIMEOUT_EXIT_CODE, detail: 'cmd-timeout' })
      else if (abort?.aborted && code !== 0) settle({ exit: ABORT_EXIT_CODE, detail: 'aborted' })
      else settle({ exit: code ?? 1, detail: code === 0 ? null : 'cmd-failed' })
    })
  })
}
