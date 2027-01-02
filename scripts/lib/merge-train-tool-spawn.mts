/**
 * One local run of a merge-train resolver tool (merge-train-manifest-conflict.mts): how it ended, its one-line failure
 * text and all it printed. What an exit means for the branch is the caller's (`toolFail`).
 */
import { spawnSync } from 'node:child_process'
import { ensureKovoTmpEnv } from './kovo-tmpdir.mjs'
import { type ChildExit, closeExit } from './merge-infra-verdict.mts'
import { KERNEL_REVIEW_CHILD_TIMEOUT_MS } from './merge-train-kernel-review.mts'

type Env = Record<string, string | undefined>

/** One tool run: how it ended (merge-infra-verdict ChildExit), its failure text ('' = pass) and all it printed. */
export function spawnTool(cmd: readonly string[], extra: readonly string[], cwd: string, env: Env) {
  const r = spawnSync(cmd[0]!, [...cmd.slice(1), ...extra], {
    cwd,
    encoding: 'utf8',
    env: ensureKovoTmpEnv(env),
    timeout: KERNEL_REVIEW_CHILD_TIMEOUT_MS,
    maxBuffer: 64 << 20,
  })
  const output = `${r.stderr ?? ''}${r.stdout ?? ''}`
  if (r.error) {
    const message = r.error.message
    const timedOut = (r.error as NodeJS.ErrnoException).code === 'ETIMEDOUT' ? message : ''
    const exit: ChildExit = timedOut
      ? closeExit(r.status, r.signal, timedOut)
      : { kind: 'spawn_error', message }
    return { exit, output, detail: `${cmd.join(' ')}: ${message}` }
  }
  const exit = closeExit(r.status, r.signal, '')
  const detail = exitText(cmd, r.status ?? r.signal, r.stdout || '', r.stderr || '')
  return { exit, output, detail }
}

/** The last lines of `text`, one line (` | `-joined) so a ledger line keeps them. */
const tailOf = (text: string) =>
  text
    .split('\n')
    .map(l => l.trim())
    .filter(Boolean)
    .slice(-3)
    .join(' | ')

/** A failed tool's one-line text: its stderr tail (the cause a check reports), and its stdout tail when it has one. */
export function exitText(
  cmd: readonly string[],
  code: unknown,
  stdout: string,
  stderr: string,
): string {
  if (code === 0) return ''
  const err = tailOf(stderr)
  const out = tailOf(stdout)
  const tail = [err && `stderr: ${err}`, out && `stdout: ${out}`].filter(Boolean).join('; ')
  return `${cmd.join(' ')} exited ${code ?? 'signal'}: ${tail || '(no output)'}`
}
