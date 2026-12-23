/** The Tier 2 Judged attorney's plain sandbox shell: its `bash` arguments and one command's run (`run-session-judged.ts`). */
import type { SwarmSandboxPort } from '../engine/coding-swarm/run-artifacts.ts'
import { renderSandboxResult, shellTimeoutMsOf } from '../engine/coding-swarm/tool-surface.ts'

/** The attorney `bash` call's parsed command line, or the tool-result text of a malformed call. */
export function attorneyCommandOf(rawArguments: string): { readonly command: string } | string {
  let command: unknown
  try {
    command = (JSON.parse(rawArguments) as { command?: unknown }).command
  } catch (err) {
    return `bash: malformed arguments (${(err as Error).message}); expected {"command": "<command line>"}`
  }
  if (typeof command !== 'string' || command === '')
    return 'bash: expected {"command": "<command line>"}'
  return { command }
}

/** One sandbox command started at `nowMs`; a sandbox fault is the tool result (never a throw). */
export async function runSandboxCommand(
  sandbox: Pick<SwarmSandboxPort, 'execBash'>,
  command: string,
  nowMs: number,
): Promise<string> {
  try {
    const timeoutMs = shellTimeoutMsOf('default', undefined, nowMs)
    return renderSandboxResult(await sandbox.execBash({ command, timeoutMs }))
  } catch (err) {
    return `bash: sandbox error: ${err instanceof Error ? err.message : String(err)}`
  }
}
