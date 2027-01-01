/** Type surface for `kovo-dispatch-timeout-rescue.mjs` consumed by `.mts` modules (extend when a typed caller needs more). */
import type { RemoteRescueKit } from './pool-remote-run.mts'
export declare const AUTO_RESUME_TIMEOUT_KEY: 'autoResumeTimeout'
export declare const HANDOFF_POSTCOMMIT_STATUS: 'handoff-postcommit'
export declare const REMOTE_CMD_PID_LINE: string
export declare const REMOTE_SIGNAL_PID_WAIT_MS: number
export declare const REMOTE_RESCUE_GRACE_MS: number
export declare function buildRemoteCmdSignalScript(remoteTmp: string): string
export declare const createRemoteRescue: RemoteRescueKit['create']
export declare const remoteJobExitCode: RemoteRescueKit['exitCode']
export declare const WORKTREE_CHECKPOINT_EXCLUDES: readonly string[]
export declare function timeoutCheckpointSubject(stream: string): string
export declare function checkpointWorktree(
  worktree: string,
  opts: {
    readonly subject: string
    readonly git: Git
    readonly excludes?: readonly string[]
  },
): {
  readonly committed: boolean
  readonly error: string | null
  readonly detail: string | null
}
type Git = (cwd: string, args: string[]) => { code: number; stdout: string; stderr?: string }
export declare function checkpointDirtyResumes(
  opts: { readonly pool: string; readonly jobs: readonly { stream: string; mode: string }[] },
  ctx: {
    readonly worktreeByBranch: ReadonlyMap<string, string>
    readonly worktreeDirty: (worktree: string) => boolean
  },
  deps: {
    readonly branchPrefix: string
    readonly git: Git
    readonly excludes: readonly string[]
    readonly claim: (stream: string) => { claim: { release(): void } } | { owner: string }
    readonly isDocsAuthor: (model: string) => boolean
    readonly say?: (line: string) => void
  },
): (ReturnType<typeof checkpointWorktree> & {
  readonly stream: string
  readonly worktree: string
})[]
export declare function createProgressPassthrough(live: { write(chunk: string): unknown }): {
  write(chunk: string): boolean
  text(): string
}
