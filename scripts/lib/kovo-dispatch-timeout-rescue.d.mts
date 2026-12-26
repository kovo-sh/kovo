/** Type surface for `kovo-dispatch-timeout-rescue.mjs` consumed by `.mts` modules (extend when a typed caller needs more). */
import type { RemoteRescueKit } from './pool-remote-run.mts'
export declare const AUTO_RESUME_TIMEOUT_KEY: 'autoResumeTimeout'
export declare const REMOTE_CMD_PID_LINE: string
export declare const REMOTE_SIGNAL_PID_WAIT_MS: number
export declare function buildRemoteCmdSignalScript(remoteTmp: string): string
export declare const createRemoteRescue: RemoteRescueKit['create']
export declare const remoteJobExitCode: RemoteRescueKit['exitCode']
