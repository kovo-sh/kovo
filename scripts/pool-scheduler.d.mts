/** Type surface for `pool-scheduler.mjs` (the members typed callers import statically). */
export interface RemoteGateResult {
  readonly ok: boolean
  readonly exitCode: number
  readonly host: string
  readonly sha: string
  readonly fallbackLocal: boolean
  readonly reason: string
  readonly error?: string
}
export declare function runRemoteGate(args?: Record<string, unknown>): Promise<RemoteGateResult>
export declare const WAIT_EXIT_CODE: number
export declare const REMOTE_UNREACHABLE_EXIT_CODE: number
interface SchedulerOutput {
  write(chunk: string | Uint8Array): unknown
}
export declare function main(
  argv: readonly string[],
  io?: {
    readonly stdout: SchedulerOutput
    readonly stderr: SchedulerOutput
    readonly signalTarget: Pick<NodeJS.EventEmitter, 'on' | 'removeListener'>
  },
): Promise<number>
