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
