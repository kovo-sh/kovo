/** Type surface for `arena-cassette.mjs` (per-cell LLM cassette record / `$0` playback for arena-race cells). */
import type {
  KovoScanRuntimeOptions,
  RuntimeLlmPort,
} from '../../src/server/app/kovo-scan-runtime-adapter.ts'
import type { NamedSecret } from '../../src/server/redact.ts'
import type { startReplayLlm } from './warm-farm-llm-replay.ts'

export type ArenaCassetteMode = 'record' | 'playback' | 'none'
export interface ArenaCassetteSelection {
  readonly mode: ArenaCassetteMode
  readonly dir: string | null
}
export interface ArenaCellCassetteSummary {
  readonly cassetteMode: ArenaCassetteMode
  readonly cassettePath: string | null
  /** Playback only: the `$0` replay lane's wire telemetry (snapshotted at `close()`). */
  readonly cassetteTelemetry?: ArenaCassetteTelemetry
}
export interface ArenaCassetteTelemetry {
  readonly served: number
  readonly remaining: number
  readonly sseStreamsCompleted: number
  readonly secretLeaksDetected: number
}
export interface ArenaCellCassette {
  readonly runtimeOptions: Partial<Pick<KovoScanRuntimeOptions, 'dataDir' | 'profileFilter'>>
  wrap(llm: RuntimeLlmPort | null): RuntimeLlmPort | null
  close(): Promise<void>
  /** Call after `close()`; throws `ArenaCassetteError` (`cassette_secret_leak_detected`) on a replay-wire leak. */
  finalSummary(): ArenaCellCassetteSummary
}
export declare const CASSETTE_SECRET_LEAK: 'cassette_secret_leak_detected'
export declare class ArenaCassetteError extends Error {
  readonly code: string
  constructor(message: string, code?: string)
}
export declare function resolveArenaCassetteMode(input?: {
  readonly recordDir?: string | null
  readonly playbackDir?: string | null
}): ArenaCassetteSelection
export declare function cellCassettePath(dir: string, engineId: string, target: string): string
export declare function openArenaCellCassette(input: {
  readonly mode: ArenaCassetteMode
  readonly dir: string | null
  readonly engineId: string
  readonly target: string
  readonly dataDir?: string | null
  readonly profileFilter?: string
  readonly origins: readonly string[]
  readonly secrets?: readonly NamedSecret[]
  readonly env?: Record<string, string | undefined>
  readonly startReplay?: typeof startReplayLlm
}): Promise<ArenaCellCassette>
