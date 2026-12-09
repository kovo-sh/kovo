/** Type surface for `arena-cassette.mjs` (per-cell LLM cassette record / `$0` playback for arena-race cells). */
import type {
  KovoScanRuntimeOptions,
  RuntimeLlmPort,
} from '../../src/server/app/kovo-scan-runtime-adapter.ts'
import type { NamedSecret } from '../../src/server/redact.ts'

export type ArenaCassetteMode = 'record' | 'playback' | 'none'
export interface ArenaCassetteSelection {
  readonly mode: ArenaCassetteMode
  readonly dir: string | null
}
export interface ArenaCellCassetteSummary {
  readonly cassetteMode: ArenaCassetteMode
  readonly cassettePath: string | null
}
export interface ArenaCellCassette {
  readonly runtimeOptions: Partial<Pick<KovoScanRuntimeOptions, 'llm' | 'dataDir' | 'llmFetchImpl'>>
  wrap(llm: RuntimeLlmPort | null): RuntimeLlmPort | null
  readonly summary: ArenaCellCassetteSummary
}
export declare const CASSETTE_FORMAT: 'kovo-v9-cassette-v1'
export declare const PLAYBACK_MODEL: string
export declare class ArenaCassetteError extends Error {}
export declare function resolveArenaCassetteMode(input?: {
  readonly recordDir?: string | null
  readonly playbackDir?: string | null
  readonly env?: Record<string, string | undefined>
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
}): ArenaCellCassette
