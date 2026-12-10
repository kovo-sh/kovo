/**
 * Per-cell LLM cassette record / `$0` playback for `scripts/arena-race.ts` in-process cells (AGENTS.md #6).
 *
 * One cassette per cell: `<dir>/<engine>__<target>.jsonl`, in Kovo's own `kovo-v9-cassette-v1` JSONL format. This
 * module is thin glue over the two authoritative primitives; it owns no recorder, player, or matcher of its own:
 *   - record: the cell's live provider port is wrapped so every served turn goes through `createCassetteRecorder`
 *     (`src/server/engine/cassette.ts` `recordWireTurn`: `redact()` + `<origin:k>` + `<exchange:last|k>` + fail-closed
 *     secret gate). Each turn is keyed by Synth-LLM's own `/v1/responses` request view (`buildResponsesPayload` ->
 *     `parseResponsesRequest`, origin-normalized prefix key), exactly what the replay listener computes on the wire;
 *   - playback: the `$0` SSE replay lane (`warm-farm-llm-replay.ts` `startReplayLlm`): a Synth-LLM listener serves the
 *     cassette through `replayCassettePolicy` and the cell runtime resolves ONE seeded `$0` loopback profile, so
 *     playback exercises the full provider wire path (egress, SSE parsing, cost accounting). A missing cassette fails
 *     fast (`ArenaCassetteError`); an exhausted one settles over the wire. No paid endpoint is ever resolved.
 * Flush safety: the recorder truncates the file to its manifest at cell start and appends one synchronous line per
 * turn, so a wall-clock stop or SIGTERM between turns always leaves a parseable cassette.
 */
import type {
  KovoScanRuntimeOptions,
  RuntimeLlmPort,
  RuntimeLlmProfileConfig,
  RuntimeLlmRequest,
} from '../../src/server/app/kovo-scan-runtime-adapter.ts'
import type { CassetteWireTurn } from '../../src/server/engine/cassette.ts'
import type { SwarmLlmRequest } from '../../src/server/engine/coding-swarm/swarm-llm-types.ts'
import type { NamedSecret } from '../../src/server/redact.ts'
import type { ReplayLlmTelemetry } from './warm-farm-llm-replay.ts'
import { existsSync, mkdtempSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import {
  CASSETTE_TEXT_KEY_SUFFIX,
  createCassetteRecorder,
} from '../../src/server/engine/cassette.ts'
import { buildResponsesPayload } from '../../src/server/app/kovo-scan-runtime-llm-wire.ts'
import { resolveEnabledProfilesFromDataDir } from '../../src/server/app/kovo-scan-runtime-llm-pool.ts'
import { parseResponsesRequest } from './synth-llm/world-tracker.ts'
import {
  REPLAY_PROFILE_NAME,
  replayDivergenceDetail,
  startReplayLlm,
} from './warm-farm-llm-replay.ts'

/** Key-only wire config: `buildResponsesPayload` reads `model`/`reasoningEffort`; nothing here is ever sent. */
const KEY_CONFIG: RuntimeLlmProfileConfig = {
  endpoint: '',
  model: 'kovo-arena-cassette-key',
  protocol: 'responses',
  apiKey: '',
  inputCostPerMtok: 0,
  cachedInputCostPerMtok: 0,
  outputCostPerMtok: 0,
}
/** The operator loopback-model opt-in the `$0` replay profile needs (same switch as `warm-farm-llm-replay.ts`). */
const LOCAL_MODEL_ENV = 'KOVO_ALLOW_LOCAL_MODEL'

export type ArenaCassetteMode = 'record' | 'playback' | 'none'
export interface ArenaCassetteSelection {
  readonly mode: ArenaCassetteMode
  readonly dir: string | null
}
export type ArenaCassetteTelemetry = ReplayLlmTelemetry
export interface ArenaCellCassetteSummary {
  readonly cassetteMode: ArenaCassetteMode
  readonly cassettePath: string | null
  /** Playback only: the `$0` replay lane's wire telemetry (snapshotted at `close()`). */
  readonly cassetteTelemetry?: ArenaCassetteTelemetry
}
export interface ArenaCellCassette {
  readonly runtimeOptions: Partial<
    Pick<KovoScanRuntimeOptions, 'dataDir' | 'profileFilter' | 'llmPool'>
  >
  wrap(llm: RuntimeLlmPort | null): RuntimeLlmPort | null
  close(): Promise<void>
  /** Call after `close()`; throws `ArenaCassetteError` (`cassette_secret_leak_detected`) on a replay-wire leak. */
  finalSummary(): ArenaCellCassetteSummary
}
export interface OpenArenaCellCassetteInput {
  readonly mode: ArenaCassetteMode
  readonly dir: string | null
  readonly engineId: string
  readonly target: string
  /** Preloaded live profile pool (record mode needs >= 1; resolved once by the caller, never per cell). */
  readonly llmPool?: readonly RuntimeLlmProfileConfig[]
  readonly origins: readonly string[]
  readonly secrets?: readonly NamedSecret[]
  readonly env?: Record<string, string | undefined>
  readonly startReplay?: typeof startReplayLlm
}

export class ArenaCassetteError extends Error {
  readonly code: string
  constructor(message: string, code = 'cassette_error') {
    super(message)
    this.name = 'ArenaCassetteError'
    this.code = code
  }
}

/** Fail-closed reason when the replay wire saw a registered secret (parity: `warm-farm-cassette-replay.mjs`). */
export const CASSETTE_SECRET_LEAK = 'cassette_secret_leak_detected' as const
/** Fail-closed reason when strict playback did not follow the recording (`replayDivergenceDetail`, shared). */
export const CASSETTE_REPLAY_DIVERGED = 'cassette_replay_diverged' as const

/** Cassette mode for the race from `--record-cassettes <dir>` / `--playback-cassettes <dir>` (mutually exclusive). */
export function resolveArenaCassetteMode({
  recordDir = null,
  playbackDir = null,
}: {
  readonly recordDir?: string | null
  readonly playbackDir?: string | null
} = {}): ArenaCassetteSelection {
  if (recordDir && playbackDir)
    throw new ArenaCassetteError(
      '--record-cassettes and --playback-cassettes are mutually exclusive',
    )
  if (recordDir) return { mode: 'record', dir: resolve(recordDir) }
  if (playbackDir) return { mode: 'playback', dir: resolve(playbackDir) }
  return { mode: 'none', dir: null }
}

const safeSegment = (s: string): string => String(s).replace(/[^A-Za-z0-9._-]/g, '_')

/** Deterministic per-cell cassette path: `<dir>/<engine>__<target>.jsonl`. */
export function cellCassettePath(dir: string, engineId: string, target: string): string {
  return join(dir, `${safeSegment(engineId)}__${safeSegment(target)}.jsonl`)
}

/** Replay-listener view key of one runtime request (`parseResponsesRequest` over the wire payload). */
function wireTurnKey(
  req: RuntimeLlmRequest,
  origins: readonly string[],
): Pick<CassetteWireTurn, 'assetKey' | 'turnIndex'> {
  const view = parseResponsesRequest({
    body: buildResponsesPayload(KEY_CONFIG, req),
    keyOrigins: origins,
  })
  // A seam port keys its wire session on the request's conversation (`kovo:<run>:v9:<asset>:<conversation>`, run-id
  // stripped by the replay listener): key that conversation, never the run-specific prompt prefix.
  const { conversation } = req as Partial<Pick<SwarmLlmRequest, 'conversation'>>
  const hash = conversation?.id ?? view.sessionKey.split(':').at(-1) ?? view.sessionKey
  return {
    assetKey: view.toolNames.length > 0 ? hash : `${hash}${CASSETTE_TEXT_KEY_SUFFIX}`,
    turnIndex: view.conversationTurn + 1,
  }
}

function parseArgs(raw: string): Record<string, unknown> {
  try {
    const v: unknown = JSON.parse(raw)
    if (v && typeof v === 'object' && !Array.isArray(v)) return v as Record<string, unknown>
  } catch (err) {
    if (!(err instanceof SyntaxError)) throw err
  }
  return { malformedArguments: raw }
}

/** Live port whose every served turn is recorded by the shared `createCassetteRecorder`. */
function recordingPort(
  port: RuntimeLlmPort,
  recorder: ReturnType<typeof createCassetteRecorder>,
  origins: readonly string[],
): RuntimeLlmPort {
  return {
    model: port.model,
    calls: () => port.calls(),
    spendUsd: () => port.spendUsd(),
    async complete(req) {
      const res = await port.complete(req)
      recorder.recordWireTurn(req, {
        ...wireTurnKey(req, origins),
        text: res.text ?? '',
        toolCalls: res.toolCalls.map(tc => ({
          name: tc.function.name,
          arguments: parseArgs(tc.function.arguments),
          callId: tc.id,
        })),
        stopReason: res.finishReason ?? 'stop',
        usage: {
          inputTokens: res.usage.inputTokens,
          outputTokens: res.usage.outputTokens,
          cachedInputTokens: res.usage.cachedInputTokens,
        },
      })
      return res
    },
  }
}

const NO_CASSETTE: ArenaCellCassette = Object.freeze<ArenaCellCassette>({
  runtimeOptions: {},
  wrap: llm => llm,
  close: async () => {},
  finalSummary: () => ({ cassetteMode: 'none', cassettePath: null }),
})

/**
 * Playback summary over the replay lane's wire telemetry (snapshotted at `close()`, before the listener stops).
 * Fails closed with `cassette_secret_leak_detected` when a registered secret reached the replay wire, and with
 * `cassette_replay_diverged` when strict replay diverged from the recording (incl. unserved `remaining` turns).
 */
function playbackFinalSummary(
  summary: ArenaCellCassetteSummary,
  telemetry: ArenaCassetteTelemetry,
  cellId: string,
): ArenaCellCassetteSummary {
  const { served, remaining, sseStreamsCompleted, secretLeaksDetected } = telemetry
  const { unmatched, outOfOrder, droppedCalls } = telemetry
  if (secretLeaksDetected > 0)
    throw new ArenaCassetteError(
      `${CASSETTE_SECRET_LEAK}: ${secretLeaksDetected} registered secret(s) reached the replay wire for ${cellId}`,
      CASSETTE_SECRET_LEAK,
    )
  const diverged = replayDivergenceDetail(telemetry)
  if (diverged)
    throw new ArenaCassetteError(
      `${CASSETTE_REPLAY_DIVERGED}: ${cellId} replay diverged (${diverged})`,
      CASSETTE_REPLAY_DIVERGED,
    )
  return {
    ...summary,
    cassetteTelemetry: {
      served,
      remaining,
      sseStreamsCompleted,
      secretLeaksDetected,
      unmatched,
      outOfOrder,
      droppedCalls,
    },
  }
}

/**
 * Open one cell's cassette. `runtimeOptions` is spread into `createKovoScanRuntime` (playback points profile
 * resolution at the replay lane's seeded `$0` data dir); `wrap(rt.llm)` is the LLM port handed to the engine;
 * `close()` stops the replay listener (idempotent); `finalSummary()` (after `close()`) is the secret-free
 * `{ cassetteMode, cassettePath }` plus, on playback, `cassetteTelemetry` — and throws on a replay-wire secret leak.
 * `startReplay` is the `$0` replay lane (`startReplayLlm`). Record mode wraps the caller's preloaded `llmPool`.
 */
export async function openArenaCellCassette({
  mode,
  dir,
  engineId,
  target,
  llmPool = [],
  origins,
  secrets = [],
  env = process.env,
  startReplay = startReplayLlm,
}: OpenArenaCellCassetteInput): Promise<ArenaCellCassette> {
  if (mode === 'none' || !dir) return NO_CASSETTE
  const path = cellCassettePath(dir, engineId, target)
  const summary: ArenaCellCassetteSummary = { cassetteMode: mode, cassettePath: path }
  if (mode === 'playback') {
    if (!existsSync(path)) throw new ArenaCassetteError(`cassette not found for playback: ${path}`)
    // `--playback-cassettes` is the explicit operator opt-in for the loopback replay endpoint, scoped to this cell:
    // `close()` (or a failed start) restores the operator's prior value.
    const hadLocalModel = Object.hasOwn(env, LOCAL_MODEL_ENV)
    const priorLocalModel = env[LOCAL_MODEL_ENV]
    const restoreLocalModel = (): void => {
      if (hadLocalModel) env[LOCAL_MODEL_ENV] = priorLocalModel
      else delete env[LOCAL_MODEL_ENV]
    }
    env[LOCAL_MODEL_ENV] = '1'
    let replay: Awaited<ReturnType<typeof startReplay>>
    try {
      replay = await startReplay({
        cassette: path,
        origins,
        dataDir: mkdtempSync(join(tmpdir(), 'kovo-arena-replay-')), // removed by `close()`
      })
    } catch (err) {
      restoreLocalModel()
      throw err
    }
    // The replay lane's own seeded `$0` data dir (never the operator's): its pool replaces any live `llmPool`.
    let replayPool: RuntimeLlmProfileConfig[]
    try {
      replayPool = resolveEnabledProfilesFromDataDir(replay.dataDir, REPLAY_PROFILE_NAME)
    } catch (err) {
      await replay.close().finally(restoreLocalModel)
      throw err
    }
    let telemetry: ArenaCassetteTelemetry | null = null
    const snapshot = () => (telemetry ??= replay.telemetry())
    return {
      runtimeOptions: {
        dataDir: replay.dataDir,
        profileFilter: REPLAY_PROFILE_NAME,
        llmPool: replayPool,
      },
      wrap: llm => {
        if (!llm)
          throw new ArenaCassetteError(`replay profile did not bind for ${engineId}@${target}`)
        return llm
      },
      close: async () => {
        snapshot()
        try {
          await replay.close()
        } finally {
          restoreLocalModel()
        }
      },
      finalSummary: () => playbackFinalSummary(summary, snapshot(), `${engineId}@${target}`),
    }
  }
  if (llmPool.length === 0)
    throw new ArenaCassetteError(
      `--record-cassettes needs an enabled LLM profile for ${engineId}@${target} (pass --data-dir with one)`,
    )
  const recorder = createCassetteRecorder(path, {
    knownOrigins: origins,
    secrets,
    manifest: { app: target, mode: engineId },
  })
  return {
    runtimeOptions: {},
    wrap: llm => {
      if (!llm) throw new ArenaCassetteError(`no live LLM port bound for ${engineId}@${target}`)
      return recordingPort(llm, recorder, origins)
    },
    close: async () => {},
    finalSummary: () => summary,
  }
}
