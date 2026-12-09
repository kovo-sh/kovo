/**
 * Per-cell LLM cassette record / `$0` playback for `scripts/arena-race.ts` in-process cells (AGENTS.md #6).
 *
 * One cassette per cell: `<dir>/<engine>__<target>.jsonl`, in Kovo's own `kovo-v9-cassette-v1` JSONL format
 * (`src/server/engine/cassette.ts`: optional manifest line + `{ seq, callKind, assetKey, turnIndex, text, toolCalls,
 * stopReason }` turn lines). Nothing here invents a second format or matcher:
 *   - the conversation key / turn index of every call come from Synth-LLM's own `/v1/responses` request view
 *     (`buildResponsesPayload` -> `parseResponsesRequest`), computed over the loopback-origin-normalized body, so a
 *     recording replays across target ports;
 *   - recorded strings pass `redact()` + `normalizeLoopbackOrigins()` and the fail-closed `hasSecretLeak()` scan (the
 *     API key / auth headers are never part of a recorded line);
 *   - playback serves turns through Synth-LLM's `replayCassettePolicy` (asset-key ownership, `<origin:k>` /
 *     `<exchange:last>` placeholder binding). The playback port is injected as the cell runtime's LLM port, so no
 *     model profile is resolved and zero outbound LLM HTTP requests are made; a missing or exhausted cassette fails
 *     fast (`ArenaCassetteError`) instead of ever falling back to a live paid endpoint.
 * Flush safety: the file is truncated at cell start and every turn is one synchronous `appendFileSync` line, so a
 * wall-clock stop or SIGTERM between turns always leaves a parseable cassette.
 */
import { appendFileSync, existsSync, mkdirSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { CASSETTE_PLAYBACK_ENV, CASSETTE_RECORD_ENV } from '../../src/server/core/config/schema.ts'
import {
  hasSecretLeak,
  loadCassetteFile,
  normalizeLoopbackOrigins,
} from '../../src/server/engine/cassette.ts'
import { buildResponsesPayload } from '../../src/server/app/kovo-scan-runtime-llm-wire.ts'
import { resolveEnabledProfilesFromDataDir } from '../../src/server/app/kovo-scan-runtime-llm-pool.ts'
import { redact } from '../../src/server/redact.ts'
import { egressFetch } from '../../src/server/boundary/egress/gateway.ts'
import { isLocalModelEnvEnabled } from '../../src/domain.ts'
import { replayCassettePolicy } from './synth-llm/replay-policies.ts'
import { parseResponsesRequest } from './synth-llm/world-tracker.ts'

export const CASSETTE_FORMAT = 'kovo-v9-cassette-v1'
export const PLAYBACK_MODEL = 'kovo-arena-cassette-playback'
/** Asset-key suffix of tool-less (plain text) calls: never claimable by the tool-call replay policy. */
const TEXT_KEY_SUFFIX = '#text'
const KEY_MODEL = 'kovo-arena-cassette-key'
/** Same per-request ceiling as the runtime adapter's own LLM egress (`LLM_TIMEOUT_MS`). */
const LOCAL_MODEL_TIMEOUT_MS = 90_000

export class ArenaCassetteError extends Error {
  constructor(message) {
    super(message)
    this.name = 'ArenaCassetteError'
  }
}

/**
 * Cassette mode for the race: CLI flags win over `KOVO_LLM_CASSETTE_RECORD` / `KOVO_LLM_CASSETTE_PLAYBACK` (both
 * name a cassette DIRECTORY here). Record + playback together is a usage error. The env vars are consumed (removed
 * from `env`) so no in-process server path also reads them as single-file cassette paths.
 * @returns {{ mode: 'record' | 'playback' | 'none', dir: string | null }}
 */
export function resolveArenaCassetteMode({
  recordDir = null,
  playbackDir = null,
  env = process.env,
} = {}) {
  const fromEnv = name => {
    const v = env[name]?.trim() || null
    delete env[name]
    return v
  }
  const record = recordDir ?? fromEnv(CASSETTE_RECORD_ENV)
  const playback = playbackDir ?? fromEnv(CASSETTE_PLAYBACK_ENV)
  if (record && playback)
    throw new ArenaCassetteError(
      '--record-cassettes and --playback-cassettes are mutually exclusive',
    )
  if (record) return { mode: 'record', dir: resolve(record) }
  if (playback) return { mode: 'playback', dir: resolve(playback) }
  return { mode: 'none', dir: null }
}

const safeSegment = s => String(s).replace(/[^A-Za-z0-9._-]/g, '_')

/** Deterministic per-cell cassette path: `<dir>/<engine>__<target>.jsonl`. */
export function cellCassettePath(dir, engineId, target) {
  return join(dir, `${safeSegment(engineId)}__${safeSegment(target)}.jsonl`)
}

/** Synth-LLM view key of one runtime request: `{ assetKey, turnIndex, hasTools }` over the origin-normalized body. */
function cassetteKey(req, origins) {
  const payload = buildResponsesPayload({ model: KEY_MODEL }, req)
  const body = JSON.parse(normalizeLoopbackOrigins(JSON.stringify(payload), origins))
  const view = parseResponsesRequest({ body })
  const hash = view.sessionKey.split(':').at(-1) ?? view.sessionKey
  const hasTools = view.toolNames.length > 0
  return {
    view,
    assetKey: hasTools ? hash : `${hash}${TEXT_KEY_SUFFIX}`,
    turnIndex: view.conversationTurn + 1,
  }
}

function parseArgs(raw) {
  try {
    const v = JSON.parse(raw)
    if (v && typeof v === 'object' && !Array.isArray(v)) return v
  } catch (err) {
    if (!(err instanceof SyntaxError)) throw err
  }
  return { malformedArguments: raw }
}

function mapStrings(value, fn) {
  if (typeof value === 'string') return fn(value)
  if (Array.isArray(value)) return value.map(v => mapStrings(v, fn))
  if (value && typeof value === 'object')
    return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, mapStrings(v, fn)]))
  return value
}

/** Wrap the cell's live LLM port: every served turn is appended (scrubbed, fail-closed) to `path`. */
function recordingPort(port, { path, origins, secrets, manifest }) {
  mkdirSync(join(path, '..'), { recursive: true })
  writeFileSync(path, `${JSON.stringify({ format: CASSETTE_FORMAT, ...manifest })}\n`, {
    mode: 0o600,
  })
  const scrub = s => normalizeLoopbackOrigins(redact(s, secrets), origins)
  let seq = 0
  return {
    model: port.model,
    calls: () => port.calls(),
    spendUsd: () => port.spendUsd(),
    async complete(req) {
      const res = await port.complete(req)
      const { assetKey, turnIndex } = cassetteKey(req, origins)
      seq += 1
      const entry = {
        seq,
        callKind: 'turn',
        assetKey,
        turnIndex,
        text: scrub(res.text ?? ''),
        toolCalls: res.toolCalls.map(tc => ({
          name: tc.function.name,
          arguments: mapStrings(parseArgs(tc.function.arguments), scrub),
          callId: tc.id,
        })),
        stopReason: res.finishReason ?? 'stop',
      }
      const line = JSON.stringify(entry)
      if (hasSecretLeak(line))
        throw new ArenaCassetteError(
          `cassette recorder refused to persist secret material (${path} seq ${seq})`,
        )
      appendFileSync(path, `${line}\n`, { encoding: 'utf8', mode: 0o600 })
      return res
    },
  }
}

const ZERO_USAGE = Object.freeze({
  inputTokens: 0,
  cachedInputTokens: 0,
  outputTokens: 0,
  costUsd: 0,
})

/** `$0` LLM port serving `path` through Synth-LLM's `replayCassettePolicy`; never dials a model endpoint. */
function playbackPort({ path, origins }) {
  if (!existsSync(path)) throw new ArenaCassetteError(`cassette not found for playback: ${path}`)
  const policy = replayCassettePolicy(path, origins)
  const textTurns = loadCassetteFile(path).entries.filter(e => e.assetKey.endsWith(TEXT_KEY_SUFFIX))
  const textUsed = new Set()
  let calls = 0
  const exhausted = (key, why) =>
    new ArenaCassetteError(
      `cassette exhausted (${why}) at turn ${key.turnIndex} of ${key.assetKey} after ${calls} served calls: ${path}`,
    )
  return {
    model: PLAYBACK_MODEL,
    calls: () => calls,
    spendUsd: () => 0,
    async complete(req) {
      const key = cassetteKey(req, origins)
      if (!key.assetKey.endsWith(TEXT_KEY_SUFFIX)) {
        const reply = policy.plan(key.view, undefined, undefined)
        if (reply.label === 'replay:unmatched') throw exhausted(key, 'no recorded tool turn')
        calls += 1
        const toolCalls = (reply.kind === 'tool_calls' ? reply.calls : []).map((c, i) => ({
          id: `call_cassette_${calls}_${i}`,
          type: 'function',
          function: { name: c.name, arguments: JSON.stringify(c.arguments ?? {}) },
        }))
        const finishReason = toolCalls.length > 0 ? 'tool_calls' : 'stop'
        const text = reply.text ?? ''
        return { text, toolCalls, finishReason, usage: ZERO_USAGE, model: PLAYBACK_MODEL }
      }
      const idx = textTurns.findIndex(
        (e, i) => !textUsed.has(i) && e.assetKey === key.assetKey && e.turnIndex === key.turnIndex,
      )
      if (idx < 0) throw exhausted(key, 'no recorded text turn')
      textUsed.add(idx)
      calls += 1
      const e = textTurns[idx]
      return {
        text: e.text,
        toolCalls: [],
        finishReason: e.stopReason,
        usage: ZERO_USAGE,
        model: PLAYBACK_MODEL,
      }
    },
  }
}

/**
 * Operator loopback-model opt-in (`KOVO_ALLOW_LOCAL_MODEL=1` / `KOVO_OFFLINE=1`, the same `isLocalModelEnvEnabled()`
 * gate `runtime/llm/provider.ts` honors): the runtime LLM port dials through the egress gateway with the model origin
 * allowlisted and loopback-only hosts permitted. Off by default: the adapter's own egress refuses loopback.
 */
function localModelRuntimeOptions() {
  if (!isLocalModelEnvEnabled()) return {}
  const llmFetchImpl = (input, init) => {
    const url = input instanceof Request ? input.url : String(input)
    return egressFetch(url, init, {
      allowedOrigins: [new URL(url).origin],
      allowedLoopbackOnlyHosts: ['127.0.0.1', 'localhost'],
      followRedirects: false,
      timeoutMs: LOCAL_MODEL_TIMEOUT_MS,
    })
  }
  return { llmFetchImpl }
}

/**
 * Open one cell's cassette. `runtimeOptions` is spread into `createKovoScanRuntime` (playback injects the `$0` port
 * and disables data-dir profile resolution); `wrap(rt.llm)` is the LLM port handed to the engine; `summary` is the
 * secret-free `{ cassetteMode, cassettePath }` recorded on the cell.
 */
export function openArenaCellCassette({
  mode,
  dir,
  engineId,
  target,
  dataDir = null,
  profileFilter = '',
  origins,
  secrets = [],
}) {
  if (mode === 'none' || !dir)
    return {
      runtimeOptions: localModelRuntimeOptions(),
      wrap: llm => llm,
      summary: { cassetteMode: 'none', cassettePath: null },
    }
  const path = cellCassettePath(dir, engineId, target)
  const summary = { cassetteMode: mode, cassettePath: path }
  if (mode === 'playback') {
    const llm = playbackPort({ path, origins })
    return { runtimeOptions: { llm, dataDir: null }, wrap: () => llm, summary }
  }
  if (!dataDir || resolveEnabledProfilesFromDataDir(dataDir, profileFilter).length === 0)
    throw new ArenaCassetteError(
      `--record-cassettes needs an enabled LLM profile for ${engineId}@${target} (pass --data-dir with one)`,
    )
  return {
    runtimeOptions: localModelRuntimeOptions(),
    wrap: llm => {
      if (!llm) throw new ArenaCassetteError(`no live LLM port bound for ${engineId}@${target}`)
      return recordingPort(llm, {
        path,
        origins,
        secrets,
        manifest: { app: target, mode: engineId },
      })
    },
    summary,
  }
}
