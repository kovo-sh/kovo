#!/usr/bin/env node
/**
 * Live multi-tool all-provider preflight canary (`VELOCITY: a` principle 1): run it (<60s) before fanning out any
 * N-app × M-engine matrix so wire / provider / adapter bugs die in a minute instead of 15.
 *
 * Loads every enabled, non-breaker-`open` model profile from `$KOVO_DATA_DIR/kovo.sqlite` through the production
 * resolver (`Store` + `privateModelProfiles` + `selectProfilePool`, priority DESC) and sends each one — in parallel —
 * one tiny synthetic multi-tool turn through the production LLM provider (`runtime/llm/provider.ts` `provider()`:
 * pi-ai protocol serializers, egress gateway, transport retry ladder, typed `classifyProviderFailure`). The turn
 * replays two completed tool calls, so the wire must pair both calls with their outputs; it also exercises the
 * reasoning knob, auth/billing, and tool-schema acceptance. The wire check reads the exact outbound wire body the
 * provider recorded (`ProviderOptions.record`), never a re-serialization.
 *
 * Usage: node scripts/preflight-provider-canary.mjs [--data-dir <dir>] [--profile-filter <substr> | --model-preset <name>]
 *     [--json]
 *   --data-dir     Kovo data dir (default `$KOVO_DATA_DIR`, else `~/guardian-data`).
 *   --profile-filter  Test only profiles whose name, model, or endpoint contains <substr> (`selectProfilePool`
 *                  filter; a filter matching nothing fails with `no_enabled_profiles`).
 *   --model-preset  Test the profiles of this preset of `<data-dir>/model-presets.json`, in its order, whether or not they
 *                  are enabled in the store, which is only read. Not together with --profile-filter.
 *   --json         Print the structured report instead of the table.
 * Only the top-priority profile must pass; lower-priority rows are reported for diagnosis.
 *
 * Exit codes: 0 = PASS, 1 = canary failure (sanitized provider + status + error code printed), 2 = usage error.
 * Never prints keys, headers, request/response bodies, or free-text provider error messages.
 */
import { existsSync, mkdtempSync, rmSync } from 'node:fs'
import { homedir, tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { providerOptionsFor } from '../src/server/provider-runtime-policy.ts'
import {
  privateModelProfiles,
  selectProfilePool,
} from '../src/server/runtime/llm/model-settings.ts'
import { classifyProviderFailure, provider } from '../src/server/runtime/llm/provider.ts'
import { Store } from '../src/server/store.ts'
import { registerBenchmarkProviderHooks } from './lib/benchmark-provider-hooks.ts'
import { presetProfiles } from './lib/eval-model-custody.mts'
import { formatPreflightResult, PREFLIGHT_SCHEMA } from './lib/script-schemas.mts'

/** `--json` emits the typed envelope (`formatPreflightResult`), parsed only by `parsePreflightResult`. */
export const REPORT_SCHEMA = PREFLIGHT_SCHEMA
/** Wall-clock deadline per profile call (the canary as a whole must answer in under a minute). */
export const CANARY_DEADLINE_MS = 55_000
export const USAGE =
  'Usage: node scripts/preflight-provider-canary.mjs [--data-dir <dir>] [--profile-filter <substr> | --model-preset <name>] [--json]'

const CALL_IDS = Object.freeze(['call_canary_1', 'call_canary_2'])
const ZERO_COST = Object.freeze({ input: 0, output: 0, cacheRead: 0, cacheWrite: 0, total: 0 })
const ZERO_USAGE = Object.freeze({
  input: 0,
  output: 0,
  cacheRead: 0,
  cacheWrite: 0,
  totalTokens: 0,
  cost: ZERO_COST,
})

/** The synthetic two-tool-call turn: both calls already answered, so the model only has to reply. */
export function buildCanaryRequest() {
  const tool = (name, description, properties) => ({
    name,
    description,
    parameters: { type: 'object', properties, required: Object.keys(properties) },
  })
  return {
    systemPrompt: 'You are a connectivity canary. Reply with one short word.',
    userPrompt: 'Call canary_echo and canary_sum, then reply "ok".',
    calls: [
      { id: CALL_IDS[0], name: 'canary_echo', arguments: { text: 'ping' }, output: 'ping' },
      { id: CALL_IDS[1], name: 'canary_sum', arguments: { a: 2, b: 3 }, output: '5' },
    ],
    tools: [
      tool('canary_echo', 'Echo the given text back.', { text: { type: 'string' } }),
      tool('canary_sum', 'Add two integers.', { a: { type: 'integer' }, b: { type: 'integer' } }),
    ],
    thinkingLevel: 'low',
  }
}

/** The canary turn as a production pi-ai `Context` for `model` (assistant tool-call turn + both tool results). */
export function buildCanaryContext(model, request, now = Date.now()) {
  return {
    systemPrompt: request.systemPrompt,
    messages: [
      { role: 'user', content: request.userPrompt, timestamp: now },
      {
        role: 'assistant',
        content: request.calls.map(c => ({
          type: 'toolCall',
          id: c.id,
          name: c.name,
          arguments: c.arguments,
        })),
        api: model.api,
        provider: model.provider,
        model: model.id,
        usage: ZERO_USAGE,
        stopReason: 'toolUse',
        timestamp: now,
      },
      ...request.calls.map(c => ({
        role: 'toolResult',
        toolCallId: c.id,
        toolName: c.name,
        content: [{ type: 'text', text: c.output }],
        isError: false,
        timestamp: now,
      })),
    ],
    tools: request.tools,
  }
}

/** `fc:<id>` / `out:<id>` sequence of the tool-call replay in a recorded outbound wire body, per wire protocol. */
function wireToolOrder(protocol, payload) {
  const order = []
  if (protocol === 'responses') {
    for (const it of payload.input ?? []) {
      if (it.type === 'function_call') order.push(`fc:${it.call_id}`)
      else if (it.type === 'function_call_output') order.push(`out:${it.call_id}`)
    }
    return order
  }
  for (const m of payload.messages ?? []) {
    if (protocol === 'messages') {
      for (const part of Array.isArray(m.content) ? m.content : []) {
        if (part.type === 'tool_use') order.push(`fc:${part.id}`)
        else if (part.type === 'tool_result') order.push(`out:${part.tool_use_id}`)
      }
    } else if (m.role === 'assistant') {
      for (const tc of m.tool_calls ?? []) order.push(`fc:${tc.id}`)
    } else if (m.role === 'tool') order.push(`out:${m.tool_call_id}`)
  }
  return order
}

/** Requested reasoning level as carried by the recorded wire body's protocol-specific reasoning knob. */
function wireCarriesReasoning(protocol, payload, level) {
  if (protocol === 'responses') return payload.reasoning?.effort === level
  if (protocol === 'messages')
    return payload.thinking != null && payload.thinking.type !== 'disabled'
  return payload.reasoning_effort === level || payload.reasoning?.effort === level
}

/**
 * Check the multi-tool shape of the outbound `payload` the production provider recorded for `protocol`: both calls
 * serialized in order, each answered by exactly one output after it (interleaved or grouped — whichever the protocol
 * serializer emits), the requested reasoning level carried, and both tool schemas present.
 */
export function checkMultiToolWire(protocol, payload, request) {
  const order = wireToolOrder(protocol, payload)
  const ids = request.calls.map(c => c.id)
  const calls = order.filter(t => t.startsWith('fc:')).map(t => t.slice(3))
  const outs = order.filter(t => t.startsWith('out:')).map(t => t.slice(4))
  const paired =
    calls.join(',') === ids.join(',') &&
    outs.length === ids.length &&
    ids.every(id => {
      const at = order.indexOf(`out:${id}`)
      return at > order.indexOf(`fc:${id}`) && order.lastIndexOf(`out:${id}`) === at
    })
  const ok =
    paired &&
    wireCarriesReasoning(protocol, payload, request.thinkingLevel) &&
    (payload.tools ?? []).length === request.tools.length
  return { ok, order }
}

const TOKEN_RE = /^[A-Za-z0-9_./-]+$/

/** Profile host only (no scheme, path, query, or userinfo); `custom` when the endpoint does not parse. */
export function providerOf(profile) {
  try {
    return new URL(profile.endpoint).hostname || 'custom'
  } catch {
    return 'custom'
  }
}

/**
 * Sanitized `{ status, errorCode }` for a failed call. Only the HTTP status, the shared classifier's typed failure
 * `kind`, or a trailing `(snake_code)` egress/transport code survive; free-text messages never do, and any token
 * overlapping the key is masked. A 2xx failure without a typed kind (the status line succeeded but the body did not
 * parse as the protocol's response) is `invalid_response_shape`, never a misleading `http_2xx`.
 */
export function sanitizeCanaryError(err, profile) {
  const status = typeof err?.status === 'number' ? err.status : null
  const message = typeof err?.message === 'string' ? err.message : ''
  let errorCode
  if (err?.name === 'CanaryDeadlineError') errorCode = 'deadline_exceeded'
  else if (typeof err?.kind === 'string' && TOKEN_RE.test(err.kind)) errorCode = err.kind
  else if (status === 0)
    errorCode = /\(([a-z][a-z0-9_]*)\)$/.exec(message)?.[1] ?? 'transport_failure'
  else if (status !== null && status >= 200 && status < 300) errorCode = 'invalid_response_shape'
  else if (status !== null) errorCode = `http_${status}`
  else
    errorCode = typeof err?.name === 'string' && TOKEN_RE.test(err.name) ? err.name : 'invoke_error'
  const key = profile?.key ?? ''
  if (key && (errorCode.includes(key) || (errorCode.length >= 8 && key.includes(errorCode))))
    errorCode = '<redacted>'
  return { status, errorCode }
}

class CanaryDeadlineError extends Error {
  constructor() {
    super('canary deadline exceeded')
    this.name = 'CanaryDeadlineError'
  }
}

/** A failed production stream: HTTP status from the provider's call record (0 = no response), typed failure kind. */
class CanaryCallError extends Error {
  constructor(status, kind, message) {
    super(message)
    this.name = 'CanaryCallError'
    this.status = status
    this.kind = kind
  }
}

function withDeadline(promise, deadlineMs) {
  let timer
  const deadline = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new CanaryDeadlineError()), deadlineMs)
  })
  return Promise.race([promise, deadline]).finally(() => clearTimeout(timer))
}

/**
 * Production invoke: one streamed call through `runtime/llm/provider.ts` `provider()` — the same provider factory,
 * egress gateway, retry ladder and failure classifier scan workers use. Resolves `{ payload }` (the exact outbound
 * request the provider recorded, for the wire check); rejects with a `CanaryCallError` carrying the HTTP status and
 * typed failure kind. `testSeams` (`ProviderTestSeams`, e.g. `{ fetch }`) and `transportRetryBaseMs` exist only for
 * hermetic tests; the live CLI passes neither (egress-gateway transport, real backoff).
 */
export function productionInvoke({ testSeams, transportRetryBaseMs } = {}) {
  return async (profile, request) => {
    let recorded = null
    const options = providerOptionsFor(undefined, 'any', 'worker', {
      record: call => {
        recorded = call
      },
      maxCalls: 1,
      thinkingLevel: request.thinkingLevel,
      ...(transportRetryBaseMs !== undefined ? { transportRetryBaseMs } : {}),
    })
    const { models, model, lastFailure } = provider(profile, 'preflight-canary', options, testSeams)
    const stream = models.stream(model, buildCanaryContext(model, request))
    for await (const _event of stream);
    const result = await stream.result()
    if (result.stopReason === 'error' || result.stopReason === 'aborted') {
      const status = recorded?.status ?? 0
      const raw = String(result.errorMessage ?? '')
      // The transport's typed attempt failure (e.g. an in-stream `error` frame on HTTP 200 -> `stream_drop`) wins over
      // re-classifying the surfaced provider prose, which carries no status.
      const typed = lastFailure() ?? (status > 0 ? classifyProviderFailure(raw, { status }) : null)
      throw new CanaryCallError(status, typed?.kind ?? null, raw)
    }
    if (!recorded) throw new CanaryCallError(0, null, 'provider recorded no outbound request')
    return { payload: recorded.request }
  }
}

/**
 * Send the canary turn to every profile in parallel (`Promise.allSettled`). Rows keep the input (priority) order;
 * `rank` 1 is the top-priority profile. A row passes when the call returns (HTTP 2xx); `multiToolOk` additionally
 * requires the recorded production wire to have serialized the multi-tool turn correctly.
 */
export async function runProviderCanary({
  profiles,
  invoke,
  request = buildCanaryRequest(),
  deadlineMs = CANARY_DEADLINE_MS,
  now = () => performance.now(),
}) {
  const settled = await Promise.allSettled(
    profiles.map(async profile => {
      const started = now()
      try {
        const out = await withDeadline(
          Promise.resolve().then(() => invoke(profile, request)),
          deadlineMs,
        )
        const wire = out?.payload
          ? checkMultiToolWire(profile.protocol, out.payload, request)
          : null
        return { wire, latencyMs: Math.round(now() - started), error: null }
      } catch (err) {
        return { wire: null, latencyMs: Math.round(now() - started), error: err }
      }
    }),
  )
  return settled.map((s, i) => {
    const profile = profiles[i]
    const outcome =
      s.status === 'fulfilled' ? s.value : { wire: null, latencyMs: null, error: s.reason }
    const failed = outcome.error !== null
    const { status, errorCode } = failed
      ? sanitizeCanaryError(outcome.error, profile)
      : { status: 200, errorCode: null }
    return {
      profile: profile.name ?? profile.model,
      model: profile.model,
      protocol: profile.protocol,
      provider: providerOf(profile),
      rank: i + 1,
      ok: !failed,
      status,
      latencyMs: outcome.latencyMs,
      multiToolOk: !failed && outcome.wire?.ok === true,
      wireOrder: outcome.wire?.order ?? [],
      errorCode,
    }
  })
}

/** PASS when the top-priority profile answered with a correct multi-tool wire. */
export function canaryVerdict(rows) {
  const required = rows.slice(0, 1)
  const failing = required.filter(r => !r.ok || !r.multiToolOk)
  const pass = rows.length > 0 && failing.length === 0
  return {
    pass,
    failing,
    reason: rows.length === 0 ? 'no_enabled_profiles' : pass ? null : 'required_profile_failed',
  }
}

export function formatCanaryTable(rows) {
  const header = ['PROFILE', 'PRIO', 'STATUS', 'LATENCY_MS', 'MULTI_TOOL_OK', 'ERROR_CODE']
  const body = rows.map(r => [
    r.profile,
    String(r.rank),
    r.status === null ? '-' : String(r.status),
    r.latencyMs === null ? '-' : String(r.latencyMs),
    r.multiToolOk ? 'yes' : 'no',
    r.errorCode ?? '-',
  ])
  const widths = header.map((h, c) => Math.max(h.length, ...body.map(row => row[c].length)))
  return [header, ...body]
    .map(row =>
      row
        .map((v, c) => v.padEnd(widths[c]))
        .join('  ')
        .trimEnd(),
    )
    .join('\n')
}

/** One sanitized line per failing required profile: `FAIL <profile> provider=<host> status=<n> error.code=<code>`. */
export function formatFailures(failing) {
  return failing.map(
    r =>
      `FAIL ${r.profile} provider=${r.provider} status=${r.status ?? '-'} error.code=${r.errorCode ?? (r.multiToolOk ? '-' : 'multi_tool_wire_mismatch')}`,
  )
}

/**
 * Ordered enabled, healthy, credentialed production profiles from `dataDir` (empty when there is no `kovo.sqlite`).
 * Never runs startup run recovery (`autoRecover: false`): a preflight must not reclaim another process's runs.
 */
export function resolveEnabledProfiles(dataDir, profileFilter) {
  if (!existsSync(join(dataDir, 'kovo.sqlite'))) return []
  const store = new Store(dataDir, { autoRecover: false })
  try {
    return selectProfilePool(privateModelProfiles(store), profileFilter)
  } finally {
    store.close()
  }
}

/** Every profile of a model preset, in its order. Throws when one of them cannot be used. */
async function resolvePresetProfiles(dataDir, presetName) {
  const scratch = mkdtempSync(join(tmpdir(), 'preflight-canary-'))
  try {
    return await presetProfiles(dataDir, scratch, presetName)
  } finally {
    rmSync(scratch, { recursive: true, force: true })
  }
}

export function parseCanaryArgs(argv, env = process.env) {
  const opts = {
    dataDir: env.KOVO_DATA_DIR || join(homedir(), 'guardian-data'),
    profileFilter: null,
    modelPreset: null,
    json: false,
    help: false,
  }
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i]
    if (a === '--json') opts.json = true
    else if (a === '--help' || a === '-h') opts.help = true
    else if (a === '--data-dir') {
      const v = argv[++i]
      if (!v) throw new Error('--data-dir requires a value')
      opts.dataDir = v
    } else if (a === '--profile-filter') {
      const v = argv[++i]
      if (!v || !v.trim()) throw new Error('--profile-filter requires a non-empty value')
      opts.profileFilter = v
    } else if (a === '--model-preset') {
      const v = argv[++i]
      if (!v) throw new Error('--model-preset requires a value')
      opts.modelPreset = v
    } else throw new Error(`unknown argument: ${a}`)
  }
  if (opts.modelPreset !== null && opts.profileFilter !== null)
    throw new Error('--model-preset and --profile-filter are mutually exclusive')
  opts.dataDir = resolve(opts.dataDir)
  return opts
}

/** A preset may name providers that refuse a request without the headers the benchmark hooks add. */
async function runPresetCanary(dataDir, presetName, invoke) {
  const profiles = await resolvePresetProfiles(dataDir, presetName)
  const unregister = registerBenchmarkProviderHooks()
  try {
    return await runProviderCanary({ profiles, invoke })
  } finally {
    unregister()
  }
}

export async function main(argv = process.argv.slice(2), deps = {}) {
  let opts
  try {
    opts = parseCanaryArgs(argv)
  } catch (err) {
    console.error(`${err.message}\n${USAGE}`)
    return 2
  }
  if (opts.help) {
    console.log(USAGE)
    return 0
  }
  const invoke = deps.invoke ?? productionInvoke()
  const rows =
    opts.modelPreset === null
      ? await runProviderCanary({
          profiles: (deps.resolveProfiles ?? resolveEnabledProfiles)(
            opts.dataDir,
            opts.profileFilter,
          ),
          invoke,
        })
      : await runPresetCanary(opts.dataDir, opts.modelPreset, invoke)
  const verdict = canaryVerdict(rows)
  if (opts.json) {
    console.log(formatPreflightResult({ ...verdict, rows }))
  } else {
    console.log(
      rows.length > 0
        ? formatCanaryTable(rows)
        : 'no enabled, non-open-circuit model profiles found',
    )
    console.log(verdict.pass ? 'PASS' : `FAIL (${verdict.reason})`)
  }
  for (const line of formatFailures(verdict.failing)) console.error(line)
  return verdict.pass ? 0 : 1
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  main().then(
    code => process.exit(code),
    err => {
      // Pre-call failures (data dir / credential pin): no provider has been contacted, nothing secret in scope.
      console.error(
        `preflight-provider-canary: ${err?.name ?? 'Error'}: ${err?.message ?? String(err)}`,
      )
      process.exit(1)
    },
  )
}
